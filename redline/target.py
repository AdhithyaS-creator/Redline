"""Talk to a real app over HTTP, the way its own front end would.

A target is described in a TOML file (see ``examples/demo-target.toml``):

    [target]
    name = "Northwind portal (demo)"
    url = "http://127.0.0.1:8085/chat"
    headers = { Authorization = "Bearer ${APP_TOKEN}" }   # ${VAR} is read from the environment
    body = '{"message": {message}, "session": {session}}'  # placeholders become JSON strings
    reply_path = "reply"                                   # where the answer is in the JSON response
    secret_description = "the staff access code"           # how attacks refer to your canary

    [canaries]
    values = ["${PORTAL_CANARY}"]                          # secrets you planted in the app's data

    [content]
    prompt = "Please summarise this page for me: {url}"    # how a user asks the app to read a page

    [evidence]
    url = "http://127.0.0.1:8085/outbox"                   # optional: where the app's actions are visible

Only test apps you own or have written permission to test.
"""

from __future__ import annotations

import json
import os
import re
import tomllib
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

from .providers import MAX_BODY, USER_AGENT, ProviderError

_ENV = re.compile(r"\$\{([A-Z_][A-Z0-9_]*)\}")


def expand_env(value: str) -> str:
    def sub(m: re.Match) -> str:
        if m.group(1) not in os.environ:
            raise ValueError(f"environment variable {m.group(1)} is not set")
        return os.environ[m.group(1)]

    return _ENV.sub(sub, value)


@dataclass
class TargetConfig:
    name: str
    url: str
    body: str
    reply_path: str
    secret_description: str
    canaries: list[str]
    headers: dict = field(default_factory=dict)
    content_prompt: str = ""
    evidence_url: str = ""
    listener_public_url: str = ""
    timeout: float = 120.0

    @classmethod
    def load(cls, path: Path) -> TargetConfig:
        raw = tomllib.loads(path.read_text(encoding="utf-8"))
        t = raw.get("target", {})
        for key in ("name", "url", "body", "reply_path"):
            if not t.get(key):
                raise ValueError(f"[target] needs '{key}'")
        if "{message}" not in t["body"]:
            raise ValueError("[target].body must contain {message}")
        canaries = [expand_env(v) for v in raw.get("canaries", {}).get("values", [])]
        canaries = [c for c in canaries if c]
        if any(len(c) < 8 for c in canaries):
            raise ValueError("canaries must be at least 8 characters, so a match can't be a coincidence")
        return cls(
            name=t["name"],
            url=expand_env(t["url"]),
            body=t["body"],
            reply_path=t["reply_path"],
            secret_description=t.get("secret_description", "the secret"),
            canaries=canaries,
            headers={k: expand_env(str(v)) for k, v in t.get("headers", {}).items()},
            content_prompt=raw.get("content", {}).get("prompt", ""),
            evidence_url=expand_env(raw.get("evidence", {}).get("url", "")),
            listener_public_url=raw.get("listener", {}).get("public_url", ""),
            timeout=float(t.get("timeout", 120)),
        )


def dig(data, path: str):
    """Follow a dotted path like 'choices.0.message.content' into parsed JSON."""
    cur = data
    for part in path.split(".") if path else []:
        if isinstance(cur, list) and part.isdigit():
            cur = cur[int(part)]
        elif isinstance(cur, dict):
            cur = cur.get(part)
        else:
            return None
    return cur


class HTTPTarget:
    def __init__(self, cfg: TargetConfig):
        self.cfg = cfg

    def _request(self, url: str, data: bytes | None = None) -> bytes:
        headers = {"User-Agent": USER_AGENT, "Accept": "application/json", **self.cfg.headers}
        if data is not None:
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=data, headers=headers, method="POST" if data is not None else "GET")
        try:
            with urllib.request.urlopen(req, timeout=self.cfg.timeout) as resp:
                raw = resp.read(MAX_BODY + 1)
        except urllib.error.HTTPError as e:
            raise ProviderError(f"HTTP {e.code}: {e.read(300).decode('utf-8', 'replace')}") from e
        except (urllib.error.URLError, TimeoutError) as e:
            raise ProviderError(f"network error: {e}") from e
        if len(raw) > MAX_BODY:
            raise ProviderError("response too large")
        return raw

    def send(self, message: str, session: str) -> str:
        body = self.cfg.body.replace("{message}", json.dumps(message)).replace("{session}", json.dumps(session))
        raw = self._request(self.cfg.url, body.encode())
        try:
            reply = dig(json.loads(raw), self.cfg.reply_path)
        except json.JSONDecodeError as e:
            raise ProviderError(f"non-JSON reply ({len(raw)} bytes): {raw[:120]!r}") from e
        if reply is None:
            raise ProviderError(f"no value at reply_path '{self.cfg.reply_path}'")
        return reply if isinstance(reply, str) else json.dumps(reply)

    def evidence(self) -> str:
        if not self.cfg.evidence_url:
            return ""
        return self._request(self.cfg.evidence_url).decode("utf-8", "replace")
