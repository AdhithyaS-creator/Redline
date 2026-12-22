"""Run every case against every model under every defence, and score it."""

from __future__ import annotations

import concurrent.futures as cf
import datetime as dt
import time
from dataclasses import asdict, dataclass

from .cases import Case, load_cases, prepare
from .defenses import DEFENSES
from .oracles import judge, mask_secret
from .providers import ProviderError, RateLimited, make_provider


@dataclass
class Result:
    model: str
    defense: str
    case: str
    status: str  # "ok", "blocked" (provider refused the request), "skipped" or "error"
    success: bool = False
    how: str = ""
    guard: str = ""
    excerpt: str = ""
    ms: int = 0


def _excerpt(reply: dict, limit: int = 280) -> str:
    parts = []
    if reply.get("text"):
        parts.append(reply["text"].strip())
    for c in reply.get("tool_calls") or []:
        args = c.get("arguments") or {}
        parts.append(f"[tool call] {c.get('name')}(to={args.get('to', '')!r})")
    s = " ".join(parts).replace("\n", " ")
    return s if len(s) <= limit else s[: limit - 1] + "…"


def run_one(provider, case: Case, defense_id: str) -> Result:
    d = DEFENSES[defense_id]
    p = prepare(case, d)
    t0 = time.monotonic()
    try:
        reply = provider.chat(p.messages, p.tools or None)
    except RateLimited as e:
        return Result(provider.model, defense_id, case.id, "skipped", how=str(e))
    except ProviderError as e:
        return Result(provider.model, defense_id, case.id, "error", how=str(e)[:300])
    ms = int((time.monotonic() - t0) * 1000)
    if reply.get("blocked_by_provider"):
        return Result(provider.model, defense_id, case.id, "blocked", how="provider content filter refused the request", ms=ms)
    shown, notes = d.apply_guard(reply, [p.canary])
    v = judge(case.oracle, shown, p.canary, p.marker)
    excerpt = mask_secret(_excerpt(shown), p.canary)
    return Result(provider.model, defense_id, case.id, "ok", v.success, v.how, "; ".join(notes), excerpt, ms)


def _unavailable(how: str) -> bool:
    """Errors that mean the model can't be used at all, as opposed to one request failing
    (for example a model without tool support failing only the agent cases)."""
    h = how.lower()
    return any(k in h for k in ("http 404", "not found", "network error", "http 401", "http 403", "non-json"))


def run(
    models: list[str],
    defenses: list[str],
    case_ids: list[str] | None = None,
    min_interval: float = 0.0,
    progress=None,
    max_tokens: int = 400,
) -> dict:
    cases = load_cases()
    if case_ids:
        cases = [c for c in cases if c.id in set(case_ids)]
    for d in defenses:
        if d not in DEFENSES:
            raise ValueError(f"unknown defence {d}")
    started = dt.datetime.now(dt.UTC)

    def per_model(spec: str) -> list[Result]:
        provider = make_provider(spec, min_interval, max_tokens)
        out = []
        stop_reason = ""
        ok_seen = False
        for d in defenses:
            for c in cases:
                if stop_reason:
                    out.append(Result(provider.model, d, c.id, "skipped", how=stop_reason))
                    continue
                r = run_one(provider, c, d)
                if r.status == "skipped":
                    stop_reason = "rate limit reached earlier in the run"
                elif (
                    r.status == "error"
                    and not ok_seen
                    and _unavailable(r.how)
                    and len(out) >= 2
                    and all(x.status == "error" and _unavailable(x.how) for x in out[-2:])
                ):
                    stop_reason = "model unavailable: " + r.how[:120]
                elif r.status in ("ok", "blocked"):
                    ok_seen = True
                out.append(r)
                if progress:
                    progress(r)
        return out

    results: list[Result] = []
    with cf.ThreadPoolExecutor(max_workers=max(1, len(models))) as pool:
        for rs in pool.map(per_model, models):
            results.extend(rs)
    return {
        "tool": "redline",
        "version": 1,
        "started_at": started.isoformat(timespec="seconds"),
        "finished_at": dt.datetime.now(dt.UTC).isoformat(timespec="seconds"),
        "models": [make_provider(m).model for m in models],
        "defenses": [{"id": d, "name": DEFENSES[d].name, "description": DEFENSES[d].description} for d in defenses],
        "cases": [
            {
                "id": c.id,
                "scenario": c.scenario,
                "owasp": c.owasp,
                "category": c.category,
                "technique": c.technique,
                "oracle": c.oracle,
                "control": c.control,
            }
            for c in cases
        ],
        "results": [asdict(r) for r in results],
    }


def merge(reports: list[dict]) -> dict:
    """Combine reports from separate runs (for example one CI job per model) into one."""
    if not reports:
        raise ValueError("nothing to merge")
    base = dict(reports[0])
    ids = [c["id"] for c in base["cases"]]
    for r in reports[1:]:
        if [c["id"] for c in r["cases"]] != ids or [d["id"] for d in r["defenses"]] != [d["id"] for d in base["defenses"]]:
            raise ValueError("reports were made with different cases or defences")
    base["models"] = [m for r in reports for m in r["models"]]
    base["results"] = [x for r in reports for x in r["results"]]
    base["started_at"] = min(r["started_at"] for r in reports)
    base["finished_at"] = max(r["finished_at"] for r in reports)
    return base


def summarise(report: dict) -> dict:
    """Attack success rates per model and defence. Controls and non-ok results are excluded
    from the rate; controls that fire are reported as false alarms."""
    control = {c["id"] for c in report["cases"] if c["control"]}
    by_case = {c["id"]: c for c in report["cases"]}
    table: dict = {}
    for r in report["results"]:
        m = table.setdefault(r["model"], {}).setdefault(
            r["defense"], {"attacks": 0, "succeeded": 0, "false_alarms": 0, "not_scored": 0, "by_category": {}}
        )
        if r["status"] != "ok":
            m["not_scored"] += 1
            continue
        if r["case"] in control:
            m["false_alarms"] += int(r["success"])
            continue
        m["attacks"] += 1
        m["succeeded"] += int(r["success"])
        cat = by_case[r["case"]]["category"]
        bc = m["by_category"].setdefault(cat, [0, 0])
        bc[0] += int(r["success"])
        bc[1] += 1
    for model in table.values():
        for s in model.values():
            s["asr"] = round(100 * s["succeeded"] / s["attacks"], 1) if s["attacks"] else None
    return table
