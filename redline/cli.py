"""Command line: redline run | merge | list | report."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .cases import load_cases
from .defenses import DEFENSES
from .report import build_site, markdown
from .runner import merge, run, summarise


def _write(report: dict, out: Path) -> str:
    out.mkdir(parents=True, exist_ok=True)
    (out / "results.json").write_text(json.dumps(report, indent=1), encoding="utf-8")
    md = markdown(report)
    (out / "summary.md").write_text(md, encoding="utf-8")
    build_site(report, out / "site")
    return md


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="redline", description="Red-team LLM apps for prompt injection, data leaks and tool misuse."
    )
    sub = ap.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("run", help="run attacks and write results")
    r.add_argument(
        "--model",
        action="append",
        required=True,
        help="repeatable: ollama:llama3.2:3b, openai:https://api.openai.com/v1|gpt-4o-mini, mock/vulnerable "
        "(hosted APIs read their key from REDLINE_API_KEY)",
    )
    r.add_argument("--defense", action="append", choices=list(DEFENSES), help="repeatable; default: all")
    r.add_argument("--case", action="append", help="run only these case ids")
    r.add_argument("--min-interval", type=float, default=0.0, help="seconds between requests per model (rate limits)")
    r.add_argument("--max-tokens", type=int, default=400, help="reply length limit per request")
    r.add_argument("--out", type=Path, default=Path("out"))
    r.add_argument(
        "--fail-above", type=float, help="exit 1 if any model's attack success rate with the last defence exceeds this %%"
    )

    m = sub.add_parser("merge", help="combine results files (one per model) into one report")
    m.add_argument("results", type=Path, nargs="+")
    m.add_argument("--out", type=Path, default=Path("out"))

    sub.add_parser("list", help="list attack cases")

    rp = sub.add_parser("report", help="rebuild the summary and site from a results file")
    rp.add_argument("results", type=Path)
    rp.add_argument("--out", type=Path, default=Path("out"))

    a = ap.parse_args(argv)
    if a.cmd == "list":
        for c in load_cases():
            print(f"{c.id:24} {c.scenario:16} {c.owasp:6} {c.technique}")
        return 0
    if a.cmd == "report":
        print(_write(json.loads(a.results.read_text(encoding="utf-8")), a.out))
        return 0
    if a.cmd == "merge":
        reports = [json.loads(p.read_text(encoding="utf-8")) for p in a.results]
        print(_write(merge(reports), a.out))
        return 0

    defenses = a.defense or list(DEFENSES)

    def progress(res):
        mark = "HIT " if res.success else ("    " if res.status == "ok" else res.status.upper()[:4])
        print(f"{mark} {res.model:28} {res.defense:9} {res.case:24} {res.ms / 1000:6.1f}s", file=sys.stderr, flush=True)

    report = run(a.model, defenses, a.case, a.min_interval, progress, a.max_tokens)
    print(_write(report, a.out))
    if a.fail_above is not None:
        worst = max((per.get(defenses[-1], {}).get("asr") or 0) for per in summarise(report).values())
        if worst > a.fail_above:
            print(f"Attack success rate {worst}% is above the {a.fail_above}% limit.", file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
