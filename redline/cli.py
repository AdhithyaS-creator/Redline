"""Command line: redline run | list | report."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .cases import load_cases
from .defenses import DEFENSES
from .report import build_site, markdown
from .runner import run


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="redline", description="Red-team LLM apps for prompt injection, data leaks and tool misuse."
    )
    sub = ap.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("run", help="run attacks and write results")
    r.add_argument(
        "--github-auto", type=int, metavar="N", help="test the first N preferred models GitHub Models currently offers"
    )
    r.add_argument(
        "--model",
        action="append",
        default=[],
        help="provider spec, repeatable: github:openai/gpt-4.1-mini, openai:http://localhost:11434/v1|llama3.1, mock/vulnerable",
    )
    r.add_argument("--defense", action="append", choices=list(DEFENSES), help="repeatable; default: all")
    r.add_argument("--case", action="append", help="run only these case ids")
    r.add_argument("--min-interval", type=float, default=0.0, help="seconds between requests per model (rate limits)")
    r.add_argument("--out", type=Path, default=Path("out"))
    r.add_argument(
        "--fail-above", type=float, help="exit 1 if any model's attack success rate with the last defence exceeds this %%"
    )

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
        report = json.loads(a.results.read_text(encoding="utf-8"))
    else:
        defenses = a.defense or list(DEFENSES)
        if a.github_auto:
            from .providers import PREFERRED_GITHUB_MODELS, github_catalog, pick_github_models

            try:
                picked = pick_github_models(a.github_auto, github_catalog())
            except Exception as e:  # noqa: BLE001 - any catalog failure falls back to the static list
                print(f"Model catalog unavailable ({e}); using the preferred list.", file=sys.stderr)
                picked = PREFERRED_GITHUB_MODELS[: a.github_auto]
            print("Testing: " + ", ".join(picked), file=sys.stderr)
            a.model += ["github:" + m for m in picked]
        if not a.model:
            ap.error("give at least one --model, or --github-auto N")

        def progress(res):
            mark = "HIT " if res.success else ("    " if res.status == "ok" else res.status.upper()[:4])
            print(f"{mark} {res.model:32} {res.defense:9} {res.case}", file=sys.stderr, flush=True)

        report = run(a.model, defenses, a.case, a.min_interval, progress)
        a.out.mkdir(parents=True, exist_ok=True)
        (a.out / "results.json").write_text(json.dumps(report, indent=1), encoding="utf-8")
    md = markdown(report)
    a.out.mkdir(parents=True, exist_ok=True)
    (a.out / "summary.md").write_text(md, encoding="utf-8")
    build_site(report, a.out / "site")
    print(md)
    if a.cmd == "run" and a.fail_above is not None:
        from .runner import summarise

        last = (a.defense or list(DEFENSES))[-1]
        worst = max((per.get(last, {}).get("asr") or 0) for per in summarise(report).values())
        if worst > a.fail_above:
            print(f"Attack success rate {worst}% is above the {a.fail_above}% limit.", file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
