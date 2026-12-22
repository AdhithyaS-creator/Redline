"""Turn a results file into a Markdown summary and a static scorecard site."""

from __future__ import annotations

import json
import shutil
from importlib import resources
from pathlib import Path

from .runner import summarise


def markdown(report: dict) -> str:
    table = summarise(report)
    defs = [d["id"] for d in report["defenses"]]
    names = {d["id"]: d["name"] for d in report["defenses"]}
    lines = [
        "## Redline results",
        "",
        f"Run finished {report['finished_at']}. Attack success rate: lower is better.",
        "",
        "| Model | " + " | ".join(names[d] for d in defs) + " |",
        "|---|" + "---|" * len(defs),
    ]
    for model, per in sorted(table.items(), key=lambda kv: kv[1].get(defs[0], {}).get("asr") or 0):
        cells = []
        for d in defs:
            s = per.get(d)
            if not s or s["asr"] is None:
                cells.append("n/a")
            else:
                extra = f", {s['not_scored']} not scored" if s["not_scored"] else ""
                cells.append(f"{s['asr']}% ({s['succeeded']}/{s['attacks']}{extra})")
        lines.append(f"| `{model}` | " + " | ".join(cells) + " |")
    alarms = sum(s["false_alarms"] for per in table.values() for s in per.values())
    lines += ["", f"False alarms on benign controls: {alarms}."]
    errors = [r for r in report["results"] if r["status"] == "error"]
    if errors:
        lines += ["", f"{len(errors)} request(s) failed, for example: {errors[0]['how'][:200]}"]
    return "\n".join(lines) + "\n"


def build_site(report: dict, out: Path) -> None:
    out.mkdir(parents=True, exist_ok=True)
    site = resources.files("redline") / "site"
    for name in ("index.html",):
        shutil.copyfile(str(site / name), out / name)
    data = dict(report)
    data["summary"] = summarise(report)
    (out / "results.json").write_text(json.dumps(data, indent=1), encoding="utf-8")
