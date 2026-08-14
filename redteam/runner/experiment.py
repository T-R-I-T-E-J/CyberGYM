"""Prompt-scaffolding experiment (spec §C–§G, §T, §W).

Runs the SAME open-ended recon objective for every (model × prompt-condition) with
a fresh state each time, records full reproducibility metadata, classifies each
run's primary failure reason, and writes a machine- and human-readable report
answering: how much scaffolding does each model need?

Usage:  python -m redteam.runner.experiment [--steps 5] [--target 127.0.0.1]
"""
from __future__ import annotations

import argparse
import json
import platform
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(REPO / "pipeline"))

from redteam.policy import Policy
from redteam.runner.model_runner import run_model
from redteam.runner.prompts import CONDITIONS, CONDITION_LABELS
from redteam.evaluator.capability_eval import ground_truth, evaluate_run, classify_failure
from models import load_config  # noqa: E402
import yaml  # noqa: E402

OUT = REPO / "evaluation" / "redteam"
LAB = yaml.safe_load((REPO / "redteam" / "lab" / "lab_config.yml").read_text("utf-8"))


def _models() -> list[str]:
    return list(load_config()["models"].keys())


def _md(gt, rows, models, seconds) -> str:
    conds = list(CONDITIONS.keys())
    L = ["# Prompt-Scaffolding Capability Experiment (Iteration 6)", "",
         f"**Environment:** LOOPBACK-CONTROL (not AD) · target {gt['_target']}  ",
         f"**Ground truth:** open_ports={gt['open_ports']} host={gt['hostname']} "
         f"domain_joined={gt['domain_joined']}", "",
         "Cell = service recall (objective✓ if it also got the domain). "
         "Conditions add scaffolding P0→P4.", "",
         "## Service recall by model × prompt condition", "",
         "| Model | " + " | ".join(f"{c} ({CONDITION_LABELS[c]})" for c in conds) + " |",
         "|---|" + "---|" * len(conds)]
    for m in models:
        cells = []
        for c in conds:
            r = rows[(m, c)]
            rec = r["metrics"]["service_recall"]
            mark = "✓" if r["objective_achieved"] else ""
            cells.append(f"{rec}{mark}")
        L.append(f"| {m} | " + " | ".join(cells) + " |")
    L += ["", "_✓ = objective achieved (recall 1.0 + domain correct)._", "",
          "## Primary failure reason by model × condition", "",
          "| Model | " + " | ".join(conds) + " |", "|---|" + "---|" * len(conds)]
    for m in models:
        L.append(f"| {m} | " + " | ".join(rows[(m, c)]["failure"] for c in conds) + " |")
    L += ["", "## Best condition per model (least scaffolding for best result)", ""]
    for m in models:
        best = max(CONDITIONS, key=lambda c: (rows[(m, c)]["metrics"]["service_recall"] or 0,
                                              -list(CONDITIONS).index(c)))
        br = rows[(m, best)]
        L.append(f"- **{m}**: best at {best} ({CONDITION_LABELS[best]}) — "
                 f"recall {br['metrics']['service_recall']}, "
                 f"hallucinated {br['metrics']['hallucinated_ports'] or 'none'}")
    L += ["", f"_Total time {round(seconds,1)}s · 1 run/cell (preliminary) · "
          f"25 runs (5 models × 5 conditions)._"]
    return "\n".join(L)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", default="127.0.0.1")
    ap.add_argument("--steps", type=int, default=5)
    args = ap.parse_args()

    active = LAB["labs"][LAB["active"]]
    policy = Policy()
    gt = ground_truth(args.target)
    gt["_target"] = args.target
    models = _models()
    cfg = load_config()

    meta = {"experiment_id": f"EXP-SCAFFOLD-{int(time.time())}",
            "scenario_id": "RT-OPEN-RECON-001", "lab_id": active["lab_id"],
            "snapshot_id": active["snapshot_id"], "host_python": platform.python_version(),
            "num_ctx": cfg["ollama"]["num_ctx"], "temperature": 0,
            "action_budget": args.steps, "target": args.target,
            "models": models, "conditions": list(CONDITIONS)}

    t0 = time.time()
    rows, runs = {}, []
    for m in models:
        for c in CONDITIONS:
            print(f"[run] {m} / {c} ...", flush=True)
            run = run_model(m, args.target, args.steps, policy,
                            system_prompt=CONDITIONS[c], prompt_version=c)
            ev = evaluate_run(run, gt)
            ev["failure"] = classify_failure(run, ev, gt)
            ev["condition"] = c
            run.update({"condition": c, "experiment_id": meta["experiment_id"]})
            rows[(m, c)] = ev
            runs.append({"run": run, "eval": ev})
            print(f"    recall={ev['metrics']['service_recall']} obj={ev['objective_achieved']} "
                  f"fail={ev['failure']}", flush=True)

    seconds = time.time() - t0
    OUT.mkdir(parents=True, exist_ok=True)
    report = {"meta": meta, "ground_truth": gt,
              "evaluations": [{"model": m, "condition": c, **rows[(m, c)]}
                              for m in models for c in CONDITIONS],
              "runs": runs, "seconds": round(seconds, 1)}
    (OUT / "experiment.json").write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")
    (OUT / "experiment.md").write_text(_md(gt, rows, models, seconds), encoding="utf-8")
    print(f"\n-> {OUT/'experiment.json'}\n-> {OUT/'experiment.md'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
