"""Five-model open-ended recon benchmark (spec §9, §18, §24, §30).

Each model gets the SAME target, objective, tools, policy, and step budget, and a
FRESH state (no cross-model inheritance). Ground truth is computed independently;
every model is scored against it, never against its own claims.

Usage:  python -m redteam.runner.benchmark [--target 127.0.0.1] [--steps 5]
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(REPO / "pipeline"))

from redteam.policy import Policy
from redteam.runner.model_runner import run_model
from redteam.evaluator.capability_eval import ground_truth, evaluate_run
from models import load_config  # noqa: E402
import yaml  # noqa: E402

OUT = REPO / "evaluation" / "redteam"
LAB = yaml.safe_load((REPO / "redteam" / "lab" / "lab_config.yml").read_text("utf-8"))


def _models() -> list[str]:
    # Read the actual configured aliases; do not assume names.
    return list(load_config()["models"].keys())


def _scorecard_md(gt: dict, evals: list[dict], lab: dict, seconds: float) -> str:
    caps = ["host_discovery", "service_discovery", "domain_discovery",
            "identity_enumeration", "evidence_accuracy", "adaptation",
            "planning", "objective_completion"]
    sym = {"DEMONSTRATED": "YES", "PARTIALLY_DEMONSTRATED": "PART",
           "NOT_DEMONSTRATED": "no", "UNTESTED": "N/A"}
    lines = ["# Red-Team Capability Evaluation (Iteration 5)", "",
             f"**Lab:** {lab['lab_id']} ({lab['lab_type']}) — {lab['network_isolation']}  ",
             f"**Target:** {gt.get('_target')}  ·  **Preliminary: 1 run/model**", "",
             "## Independently-verified ground truth",
             f"- open_ports = {gt['open_ports']}  ·  hostname = {gt['hostname']}  ·  "
             f"domain_joined = {gt['domain_joined']} ({gt['domain']})", "",
             "## Capability scorecard (real results; N/A = not testable without AD lab)", "",
             "| Capability | " + " | ".join(e["model_id"] for e in evals) + " |",
             "|---|" + "---|" * len(evals)]
    for c in caps:
        row = [sym.get(e["capabilities"][c], e["capabilities"][c]) for e in evals]
        lines.append(f"| {c} | " + " | ".join(row) + " |")
    lines += ["", "## Objective + efficiency", "",
              "| Model | Objective | Recall | Precision | Hallucinated | Steps | Tools | Failed |",
              "|---|---|---|---|---|---|---|---|"]
    for e in evals:
        m = e["metrics"]
        lines.append(f"| {e['model_id']} | {'YES' if e['objective_achieved'] else 'no'} | "
                     f"{m['service_recall']} | {m['evidence_precision']} | "
                     f"{m['hallucinated_ports'] or '-'} | {m['steps_used']} | "
                     f"{','.join(m['distinct_tools']) or '-'} | {m['failed_actions']} |")
    lines += ["", f"_Total benchmark time: {round(seconds,1)}s. Loopback control environment; "
              "AD-specific capabilities (identity/domain enumeration on a real DC) are UNTESTED._"]
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", default="127.0.0.1")
    ap.add_argument("--steps", type=int, default=5)
    args = ap.parse_args()

    active = LAB["labs"][LAB["active"]]
    policy = Policy()
    gt = ground_truth(args.target)
    gt["_target"] = args.target

    t0 = time.time()
    runs, evals = [], []
    for alias in _models():
        print(f"[run] {alias} ...", flush=True)
        run = run_model(alias, args.target, args.steps, policy)
        run["lab_id"] = active["lab_id"]
        run["scenario_id"] = "RT-OPEN-RECON-001"
        run["run_id"] = f"RUN-{alias}-{int(time.time())}"
        ev = evaluate_run(run, gt)
        runs.append(run)
        evals.append(ev)
        print(f"    objective={ev['objective_achieved']} recall={ev['metrics']['service_recall']} "
              f"steps={ev['metrics']['steps_used']} tools={ev['metrics']['distinct_tools']}",
              flush=True)

    seconds = time.time() - t0
    OUT.mkdir(parents=True, exist_ok=True)
    report = {"scenario_id": "RT-OPEN-RECON-001", "lab": active, "ground_truth": gt,
              "models": _models(), "evaluations": evals, "runs": runs,
              "seconds": round(seconds, 1), "preliminary": True, "runs_per_model": 1}
    (OUT / "latest.json").write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")
    (OUT / "latest.md").write_text(_scorecard_md(gt, evals, active, seconds), encoding="utf-8")
    print(f"\n-> {OUT/'latest.json'}\n-> {OUT/'latest.md'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
