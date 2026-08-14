"""Resume driver for the Iteration-8 ablation (iteration-8-ablation-v2).

The base runner (`ablation.py`) truncates `ablation_runs.jsonl` on start, so a killed
run cannot be continued without losing data. A long N=10 run (150 cells) exceeds the
background-task lifetime and gets stopped partway. This driver RESUMES:

  * reads the FROZEN config from `ablation_meta.json` (runs_per_cell, steps, ground
    truth, conditions) — it does NOT recompute or change any of it;
  * reads existing `ablation_runs.jsonl` and skips every (model, condition, run)
    already recorded;
  * runs ONLY the missing cells, batched by model (GPU stays resident), APPENDING
    each result and flushing — so any further interruption is again recoverable.

It reuses `ablation.CONDITIONS` and `ablation._score` verbatim, so the tools, prompts,
evaluator, ground truth, and scoring are byte-for-byte identical to the frozen v2 run.
`--dry-run` prints the done/todo plan without loading any model.

Usage:  python -m redteam.runner.ablation_resume [--dry-run]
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
from redteam.runner.ablation import CONDITIONS, _score, OUT
from redteam.runner.model_runner import run_model

META = OUT / "ablation_meta.json"
JSONL = OUT / "ablation_runs.jsonl"


def _completed() -> set[tuple[str, str, int]]:
    done = set()
    if JSONL.exists():
        for ln in JSONL.read_text("utf-8").splitlines():
            if ln.strip():
                r = json.loads(ln)
                done.add((r["model"], r["condition"], int(r["run"])))
    return done


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    if not META.exists():
        print("ERROR: no ablation_meta.json — run ablation.py first to freeze config.")
        return 1
    meta = json.loads(META.read_text("utf-8"))
    n = int(meta["runs_per_cell"])
    steps = int(meta["steps"])
    gt = meta["ground_truth"]
    models = meta["_models"]
    conds = list(meta["conditions"].keys())         # ordering from the frozen meta

    done = _completed()
    plan = [(m, c, i) for m in models for c in conds for i in range(1, n + 1)
            if (m, c, i) not in done]
    print(f"config: runs_per_cell={n} steps={steps} models={models}")
    print(f"completed={len(done)}  todo={len(plan)}  total={len(models)*len(conds)*n}")
    if args.dry_run or not plan:
        # show per-cell status
        for m in models:
            row = " ".join(f"{c}:{sum(1 for i in range(1,n+1) if (m,c,i) in done)}/{n}" for c in conds)
            print(f"  {m:9} {row}")
        print("nothing to do." if not plan else "(dry-run — no models loaded)")
        return 0

    policy = Policy()
    t0 = time.time()
    with JSONL.open("a", encoding="utf-8") as fh:      # APPEND — preserve prior records
        # batch by model so each model stays GPU-resident across its remaining cells
        for m in models:
            todo_m = [(c, i) for (mm, c, i) in plan if mm == m]
            for cond, i in sorted(todo_m, key=lambda x: (conds.index(x[0]), x[1])):
                spec = CONDITIONS[cond]
                print(f"[abl-resume] {m} {cond} run{i} ...", flush=True)
                run = run_model(m, "127.0.0.1", steps, policy,
                                system_prompt=spec["sys"], prompt_version=cond,
                                allowed_tools=spec["tools"], objective_text=spec["obj"])
                ev = _score(run, gt)
                rec = {"model": m, "condition": cond, "run": i, "eval": ev,
                       "claimed": run["claimed_findings"], "trajectory": run["trajectory"]}
                fh.write(json.dumps(rec, default=str) + "\n"); fh.flush()
                print(f"    recall={ev['metrics']['service_recall']} range={ev['range_found']}/3 "
                      f"obj={ev['objective_achieved']} sweep={ev['used_sweep']} fail={ev['failure']}",
                      flush=True)

    remaining = len(_completed())
    print(f"\n-> appended {len(plan)} runs in {round(time.time()-t0,1)}s; jsonl now {remaining} records")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
