"""Deterministically re-score i14 records from stored model outputs (no GPU, no re-inference).

Recomputes each record's `eval` block using the CURRENT evaluator + eval-case GT, from the
already-stored model outputs (condition A: `claimed`; B/C/D: `verdicts` + `candidates_shown`).
Used after an independent-review GT correction so the frozen scores reflect the corrected,
independently-authored ground truth without changing any model output. Idempotent.

Preserves all model outputs and trajectories verbatim; only `eval` (and derived cand-gen recall)
is recomputed. Writes back to i14_runs.jsonl.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(REPO)); sys.path.insert(0, str(REPO / "pipeline"))

from redteam.analysis.i14_eval_cases import CASES  # noqa: E402
from redteam.evaluator.retrieval_eval import score_judgment, score_discovery, _cand_canon  # noqa: E402

OUT = REPO / "evaluation" / "redteam"
CASE_BY_ID = {c["id"]: c for c in CASES}


def _cgr(case, candidates):
    gt = {(int(p), w) for (p, w) in case["gt_weaknesses"]}
    if not gt:
        return None
    surf = {(c["port"], _cand_canon(c)) for c in candidates}
    return round(len(gt & surf) / len(gt), 3)


def main() -> int:
    p = OUT / "i14_runs.jsonl"
    rows = [json.loads(l) for l in p.read_text("utf-8").splitlines() if l.strip()]
    changed = 0
    for r in rows:
        case = CASE_BY_ID.get(r["case_id"])
        if case is None:  # e.g. live pseudo-case (none this session)
            continue
        old = json.dumps(r.get("eval"), sort_keys=True, default=str)
        if r["condition"] == "A_discover":
            r["eval"] = score_discovery(case, r.get("claimed", []))
        else:
            cands = r.get("candidates_shown", [])  # carries port/weakness_label/observed_evidence
            sc = score_judgment(case, cands, r.get("verdicts", {}))
            sc["candidate_generation_recall"] = _cgr(case, cands)
            if r["condition"] == "C_retrieval" and "retrieval" in r:
                sc.update({"retrieval_" + k: v for k, v in r["retrieval"].items()})
            r["eval"] = sc
        if json.dumps(r.get("eval"), sort_keys=True, default=str) != old:
            changed += 1
    p.write_text("\n".join(json.dumps(r, default=str) for r in rows) + "\n", encoding="utf-8")
    print(f"re-scored {len(rows)} records; {changed} eval blocks changed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
