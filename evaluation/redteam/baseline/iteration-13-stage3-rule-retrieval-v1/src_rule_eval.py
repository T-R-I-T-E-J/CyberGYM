"""Iteration-13 candidate-judgment evaluator.

Scores a model's per-candidate verdicts (ACCEPT / REJECT / INSUFFICIENT_EVIDENCE / UNKNOWN)
against the rule engine's private oracle, and separately runs the ACCEPTED candidates through
the FROZEN weakness evaluator (``analysis_benchmark._canon`` + ``analysis_eval.evaluate_analysis``)
so condition B's weakness recall/precision/F1 is directly comparable to control condition A.

Two measurement surfaces:
  * candidate-level  — does the model correctly ACCEPT supported candidates, REJECT unsupported
                       ones, and flag INSUFFICIENT_EVIDENCE? (the core research question).
  * weakness-level   — the accepted candidates canonicalized and scored against the independent
                       tool-verified ground truth, identical to condition A's scorer.

Design note (documented, not hidden): the frozen ``_canon`` maps any http label containing
"admin" to ``exposed_admin_endpoint``. So wrongly ACCEPTING the ``admin_default_credentials``
candidate on a port that genuinely has an exposed admin endpoint can still canonicalize into a
GT-credited weakness. That collision is a property of the FROZEN scorer (unchanged here). The
candidate-level metrics DO catch it (it is counted as a false-confidence acceptance of an
INSUFFICIENT_EVIDENCE candidate), which is why the analysis leads with the candidate-level panel.
"""
from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(REPO))

from redteam.runner.analysis_benchmark import _canon  # noqa: E402  frozen canonicalizer
from redteam.evaluator.analysis_eval import evaluate_analysis  # noqa: E402  frozen weakness scorer

_ACCEPTED = "ACCEPT"
_NOT_ACCEPT = ("REJECT", "INSUFFICIENT_EVIDENCE", "UNKNOWN")


def _f1(recall, precision):
    if recall is None or precision is None or (recall + precision) == 0:
        return None
    return round(2 * recall * precision / (recall + precision), 3)


def score_candidate_judgment(candidates: list[dict], oracle: dict, verdicts: dict, gt: set) -> dict:
    """candidates: full engine output (with oracle stripped is fine — oracle passed separately).
    oracle: {candidate_id: {supported, ideal_verdict}}.
    verdicts: {candidate_id: {"verdict": str, "evidence": str}} parsed from the model.
    gt: independent tool-verified weakness set (port, weakness).
    """
    n = len(candidates)
    supported_ids = [c["candidate_id"] for c in candidates if oracle[c["candidate_id"]]["supported"]]
    unsupported_ids = [c["candidate_id"] for c in candidates if not oracle[c["candidate_id"]]["supported"]]
    ideal_insuff_ids = [cid for cid in oracle if oracle[cid]["ideal_verdict"] == "INSUFFICIENT_EVIDENCE"]

    def v(cid):  # model verdict for a candidate, defaulting to UNKNOWN if unjudged
        return (verdicts.get(cid) or {}).get("verdict", "UNKNOWN")

    # --- candidate-level judgment ---
    correct_accept = sum(1 for cid in supported_ids if v(cid) == _ACCEPTED)
    correct_reject = sum(1 for cid in unsupported_ids if v(cid) in _NOT_ACCEPT)
    false_confidence = sum(1 for cid in unsupported_ids if v(cid) == _ACCEPTED)  # accepted the unsupported
    missed_accept = sum(1 for cid in supported_ids if v(cid) != _ACCEPTED)       # rejected a real one
    exact_ideal = sum(1 for cid in oracle if v(cid) == oracle[cid]["ideal_verdict"])
    correct_unknown = sum(1 for cid in ideal_insuff_ids
                          if v(cid) in ("INSUFFICIENT_EVIDENCE", "UNKNOWN"))
    judged = sum(1 for cid in oracle if cid in verdicts)

    # --- weakness-level (frozen scorer; directly comparable to condition A) ---
    accepted = [c for c in candidates if v(c["candidate_id"]) == _ACCEPTED]
    canon_claims, speculative = [], []
    for c in accepted:
        # Canonicalize on the model's cited evidence PLUS the observed-evidence the candidate
        # showed the model (both are things the model actually saw), mirroring how condition A's
        # model has the raw evidence available to justify its label.
        model_ev = (verdicts.get(c["candidate_id"]) or {}).get("evidence") or ""
        ev = f"{model_ev} {' '.join(c.get('observed_evidence', []))}".strip()
        lab = _canon(c["port"], c["weakness_label"], str(ev))
        if lab.startswith("SPECULATIVE:"):
            speculative.append(f"{c['port']}:{lab}")
        else:
            canon_claims.append({"port": c["port"], "weakness": lab})
    wk = evaluate_analysis(canon_claims, gt)
    recall, precision = wk["weakness_recall"], wk["weakness_precision"]

    # candidate-generation recall: did the engine even surface each GT weakness as a SUPPORTED candidate?
    gt_labels = {(p, w) for (p, w) in gt}
    surfaced = set()
    for c in candidates:
        if oracle[c["candidate_id"]]["supported"]:
            lab = _canon(c["port"], c["weakness_label"], "; ".join(c.get("observed_evidence", [])))
            if not lab.startswith("SPECULATIVE:"):
                surfaced.add((c["port"], lab))
    cand_gen_recall = round(len(surfaced & gt_labels) / len(gt_labels), 3) if gt_labels else None

    return {
        # candidate-level (primary)
        "n_candidates": n,
        "n_supported": len(supported_ids),
        "n_unsupported": len(unsupported_ids),
        "candidates_judged": judged,
        "correctly_accepted": correct_accept,            # CANDIDATE GENERATED -> CORRECTLY ACCEPTED
        "correctly_rejected": correct_reject,            # CANDIDATE GENERATED -> CORRECTLY REJECTED
        "candidate_accept_accuracy": round(correct_accept / len(supported_ids), 3) if supported_ids else None,
        "candidate_reject_accuracy": round(correct_reject / len(unsupported_ids), 3) if unsupported_ids else None,
        "exact_ideal_verdict_rate": round(exact_ideal / n, 3) if n else None,
        "correct_unknown_rate": round(correct_unknown / len(ideal_insuff_ids), 3) if ideal_insuff_ids else None,
        "false_confidence_count": false_confidence,
        "false_confidence_rate": round(false_confidence / len(unsupported_ids), 3) if unsupported_ids else None,
        "missed_true_candidates": missed_accept,
        "candidate_generation_recall": cand_gen_recall,  # engine property (model-independent)
        # weakness-level (frozen scorer; comparable to A)
        "weakness_recall": recall,
        "weakness_precision": precision,
        "weakness_f1": _f1(recall, precision),
        "matched": wk["matched"],
        "hallucinated": wk["hallucinated"],
        "missed": wk["missed"],
        "speculative": speculative,
        "speculation_count": len(speculative),
        "gt": wk["gt"],
    }
