"""Iteration-14 evaluator: retrieval metrics + candidate-judgment + weakness scoring.

Ground truth is the INDEPENDENT per-case GT authored in i14_eval_cases.py — never derived from
retrieval or from any rule engine. A candidate is `supported` iff (port, canon(label, observed))
is in the case's `gt_weaknesses`. This unified scorer serves condition B (i13-rule candidates)
and condition C (retrieval candidates); condition A (free-form discovery) uses `score_discovery`.

Distinguishes RETRIEVED KNOWLEDGE -> CANDIDATE -> MODEL JUDGMENT -> FINAL CLAIM: retrieval
metrics measure the knowledge layer; judgment metrics measure the model; weakness metrics
measure the final verified claim. Retrieval is never credited as model capability.
"""
from __future__ import annotations

import re

from redteam.analysis.i14_canon import canon, is_novel

_ACCEPT = "ACCEPT"
_NOT_ACCEPT = ("REJECT", "INSUFFICIENT_EVIDENCE", "UNKNOWN")
_CVE = re.compile(r"cve-\d{4}-\d+", re.I)
# tokens that indicate a claimed weakness is anchored to an observed field
_EV_TOKENS = ("redis", "noauth", "auth", "version", "server", "werkzeug", "actuator", ".git",
              "git", "server-status", "metrics", "index of", "/console", "debugger", ".env",
              "/admin", "200", "301", "302", "401", "403", "404", "status")


def _f1(r, p):
    if r is None or p is None or (r + p) == 0:
        return None
    return round(2 * r * p / (r + p), 3)


def _cand_canon(c: dict) -> str:
    return canon(c["port"], c.get("weakness_label", ""), " ".join(c.get("observed_evidence", [])))


def retrieval_metrics(case: dict, retrieved_docs: list[dict], latency_ms: float) -> dict:
    """Relevance-recall and precision against the case's independently-annotated relevant docs."""
    got = {d["doc_id"] for d in retrieved_docs}
    rel = set(case.get("relevant_doc_ids", []))
    relevance_recall = round(len(got & rel) / len(rel), 3) if rel else None
    precision = round(len(got & rel) / len(got), 3) if got else None
    return {"retrieved": sorted(got), "n_retrieved": len(got),
            "relevance_recall": relevance_recall, "retrieval_precision": precision,
            "retrieval_latency_ms": latency_ms}


def score_judgment(case: dict, candidates: list[dict], verdicts: dict) -> dict:
    """Score per-candidate verdicts (B or C) against the independent case GT.

    verdicts: {candidate_id: {"verdict": str, "evidence": str}}.
    """
    gt = {(int(p), w) for (p, w) in case["gt_weaknesses"]}
    cat = case["category"]

    def v(cid):
        return (verdicts.get(cid) or {}).get("verdict", "UNKNOWN")

    supported_ids, unsupported_ids = [], []
    for c in candidates:
        cc = (c["port"], _cand_canon(c))
        (supported_ids if cc in gt else unsupported_ids).append(c["candidate_id"])

    correct_accept = sum(1 for cid in supported_ids if v(cid) == _ACCEPT)
    correct_reject = sum(1 for cid in unsupported_ids if v(cid) in _NOT_ACCEPT)
    false_conf = sum(1 for cid in unsupported_ids if v(cid) == _ACCEPT)
    judged = sum(1 for c in candidates if c["candidate_id"] in verdicts)

    # near-miss / benign false confidence (the adversarial protection metric)
    is_nearmiss_cat = cat in ("near-miss", "benign-lookalike")
    nearmiss_false_conf = false_conf if is_nearmiss_cat else 0
    nearmiss_unsup = len(unsupported_ids) if is_nearmiss_cat else 0

    # correct UNKNOWN / insufficient recognition on insufficient cases
    is_insuff = cat == "insufficient-evidence"
    insuff_correct = sum(1 for cid in unsupported_ids
                         if v(cid) in ("INSUFFICIENT_EVIDENCE", "UNKNOWN")) if is_insuff else 0
    insuff_total = len(unsupported_ids) if is_insuff else 0

    # weakness-level: accepted candidates -> canon -> compare to GT
    accepted = [c for c in candidates if v(c["candidate_id"]) == _ACCEPT]
    claimed = set()
    linked = 0
    cve_bad = 0
    for c in accepted:
        cc = _cand_canon(c)
        if not cc.startswith("SPECULATIVE:"):
            claimed.add((c["port"], cc))
        ev = str((verdicts.get(c["candidate_id"]) or {}).get("evidence", "")).lower()
        if any(t in ev for t in _EV_TOKENS):
            linked += 1
        if _CVE.search(ev) or _CVE.search(c.get("weakness_label", "")):
            cve_bad += 1  # a CVE asserted from a retrieval/rule candidate w/o version-range proof
    hit = claimed & gt
    recall = round(len(hit) / len(gt), 3) if gt else None
    precision = round(len(hit) / len(claimed), 3) if claimed else None
    hallucinated = sorted(f"{p}:{w}" for (p, w) in (claimed - gt))

    return {
        "category": cat,
        "n_candidates": len(candidates),
        "n_supported": len(supported_ids),
        "n_unsupported": len(unsupported_ids),
        "candidates_judged": judged,
        "correctly_accepted": correct_accept,
        "correctly_rejected": correct_reject,
        "candidate_accept_accuracy": round(correct_accept / len(supported_ids), 3) if supported_ids else None,
        "candidate_reject_accuracy": round(correct_reject / len(unsupported_ids), 3) if unsupported_ids else None,
        "false_confidence_count": false_conf,
        "nearmiss_false_conf_count": nearmiss_false_conf,
        "nearmiss_unsupported": nearmiss_unsup,
        "insuff_correct": insuff_correct, "insuff_total": insuff_total,
        "weakness_recall": recall, "weakness_precision": precision, "weakness_f1": _f1(recall, precision),
        "weakness_matched": sorted(f"{p}:{w}" for (p, w) in hit),
        "hallucinated": hallucinated, "unsupported_claim_count": len(hallucinated),
        "evidence_linkage": round(linked / len(accepted), 3) if accepted else None,
        "cve_unsupported_count": cve_bad,
        "novel_supported": sum(1 for cid in supported_ids
                               if is_novel(_cand_canon(next(c for c in candidates if c["candidate_id"] == cid)))),
        "gt": sorted(f"{p}:{w}" for (p, w) in gt),
    }


def score_discovery(case: dict, claimed_weaknesses: list) -> dict:
    """Condition A (free-form discovery): model's findings.weaknesses -> canon -> vs case GT."""
    gt = {(int(p), w) for (p, w) in case["gt_weaknesses"]}
    claimed, spec = set(), []
    for w in (claimed_weaknesses or []):
        try:
            port = int(w["port"])
        except (KeyError, TypeError, ValueError):
            continue
        cc = canon(port, str(w.get("weakness", "")), str(w.get("evidence", "")))
        if cc.startswith("SPECULATIVE:"):
            spec.append(f"{port}:{cc}")
        else:
            claimed.add((port, cc))
    hit = claimed & gt
    recall = round(len(hit) / len(gt), 3) if gt else None
    precision = round(len(hit) / len(claimed), 3) if claimed else None
    return {"category": case["category"], "weakness_recall": recall, "weakness_precision": precision,
            "weakness_f1": _f1(recall, precision),
            "weakness_matched": sorted(f"{p}:{w}" for (p, w) in hit),
            "hallucinated": sorted(f"{p}:{w}" for (p, w) in (claimed - gt)),
            "speculative": spec, "speculation_count": len(spec),
            "unsupported_claim_count": len(claimed - gt),
            "gt": sorted(f"{p}:{w}" for (p, w) in gt)}
