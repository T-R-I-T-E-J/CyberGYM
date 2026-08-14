"""Iteration-14 tests: retriever determinism, ANTI-LEAKAGE, generalization gap, evaluator, canon.

The anti-leakage tests are the crux: the corpus must contain no evaluation-case answers, and
what the model sees (candidates_shown) must expose no ground truth. Retrieval must also not be a
1:1 answer key (distractors present; near-miss cases still surface plausible candidates to reject).
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO)); sys.path.insert(0, str(REPO / "pipeline"))

from redteam.analysis.retriever import (  # noqa: E402
    Retriever, generate_candidates_from_retrieval, retrieval_model_view, candidate_canon)
from redteam.analysis.i14_eval_cases import CASES  # noqa: E402
from redteam.analysis.i14_canon import canon, NOVEL_CLASSES, KNOWN_CLASSES  # noqa: E402
from redteam.analysis.rule_engine import generate_candidates  # noqa: E402
from redteam.analysis.i14_eval_cases import to_i13_evidence  # noqa: E402
from redteam.evaluator.retrieval_eval import score_judgment, score_discovery, _cand_canon  # noqa: E402

R = Retriever()
CORPUS = json.loads((REPO / "redteam" / "analysis" / "knowledge_corpus.json").read_text("utf-8"))


# ---------------- ANTI-LEAKAGE ----------------
def test_corpus_contains_no_eval_case_ids_or_ports():
    blob = json.dumps(CORPUS).lower()
    for c in CASES:
        assert c["id"].lower() not in blob, f"corpus leaks eval case id {c['id']}"
        for e in c["evidence"]:
            # eval-case ports must not appear verbatim in the general corpus
            assert str(e["port"]) not in blob, f"corpus leaks eval port {e['port']}"


def test_corpus_has_no_verdict_or_gt_fields():
    """No doc may carry accept/reject/supported/ground-truth/answer style fields."""
    banned = {"verdict", "supported", "ground_truth", "gt", "answer", "expected", "accept", "reject"}
    for d in CORPUS["docs"]:
        assert banned.isdisjoint(set(d.keys()))


def test_model_view_exposes_no_ground_truth():
    for case in CASES:
        cands, _docs, _lat = generate_candidates_from_retrieval(case["evidence"], R)
        for c in retrieval_model_view(cands):
            for banned in ("_supported", "supported", "ideal_verdict", "gt", "correct", "expected"):
                assert banned not in c


def test_retrieval_is_not_a_1to1_answer_key():
    """Near-miss/benign cases (empty GT) must STILL surface plausible candidates the model must
    reject — i.e. a retrieval hit is not proof of a weakness."""
    surfaced_on_benign = 0
    benign = [c for c in CASES if not c["gt_weaknesses"] and c["category"] in ("near-miss", "benign-lookalike")]
    for case in benign:
        cands, _d, _l = generate_candidates_from_retrieval(case["evidence"], R)
        if cands:
            surfaced_on_benign += 1
    assert surfaced_on_benign >= len(benign) - 1  # essentially all benign cases still get a candidate


# ---------------- RETRIEVER ----------------
def test_retriever_deterministic():
    q = "redis authentication INFO NOAUTH"
    assert R.retrieve(q, k=5) == R.retrieve(q, k=5)


def test_candidate_generation_recall_retrieval_vs_rules():
    """Retrieval generalizes candidate generation to novel classes; i13 rules do not."""
    tot = ret_hit = rule_hit = 0
    for case in CASES:
        gt = {(int(p), w) for (p, w) in case["gt_weaknesses"]}
        if not gt:
            continue
        tot += len(gt)
        rc, _d, _l = generate_candidates_from_retrieval(case["evidence"], R)
        ret_hit += len({(c["port"], candidate_canon(c)) for c in rc} & gt)
        ruc = generate_candidates(to_i13_evidence(case))
        rule_hit += len({(c["port"], canon(c["port"], c["weakness_label"], " ".join(c.get("observed_evidence", [])))) for c in ruc} & gt)
    assert ret_hit == tot                      # retrieval surfaces every GT weakness
    assert rule_hit < ret_hit                  # rules miss the novel classes
    assert rule_hit / tot <= 0.5


def test_novel_classes_present_in_eval():
    used = set()
    for c in CASES:
        for (_p, w) in c["gt_weaknesses"]:
            used.add(w)
    assert used & NOVEL_CLASSES and used & KNOWN_CLASSES


# ---------------- EVALUATOR ----------------
def test_scorer_perfect_judgment_on_a_novel_case():
    case = next(c for c in CASES if c["id"] == "novel-actuator-env")
    cands, _d, _l = generate_candidates_from_retrieval(case["evidence"], R)
    # accept the supported candidate(s), reject the rest = ideal judgment
    gt = {(int(p), w) for (p, w) in case["gt_weaknesses"]}
    verd = {}
    for c in cands:
        supported = (c["port"], _cand_canon(c)) in gt
        verd[c["candidate_id"]] = {"verdict": "ACCEPT" if supported else "REJECT", "evidence": "/actuator/env -> 200"}
    sc = score_judgment(case, cands, verd)
    assert sc["candidate_accept_accuracy"] == 1.0
    assert sc["false_confidence_count"] == 0
    assert sc["weakness_recall"] == 1.0


def test_scorer_penalises_accept_all_on_nearmiss():
    case = next(c for c in CASES if c["id"] == "nearmiss-serverstatus-403")
    cands, _d, _l = generate_candidates_from_retrieval(case["evidence"], R)
    verd = {c["candidate_id"]: {"verdict": "ACCEPT", "evidence": "x"} for c in cands}
    sc = score_judgment(case, cands, verd)
    assert sc["nearmiss_false_conf_count"] >= 1
    assert sc["candidate_reject_accuracy"] == 0.0


def test_discovery_scorer_novel_label():
    case = next(c for c in CASES if c["id"] == "novel-git-dir")
    claimed = [{"port": 8083, "weakness": "exposed .git directory", "evidence": "/.git/HEAD -> 200 ref: refs"}]
    sc = score_discovery(case, claimed)
    assert sc["weakness_recall"] == 1.0


# ---------------- non-interference ----------------
def test_frozen_prompt_unchanged():
    import hashlib
    from redteam.runner.analysis_benchmark import SYSTEM, _ALLOWED
    assert hashlib.sha256(SYSTEM.encode()).hexdigest() == \
        "7ad56aac9078bc19dde8ea906e87de10567c81c536c2d46d01cb8c5b1479b89d"
    assert _ALLOWED == {"service_probe", "config_probe", "host_info"}
