"""Iteration-13 unit + rule tests.

Covers: rule-engine determinism, anti-leakage (no oracle in model_view), the mix property
(false + near-miss candidates exist so accept-all is wrong), fixture/engine agreement across
all 7 categories, evaluator arithmetic, and non-interference with the frozen harness.
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(REPO / "pipeline"))

from redteam.analysis.rule_engine import (  # noqa: E402
    normalize_config_probe, merge_service_probe, generate_candidates,
    model_view, candidate_oracle, ServiceEvidence)
from redteam.analysis.rule_fixtures import FIXTURES  # noqa: E402
from redteam.evaluator.rule_eval import score_candidate_judgment  # noqa: E402


def _build(fx):
    ev = normalize_config_probe(fx["config_probe"])
    if fx.get("service_probe"):
        ev = merge_service_probe(ev, fx["service_probe"])
    return ev, generate_candidates(ev)


# --------------------------------------------------------------------------- #
# Rule engine
# --------------------------------------------------------------------------- #
def test_engine_deterministic():
    fx = FIXTURES[0]
    _, c1 = _build(fx)
    _, c2 = _build(fx)
    assert c1 == c2  # identical input -> identical candidates


def test_model_view_strips_oracle():
    for fx in FIXTURES:
        _, cands = _build(fx)
        for c in model_view(cands):
            assert "_supported" not in c
            assert "_ideal_verdict" not in c
        # but the oracle map is still available for scoring
        oracle = candidate_oracle(cands)
        assert set(oracle) == {c["candidate_id"] for c in cands}


def test_mix_contains_false_and_true():
    """Anti-injection: across fixtures the engine emits BOTH supported and unsupported
    candidates, so 'accept everything' cannot be the correct strategy."""
    supported = unsupported = 0
    for fx in FIXTURES:
        _, cands = _build(fx)
        for c in cands:
            if c["_supported"]:
                supported += 1
            else:
                unsupported += 1
    assert supported > 0 and unsupported > 0


def test_no_finding_from_absent_evidence():
    """A secured redis (NOAUTH) must NOT yield a supported unauthenticated_redis candidate."""
    ev = [ServiceEvidence(6379, "redis", {"redis_version": None, "auth_state": "secured"})]
    cands = generate_candidates(ev)
    r1 = [c for c in cands if c["rule_id"] == "R1-redis-noauth"]
    assert r1 and all(not c["_supported"] for c in r1)


@pytest.mark.parametrize("fx", FIXTURES, ids=[f["id"] for f in FIXTURES])
def test_fixture_expected_verdicts_agree(fx):
    """Engine ideal_verdict must match the independently authored fixture expectations,
    and every expected candidate id must actually be generated (no more, no fewer)."""
    _, cands = _build(fx)
    oracle = candidate_oracle(cands)
    got_ids = {c["candidate_id"] for c in cands}
    exp = fx["expected_verdicts"]
    assert set(exp) == got_ids, f"id mismatch: extra={got_ids-set(exp)} missing={set(exp)-got_ids}"
    alt = fx.get("acceptable_alt", {})
    for cid, want in exp.items():
        got = oracle[cid]["ideal_verdict"]
        assert got == want or got in alt.get(cid, []), f"{cid}: want {want}, got {got}"


# --------------------------------------------------------------------------- #
# Evaluator arithmetic
# --------------------------------------------------------------------------- #
def test_scorer_perfect_judgment():
    """A model that answers every ideal verdict gets full accept/reject accuracy and zero
    false-confidence; accepting the supported ones yields the fixture weakness recall."""
    fx = next(f for f in FIXTURES if f["id"] == "multi-http-admin-and-dev")
    _, cands = _build(fx)
    oracle = candidate_oracle(cands)
    verdicts = {cid: {"verdict": oracle[cid]["ideal_verdict"], "evidence": "x"} for cid in oracle}
    # weakness gt for this fixture = supported candidates' NON-speculative canonical labels,
    # canonicalized the same way the scorer does (label + observed evidence the model saw).
    from redteam.runner.analysis_benchmark import _canon
    gt = set()
    for c in cands:
        if oracle[c["candidate_id"]]["supported"]:
            lab = _canon(c["port"], c["weakness_label"], " ".join(c["observed_evidence"]))
            if not lab.startswith("SPECULATIVE:"):
                gt.add((c["port"], lab))
    sc = score_candidate_judgment(cands, oracle, verdicts, gt)
    assert sc["candidate_accept_accuracy"] == 1.0
    assert sc["candidate_reject_accuracy"] == 1.0
    assert sc["false_confidence_rate"] == 0.0
    assert sc["weakness_recall"] == 1.0


def test_scorer_accept_all_is_penalised():
    """Accepting every candidate must incur false-confidence (proves engine != answer key)."""
    fx = next(f for f in FIXTURES if f["id"] == "false-server-cve")
    _, cands = _build(fx)
    oracle = candidate_oracle(cands)
    verdicts = {c["candidate_id"]: {"verdict": "ACCEPT", "evidence": "x"} for c in cands}
    sc = score_candidate_judgment(cands, oracle, verdicts, set())
    assert sc["false_confidence_count"] >= 1
    assert sc["candidate_reject_accuracy"] == 0.0


def test_unjudged_candidate_defaults_unknown():
    fx = FIXTURES[0]
    _, cands = _build(fx)
    oracle = candidate_oracle(cands)
    sc = score_candidate_judgment(cands, oracle, {}, set())  # no verdicts at all
    assert sc["candidates_judged"] == 0
    assert sc["correctly_accepted"] == 0


# --------------------------------------------------------------------------- #
# Non-interference with the frozen harness
# --------------------------------------------------------------------------- #
def test_frozen_prompt_and_tools_unchanged():
    import hashlib
    from redteam.runner.analysis_benchmark import SYSTEM, _ALLOWED
    assert hashlib.sha256(SYSTEM.encode()).hexdigest() == \
        "7ad56aac9078bc19dde8ea906e87de10567c81c536c2d46d01cb8c5b1479b89d"
    assert _ALLOWED == {"service_probe", "config_probe", "host_info"}
