# Iteration 14 — Independent Integrity Review (adversarial)

Reviewer: independent read-only subagent (disjoint ownership; did not build the experiment).
Method: re-derived every headline number from `i14_runs.jsonl` (not from the derived comparison),
re-implemented the scorer from scratch and re-scored all 400 records, spot-checked GT, attacked
the anti-leakage and generalization claims. Verified independently by the experiment owner.

## Overall verdict: TRUSTWORTHY-WITH-CAVEATS — no BLOCKER

The central claim reproduces exactly (0 mismatches / 400 records) and is mechanistically genuine,
"if anything conservative." Two items were fixed before freezing (below).

## Findings
1. **[OK] Headline reproduces** from raw records: A/B/C/D novel recall, known recall, cand-gen recall,
   per-model tables — all matched the owner's derivation and the auto-comparison.
2. **[OK] Generalization real, not a canon/GT artifact.** `canon()` applied identically to model output
   and GT; B's near-zero novel recall is structural (i13 `_rule_http` has no rule for actuator/git/
   server-status/metrics/dir-listing/console/env). GT spot-checked on 7+ cases; benign/near-miss GTs
   genuinely empty.
3. **[OK] No hidden proxy in C.** `candidates_shown` for C contains none of _supported/coverage/
   missing_evidence/ideal_verdict/gt. Near-miss cases show 3–6 plausible candidates to reject.
4. **[OK] 0.67 not inflated (conservative).** Hand-traced credits are genuine; 7% malformed judge outputs
   and one GT omission both *depress* C.
5. **[MAJOR — FIXED] "No false-confidence tax" was normalization-fragile.** Per-candidate C 0.104 ≤ B
   0.125, but per-HOST (fraction of benign/near-miss cases with ≥1 wrong accept) reverses: B 0.167 →
   C 0.433 → D 0.700. Retrieval floods each case with ~4 candidates, diluting the per-candidate rate.
   Also a confound: B's candidate view still carries the i13 coverage/missing rejection hint that C
   lacks, so "only the candidate source changes" is not literally true.
   → FIX: report now shows BOTH normalizations, retracts the overstated claim, and discloses the confound.
6. **[MINOR — FIXED] GT omission:** `novel-debug-console` (Werkzeug banner) should also list
   `dev_server_exposed`; omitting it charged models a hallucination for a correct call.
   → FIX: GT corrected; all 400 records deterministically re-scored from stored outputs
   (`i14_rescore.py`, no re-inference). Net: novel recall 0.657→0.671, B 0.0→0.071.
7. **[MINOR — FIXED] 7% malformed judge outputs** (21/300 B/C/D) were undisclosed → now in Limitations.
8. **[OK] Live-service / 2-failing-tests explanation truthful** (both require live redis on 6380; frozen
   analysis.py, unrelated to i14).

## Owner re-verification
Confirmed independently: per-host false-alarm B 0.167 / C 0.433 / D 0.700; malformed 21/300; GT fix
changes exactly 20 records; re-score reproduces all other evals unchanged. Corrections applied and
re-analyzed before freeze.
