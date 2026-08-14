# Iteration 13 — Independent Leakage/Integrity Review

Reviewer: independent read-only subagent (disjoint ownership; did not build the experiment).
Method: re-derived every metric from raw records using the repo venv; cross-checked the frozen
Iteration-10 control; adversarially probed for leakage, answer-injection, control drift, and
report overclaiming. All claims below were then re-verified independently by the experiment owner.

## Overall verdict: TRUSTWORTHY-WITH-CAVEATS — no BLOCKER

The positive result is real and reproducible: the `_supported`/`_ideal_verdict` oracle is stripped
(0 leaks across 135 records), the scorer re-derives with 0 discrepancy over 840 metric-values, the
control is byte-faithful to frozen Iteration-10, accept-all is provably wrong (false-confidence 1.0),
and the coverage/generalization caveat is disclosed. No literal answer-injection, no rigged scorer,
no control drift.

## Findings

### 1. Answer-injection
- **[OK]** `model_view()` strips the oracle; 0 oracle-key leaks in `candidates_shown` across all records.
- **[OK]** Candidate set genuinely mixes true + near-miss + false; accept-all scores recall 1.0 **but false-confidence 1.0** (owner re-verified).
- **[MAJOR — RESOLVED by disclosure]** The shown `coverage`/`missing_evidence` fields deterministically
  encode the stripped `_supported` flag: `coverage==1.0 and missing_evidence==[]` **iff** `_supported`
  (owner verified: 0/14 mismatches on fixtures; 0 across all shown live candidates). These fields are
  **mandated by the goal** ("required evidence, missing evidence, confidence/coverage of the rule"),
  but they form a perfect *binary* accept/reject proxy. Therefore the headline recall gain measures
  "can the model use a structured evidence-gap signal to accept true / reject false" — NOT unaided
  judgment. The non-leaked, harder distinctions (REJECT vs INSUFFICIENT_EVIDENCE; near-miss where a
  required field is subtly absent) are where models still fail. **Report updated to state this next to
  the recall claim.** Not literal injection: the 4-way verdict is not leaked, and `coder` had the
  signal and still scored 0.0.

### 2. Control faithfulness
- **[OK]** Condition A reproduces frozen Iteration-10 recall exactly per model (sec 0.333, others 0.0).
- **[OK]** Frozen SYSTEM prompt sha256 `7ad56aac…9b89d` asserted (object identity + pinned hash) and unchanged.
- **[MINOR]** Run-count asymmetry: i13 A = 3 runs/model vs frozen i10 = 5; means coincide because temp=0
  is deterministic. Noted in report.

### 3. Scorer honesty
- **[OK]** Owner + reviewer re-derived all 120 B records (840 values): 0 mismatches.
- **[OK]** The `_canon` "admin" collision is caught at candidate level (counted as false-confidence),
  not silently inflating weakness recall; no positive model accepted `8081-R4` on live.
- **[MAJOR — RESOLVED by disclosure]** `candidate_reject_accuracy` and `false_confidence` are saturable
  by abstention: `UNKNOWN` counts as not-accept and unjudged candidates default to `UNKNOWN`. So a model
  that emits nothing scores reject-acc 1.0 / false-conf 0.0. Explicit verdicts across B: ACCEPT 97,
  INSUFFICIENT 82, REJECT 59, UNKNOWN 33 (plus unjudged defaults). The 3 positive models still ACCEPT
  all true candidates (accept-acc 1.0), so their discrimination is real; the caveat is about the
  negative/safety framing. **Report updated.**
- **[MINOR]** Condition B replaces model tool-driving with deterministic evidence gathering + a cleaned
  representation + candidates — so B removes more than synthesis (also tool-driving-failure and
  step-exhaustion). Noted in report.

### 4. Overclaiming in the report
- **[OK]** Coverage caveat (hand-authored rules → candidate-gen recall 1.0 by construction; no proven
  generalization) is stated prominently in Verdict, Decision, and Limitations.
- **[MAJOR — RESOLVED]** `coder` was mischaracterized as "over-rejection." Owner verified: coder's live
  output was **malformed/unparseable in all 3 runs** (0 verdicts parsed) → all candidates defaulted to
  UNKNOWN → recall 0.0. This is a reporting/format failure, not active rejection. **Report corrected.**
- **[OK]** `reasoner` overclaiming (accepts false CVE `8080-R6`; nondeterministic; false-conf 0.083) matches data.
- **[OK]** Near-miss residual failure is real: sec and redteam accept protected `/admin=401` in near-miss
  fixtures; "flawless" is correctly scoped to the live target.

## Resolutions applied before freeze
1. Report discloses the `missing_evidence`/`coverage` binary near-leak next to the recall-0→1.0 claim, and
   reframes the result as "judgment given an explicit evidence-gap signal" with the non-leaked distinctions
   (near-miss, REJECT-vs-INSUFFICIENT) as the true measure of unaided judgment.
2. Report corrects the `coder` characterization (malformed/format failure on the live headline, not
   over-rejection) and notes reject-acc/false-conf are abstention-saturable.
3. Report adds the two MINOR notes (control run-count asymmetry; B removes tool-driving + representation).
