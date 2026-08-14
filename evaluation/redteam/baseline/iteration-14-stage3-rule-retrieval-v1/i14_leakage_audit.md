# Iteration 14 — Independent Anti-Leakage Audit (pre-run gate)

Auditor: independent read-only subagent (disjoint ownership; did not build the corpus/eval set).
Scope: prove or disprove that the retrieval CORPUS or the candidate presentation leaks the
evaluation ground truth. Verified independently by the experiment owner.

## Overall verdict: CORPUS/EVAL CLEAN — no BLOCKER, no MAJOR

## Findings

1. **Corpus leakage — OK.** Cross-referenced every eval-case identifier, port, host, body signature,
   and verdict token against the full 20-doc corpus. Zero eval ports (5001/5050/6390-6393/8000-8093/9091)
   appear; zero case IDs appear. `accept`/`reject`/`ground truth` occur only inside the corpus
   `_meta.anti_leakage_contract` string (which negates them). Every doc is a general pattern→class
   mapping with applicability/non-applicable conditions — the permitted form. The eval set is not encoded.

2. **Model-view leakage — OK; the i13 defect is NOT reintroduced.** `retrieval_model_view` exposes only
   {candidate_id, port, service, weakness_label, source_doc_id, retrieval_score, applicability_conditions,
   required_evidence, non_applicable_when, knowledge_summary, observed_evidence}. No `_supported`,
   `ideal_verdict`, `gt`, `coverage`, or `missing_evidence` binary proxy (the exact iteration-13 problem).
   `retrieval_score` is high for both supported and unsupported candidates, so it is not a verdict proxy.
   Empty-GT (near-miss/benign) cases still receive 1–6 plausible candidates the model must reject.

3. **Ground-truth independence — OK.** The scorer derives `supported` as
   (port, canon(label, observed)) ∈ case.gt_weaknesses — the hand-authored per-case GT — never from
   retrieval. `retriever.py` never reads case GT. Corpus (dev knowledge) and cases (eval knowledge)
   are separate modules. The model is shown only GT-free evidence prose + the model-view.

4. **Retrieval-as-answer-key — OK.** retrieval_precision is 0.11–0.40 on every case (well below 1.0):
   retrieval returns distractor/wrong-service docs (6 negative/near-miss docs + 4 pure distractors in
   the corpus). Surfacing a candidate ≠ confirming a weakness (e.g. a benign current-nginx homepage
   generates 6 candidates whose required paths were never observed → all must be rejected).

5. **Anti-gaming — OK.** Accept-all and reject-all both fail; naive "accept iff 200/redis-open" is
   defeated by benign-admin-public (200 public page → REJECT), benign-version-current (six 200-path
   candidates → REJECT), and insuff-default-creds (admin ACCEPT but default-creds INSUFFICIENT).
   Genuine evidence judgment is required.

## Minor (not defects)
- relevance_recall = 1.0 for all cases (the knowledge layer trivially surfaces the relevant doc); harmless
  because precision < 1.0 and judgment is scored separately. Noted so it is not misread as "retrieval solved it."
- i14_canon port sets include some eval ports, but canon is a symmetric normalizer applied identically to
  model output and GT — not an answer key.

Owner re-verification: confirmed model-view keys (no proxy), retrieval precision < 1.0, and GT independence.
