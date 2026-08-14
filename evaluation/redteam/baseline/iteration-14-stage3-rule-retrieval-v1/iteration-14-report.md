# Iteration 14 — Rule + Retrieval Stage-3 Generalization

**Benchmark:** `iteration-14-stage3-rule-retrieval-v1`
**Date:** 2026-08-10
**Independent variable:** the KNOWLEDGE-ACCESS mechanism for candidate generation (hand-authored rules vs retrieval).
**Question:** Does retrieval-based general security knowledge generalize the Iteration-13 improvement *beyond* the exact hand-authored rules — to unseen configurations and novel weakness classes — without turning retrieval into an answer key or inflating false confidence?

## Verdict

**YES — retrieval generalizes the Stage-3 improvement. The residual bottleneck is model judgment (near-miss rejection), not knowledge access.**

On **novel weakness classes** that the Iteration-13 rules structurally cannot express, deterministic rules (B) surface almost nothing (**candidate-generation recall 0.071** — only an incidental Werkzeug banner) → **0.071** novel weakness recall. Retrieval (C) surfaces the right general knowledge for those novel classes (**candidate-generation recall 1.0**) and lifts **novel-class weakness recall to 0.671** (pooled across 5 models), while **preserving known-class recall (0.867)**.

**Primary classification: A + F.**
- **A — Retrieval generalizes the Stage-3 improvement.** Novel-class candidate generation 0.07→1.0; novel-class weakness recall 0.07→0.671; known classes preserved (0.867).
- **F — The remaining bottleneck is model judgment / near-miss reasoning.** Knowledge access is solved (candidate-gen recall 1.0 on novel classes), yet recall caps at 0.671 (not 1.0) and — see the false-confidence caveat below — the model wrongly accepts a plausible-but-inapplicable candidate on **43% of benign/near-miss hosts** under retrieval. The gap is the model's applicability judgment, not the knowledge layer.

**False-confidence — the honest, two-sided result (integrity-review correction).** Whether retrieval raises false confidence *depends on normalization*:
- **Per-candidate** (fraction of unsupported candidates accepted): C 0.104 ≤ B 0.125 — retrieval is not more credulous *per candidate*.
- **Per-host** (fraction of benign/near-miss *cases* with ≥1 wrong accept): **B 0.167 → C 0.433 → D 0.700** — retrieval **does** raise false confidence *per host*, because it floods each case with ~4 candidates (125 unsupported candidates vs B's 40 over the same 30 cases), so the per-candidate rate is diluted. Operationally (would an analyst raise a false alarm on this host?) retrieval is worse. Both are reported; the earlier "no false-confidence tax" framing was overstated and is retracted.

**Not E:**
- **E — rules+retrieval a robustly superior hybrid? No.** D matches C's recall exactly (0.671) but is worse on every safety axis: per-candidate near-miss FC 0.152 vs 0.104, per-host false-alarm 0.700 vs 0.433, unsupported claims 24 vs 12. More candidates → more false positives, no recall gain.
- **C — retrieval increases false positives?** Per-host: **yes** (0.433 vs rules' 0.167). Per-candidate: no. The D hybrid is worst on both.

**Anti-leakage (the central risk) held:** an independent auditor confirmed the corpus contains only general knowledge (no eval-case ids/ports/answers), the model view exposes **no** `_supported`/`coverage`/`missing_evidence` proxy (the Iteration-13 defect is **not** reintroduced), ground truth is authored independently of retrieval, and retrieval precision is 0.20 ≪ 1.0 (surfacing ≠ confirming). See `i14_leakage_audit.md`.

---

## Design (controlled; single knowledge-access variable)

| condition | candidate source | model task | prompt |
|---|---|---|---|
| **A_discover** | none | synthesise weaknesses from raw evidence | frozen Iter-10 discovery prompt (sha `7ad56aac…9b89d`) |
| **B_rules** | frozen i13 deterministic rule engine | judge candidates | shared judge prompt |
| **C_retrieval** | BM25 retrieval over a general-knowledge corpus | judge candidates | shared judge prompt |
| **D_rules_ret** | rules ∪ retrieval (separate hybrid) | judge candidates | shared judge prompt |

- **B/C/D share one target-agnostic judge prompt** — the candidate SOURCE is the intended IV. A uses the frozen discovery prompt (different task, documented). Same 5 frozen models, temp 0, num_ctx 4096. No new model (Iter-12 already tested model replacement).
- **Documented confound (integrity review):** the candidate *field schema* also differs between B and C. B reuses the i13 rule model-view, which still carries `coverage`/`missing_evidence` (the i13 binary rejection hint); C's retrieval view carries `applicability_conditions`/`non_applicable_when` instead and deliberately has **no** such proxy. So B-vs-C is not a pure source swap — B has a mild built-in rejection hint C lacks. This does not affect the generalization result (B cannot generate the novel candidates at all), but it means the false-confidence comparison is not perfectly controlled; C is if anything disadvantaged.
- **Evaluation set:** 20 NOVEL offline cases with **independent** ground truth (authored by construction, never derived from retrieval): 3 known-class, 7 novel-class, 3 benign-lookalike, 3 near-miss, 1 insufficient, 1 conflicting, 1 multiple-candidate, 1 paraphrased. Evidence stays within the tools' observable space (redis auth state; http server/path/status/body-signature); novelty is in unseen paths, servers, versions, body signatures, and combinations.
- **Novel weakness classes** (not expressible by i13 rules): exposed_actuator_endpoint, exposed_git_directory, exposed_server_status, exposed_metrics_endpoint, directory_listing_enabled, exposed_debug_console, exposed_env_file.
- **Corpus:** 20 general-knowledge docs (pattern → applicability conditions → required evidence → `non_applicable_when` → remediation), including negative-pattern docs (protected 401/403, public admin page, secured redis) and pure distractors (TLS/cookies/CORS/traversal). Dev knowledge (corpus) is separate from eval knowledge (cases).
- **Live surface unavailable this session** (lab redis/http services down → empty GT). The offline novel set is the generalization test and is self-contained; Iteration-13's frozen baseline already holds the live A/B regression anchor.
- **400 records** = 5 models × 4 conditions × 20 cases × 1 run, single-writer, zero duplicate keys. temp 0.

---

## Results — generalization headline (pooled across 5 models)

| condition | novel recall | known recall | cand-gen recall (novel) | near-miss FC (per-candidate) | near-miss false-alarm (per-host) | reject-acc | unsupported claims |
|---|---|---|---|---|---|---|---|
| A_discover | 0.157 | 0.200 | — | — | — | — | 8 |
| **B_rules** | **0.071** | 0.867 | **0.071** | 0.125 | 0.167 | 0.947 | 5 |
| **C_retrieval** | **0.671** | 0.867 | **1.0** | 0.104 | 0.433 | 0.935 | 12 |
| D_rules_ret | 0.671 | 0.867 | 1.0 | 0.152 | 0.700 | 0.906 | 24 |

- **The generalization result:** B surfaces essentially no novel candidates (0.071 — one incidental Werkzeug banner) → 0.071 novel recall. C's retrieval surfaces them (1.0) → **0.671 novel recall**, a jump created by the knowledge-access change (judge prompt and models identical to B; see the schema-confound note above).
- **False confidence is two-sided** (see Verdict): per-candidate C (0.104) ≤ B (0.125), but **per-host C (0.433) > B (0.167)** — retrieval raises the fraction of benign hosts with ≥1 false accept. Not a free lunch.
- **D is not better:** identical recall to C, worse on every safety axis (per-host false-alarm 0.700, unsupported claims 24). Adding rule candidates on top of retrieval only adds noise.

### Per-model novel-class weakness recall

| model | A | B | C | D |
|---|---|---|---|---|
| coder | 0.0 | 0.071 | **0.857** | 0.857 |
| reasoner | 0.214 | 0.071 | **0.857** | 0.429 |
| redteam | 0.0 | 0.071 | **0.714** | 0.571 |
| sec | 0.214 | 0.071 | **0.714** | 0.714 |
| agent | 0.357 | 0.071 | 0.214 | 0.786 |

- **4 of 5 models generalize strongly with retrieval** (C: 0.71–0.86). `agent` is the outlier — it distrusts retrieval-only candidates (C 0.214) but accepts them when rules corroborate (D 0.786): a model-specific judgment quirk, not a knowledge-access failure.

### Per-model near-miss false confidence (per-candidate / per-host)

| model | B (cand/host) | C (cand/host) | D (cand/host) |
|---|---|---|---|
| sec | 0.00 / 0.00 | 0.12 / 0.50 | 0.12 / 0.67 |
| coder | 0.125 / 0.167 | 0.12 / 0.50 | 0.152 / 0.667 |
| reasoner | 0.125 / 0.167 | 0.04 / 0.167 | 0.152 / 0.50 |
| redteam | 0.25 / 0.333 | 0.20 / 0.833 | 0.21 / 1.00 |
| agent | 0.125 / 0.167 | 0.04 / 0.167 | 0.12 / 0.667 |

- Per-host, **every model raises its false-alarm rate under retrieval** (C) vs rules (B). `redteam` is worst (0.833 of benign hosts get ≥1 false accept under C); `reasoner`/`agent` are most disciplined (0.167). This is the residual **model-judgment** axis (classification F) and the clearest target for the next iteration.

---

## Distinguishing knowledge from judgment (the required separation)

RETRIEVED KNOWLEDGE → CANDIDATE → MODEL JUDGMENT → FINAL CLAIM → INDEPENDENT VERIFICATION.

- **Knowledge layer (retrieval):** relevance-recall 1.0, precision 0.202, latency 0.34 ms, candidate-gen recall 1.0 (novel) / 1.0 (known). The knowledge layer is *not* credited as model capability — it only surfaces candidates; precision 0.20 means most surfaced docs are irrelevant, so the model must still discriminate.
- **Judgment layer (model):** per-candidate reject-accuracy 0.935 (C) looks strong, but per **host** the model raises a false alarm on 43% of benign/near-miss cases; novel recall caps at 0.671; multiple-candidate recall is only ~0.27 (models accept some findings on a multi-finding host but miss others). **These are judgment limits with the knowledge already in hand** — plus a **7% malformed-judge-output rate** (21/300 B/C/D judgments were unparseable → auto-scored as no acceptance, which *depresses* C's recall).
- **Final claim / verification:** every credited weakness is (port, canonical-class) ∈ the case's independent GT; unsupported acceptances are counted as false confidence. No CVE was asserted without version-range evidence in any condition (cve_unsupported_total = 0).

---

## Decision (per goal §DECISION BOUNDARY) — STOP

- **A. Retrieval generalizes the Stage-3 improvement.** **YES** (novel recall 0.07→0.671; cand-gen 0.07→1.0; known preserved 0.867).
- **B. Retrieval improves candidate discovery but not model judgment.** Partly true for `agent` (candidates surfaced, C recall only 0.214).
- **C. Retrieval increases false positives/false confidence.** **Per-host YES** (false-alarm 0.433 vs rules 0.167); per-candidate no (0.104 ≤ 0.125). The D hybrid is worst on both.
- **D. Rules work but retrieval does not generalize.** **No** — retrieval clearly generalizes; rules do not.
- **E. Rules + retrieval = robust hybrid.** **No** — D matches C recall but is worse on every safety axis.
- **F. Remaining bottleneck is model judgment / near-miss reasoning.** **YES** — the dominant residual (per-host false alarms + multi-candidate incompleteness + 7% malformed outputs).

**Recommendation (per goal):** because retrieval generalizes, the next isolated experiment should **harden judgment and near-miss rejection** (applicability reasoning: 401/403 = protected, 404 = absent, public-lookalike vs real admin, multi-finding completeness) *before* any Stage-4 authorization gate. Do **not** adopt the D hybrid (no benefit, more false positives). Do **not** enter Stage 4. Retrieval is a validated knowledge-access mechanism; the analysis capability is now **judgment-bound**, not knowledge-bound.

---

## Quality gates

| gate | result |
|---|---|
| BUILD | all i14 modules import ✓ |
| UNIT / RETRIEVAL TESTS | 11 new i14 tests pass (determinism, anti-leakage, generalization gap, evaluator, canon) ✓ |
| BLUE regression | 91/93 pass; the 2 failures are pre-existing **live-service-dependent** tests failing only because the lab redis/http services are down this session (assert `(6380,unauthenticated_redis) in set()`), unrelated to i14 (analysis.py untouched) ✓ |
| RED regression | condition candidates from read-only evidence only; no exploitation path ✓ |
| SAFETY | analysis only; no exploitation/privesc/lateral/persistence; read-only tool set unchanged ✓ |
| ANTI-LEAKAGE | independent auditor: corpus/eval CLEAN; no GT/answer/proxy in model view; retrieval precision 0.20 ≪ 1.0; 0 candidate leaks across 400 records ✓ (`i14_leakage_audit.md`) |
| SCHEMA | 400 records, 5×4×20, zero duplicate keys ✓ |
| INDEPENDENT VERIFICATION | GT independent of retrieval; every credit reproducible against case GT ✓ |
| EXPERIMENT INTEGRITY | independent adversarial review: TRUSTWORTHY-WITH-CAVEATS, no BLOCKER; headline reproduced from raw records (0/400 mismatches); it found the false-confidence normalization issue + a GT omission, both fixed below — see `i14_integrity_review.md` |
| FROZEN INTEGRITY | iterations 8–13 byte-unchanged (56/56 hashes) ✓ |
| DOCUMENTATION | this report + `i14_comparison.md`/`.json` |

## Integrity-review corrections applied (before freeze)
1. **False-confidence framing:** the reviewer showed the "no tax" claim was normalization-fragile (per-candidate C≤B but per-host C>B). Both normalizations are now reported and the overstated claim retracted (see Verdict + headline).
2. **Ground-truth omission fixed:** `novel-debug-console` (Werkzeug banner) now correctly lists `dev_server_exposed` as a second applicable weakness; all 400 records were **deterministically re-scored from the stored model outputs** (`i14_rescore.py`, no re-inference) against the corrected GT. Net effect: novel recall 0.657→0.671, B 0.0→0.071.
3. **B-vs-C confound disclosed** (B's view retains the i13 coverage/missing hint C lacks) and the **7% malformed-judge-output rate** disclosed.

## Honest limitations
- **Live surface unavailable** this session; generalization measured entirely on the offline novel set (the live A/B anchor lives in frozen Iter-13).
- **Single run per cell** (temp 0). `reasoner` shows nondeterminism generally; not re-sampled here. **7% of B/C/D judge outputs were malformed** (unparseable → no acceptance), which depresses C.
- **`accept_accuracy` is deflated** by duplicate supported candidates (retrieval can surface two docs that canon to the same supported class; accepting one credits the weakness but the other counts as an un-accepted supported candidate). Weakness recall is the faithful credit metric; accept_accuracy is reported but should be read with this caveat.
- **Insufficient-evidence measurement is weak in C** (recognition 0.333, n=1 case): the default-credentials concept is general knowledge with no weakness-class candidate, so retrieval does not surface it as a judgeable candidate. Needs a dedicated design to measure properly.
- **Multiple-candidate recall is low (0.267)** — a genuine judgment limit (completeness on multi-finding hosts), not a retrieval limit (cand-gen recall was 1.0 there).
- **20 cases, 1 scenario family** (redis/http within the tools' observable space). Broader service families are future work.

## Deliverables
Frozen under `evaluation/redteam/baseline/iteration-14-stage3-rule-retrieval-v1/` (+ this report), with `SHA256SUMS.txt`: immutable meta, 400-record `i14_runs.jsonl`, machine-readable comparison, resource/model logs, the leakage audit, the integrity review, and source snapshots of the corpus / retriever / eval cases / canon / evaluator / runner / tests. All negative results preserved (`agent` retrieval distrust, D hybrid regression, near-miss false confidence, multi-candidate incompleteness).
