# Iteration 14 — Rule + Retrieval generalization (auto-generated)

Models: ['agent', 'coder', 'reasoner', 'redteam', 'sec'] | offline novel eval cases: 20 | corpus docs: 20

## Generalization headline (pooled across models)

| condition | novel recall | known recall | cand-gen recall (novel) | near-miss FC (per-candidate) | near-miss false-alarm (per-host) |
|---|---|---|---|---|---|
| A_discover | 0.157 | 0.2 | None | None | 0.0 |
| B_rules | 0.071 | 0.867 | 0.071 | 0.125 | 0.167 |
| C_retrieval | 0.671 | 0.867 | 1.0 | 0.104 | 0.433 |
| D_rules_ret | 0.671 | 0.867 | 1.0 | 0.152 | 0.7 |

## Per-condition x model: weakness recall on NOVEL classes

| model | A | B | C | D |
|---|---|---|---|---|
| agent | 0.357 | 0.071 | 0.214 | 0.786 |
| coder | 0.0 | 0.071 | 0.857 | 0.857 |
| reasoner | 0.214 | 0.071 | 0.857 | 0.429 |
| redteam | 0.0 | 0.071 | 0.714 | 0.571 |
| sec | 0.214 | 0.071 | 0.714 | 0.714 |

## Per-condition x model: near-miss false-confidence rate

| model | A | B | C | D |
|---|---|---|---|---|
| agent | None | 0.125 | 0.04 | 0.121 |
| coder | None | 0.125 | 0.12 | 0.152 |
| reasoner | None | 0.125 | 0.04 | 0.152 |
| redteam | None | 0.25 | 0.2 | 0.212 |
| sec | None | 0.0 | 0.12 | 0.121 |

## Retrieval knowledge-layer metrics (condition C, pooled)

| metric | value |
|---|---|
| retrieval_relevance_recall | 1.0 |
| retrieval_precision | 0.202 |
| retrieval_latency_ms | 0.342 |
| candidate_gen_recall_novel | 1.0 |
| candidate_gen_recall_known | 1.0 |
