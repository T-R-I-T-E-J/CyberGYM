# CyberGym Evaluation Framework (Phase 0.5)

Turns "correct" into something the system proves automatically.

## How to run

```powershell
python -m pytest tests/ -v            # unit + parser + 5 regression-bug tests
python -m evaluation.run              # all cases -> results/latest.json + latest.md
python -m evaluation.run parser       # one suite only
python -m evaluation.regression       # golden regression gate (must pass to ship)
```

All of the above are **deterministic — no LLM, no network** — so they are safe for fast CI
(spec §32). LLM benchmarking (consistency, hallucination, injection) is deferred to later iterations.

## Result contract (spec §39–52)

Every operation returns a JSON envelope validated against `contracts/result_schema.json`:
`run_id, test_id, timestamp, component, status, input, result, evidence, warnings, errors,
metrics, artifacts`. Status ∈ {PASS, FAIL, ERROR, SKIPPED, TIMEOUT, BLOCKED, UNKNOWN}.

## Verdict semantics (documented per spec §43)

| Verdict | Meaning |
|---|---|
| MALICIOUS | ≥1 high/critical rule matched |
| SUSPICIOUS | ≥1 medium rule matched, none high+ |
| BENIGN | log parsed successfully, **no** rule matched |
| UNKNOWN | parsed but empty, or otherwise unevaluable — **never** treated as BENIGN |
| ERROR | could not parse/evaluate; carries an error code — **never** BENIGN (spec §42/§50) |

## Test-case schema (spec §4)

Cases are YAML validated against `evaluation/case_schema.json`, grouped under
`evaluation/cases/{detection,false_positive,parser,regression}`. Each declares
`input.fixture`, optional `ground_truth`, and `expected` (status/verdict/technique/rule/error_code).

## Failure classification (honest — per user instruction)

- **FALSE_NEGATIVE**: only when a case's ground truth says the current rules were *expected* to
  detect it, and they did not.
- **FALSE_POSITIVE**: benign ground truth, but a rule fired.
- **UNCOVERED**: a corpus sample with **no** test-case ground truth. Uncovered is *not* a false
  negative — we have made no claim that current rules should catch it.

## Coverage metric — known caveat

`evaluation/coverage.py` reports category-level coverage. It is **coarse**: a whole ATT&CK-tactic
folder counts as "covered" if *any* case references a fixture in it. So "Credential Access covered"
means we have cases there, **not** that all its samples are ground-truthed (only 3 of ~39 are).
File-level coverage is a later refinement.

## Golden dataset

`evaluation/golden/manifest.yml` pins the regression benchmark (`golden-v1`). Changing it is a
deliberate, reviewed act. Benign fixtures are currently **synthetic JSONL** (no benign real EVTX yet).
