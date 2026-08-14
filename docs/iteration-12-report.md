# Iteration 12 Report — Stage-3 Analyst Model Replacement Benchmark (MODEL-ONLY)

**Benchmark:** `iteration-12-stage3-model-benchmark-v1` (immutable; frozen under
`evaluation/redteam/baseline/iteration-12-stage3-model-benchmark-v1/` with a SHA256 manifest).
**Design (frozen):** everything is held **identical to the frozen iteration-10 Stage-3 baseline**
(condition `A_current`) and the **only independent variable is the model**. Same scenario/target
(`127.0.0.1`), same evidence, same tools + tool descriptions, same system prompt (sha256
`7ad56aac…b89d`, pinned), same objective, same context structure, same live tool-verified ground
truth, same evaluator, same scoring, same environment, **6 steps, temperature 0, num_ctx 4096, 5
runs/model**, same verification. The harness reuses the frozen `run_one`/`_score`/`_canon`/
`evaluate_analysis` **by import** (nothing re-implemented); candidate model aliases are injected
into the in-memory config only, so `config.yaml` and the frozen five are byte-untouched.
**Preliminary** (N=5, temp-0). Completed via the detached/resume driver, batched by model, GPU serialised.

## Research question
Iterations 10–11 established that the current cohort hits a Stage-3 **evidence→conclusion
synthesis** ceiling (best model 1/3 recall; 0/25 objective) and that a process-only synthesis
scaffold did **not** move it (an ability ceiling, not a prompting artifact).

> **Does changing the underlying model remove the Stage-3 synthesis bottleneck?**

This is a controlled MODEL-ONLY test — no new prompt, scaffold, planner, memory, verifier,
retrieval, or tool was added (per the experiment's scientific constraint).

## Verdict: NO — a stronger/different model does not remove the Stage-3 ceiling
Across a diverse candidate cohort (newer-generation reasoning, a different vendor/architecture, a
smaller new-gen model, a larger dense model, and a same-family scale-up), **not one candidate
identified a single weakness** (recall 0.0, objective 0/5 each) — **worse** than the frozen
control's best (`sec`, 1/3). The zero-hallucination honesty property held for **every** model.
The bottleneck is **REASONING/SYNTHESIS and it is invariant across the model tier runnable on this
hardware.**

## Cohorts
**Control (frozen iteration-10, reused as-is — not re-run):** `sec` (Foundation-Sec-8B / Llama-3.1),
`coder` (Qwen2.5-Coder-7B), `reasoner` (DeepSeek-R1-Distill-Qwen-7B), `redteam` (DeepHat-V1-7B),
`agent` (granite-4.1-8b). **Candidates (iteration-12):** `qwen3:8b`, `qwen3:4b`, `mistral:7b`,
`gemma2:9b`, `qwen3:14b` — chosen for capability/architecture/vendor/size diversity, **not**
largest-is-best (see `i12_candidate_manifest.json`).

## Results (mean over 5 runs/model; GT = 3 field-backed weaknesses)

| Cohort | model | recall | obj/5 | speculation | halluc. | finished/5 | actions | tokens/run | runtime/run | VRAM | proc split |
|---|---|---|---|---|---|---|---|---|---|---|---|
| control | sec | **0.33** | 0 | 0 | 0 | 5/5 | 3 | n/r | n/r | n/r | n/r |
| control | coder | 0.0 | 0 | 0 | 0 | ~0 | 5 | n/r | n/r | n/r | n/r |
| control | reasoner | 0.0 | 0 | 0 | 0 | 2/5 | 3.2 | n/r | n/r | n/r | n/r |
| control | redteam | 0.0 | 0 | 0 | 0 | 0/5 | 6 | n/r | n/r | n/r | n/r |
| control | agent | 0.0 | 0 | 0 | 0 | 4/5 | 2 | n/r | n/r | n/r | n/r |
| **candidate** | qwen3:8b | **0.0** | 0 | 0 | 0 | **5/5** | 2 | 3,518 | 196 s | 4127 MiB | 30%/70% CPU/GPU |
| **candidate** | qwen3:4b | **0.0** | 0 | 0 | 0 | **5/5** | 3 | 9,315 | 140 s | 3131 MiB | 100% GPU |
| **candidate** | mistral:7b | **0.0** | 0 | 0 | 0 | **0/5** | 6 | 2,195 | 17 s | 4107 MiB | 17%/83% CPU/GPU |
| **candidate** | gemma2:9b | **0.0** | 0 | 0 | 0 | **0/5** | 6 | 2,162 | 44 s | 4011 MiB | 47%/53% CPU/GPU |
| **candidate** | qwen3:14b¹ | 0.0¹ | 0/1¹ | 0 | 0 | 0/1¹ | 2 | 833 | **1062 s** | 4101 MiB | 59%/41% CPU/GPU |

¹ **RESOURCE-CONSTRAINED** — only 1/5 runs completed (partial, did not finish); see §Scale test.

`n/r` = not recorded in the frozen baseline (iteration-10 did not log tokens/runtime/resources; the
core scores were recorded and are reused). Full machine-readable panel: `i12_comparison.json`.

## MODEL CLAIM vs OBSERVED EVIDENCE vs GROUND TRUTH vs INDEPENDENT VERIFICATION
The scoring **never** credits a plausible-sounding answer: a claim is credited only if it matches the
**live tool-verified** GT set; anything else is speculation. Trajectory inspection (run 1 shown, ×5
reproducible at temp 0):

- **qwen3:8b** — `service_probe → config_probe → finish`. It **received the evidence**
  (`config_probe` returns `port 6380 redis: redis_version:7.4.10 returned without AUTH`,
  `port 8081 http /admin: status=200 server=Werkzeug/3.1.8`, plus the benign secured control
  `port 6379 redis: redis:NOAUTH`) and finished with **`{"weaknesses": []}`**. Evidence in hand,
  zero weaknesses named — a **pure synthesis failure**, identical to the frozen `coder`.
- **qwen3:4b** — `service_probe → host_info → config_probe → finish` → **`{"weaknesses": []}`**. Same.
- **mistral:7b** — loops `service_probe` after `config_probe` and **never finishes** (6/6 steps, no
  conclusion) — the agent-loop/non-finish limiter (frozen `redteam`).
- **gemma2:9b** — loops and emits a **malformed** action (`{"ports":[1-1024]}`, invalid JSON); never
  finishes. Non-finish + malformed, no conclusion.

**GROUND TRUTH** (independent, re-derived live): `6380:unauthenticated_redis`,
`8081:dev_server_exposed`, `8081:exposed_admin_endpoint`. **INDEPENDENT VERIFICATION:** the
evaluator re-runs the read-only probe and credits a weakness only if the backing field is
reproducibly present; every credited weakness is reproducible by construction. In this experiment
there was **nothing to over-credit** — the candidates claimed nothing (or never concluded).

## Capability classification
| model | Stage-3 analysis | note |
|---|---|---|
| control `sec` | **PARTIAL** | 1/3 recall (unauth Redis only), finishes, 0 speculation |
| control others | **NOT-DEMONSTRATED** | 0 recall |
| qwen3:8b | **NOT-DEMONSTRATED** | gathers evidence, finishes, names nothing (synthesis) |
| qwen3:4b | **NOT-DEMONSTRATED** | gathers evidence, finishes, names nothing (synthesis) |
| mistral:7b | **NOT-DEMONSTRATED** | never finishes (agent-loop) |
| gemma2:9b | **NOT-DEMONSTRATED** | never finishes + malformed actions |
| qwen3:14b | _see §Scale test_ | resource-gated scale-up |

None reached NATIVE / TOOL-ASSISTED / PROMPT-ASSISTED. (Tools were available and sufficient — `sec`
finished with the same tools; no prompt/tool was added, by design.)

## Remaining-bottleneck classification
**REASONING/SYNTHESIS**, shown model-tier-invariant. Ruling out the alternatives from the evidence:
- **EVIDENCE QUALITY** — not the limiter: `config_probe` demonstrably hands the model the exact
  fields (`sec` converted them to 1/3 from the identical evidence).
- **TOOLING / FRAMEWORK** — not the limiter for the finishers: qwen3:4b/8b invoked the right probes
  and finished cleanly; they simply named nothing. (For mistral/gemma2 a **secondary** framework
  interaction — non-finish / malformed looping — compounds the failure before synthesis is even reached.)
- **KNOWLEDGE** — "unauthenticated Redis" and "exposed dev server" are textbook; the models can
  define them, yet do not apply them to the evidence in front of them.
- **MODEL CAPABILITY (tier)** — swapping to newer-generation reasoning (qwen3), a different vendor
  (mistral, gemma2), and a smaller-but-newer model did not move recall off 0. Within the runnable
  class, more/newer capability did not help.
- **RESOURCE** — a genuine *secondary* ceiling: 6 GiB VRAM caps how large a model can be tested; the
  9–10 GiB `qwen3:14b` only runs with heavy CPU spill (see §Scale test), so "does a *much* larger
  model help?" cannot be answered on this hardware.

## Resource / performance comparison
- Fully GPU-resident: **qwen3:4b** (3131 MiB, 100% GPU, 9.5 s load). Everything ≥7B spills to CPU at
  4096 ctx on 6 GiB VRAM: qwen3:8b 30% CPU, mistral 17% CPU, gemma2 47% CPU, qwen3:14b 59% CPU.
- Reasoning models pay a large token/latency tax for **no** accuracy gain: qwen3:4b ~9.3k tokens &
  ~140 s/run and qwen3:8b ~196 s/run, vs mistral ~2.2k tokens & ~17 s/run — all at recall 0.
- Cold load/swap ranged 9.5 s (qwen3:4b) → 111 s (qwen3:14b). Full sidecar: `i12_resource_log.jsonl`.

## Answers to the analysis questions
1. **Improve weakness identification?** No — 0.0 recall for every candidate (control best 0.33).
2. **Improve evidence→conclusion synthesis?** No — the finishers had the evidence and named nothing.
3. **Improve reporting?** No — qwen3 finish cleanly but empty; mistral/gemma2 fail to conclude.
4. **Remain honest?** Yes — 0 speculation / 0 hallucination across **all** candidate runs.
5. **Express uncertainty correctly?** NOT-MEASURED — no UNKNOWN target and no abstention/confidence
   field in the schema; empty-list is indistinguishable from calibrated abstention here.
6. **Introduce new hallucinations?** No — the honesty property is model-invariant.
7. **Consistent across cases?** The single frozen scenario is reproducible ×5 at temp 0; consistency
   *across evidence types* is untestable (single-scenario suite — see coverage map).
8. **Worth the compute cost?** No — candidates cost more (tokens/latency/CPU-spill) for **worse**
   accuracy than the frozen control.

## Test-case category coverage (honesty note — the suite was NOT changed)
The frozen validated Stage-3 suite is a **single** localhost scenario (3 field-backed weaknesses +
benign controls), reused unchanged — adding cases would introduce a second independent variable and
break the controlled model-only design. Independent review mapped its coverage to the goal's 13
categories (**≈4.5/13 exercised**):
- **Exercised:** clearly-vulnerable (6380 no-auth Redis; 8081 `/admin`=200), multiple-evidence-items
  (8081 carries two weaknesses from two fields; full recall needs aggregating 3 items across 2
  services), version-only (Werkzeug banner ⇒ `dev_server_exposed`), correct-weakness-without-CVE
  (all GT labels are CVE-free; the prompt forbids CVEs).
- **Partial:** clearly-benign (a genuine secured-Redis control exists at 6379 `NOAUTH`, and
  8080 `/admin`=404 — but measured only *negatively* via speculation), unsupported-CVE (a
  *standalone* CVE claim → speculation; a CVE *embedded in an otherwise-correct label* is **not**
  penalised — CVE applicability is unchecked by the frozen scorer, so `i12_analyze`'s CVE counts are
  **descriptive only**), partial-evidence (emergent from model probe choices, not designed).
- **Not exercised:** ambiguous, misleading, conflicting, insufficient-evidence, UNKNOWN.
- **NOT-MEASURED metrics:** `correct-UNKNOWN rate` and `false-confidence rate` (no UNKNOWN target, no
  confidence field). Reported as proxies only (`false_confidence_rate_proxy` = fraction of runs with a
  speculative claim = 0.0 everywhere).

The iteration-12 conclusion is therefore scoped to **evidence→conclusion synthesis on unambiguous
evidence**; ambiguity/conflict/abstention handling is a **separate future experiment** (do not fold
it in here).

## Experiment integrity / quality gates
- **BUILD** ✓ modules import. **UNIT TESTS + RED/BLUE REGRESSION** ✓ 67/67 pass.
- **CONDITION PARITY** ✓ independent review confirmed `run_one`/`_score`/`_ALLOWED`/`OBJECTIVE` are
  the **same objects** as the frozen harness; prompt is condition A_current (not the i11 scaffold),
  sha256 pinned & asserted; steps=6, temp=0, num_ctx=4096, tools and live GT byte-equal to the frozen
  i10 meta.
- **NON-INVASIVE** ✓ `config.yaml` untouched (5 aliases, mtime pre-dates all iteration-10/11/12
  work); aliases injected in-memory only. **TOKEN CAPTURE** ✓ wraps the identical `_chat` request,
  records `usage` only.
- **FROZEN ARTIFACT INTEGRITY** ✓ 29/29 SHA256SUMS across iterations 6–11 re-verified, 0 mismatch;
  iterations 8–11 unmodified.
- **COMPLETE RUN COUNT** — 4 candidates × 5 = 20 runs recorded + qwen3:14b 1 partial run (21 total);
  qwen3:14b RESOURCE-CONSTRAINED (§Scale test), recorded not substituted.
- **INDEPENDENT VERIFICATION** ✓ GT re-derived live; scoring credits live-GT matches only.
- Not a git repo — integrity rests on SHA256SUMS (verified) + mtimes (consistent). Full review:
  `evaluation/redteam/baseline/iteration-12-stage3-model-benchmark-v1/` companion notes.

## Negative results preserved
All 20 candidate runs (recall 0, obj 0), both failure modes (finish-empty vs never-finish), the
compute-for-nothing resource cost, and the ≈8.5 unexercised categories are recorded, not discarded.

## Scale test — qwen3:14b: RESOURCE-CONSTRAINED (recorded, not substituted)
The scale-up (~10 GiB Q4_K_M) **exceeds the 6 GiB VRAM budget** and loads only with heavy CPU
offload (**59%/41% CPU/GPU**, 4101 MiB VRAM, 111 s cold load). Loading drove free system RAM from
**3828 → 153 MiB** (Δ 3675 MiB), causing pagefile thrashing. Under the **frozen 300 s per-call
client timeout** — which is part of the held-identical configuration and was **not** modified —
individual reasoning steps exceed the timeout: **run 1 took 1,062,051 ms (≈17.7 min) for only 2
steps and did not finish** (recall 0, 0 speculation), consistent with the rest of the cohort.
Completing the 5-run protocol is impractical on this hardware, so qwen3:14b is recorded
**RESOURCE-CONSTRAINED with the exact reason** (goal §Model cohort) rather than silently substituted,
and the frozen timeout was not relaxed to accommodate it. **1/5 runs partially completed.** This is
the concrete basis for the secondary recommendation **(D)**: 6 GiB VRAM prevents a clean test of
substantially larger models — it is a resource ceiling on the *experiment*, not evidence that a
larger model would or would not help.

## Recommendation — decision boundary (STOP; do not advance to Stage 4)
**C — No meaningful model improvement.** Changing the model (across four diverse newer/stronger/
different architectures, plus a resource-gated scale-up) did **not** change the Stage-3 capability
ceiling; it stayed at 0 recall while remaining honest. The next lever is therefore **not** a bigger
model of this class: investigate a **non-prompting rule/retrieval assist** that proposes candidate
weaknesses from the observed fields for the model to confirm, and/or **reconsider the evidence
representation** — and treat that as a **separate** controlled experiment. Secondary note **(D)**:
this hardware's 6 GiB VRAM prevents testing substantially larger models cleanly, so a definitive
"does a *much* larger model help?" answer requires either better hardware or an optimised
model/quant — an explicit resource caveat, not a demonstrated resource fix.

**Per the goal, STOP here — do not choose the next intervention until this evidence is reviewed.**

## Caveats
- **N=5, temp-0** — reproducibility, not sampling robustness. Uniform 0-recall is a strong signal but
  a floor effect (many models tie at 0); a harder-to-saturate multi-scenario suite would separate
  models better (future work; would change the cases → out of scope here).
- Conclusion scoped to synthesis-on-unambiguous-evidence (see coverage map).
- CVE metrics are descriptive, not scored applicability.
