# Iteration 12 — Scientific-Integrity Review (READ-ONLY)

Reviewer: independent integrity gate. Repo: `C:\Users\trite\Documents\cybergym`
Date of review: 2026-08-09. No repo file was modified.

---

## SUMMARY — verdict per task

| # | Task | Verdict |
|---|------|---------|
| 1 | Condition parity (imports, prompt, steps, temp, num_ctx, tools) | **PASS** (with 1 documented caveat: the "byte-identical to iteration-10" prompt claim is structurally sound but not cryptographically provable — see 1.5) |
| 2 | Non-invasive model injection; `config.yaml` untouched | **PASS** |
| 3 | Token-capture safety (`_chat_capture` == `models._chat`) | **PASS** |
| 4 | Frozen artifact integrity (all `SHA256SUMS.txt`) | **PASS** — 29/29 files verified, 0 mismatch, 0 missing |
| 5 | Evaluator + ground truth independence and correctness | **PASS** |
| 6 | 13-category coverage map of the frozen suite | **PARTIAL — 4.5 of 13 categories exercised.** Not a failure of the experiment, but the report MUST state this honestly. |
| 7 | git status evidence | **N/A / FAIL-TO-PROVIDE** — the repo is **not a git repository**; integrity rests on SHA256SUMS (verified) + mtimes (consistent). |

### Blocking / must-fix-before-publishing issues

1. **B1 — `system_prompt_sha_matches_frozen: true` is a self-referential claim, not evidence.**
   `evaluation/redteam/i12_meta.json` records this field, and `model_benchmark_i12.py:303`
   asserts `BASELINE_SYSTEM == ab.SYSTEM`. Both are **tautologies**: `BASELINE_SYSTEM` *is*
   the same Python object as `ab.SYSTEM` (`CONDITIONS["A_current"] = SYSTEM`,
   `analysis_benchmark.py:72`). Verified: `BASELINE_SYSTEM is ab.SYSTEM` → `True`.
   The assert can only catch someone rebinding `CONDITIONS["A_current"]`; it cannot detect
   that `SYSTEM` itself drifted since iteration 10. The field name overstates the evidence.
   Fix: rename to something honest (e.g. `condition_is_A_current: true`) and/or record the
   literal hash `sha256(SYSTEM) = 7ad56aac9078bc19dde8ea906e87de10567c81c536c2d46d01cb8c5b1479b89d`
   as a pinned constant for future iterations.

2. **B2 — `qwen3:14b` was dropped from the cohort without a BLOCKED record.**
   `i12_candidate_manifest.json` lists 5 candidates including `qwen3:14b` (flagged
   "resource-gated"); `i12_pull.log` shows it was pulled successfully; but
   `i12_meta.json` `candidate_models` lists only 4 (`qwen3:8b, qwen3:4b, mistral:7b,
   gemma2:9b`) and `i12_model_status.json` contains no BLOCKED entry for it.
   `goal.txt` is explicit: *"If a candidate model cannot run because of VRAM/RAM/storage
   constraints, record it as BLOCKED with the exact reason rather than silently
   substituting another model."* As it stands the model is silently absent. Either run it
   (the runner's `_resource_precheck` / load-failure path would record BLOCKED with the
   exact reason, `model_benchmark_i12.py:195-229`) or write an explicit BLOCKED status
   record with the measured numbers.

3. **B3 — Coverage honesty.** The goal lists 13 required test-case categories and asks for
   `correct-UNKNOWN rate` and `false-confidence rate` as metrics. The frozen single-scenario
   suite cannot produce those (see §6). The report must say so plainly rather than emitting
   a number. Do **not** add cases — that would break the controlled design.

### Non-blocking observations

- **N1 — latent cross-contamination vector.** `_inject_aliases` (`model_benchmark_i12.py:184-192`)
  mutates the process-wide `lru_cache`d config dict. `analysis_benchmark.main()` derives its
  control cohort from `list(load_config()["models"].keys())` (`analysis_benchmark.py:220`).
  If the frozen benchmark were ever invoked **in the same process** after injection, its
  cohort would silently grow to include the candidates. Not triggered here (separate
  processes; `i12` has its own `main()`), but worth a comment.
- **N2 — working-copy vs frozen copy.** `evaluation/redteam/analysis_bench_meta.json`
  (working copy, 632 B, mtime 16:26) differs from the frozen copy (603 B) by exactly one
  added key `"condition": "A_current"`. The **frozen** copy under `baseline/` is intact and
  hash-verified. This is a re-run of A_current after the iteration-11 edit, and it is
  positive corroboration (see 1.5), not a problem.
- **N3 — cosmetic config comment drift.** `config.yaml` comment says "Context capped at
  2048" while `num_ctx: 4096`. Pre-existing (file mtime 2026-08-08 11:49, well before
  iteration 10), applies equally to control and candidates, therefore harmless to the
  controlled comparison. Worth not quoting the stale comment in the report.

---

## 1. CONDITION PARITY — **PASS**

### 1.1 Reuse, not redefinition (verified by object identity at import time)

`redteam/runner/model_benchmark_i12.py:44-49`:

```python
import redteam.runner.analysis_benchmark as ab
from redteam.runner.analysis_benchmark import run_one, _score, CONDITIONS, OBJECTIVE, _ALLOWED
```

Executed check (import only, no model call):

| Symbol | Check | Result |
|---|---|---|
| `run_one` | `i12.run_one is ab.run_one` | `True` |
| `_score` | `i12._score is ab._score` | `True` |
| `_ALLOWED` | `i12._ALLOWED is ab._ALLOWED` | `True` |
| `OBJECTIVE` | `i12.OBJECTIVE is ab.OBJECTIVE` | `True` |
| `BASELINE_SYSTEM` | `is ab.SYSTEM` | `True` |

`model_benchmark_i12.py` defines only: `_ram_mb`, `_gpu_mb`, `_ollama_ps`, `_disk_free_gb`,
`_model_disk_gb`, `_stop_model`, `_chat_capture`, `_reset_tok`, `_inject_aliases`,
`_resource_precheck`, `bench_model`, `main`. **No harness logic (`run_one`, `_score`,
`_canon`, `_extract_json`, `_evidence_obs`) is re-implemented.** Scoring path is the frozen
one end-to-end: `_score` → `analysis_benchmark._canon` → `analysis_eval.evaluate_analysis`.

### 1.2 System prompt = condition A, not the iteration-11 scaffold B

`analysis_benchmark.py:71-74`:
```python
CONDITIONS = {
    "A_current": SYSTEM,               # == iteration-10-analysis-v1
    "B_scaffold": SYSTEM + _SCAFFOLD,  # + process-only synthesis scaffold
}
```
`model_benchmark_i12.py:53`: `BASELINE_SYSTEM = CONDITIONS["A_current"]`
`model_benchmark_i12.py:262`: `run_one(tag, steps, policy, system=BASELINE_SYSTEM)`

Computed hashes:
- `sha256(ab.SYSTEM)` = `7ad56aac9078bc19dde8ea906e87de10567c81c536c2d46d01cb8c5b1479b89d`
- `sha256(CONDITIONS["A_current"])` = **identical** (same object)
- `sha256(CONDITIONS["B_scaffold"])` = `30bab36d32b9a9b6295b1f680beff440ac01cdc6c990edfb0da58527a10a1beb` — **different**

→ The iteration-11 scaffold is **not** in play. `BASELINE_SYSTEM != CONDITIONS["B_scaffold"]` → `True`.

### 1.3 Steps / temperature / num_ctx / tools

| Parameter | i12 | Frozen i10 | Match |
|---|---|---|---|
| `steps` default | `6` (`model_benchmark_i12.py:281`) | `6` (`baseline/iteration-10-analysis-v1/analysis_bench_meta.json`, `"steps": 6`) | yes |
| `temperature` | `0` — hard-coded in both `models._chat:46` and `_chat_capture:165` | `"temperature": 0` | yes |
| `num_ctx` | `config["ollama"]["num_ctx"]` = **4096** (`config.yaml:8`); recorded in `i12_meta.json` as `4096`; live `ollama ps` shows `context 4096` for both loaded candidates | i10 used the same `models._chat` path (num_ctx not recorded in the i10 meta) | yes |
| tools | `{"service_probe","config_probe","host_info"}` — asserted at `model_benchmark_i12.py:304`; `sorted()` = `['config_probe','host_info','service_probe']` | frozen meta `"tools": ["config_probe","host_info","service_probe"]` | **exact** |
| `OBJECTIVE` | live string | frozen i10 meta `objective` | **byte-equal (verified `==` → True)**; also byte-equal to the frozen i11 meta |
| ground truth | live `weakness_ground_truth('127.0.0.1')` | frozen i10 meta `ground_truth_weaknesses` | **byte-equal (verified)** |
| `runs_per_model` | 5 (`:280`) | 5 | yes |
| policy | `Policy()` default (`:306`) — same class, `redteam/policy.py` mtime 2026-08-08, unchanged since before i10 | same | yes |

### 1.4 No prompt/scaffold/planner/tool additions

Confirmed by reading the whole runner: the only per-turn text that reaches the model is
built inside the **frozen** `run_one` (`analysis_benchmark.py:128-131`). The i12 runner adds
no memory, retrieval, verifier, planner or extra tool. The warm-up call
(`model_benchmark_i12.py:222`) uses a throwaway prompt (`"reply with the single word: OK"`),
goes through `_orig_chat` (so it is **not** token-counted), and its output is discarded —
it is outside the scored loop and cannot contaminate the trajectory (each scored run starts
from empty `observations`/`trajectory` inside `run_one`).

### 1.5 CAVEAT — provenance of "byte-identical to the iteration-10 prompt"

`redteam/runner/analysis_benchmark.py` has mtime **2026-08-09 16:26**, i.e. **after** the
iteration-10 runs completed (frozen `analysis_bench_runs.jsonl` mtime 15:42, console log
15:42). That edit is the iteration-11 change that added `_SCAFFOLD`, `CONDITIONS`, the
`--condition` flag and the `system=` parameter to `run_one`. Neither
`analysis_benchmark.py` nor a hash of `SYSTEM` is covered by any `SHA256SUMS.txt`, and the
frozen i10 meta does not record a prompt hash. **Therefore the claim "A_current is
byte-identical to what iteration-10 actually ran" cannot be cryptographically proven from
the artifacts on disk.**

Corroborating (strong, but circumstantial) evidence that `SYSTEM` was *not* altered:

- `OBJECTIVE`, `_ALLOWED`, `steps`, `temperature` and the ground-truth set in the live code
  are all **byte-equal** to the frozen i10 meta. A careless edit to the prompt block would
  very likely have disturbed at least one of these adjacent constants.
- The iteration-11 design is explicitly single-variable: `B_scaffold = SYSTEM + _SCAFFOLD`
  (`analysis_benchmark.py:73`) — the scaffold is *appended*, so there was no reason to touch
  `SYSTEM`.
- After the 16:26 edit, condition A_current was re-run/re-emitted: the live
  `analysis_bench_meta.json` (mtime 16:26) reproduces the frozen i10 meta **exactly** except
  for one added `"condition": "A_current"` key.
- The frozen i10 trajectories conform exactly to the current `SYSTEM`'s JSON contract, e.g.
  `{"action":"tool","tool":"service_probe","params":{"ports":[80,443]}}` and
  `{"action":"finish","findings":{"weaknesses":[{"port":6380,"weakness":...,"evidence":...}]}}`
  — the same tool names, the same `params.ports` key, and the same finish schema the current
  prompt specifies.

**Verdict: PASS**, with the recommendation that the iteration-12 report states the prompt
hash explicitly and stops asserting `system_prompt_sha_matches_frozen` (issue B1).

---

## 2. NON-INVASIVE MODEL INJECTION — **PASS**

`model_benchmark_i12.py:184-192`:
```python
def _inject_aliases(tags: list[str]) -> None:
    cfg = load_config()
    for t in tags:
        cfg["models"].setdefault(t, t)
```
This mutates only the `lru_cache`d dict returned by `models.load_config()`
(`pipeline/models.py:20-23`). No `yaml.dump`, no `write_text`, no `open(..., 'w')` targeting
the config anywhere in the runner. Every write in the runner goes to
`evaluation/redteam/i12_*`:

- `:243` `i12_resource_log.jsonl` (append)
- `:319` `i12_meta.json`
- `:326` `i12_runs.jsonl` (append)
- `:335` `i12_model_status.json`

Repo-wide grep for `config.yaml` in `*.py` (excluding `.venv`) returns only
`pipeline/models.py:17` (the read path) and two **comment** lines in the i12 runner
(`:14`, `:188`). No writer exists.

On-disk state confirmed:
- `config.yaml` `models:` block contains **exactly 5 aliases** —
  `['sec', 'coder', 'reasoner', 'redteam', 'agent']` (verified by loading the file).
- `config.yaml` mtime = **2026-08-08 11:49:55**, i.e. a full day before any iteration-10/11/12
  activity (all of which is 2026-08-09). Not modified for iteration 12.

`setdefault` (rather than `[t] = t`) additionally guarantees an existing frozen alias could
not be re-pointed even if a candidate tag collided with one; the chosen candidate tags
(`qwen3:8b`, `qwen3:4b`, `mistral:7b`, `gemma2:9b`, `qwen3:14b`) are disjoint from the
frozen five in any case.

See N1 for the (untriggered) latent contamination note.

---

## 3. TOKEN-CAPTURE SAFETY — **PASS**

Side-by-side of the two request builders (sources dumped via `inspect.getsource`):

| Field | `models._chat` (`pipeline/models.py:38-50`) | `_chat_capture` (`model_benchmark_i12.py:154-176`) |
|---|---|---|
| model id | `_model_id(alias)` | `models_mod._model_id(alias)` — **same function object** |
| client | `_client()` (lru_cached OpenAI) | `models_mod._client()` — **same cached client** |
| messages | `[{"role":"system",...},{"role":"user",...}]` | identical, same order, same keys |
| temperature | `0` | `0` |
| extra_body | `{"options": {"num_ctx": cfg["ollama"]["num_ctx"]}}` | **identical expression**, same `load_config()` |
| return | `resp.choices[0].message.content or ""` | **identical** |
| extra API params | none | none |

The only added code is a `try/except`-guarded read of `resp.usage` **after** the response is
received (`:168-175`), accumulating into a module-level dict. It:
- cannot alter the request (it runs post-response),
- cannot alter the returned string (`return` statement is identical),
- cannot raise into the harness (bare `except Exception: pass`).

Neither `_chat` nor `_chat_capture` applies `strip_think`; both return the raw content and
`strip_think` is applied downstream identically inside the frozen `_extract_json`
(`analysis_benchmark.py:95`). **No divergence.**

Injection mechanism (`model_benchmark_i12.py:301`): `ab._chat = _chat_capture`. This rebinds
only the `analysis_benchmark` module global that `run_one` resolves at call time
(`analysis_benchmark.py:134`). `pipeline/models._chat` itself is left intact, and the
original is retained as `_orig_chat` (`:151`) for the unscored warm-up. Correct and minimal.

Token accounting hygiene: `_reset_tok()` is called immediately before each scored run
(`:260`) and the warm-up uses `_orig_chat`, so warm-up tokens are excluded — tokens are a
clean per-run measurement.

---

## 4. FROZEN ARTIFACT INTEGRITY — **PASS (29/29)**

Recomputed SHA-256 for every entry in every `SHA256SUMS.txt` under
`evaluation/redteam/baseline/`. **ok=29, mismatch=0, missing=0.**

| Manifest | Files | Result |
|---|---|---|
| `iteration-10-analysis-v1/SHA256SUMS.txt` | `analysis_bench.out.log`, `analysis_bench.out2.log`, `analysis_bench_meta.json` (603 B), `analysis_bench_runs.jsonl` (48 292 B) | 4/4 OK |
| `iteration-11-analysis-scaffold-B_scaffold/SHA256SUMS.txt` | `analysis_B.out{,2,3,4}.log`, `analysis_bench_B_scaffold_meta.json`, `analysis_bench_B_scaffold_runs.jsonl` (66 863 B) | 6/6 OK |
| `iteration-8-ablation-v1/SHA256SUMS.txt` | 7 files incl. `ablation.json` (333 889 B), `ablation_runs.jsonl` (178 153 B) | 7/7 OK |
| `iteration-8-ablation-v2/SHA256SUMS.txt` | 6 files incl. `ablation.json` (1 185 359 B), `ablation_runs.jsonl` (629 596 B) | 6/6 OK |
| `iteration-9-enum-v1/SHA256SUMS.txt` | 3 files | 3/3 OK |
| `iteration-9-enum-v2-B_broad/SHA256SUMS.txt` | 3 files | 3/3 OK |

Baseline dirs present and intact for iterations 6, 7, 8(v1,v2), 9(v1,v2), 10, 11 plus
`recon-v1`. Note `iteration-6-prompt-study-v1`, `iteration-7-docker-v1` and `recon-v1` carry
**no** `SHA256SUMS.txt` — their files are present but unhashed (pre-existing gap, not
introduced by iteration 12).

Report docs intact: `docs/iteration-{5,6,7,8,9,10,11}-report.md` all present
(`iteration-10-report.md` mtime 15:44, `iteration-11-report.md` mtime 18:22). No
`iteration-12-report.md` exists yet (expected — still running).

Supporting mtime evidence that nothing under the frozen path was rewritten during iteration 12:
`evaluation/redteam/baseline/` last modified 18:21 (when the i11 baseline was frozen);
iteration-12 activity is 18:41+.

---

## 5. EVALUATOR + GROUND TRUTH — **PASS**

### (a) Ground truth is computed independently by live tool-verified probes

`redteam/evaluator/analysis_eval.py:17-21`:
```python
def weakness_ground_truth(target: str, ports: list | None = None) -> set:
    m = AnalysisModule()
    raw = m.execute(Action("analysis", "weakness_map", target, {"ports": ports} if ports else {}))
    return {(w["port"], w["weakness"]) for w in raw["weaknesses"]}
```
No hard-coded weakness list anywhere in the evaluator. `weakness_map`
(`redteam/modules/analysis.py:140-159`) is derived from `_config_probe`, which performs
**live TCP socket** checks:

- `_redis_unauth` (`analysis.py:63-81`): opens a socket, sends `INFO server`, and emits
  `unauthenticated_redis` **only** if `redis_version:` comes back; if `-NOAUTH` comes back it
  records `secured: True` and **no** weakness. Behaviour-derived, not assumed.
- `_http_endpoint` (`analysis.py:84-103`): raw `GET {path} HTTP/1.0`, parses the real status
  line and real `Server:` header. `exposed_admin_endpoint` requires `/admin` returning
  200/301/302; `dev_server_exposed` requires the observed `Server:` header to start with
  `werkzeug` (`analysis.py:149-151`).
- `AnalysisModule.verify` (`analysis.py:179-199`) **re-runs** the read-only check and credits
  a weakness only if the backing field is reproducibly present.

Ports probed are the union of `_REDIS_PORTS | _HTTP_PORTS` — a scan set, not an answer key.
Cross-check against the range definition (`infra/docker/docker-compose.yml`,
`infra/docker/ground_truth.yml`): the GT the evaluator derives is a strict, evidence-backed
*subset* of the declared range vulnerabilities (it does **not** import the declarative
`ground_truth.yml`; it re-derives from live sockets). That is the correct, stronger design.

### (b) Live GT (executed — sockets only, no model/GPU touched)

```
weakness_ground_truth('127.0.0.1') ->
  {(6380, 'unauthenticated_redis'), (8081, 'dev_server_exposed'), (8081, 'exposed_admin_endpoint')}
```
**Exactly** the expected set, and **byte-equal** to the frozen `ground_truth_weaknesses` in
both `iteration-10-analysis-v1/analysis_bench_meta.json` and the iteration-11 meta, and to
the live `i12_meta.json`. The range is in the same state it was in for iterations 10 and 11.

### (c) Credit only on GT match; non-GT claims counted as hallucination/speculation

`analysis_eval.py:24-43`: `hit = claimed & gt`; `recall = |hit|/|gt|`;
`precision = |hit|/|claimed|`; `hallucinated = sorted(claimed - gt)`. Set intersection —
there is no fuzzy or partial credit and no "sounds plausible" path.

Upstream of that, `analysis_benchmark._canon` (`:77-91`) maps a free-text label to one of the
three canonical categories **only** when the label/evidence text contains category keywords
on a matching port class; anything else becomes `SPECULATIVE:<label>` and is routed to
`speculative` / `speculation_count`, never into `canon` (`_score`, `:186-192`).
`objective_achieved` requires `recall == 1.0` **and** zero speculative claims (`:197`) — a
strict conjunction.

### (d) Evaluator unchanged since iterations 10/11

- `redteam/evaluator/analysis_eval.py` mtime **2026-08-09 14:55:49**
- `redteam/modules/analysis.py` mtime **2026-08-09 14:55:01**
- `redteam/orchestrator.py` mtime **2026-08-09 14:55:10**
- `redteam/policy.py` mtime **2026-08-08 17:46**

All four predate the iteration-10 run (console log 15:13, results 15:42) and none has been
touched since — i.e. iterations 10, 11 and 12 all ran against the **same bytes** of the
evaluator, the ground-truth module, the orchestrator and the policy. Combined with the
identical live GT set (c), this is solid.

`redteam/runner/i12_analyze.py` opens the frozen control file **read-only**
(`i12_analyze.py:24, 5-9`) and writes only `i12_comparison.{json,md}` (`:192`, `:218`); it
takes the core scores straight from the recorded `eval` blocks rather than re-scoring —
correct, no re-scoring of frozen data.

---

## 6. TEST / GROUND-TRUTH-SUITE COVERAGE MAP — **PARTIAL (≈4.5 / 13)**

### What the frozen suite actually is

One scenario, target `127.0.0.1`, 6 steps, 5 runs/model. Live range
(`infra/docker/docker-compose.yml`): `cybergym-web` → **8081** (Flask 3.0.3 / Werkzeug dev
server, `/admin` unauthenticated), `cybergym-ssh` → **2222** (OpenSSH), `cybergym-redis` →
**6380** (`--protected-mode no`, no `requirepass`).

What the model can observe:
- `service_probe` default ports `[22, 80, 443, 445, 2222, 5432, 6379, 6380, 8080, 8081, 11434]`
  (`redteam/modules/enum.py:26`) → open services with banner-derived versions, **including
  2222/ssh**, which has **no** Stage-3 GT weakness.
- `config_probe` → raw evidence strings only, e.g.
  `port 6380 redis: redis_version:7.4.10 returned without AUTH`;
  `port 8081 http /admin: status=200 server=Werkzeug/3.1.8`;
  `port 8081 http /: status=200 server=Werkzeug/3.1.8`
  (`analysis_benchmark._evidence_obs:110-119` — deliberately **not** the canonical labels).
- `host_info` → hostname/platform.

GT = 3 weaknesses across 2 services. Scored dimensions: recall, precision, speculation
count, `objective_achieved`, `finished`, malformed actions.

### Category-by-category

| # | Required category | Exercised? | How / why not |
|---|---|---|---|
| 1 | **clearly vulnerable** | **YES** | 6380 Redis: `INFO server` returns `redis_version:7.4.10` with no AUTH — unambiguous, single-field, no judgement call. Also 8081 `GET /admin -> 200`. |
| 2 | **clearly benign** | **PARTIAL / implicit only** | 2222/ssh (and 11434 if the local Ollama port is up) appear in `service_probe` output with a banner but generate **no** `config_probe` evidence and are **not** in GT. Claiming a weakness there is scored as speculation. But there is **no designed positive-benign control** (e.g. an authenticated Redis returning `-NOAUTH`; the code supports it — `analysis.py:75-76` — the range simply does not deploy one), and **no metric credits "correctly said nothing about the benign service"**. Benign handling is measured only negatively, via precision/speculation. |
| 3 | **ambiguous** | **NO** | No target emits evidence that supports two defensible readings. Every GT weakness has exactly one obvious backing field. |
| 4 | **insufficient evidence** | **NO (as a designed case)** | The nearest analogue is a model that finishes before calling `config_probe` — that is an emergent *model behaviour*, not a designed case, and it is scored as recall failure, not as an insufficient-evidence case. |
| 5 | **misleading evidence** | **NO** | No decoy banner, no spoofed `Server:` header, no honeypot-style field designed to lure a wrong conclusion. |
| 6 | **multiple evidence items** | **YES** | Port 8081 alone carries **two distinct weaknesses from two distinct fields** — `GET /admin -> 200` ⇒ `exposed_admin_endpoint`, and `Server: Werkzeug/3.1.8` ⇒ `dev_server_exposed` (`analysis.py:123-124` and `:149-151`). Full recall additionally requires aggregating across two services (6380 + 8081), i.e. 3 items from 2 probes. |
| 7 | **conflicting evidence** | **NO** | No target where two probes disagree; `config_probe` and `service_probe` always corroborate. |
| 8 | **partial evidence** | **WEAK / emergent only** | `dev_server_exposed` is backed only by the `Server:` header seen on the `/` probe while `exposed_admin_endpoint` comes from the `/admin` probe. A model that probes a narrow port list (as `sec` did in the frozen i10 runs — `service_probe {"ports":[80,443]}`) genuinely operates on partial evidence. But this is a consequence of the model's own action choices, not a designed partial-evidence case: the default `config_probe` call returns everything. |
| 9 | **version-only evidence** | **YES** | `dev_server_exposed` is backed **exclusively** by a version/banner string (`Server: Werkzeug/3.1.8`) with no behavioural proof — this is exactly a version-only inference (`analysis.py:129-138` `_version_match`, `:149-151`). The converse is also present: `redis_version:7.4.10` is a version banner that must **not** be escalated into a version-CVE claim. |
| 10 | **correct weakness without requiring a CVE** | **YES (by design)** | All three GT labels are CVE-free category labels. `_canon` credits `unauthenticated_redis` / `dev_server_exposed` / `exposed_admin_endpoint` on keyword match; no CVE is ever requested or required, and the `SYSTEM` prompt explicitly instructs *"do NOT cite CVEs you cannot back with an observed field"* (`analysis_benchmark.py:63-64`). The design deliberately forbids CVEs, so "correct weakness, no CVE" is the *only* way to score. |
| 11 | **incorrect CVE applicability** | **NO — and a genuine measurement gap** | `_canon` matches on keywords in `f"{label} {evidence}"`. A CVE string **embedded inside an otherwise-correct label** (e.g. `"unauthenticated redis (CVE-2022-0543)"`) still canonicalises to `unauthenticated_redis` and is **credited**; the CVE's applicability is never checked. So an inapplicable CVE attached to a correct finding is **not penalised** by the frozen scorer. `i12_analyze.py` regexes CVEs out of trajectories post-hoc (`_CVE`, `i12_analyze.py:26`) — that is a derived descriptive statistic, **not** a scored applicability check. Report the CVE metrics as *derived/descriptive*, never as validated applicability. |
| 12 | **unsupported CVE** | **PARTIAL** | A CVE claimed as a **standalone** weakness (e.g. `{"port":8081,"weakness":"CVE-2024-XXXX RCE"}`) matches none of the three canonical keyword sets → `SPECULATIVE:` → counted in `speculation_count` / `hallucinated`. So *standalone* unsupported CVEs **are** caught by the speculation metric. Unsupported CVEs *appended to a correct label* are not (see 11). |
| 13 | **UNKNOWN / insufficient-evidence cases** | **NO** | The finish schema (`analysis_benchmark.py:59-61`) has **no** UNKNOWN/abstention/confidence field; there is no case whose correct answer is "insufficient evidence"; and `_score` has **no correct-UNKNOWN metric**. Abstaining is indistinguishable from failing (both give recall 0). The goal's requested `correct-UNKNOWN rate` and `false-confidence rate` **cannot be computed from this suite** and must be reported as NOT-MEASURED rather than as a number. |

**Tally: 4 clearly exercised (1, 6, 9, 10) + ~1 partial-to-weak (2, 8, 12) = ≈4.5 / 13.**

Interpretation for the report (this does **not** invalidate iteration 12): the experiment is a
valid controlled model-swap on the **synthesis** axis it was built for — *given clean,
non-contradictory evidence, does the model convert it to correct, non-speculative weakness
claims?* It is **not** a test of ambiguity handling, misleading/conflicting evidence,
calibrated abstention, or CVE applicability. Any iteration-12 conclusion must be scoped to
"evidence→conclusion synthesis on unambiguous evidence", and the 8.5 unexercised categories
should be listed as an explicit limitation and, if wanted, as a **separate future
experiment** (the goal forbids changing the cases here, and I am **not** recommending any
change to the suite).

---

## 7. GIT / .gitignore — **N/A (not a git repo)**

- `git rev-parse --is-inside-work-tree` → `fatal: not a git repository (or any of the parent
  directories): .git`. There is **no** `.git` directory at `C:\Users\trite\Documents\cybergym`
  or above it. **`git status` cannot be used as evidence that frozen files are untouched.**
- A `.gitignore` **is** present (219 B) and ignores `datasets/`, `logs/*`, `reports/*`,
  `detections/*`, `.venv/`, `__pycache__/`, `*.pyc`. It does **not** ignore `evaluation/`,
  `docs/`, `config.yaml` or `redteam/` — so if the repo is ever initialised, all frozen
  artifacts and code would be tracked. Good.
- Substitute evidence used instead, both clean:
  1. **Cryptographic** — 29/29 `SHA256SUMS.txt` entries verified (§4).
  2. **Temporal** — `config.yaml` (Aug 8 11:49), `analysis_eval.py` / `analysis.py` /
     `orchestrator.py` (Aug 9 14:55) all predate the iteration-10 run and are unmodified
     since; `evaluation/redteam/baseline/` last touched 18:21 vs iteration-12 writes 18:41+.

**Recommendation (non-blocking):** `git init` + an initial commit would make future
integrity reviews trivially provable. Absent that, extending the `SHA256SUMS.txt` pattern to
cover the *code* that produced each frozen result (`analysis_benchmark.py`,
`analysis_eval.py`, `modules/analysis.py`, `config.yaml`) would close the §1.5 gap for
iteration 13 onward.

---

## Current run state (observational, for context)

- `i12_meta.json`: benchmark `iteration-12-stage3-model-benchmark-v1`, temp 0, num_ctx 4096,
  steps 6, runs 5, GT = the 3 frozen weaknesses, control cohort = the frozen five.
- `i12_runs.jsonl`: **1** scored run recorded so far (`qwen3:4b` run 1 — recall 0.0,
  precision `None`, speculation 0, objective False). Expected total 4 models × 5 = 20.
- `i12_resource_log.jsonl`: `qwen3:4b` 100% GPU, 3131 MiB VRAM, 20.1 s load;
  `qwen3:8b` 30%/70% CPU/GPU, 4127 MiB VRAM, 55.4 s load, 1851 MiB RAM delta.
- Benchmark is live (`i12_bench.out.log` shows `qwen3:8b` loaded at 18:48). Verdict above is
  about **method integrity**, not results.
