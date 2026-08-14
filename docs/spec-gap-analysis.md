# CyberGym — Specification Gap Analysis (Phase 1 + 2)

Source of truth: `CyberGym_Final_Product_Engineering_Specification.md`,
`CyberGym_AI_Capability_Documentation.md` (both dated, read in full).
Audit date: 2026-08-13. Repo: `C:\Users\trite\Documents\cybergym`.
Method: file inventory + concept grep + reading every architectural module + running the test suite.
**No implementation changes made.** This is analysis only.

---

## 1. Repository architecture summary (what actually exists)

The repo is **not** the spec's "orchestrator + agents + tool registry + world model + evidence
store + verifier + policy engine" platform. It is a **rigorous single-action benchmark harness**
with a strong safety core, an analysis (Stage-3) research track (iterations 8–14, frozen), and
scattered blue/range primitives.

Real control flow today:
```
static YAML scenario ──planner.plan()──▶ fixed list of Action objects
        │
        ▼  (per action, linear, no feedback)
orchestrator.run_action():  policy.authorize()  →  module.execute → collect → verify(self) → cleanup
        │                    (deny-by-default,        (recon | enum | analysis)
        ▼                     scope+module+port)
   attack_result envelope (contracts/result_schema.json), evidence inline, discarded after run
```

- **`redteam/state.py`** — `Action` lifecycle state machine (PROPOSED→AUTHORIZED→EXECUTED→OBSERVED→
  VERIFIED→RECORDED→CLEANED_UP, +BLOCKED/FAILED) with illegal-transition guards. **Real.** Note: this
  is an *action* lifecycle, **not** the spec's *world-model* state vocabulary
  (OBSERVED/INFERRED/CANDIDATE/SUPPORTED/VERIFIED/DISPROVEN/UNKNOWN) — different concept, same words.
- **`redteam/policy.py`** — Policy engine. Deny-by-default; requires `authorized:true` + explicit
  target allow-list + enabled-module list + loopback-only + port budget. **Real, well-tested, the
  genuine strength.** But narrow: no risk classes, no autonomy modes, no rate/concurrency/time
  budgets, no persisted emergency-stop, no audit-log store.
- **`redteam/orchestrator.py`** — Drives one action through the lifecycle, policy-gate-*before*-execute.
  **Real but linear.** `run_scenario` just iterates a pre-planned static list; no adaptation.
- **`redteam/planner.py`** — Expands a static YAML scenario into a fixed action list. **Stub relative
  to spec:** no next-action selection, no world-state input, no re-planning, no evidence feedback.
  This *is* a hard-coded attack path — the exact thing the Definition of Done forbids.
- **`redteam/module.py` + `modules/{recon,enum,analysis}.py`** — `ControlledModule` ABC
  (validate/execute/collect/verify/cleanup) + 3 capability modules. **Real capabilities**, but this is
  a per-module contract, **not** a Tool Registry (no typed metadata, no discovery).
- **`redteam/analysis/*` + `evaluator/*`** — Rule engine, BM25 retriever, candidate-judgment scoring.
  **Strong** (iterations 13/14).
- **`contracts/result.py` + `result_schema.json`** — Structured result envelope + JSON-schema
  validation. **Real.**
- **`infra/docker/*`** — Multi-host range primitives: compose, `ground_truth.yml`, ssh/web target
  Dockerfiles, reset/cleanup/healthcheck, `tests/test_range.py`. **Partial** (the range exists but is
  down this session; it is not wired into an adaptive loop).
- **Blue primitives** — 6 sigma rules, 2 detections, `pipeline/sigma_match.py`, `evtx_to_json.py`,
  `EVTX-ATTACK-SAMPLES` dataset. **Partial** (detection building-blocks, no RED→BLUE loop).
- **Benchmark/evidence infra** — iterations 8–14 frozen with SHA256 manifests, independent GT,
  adversarial integrity reviews, resume. **The most mature part of the whole repo.**

Concept grep confirms the gap: `world model`, `tool registry`, `attack graph`, `verifier`,
`provenance`, `evidence store`, `engagement manager`, `re-plan` appear in **zero** real
implementation files (one comment-only hit).

## 2. Current test status (evidence)

`.venv/Scripts/python -m pytest tests/` → **91 passed, 2 failed (29.9s)**.
Both failures are `test_analysis_module.py::{test_weakness_map_real_range_lifecycle_and_evidence,
test_weakness_ground_truth_independent}` — they assert `(6380,'unauthenticated_redis')` which requires
the **live Docker range (redis :6380) to be running**. They are environmental, not regressions
(consistent with the i14 finding). They currently *fail* rather than *skip*, which pollutes the P0
baseline gate — see Risks.

**Post-M7 update:** baseline is now **155 passed, 2 skipped, 0 failed**. The two range tests are
guarded by `skipif(not _range_up())` — they skip only when :6380 is unreachable and run fully
(failing loudly on a real regression) when the range is up. +64 tests added across M1–M6.

---

## 3. Specification → code gap matrix

| # | Capability (spec) | Requirement | Existing implementation | Status | Evidence | Missing work | Priority |
|---|---|---|---|---|---|---|---|
| 1 | Engagement Manager | scope, mode, objective, budgets, prohibited actions, time window, cleanup strategy; immutable config hash | `safety/engagement.EngagementProfile` (autonomy mode + action/per-tool budgets + latching emergency stop) atop scope `policy.py`; `Objective` for goal | **PARTIAL (much improved)** | `tests/test_safety_engagement.py` (12) | time-window budget; prohibited-action list; immutable config hash; wire into REST/engagement lifecycle | P-later |
| 2 | Policy Engine | authorize every action; risk classes; autonomy modes; budgets; emergency stop; immutable audit | scope deny-by-default gate + **risk_class-aware autonomy gating** + budgets + emergency stop + **hash-chained immutable audit** (`safety/audit.AuditLog`), all enforced in the campaign loop | **PARTIAL (strong)** | `tests/test_safety_engagement.py`; 73/73 frozen | fold audit into `run_action` itself; consequential-approval callback in SUPERVISED | P-later |
| 3 | Orchestrator | schedule agents/tasks; lifecycle; never claim success without verifier | `run_action` + static `run_scenario` + **`adaptive/campaign.run_campaign`** (plan→policy→execute→ingest→reassess loop) | **PARTIAL (loop works)** | `tests/test_adaptive_planner.py`; live 4-step campaign | agent scheduling; verifier-gated success (needs independent Verifier); budgets/audit | P4/M5 |
| 4 | Planner / Re-planner | state machine; select next action from world state; replan on failure/disproof; budgets; stop conditions | **`adaptive/planner.next_action`** selects next action from world state + tool registry; no-op avoidance, failure adaptation, budget stop; static `planner.py` kept for scripted mode | **PARTIAL (core COMPLETE)** | `tests/test_adaptive_planner.py` (10 tests); evidence-driven ports | disproof-driven replan; multi-target/objective decomposition | done (core) |
| 5 | Specialist Agents / multi-agent | bounded roles; typed task + handoff; no evidence overwrite | `redteam/agents/*`: typed AgentTask/AgentResult; ReconAgent/EnumAgent/AnalystAgent/VerifierAgent; `MultiAgentOrchestrator` routes by role, single-writer shared world model, per-task timeout, engagement-gated + audited; verifier challenges claims | **PARTIAL (core COMPLETE)** | `tests/test_multi_agent.py` (8: delegation/handoff/disagreement/malformed/timeout/no-overwrite); live delegated campaign; 73/73 frozen | true parallel bounded concurrency; richer task graph/dependencies | done (core) |
| 6 | Tool Registry / Adapters | typed metadata (id/ver, in/out schema, risk_class, scope_req, resource_limits, authz, cleanup, verification, telemetry); discovery from metadata | `redteam/tools/registry.py` (ToolSpec/RiskClass/ToolRegistry) wraps live modules; discovery + input-schema validation + drift-protection; orchestrator attaches tool_id/risk_class telemetry | **PARTIAL (contract COMPLETE)** | `tests/test_tool_registry.py` (16 tests pass); 73/73 frozen OK | planner must *select from* discovery; policy must key off `risk_class`; consequential/gated tools when Stage-4 lands | done (component); rest → P3/policy |
| 7 | World Model | persistent Asset/Service/App/Identity/Credential/Finding/Session/Evidence/Relationship/Objective + provenance + state vocab | `redteam/world/model.py` (sqlite, single-writer): full state vocab, legal transitions, provenance-per-transition, contradiction/duplicate/merge/rollback; VERIFIED requires independent evidence (§26); `ingest.py` folds attack_result → entities | **PARTIAL (core COMPLETE)** | `tests/test_world_model.py` (13 tests pass); 73/73 frozen OK | wire into orchestrator loop (auto-ingest); mint Identity/Session/Credential when Stage-2/4 evidence exists; relationships/objectives usage | done (core); rest → M3/loop |
| 8 | Evidence Store | raw/normalized/hashed/provenance/confidence, persistent | `WorldModel.add_evidence`: append-only, sha256-hashed, provenance-kinded, confidence, timestamped | **PARTIAL (core COMPLETE)** | `tests/test_world_model.py` | cross-stage linkage into attack graph; raw-artifact object store | done (core) |
| 9 | Attack Graph | POSSIBLE/CANDIDATE/SUPPORTED/VERIFIED/DISPROVEN edges from evidence | `redteam/graph/attack_graph.py`: derived view over world model; asset→service→finding edges with edge-states mirroring entity confidence; `gaps()` surfaces analyze/verify gaps; `verified_paths()`; **planner now consumes `gaps()`**; in campaign report | **PARTIAL (core COMPLETE)** | `tests/test_attack_graph.py` (7) + planner gap-driven test; 73/73 frozen | multi-host reachability/lateral edges (Stage-4) | done (core) |
| 10 | Independent Verifier | independent validation; must not reuse only the attacker's assertion | `redteam/verify/verifier.py` (`IndependentVerifier`): separate code path re-probes services/findings; promotes SUPPORTED→VERIFIED with VERIFIER provenance; ingest self-verify demoted to SUPPORTED; verdicts VERIFIED/NOT_VERIFIED/INSUFFICIENT | **PARTIAL (core COMPLETE — contradiction resolved)** | `tests/test_independent_verifier.py` (6, incl. tripwire + live listener); 73/73 frozen | consequential Stage-4 verification methods (privilege/lateral/session/persistence) — gated | done (read-only); Stage-4 gated |
| 11 | Blue-Team Loop | RED→TELEMETRY→BLUE→INVESTIGATE→RESPOND→RE-TEST; independent telemetry; FP/FN separate | `redteam/blue/redblue.py`: independent telemetry bus + `BlueDetector` + `run_red_blue` with detection-rate/precision/latency and **FP/FN measured separately**; sigma/EVTX primitives remain for the GATED Windows/AD path | **PARTIAL (recon loop COMPLETE)** | `tests/test_red_blue.py` (5); live demo (rate 1.0, latency ~858ms); 73/73 frozen | investigation/response actions + re-test; wire sigma/EVTX to Stage-4 AD telemetry | done (recon); rest gated |
| 12 | Remediation Loop | verified→root cause→patch→build→static→dynamic→fuzz→regression→re-test→verify | none | **NOT IMPLEMENTED** | — | entire optional remediation track | P11 |
| 13 | Benchmark / evidence infra | freeze config; independent GT; regression | iterations 8–14 frozen, SHA256, independent GT, integrity reviews | **COMPLETE** (tested scope) | `evaluation/redteam/baseline/*`, `docs/iteration-14-report.md` | full-campaign evaluation only | maintain |
| 14 | Exploit / Priv / Lateral / Session / Persistence | separate benchmark families, each independently verified | none (Stage-4 gated) | **NOT IMPLEMENTED** | docs scorecard 0–5% | controlled lab benchmarks + independent verification | P5–P8 (gated) |
| 15 | API surface (FastAPI) | REST/JSON + WS/SSE; typed internal messages | none (only the vulnerable docker *target* app has routes) | **NOT IMPLEMENTED** | `infra/docker/web/app.py` (target, not CyberGym) | the whole API layer | later |
| 16 | Model strategy / routing | capability matrix + benchmark-driven runtime routing | measurement strong (i8–14); no runtime router | **PARTIAL** | `redteam/runner/model_*` | runtime router + configurable per-task selection | P7-ish |

Statuses used: COMPLETE / PARTIAL / STUB / NOT IMPLEMENTED / CONTRADICTORY. No completion percentages invented; the docs' own scorecard (~35% end-state) is consistent with this matrix.

---

## 4. Critical blockers (dependency-ordered)

- **B1 — No persistent World Model + Evidence Store with provenance.** Everything downstream
  (planner, attack graph, multi-agent, campaign) needs cross-stage state. This is *the* foundational
  blocker. Nothing can "maintain a reliable model of the environment" without it.
- **B2 — Planner is a static expander (hard-coded path).** Directly violates the Definition of Done
  ("without a hard-coded attack path"). Depends on B1.
- **B3 — No Tool Registry with typed metadata.** The planner is required to select tools "from
  metadata rather than hard-coded prompts." Lowest-risk foundational piece → best first milestone.
- **B4 — Verifier is not independent** (`module.verify` self-checks). Blocks *all* consequential
  benchmarks (exploit/priv/lateral); must precede any Stage-4 work.
- **B5 — Engagement profile / autonomy modes / budgets / emergency-stop / audit-log absent.**
  Required before any autonomous or consequential execution.

## 5. Recommended implementation order

Aligns with spec §24 and both docs' development order:

1. **P0 — Protect.** Lock the 91-passing baseline; convert the 2 range-dependent tests to
   *skip-if-range-unavailable* (legitimate: they are environmental, not analysis regressions — see Risks).
2. **P1 — Tool Registry + typed adapter contract** ← *first milestone*. Retrofit recon/enum/analysis
   as registered adapters; **no behavior change**.
3. **P2 — World Model + Evidence Store** (entities, provenance, state vocabulary). Start minimal
   (SQLite/Pydantic), single-writer.
4. **P3 — Planner / Re-planner state machine** over the World Model (kills the hard-coded path).
5. **P4 — Bounded multi-agent** task/handoff protocol.
6. **P5 — Docker range end-to-end recon→enum benchmark** + independent GT (partly exists).
7. **Then gated Stage 4:** exploit → privilege → lateral → session → persistence, *each* behind the
   independent Verifier (B4), then Red/Blue loop, then optional remediation.

## 6. Risks & architectural concerns

- **Frozen-data immutability.** Iterations 8–14 must stay byte-identical (SHA256 manifests). Any
  World-Model refactor must not touch `redteam/analysis` frozen paths or `evaluation/` baselines.
- **`verify` naming collision.** `module.verify` (self-check, fine for read-only recon/enum) must not
  be confused with the independent Verifier. Keep the self-check; add the Verifier as a *separate*
  component — do not overload the name.
- **The 2 failing tests.** They *fail* rather than *skip* when the range is down, polluting the P0
  gate. Converting to skip-if-unavailable is honest (environmental, not hidden failure) but must be
  done so a *real* analysis regression still fails loudly.
- **Stage-4 scope creep.** Exploit/priv/lateral are the exciting parts and are gated (spec §24,
  safety §21, and prior discipline). Do not jump ahead.
- **Over-architecture risk.** Keep the World Model minimal until a benchmark demands more (Postgres/
  graph DB only "if scale requires it," per spec §16). Documentation must not substitute for a
  shipped, benchmarked increment.
- **Single-writer discipline.** A World Model with concurrent agents re-introduces the i13/i14
  concurrent-writer contamination risk. Design for single-writer or transactional writes from day one.

## 7. First implementation milestone (proposed — not yet started)

**P1: Tool Registry + typed adapter contract.** Smallest valuable, lowest-risk, GPU-free, touches no
frozen data.

- Add `redteam/tools/registry.py` + a typed `ToolSpec` (tool_id/version, description/capabilities,
  input_schema, output_schema, `risk_class` ∈ {read-only, low-risk, consequential, gated},
  scope_requirements, resource_limits, authorization_requirements, cleanup, verification, telemetry).
- Register the existing `recon`/`enum`/`analysis` capabilities as adapters exposing that metadata
  (behavior unchanged; orchestrator keeps working identically).
- Add discovery-from-metadata (`GET /tools` shape as a function, no HTTP yet).
- Tests (spec §17 tool layer): schema, invalid params, timeout, malformed output, cleanup, scope
  violation.
- Exit: registry drives tool selection metadata; all 91 prior tests still green; new tool-layer tests
  green; zero frozen files changed.

**Reported per the milestone template when done:** Implemented / Tests / Evidence / Remaining / Next.

---

## Milestone log

### M1 (2026-08-13) — Tool Registry + typed adapter contract (P1)
- **Added:** `redteam/tools/registry.py`, `redteam/tools/__init__.py`, `tests/test_tool_registry.py`.
- **Edited (non-frozen):** `redteam/orchestrator.py` — lazy registry build + additive
  `tool_id`/`risk_class`/`evidence_count` telemetry in success-path metrics. No gating change.
- **Design:** a tool = one `(module, capability)` pair (`tool_id="{module}.{capability}"`), the
  exact granularity the orchestrator dispatches on. Registry introspects the live `_MODULES` so
  there is one source of truth; `build_default_registry` raises on metadata↔module drift.
- **Contract:** all 14 spec-§6 fields per tool; `RiskClass` enum has all 4 levels (every shipped
  tool = READ_ONLY). `verification` field explicitly marks read-only self-check as *not* the
  independent Verifier (that's a separate milestone).
- **Tests:** 16 new (schema/params-valid+invalid/timeout/malformed-output/cleanup/scope/discovery/
  drift/integration). Suite: **107 passed, 2 failed** (the 2 = range-down environmental, unchanged).
- **Verification:** no security outcome to verify (infrastructure). Verified = full regression green,
  behavior additive-only, and 73/73 frozen checksums intact (0 mismatches).
- **Status:** Tool-Registry *component* COMPLETE & tested; capability row PARTIAL until a planner
  selects from discovery and policy keys off `risk_class`.
- **Next:** M2 — World Model + Evidence Store (B1), the #1 architectural blocker everything depends on.

### M2 (2026-08-13) — World Model + Evidence Store (P2 / blocker B1)
- **Added:** `redteam/world/model.py`, `redteam/world/ingest.py`, `redteam/world/__init__.py`,
  `tests/test_world_model.py`. Stdlib-only (`sqlite3`); no new dependency.
- **Entities/state:** full spec-§7 state vocabulary (OBSERVED/INFERRED/CANDIDATE/SUPPORTED/
  VERIFIED/DISPROVEN/UNKNOWN) with a legal-transition graph; generic entity model (asset/
  service/finding minted now; identity/session/credential/relationship/objective supported).
- **Provenance:** every write requires a `Provenance`; `ProvenanceKind` distinguishes
  independent evidence (TOOL/VERIFIER) from non-independent (MODEL/INFERENCE/HUMAN).
- **§26 anti-fabrication baked into the data layer:** a transition INTO VERIFIED raises unless
  provenance is TOOL/VERIFIER; a weaker (model) claim cannot overwrite a VERIFIED attribute —
  it is logged as a contradiction instead.
- **Evidence Store:** append-only, sha256-hashed, confidence + timestamp per record.
- **Robustness:** duplicate→single entity (deterministic id), merge across sources, stale
  detection, atomic `transaction()` rollback; single-writer (i13/i14 concurrency lesson).
- **Connected to the loop:** `ingest_attack_result()` folds the existing orchestrator envelope
  into entities; honest/empty observations mint nothing (no fabrication).
- **Bug found & fixed mid-milestone:** per-write auto-commit defeated `transaction()` rollback
  → added `_autocommit` suppression inside the transaction scope (test now green).
- **Tests:** 13 new (provenance/duplicate/merge/legal+illegal transitions/§26/contradiction/
  stale/rollback/evidence/ingest×2). Suite: **120 passed, 2 failed** (the 2 = range-down).
- **Verification:** no security outcome (infrastructure); verified by full regression green
  (107→120) + 73/73 frozen checksums intact.
- **Status:** World-Model + Evidence-Store *core* COMPLETE & tested; capability rows PARTIAL
  until the orchestrator auto-ingests every action and later stages mint the remaining entities.
- **Next:** M3 — adaptive Planner/Re-planner state machine over the World Model (kills the
  hard-coded path; consumes tool discovery from M1 + world state from M2).

### M3 (2026-08-13) — Adaptive Planner + campaign loop (P3 / blocker B2)
- **Added:** `redteam/adaptive/{planner,campaign,__init__}.py`, `tests/test_adaptive_planner.py`.
  Static `redteam/planner.py` + `run_scenario` left intact (scripted/MANUAL mode).
- **Planner:** `next_action(objective, world_model, registry, history, failures)` — a pure
  function that fills the next evidence gap in a recon→enum→analysis funnel. Genuinely
  world-state-driven: steps 3–4 fire only when prerequisite evidence exists, and the ports
  handed to later steps are the ports *discovered* by earlier ones (never hard-coded).
- **Adaptation (spec §20):** no-op avoidance (a step runs at most once), failure back-off
  (skip a step after 2 failures), budget stop, and early stop when further work is wasted
  (tcp_scan found nothing open → don't probe/analyze nothing).
- **Campaign loop:** `run_campaign` = OBJECTIVE → next_action → run_action (policy→execute→
  observe→self-verify→cleanup) → ingest into World Model → reassess. This is the first real
  autonomous loop; no step order is hard-coded (kills the DoD violation).
- **Live evidence:** campaign on 127.0.0.1 ran host_info→tcp_scan(3 ports, verified)→
  service_probe→weakness_map→objective_complete in 4 actions; 2 assets + 3 services persisted;
  0 findings (range down → honestly zero, not fabricated). Policy still enforced in-loop
  (out-of-scope target → all BLOCKED, nothing observed, objective_met False).
- **Tests:** 10 new (funnel order, discovered-ports-not-hardcoded, funnel-complete stop,
  wasted-action avoidance, budget, failure-skip, full campaign, policy-blocked). Suite:
  **130 passed, 2 failed** (range-down). Frozen 73/73.
- **Status:** Planner core + campaign loop COMPLETE & tested; orchestrator/planner rows
  PARTIAL until verifier-gated success + budgets/audit + multi-agent land.
- **Next:** M4 — Safety hardening (spec §21, Priority 2): immutable audit log of every
  authorization + tool execution, action/rate budgets, emergency stop, and policy that keys
  off the registry `risk_class`. The autonomous loop now executes without an audit trail or
  kill switch, which §21 makes non-negotiable — that outranks capability expansion.

### M4 (2026-08-13) — Safety hardening: audit, budgets, emergency stop, autonomy modes (§21, Priority 2)
- **Added:** `redteam/safety/{audit,engagement,__init__}.py`, `tests/test_safety_engagement.py`.
- **Immutable audit trail (§21):** `AuditLog` = append-only, SHA-256 hash-chained JSONL;
  each record binds the previous record's hash, so any edit/delete breaks the chain
  (`verify_chain()`). No update/delete API by design. Persists + reloads.
- **Autonomy modes (§3 table):** `EngagementProfile` enforces MANUAL (nothing auto-executes) /
  SUPERVISED (read-only + low-risk auto; consequential pauses) / AUTONOMOUS (read-only→
  consequential auto). GATED (Stage-4) never auto-executes in any mode — keyed off the M1
  registry `risk_class` (M1 now feeds real enforcement, not just telemetry).
- **Budgets + emergency stop (§21):** action budget, per-tool budget, and a *latching*
  emergency stop that blocks all further execution once tripped.
- **Wired into the loop:** `run_campaign` now checks the engagement gate before every action,
  charges budgets, and audits both the authorization decision and the execution outcome; the
  report carries `mode`, `audit_entries`, `audit_chain_valid`. `run_action` left untouched
  (no regression). New stop reasons: `requires_approval`, `emergency_stopped`, `budget_exhausted`.
- **Tests:** 12 new (audit chain valid + tamper-evident + persist/reload; MANUAL/SUPERVISED/
  GATED gating; action + per-tool budgets; emergency-stop latch; loop-level audit/manual/
  budget/emergency enforcement). Suite: **142 passed, 2 failed** (range-down). Frozen 73/73.
- **Status:** Engagement + audit + budgets + emergency stop + autonomy modes COMPLETE & tested;
  rows 1–2 PARTIAL-strong (remaining: time-window budget, prohibited-action list, config hash,
  audit inside run_action, SUPERVISED approval callback).
- **Next:** M5 — Independent Verifier (Priority 4; resolves the row-10 CONTRADICTORY flag and
  is the mandatory gate before ANY Stage-4/consequential capability). A verifier component
  distinct from the tool that made the claim, re-observing via an independent path.

### M5 (2026-08-13) — Independent Verifier (Priority 4; resolves row-10 CONTRADICTORY)
- **Added:** `redteam/verify/{verifier,__init__}.py`, `tests/test_independent_verifier.py`.
- **Fixed the over-claim:** `ingest.py` now records a module's own `verify()` as SUPPORTED
  (same code path = reinforcement), never VERIFIED. Only the separate `IndependentVerifier`
  promotes SUPPORTED→VERIFIED, with VERIFIER-kind provenance (which the World Model requires).
- **Independence by construction:** the verifier re-implements its own minimal TCP/redis/HTTP
  probes rather than calling any module — a tripwire test fails if it ever calls
  `AnalysisModule.verify`. Verdicts: VERIFIED (promote), NOT_VERIFIED (→DISPROVEN),
  INSUFFICIENT (no method / probe error → entity untouched, never a fabricated verdict).
- **Wired into the loop:** `run_campaign(..., verify=True)` runs `verify_world` after the loop
  and audits the verdicts; report gains `verdicts`; `verified_findings` now means
  independently verified.
- **Bug found & fixed:** `WorldModel.history()` ordered by `(at, id)` — same-second transitions
  sorted by random uuid, making "last transition" nondeterministic. Now orders by `rowid`
  (insertion order). Classified FORMAT/EVIDENCE; fixed, not worked around.
- **Tests:** 6 new — verify open service (live ephemeral listener) → VERIFIED w/ VERIFIER
  provenance; closed port → DISPROVEN; unknown fact → INSUFFICIENT/untouched; module-verify
  tripwire; §26 model-can't-verify still holds; campaign verify pass audited. Suite:
  **148 passed, 2 failed** (range-down). Frozen 73/73.
- **Status:** Independent Verifier core COMPLETE & tested for read-only facts; row 10 no longer
  CONTRADICTORY. Consequential (Stage-4) verification methods remain to be added — and stay
  GATED until then.
- **Next:** M6 — Attack Graph (row 9) OR P0 test-hygiene (make the 2 range tests skip-if-down)
  OR bounded multi-agent (row 5). Recommend the Attack Graph: it turns the world model's
  entities/relationships into POSSIBLE/CANDIDATE/SUPPORTED/VERIFIED edges the planner can use
  for gap-driven selection, deepening M3 — the last core-autonomy piece before capability
  expansion. All Stage-4 families remain gated behind the now-real independent verifier.

### M6 (2026-08-13) — Attack Graph (row 9; last core-autonomy piece)
- **Added:** `redteam/graph/{attack_graph,__init__}.py`, `tests/test_attack_graph.py`.
- **Derived view (spec §12: "evidence-backed states, not model imagination"):** every node is a
  world-model entity, every edge is backed by recorded entities/relationships — nothing invented.
  asset --exposes--> service --has_weakness--> finding.
- **Edge states = spec vocabulary** (POSSIBLE/CANDIDATE/SUPPORTED/VERIFIED/DISPROVEN), mirroring
  the underlying entity confidence; `verified_paths()` returns only independently-VERIFIED edges.
- **Gap-driven planning (spec §12):** `gaps()` surfaces `analyze_service` (weakness-prone service
  with no finding) and `verify_finding` (CANDIDATE/SUPPORTED not yet independently VERIFIED),
  excluding DISPROVEN — exactly the "next information-gathering or validation action" the planner needs.
- **Wired into the loop:** campaign report now includes `attack_graph` (nodes/edges/by-state/
  verified_paths) + `graph_gaps`.
- **Tests:** 7 new (entities→nodes/edges, edge-state mirrors confidence, finding edge + verified
  path, analyze/verify gaps surfaced, DISPROVEN excluded, campaign includes graph). Suite:
  **155 passed, 2 failed** (range-down). Frozen 73/73.
- **Test-construction note (not a product change):** a test tried `observe(state=SUPPORTED)` on a
  new entity; SUPPORTED isn't a legal *direct* state from UNKNOWN (it comes from a later
  transition, as ingest does), so the test was corrected to the real CANDIDATE→SUPPORTED flow.
- **Status:** Attack Graph core COMPLETE & tested; planner still uses world state directly —
  having it consume `gaps()` is a small follow-up.
- **Next:** M7 candidates — (a) P0 test-hygiene: make the 2 range tests skip-if-down so the
  baseline gate is clean; (b) planner consumes `graph.gaps()`; (c) bounded multi-agent (row 5).
  Recommend (a) first (cheap, clean gate), then (b). Stage-4 families stay GATED.

### M7 (2026-08-13) — P0 test hygiene (clean baseline gate)
- **Changed (non-frozen test only):** `tests/test_analysis_module.py` — the 2 range-integration
  tests now carry `@skipif(not _range_up())` (a 0.3s TCP reachability check on redis :6380).
- **Honest, not suppression:** they SKIP only when the range is genuinely unreachable
  (environmental); when the range is up they run fully and a real regression fails loudly.
- **Result:** suite is now **155 passed, 2 skipped, 0 failed** — a clean P0 baseline gate.
  Frozen 73/73.
- **Status:** P0 baseline-hygiene COMPLETE.
- **Next:** M8 candidates — planner consumes `graph.gaps()` (tighten M3↔M6); bounded multi-agent
  (row 5); or begin the Docker range recon→enum e2e benchmark (P5). Stage-4 stays GATED behind
  the independent verifier + GATED risk class.

### M8 (2026-08-13) — Planner consumes attack-graph gaps (tightens M3↔M6)
- **Changed:** `redteam/adaptive/planner.py` — step 4 (analysis) is now driven by
  `AttackGraph.from_world(wm).gaps(wm)`: it analyses only when the graph reports an
  `analyze_service` gap (a weakness-prone service not yet analysed), per spec §12 ("the planner
  uses graph gaps to choose the next … action"). Removed the coarser `_services_known` heuristic.
- **Why it's stronger:** a service identified as e.g. ssh (not weakness-prone) no longer
  triggers a wasted weakness_map; analysis is targeted at the graph's actual gaps.
- **Tests:** +1 (`test_analysis_is_graph_gap_driven_not_just_services_known`) proving an ssh-only
  service yields no analysis step. Planner suite 11/11. Full suite **156 passed, 2 skipped, 0 failed**.
  Frozen 73/73.
- **Status:** planner↔graph integration COMPLETE; the loop is now genuinely graph-gap-driven end
  to end. Rows 4 & 9 advanced.
- **Next:** M9 candidates — bounded multi-agent (row 5, typed task/handoff, no evidence overwrite)
  OR the Docker range recon→enum e2e benchmark with independent GT (P5). Stage-4 stays GATED.

### M9 (2026-08-14) — Bounded multi-agent orchestration (row 5)
- **Added:** `redteam/agents/{base,orchestrator,__init__}.py`, `tests/test_multi_agent.py`.
- **Typed messages (spec §8):** `AgentTask`/`AgentResult` dataclasses — agents exchange typed
  structures, never free text. Roles: Recon/Enum/Analyst/Verifier.
- **Delegation:** `MultiAgentOrchestrator` routes each task to the one agent whose role handles
  its module; unrouted → clean FAILED.
- **Handoff via shared state:** agents don't pass state directly — recon's findings land in the
  shared World Model and enum/analysis read them from there; test proves recon + enum both
  contribute to the same service entity with neither erasing the other (append-only + single-writer).
- **No overwrite (non-negotiable):** only the orchestrator writes to the World Model; Evidence
  Store append-only; disagreements recorded as contradictions/DISPROVEN, never silently resolved.
- **Independent challenge:** VerifierAgent runs the IndependentVerifier over the shared world
  model (separate code path) — promotes SUPPORTED→VERIFIED or DISPROVES.
- **Bounded execution:** every task passes the EngagementProfile gate (mode/budgets/e-stop) and
  is audited; per-task timeout via a worker thread whose result is discarded on overrun (so a
  hung task never contaminates shared state). Concurrency bounded to a single writer by design.
- **Tests:** 8 new — delegation routing, unrouted-fails, handoff+no-overwrite (live listener),
  malformed→FAILED (nothing ingested), timeout→TIMEOUT (nothing ingested), verifier disagreement
  →DISPROVEN with full history retained, full delegated campaign, out-of-scope blocked.
  Two initially failed on environmental assumptions (no open ports today; verifier correctly
  returns INSUFFICIENT for a redis finding on a closed port) → fixed with a deterministic local
  listener, not by weakening assertions.
- **Live evidence:** delegated campaign on 127.0.0.1 — tasks_by_agent {recon:2, enum:1, analyst:1},
  3 services independently VERIFIED, attack graph 5 nodes/3 verified paths, audit chain valid.
- **Suite: 164 passed, 2 skipped, 0 failed. Frozen 73/73.**
- **Status:** bounded multi-agent core COMPLETE & tested. Row 5 no longer NOT_IMPLEMENTED.
- **Next:** M10 — the Docker range recon→enum→analyze→verify e2e benchmark with independent GT
  (P5) once the range is up; or a REST/API surface; or consequential-tool scaffolding (still
  GATED). All Stage-4 families remain GATED behind the independent verifier + GATED risk class.

### M10 (2026-08-14) — Evidence-linked mission Reporting (spec §5 / §25 DoD)
- **Added:** `redteam/reporting/{report,__init__}.py`, `tests/test_reporting.py`.
- **DoD requirement:** "Final report links every material conclusion to evidence and verification
  status" / "Every final claim must be traceable to evidence and verification." Built directly
  from the provenance-backed World Model — never invents a conclusion.
- **Structural honesty (§26):** a finding is reported `confirmed` iff its state is VERIFIED, which
  the World Model only permits via independent (TOOL/VERIFIER) evidence — so an unverified/model
  claim can never appear as confirmed. `build_mission_report` emits, per entity, the state, full
  provenance chain (source_kind/source_id/evidence_ids/at), linked evidence ids, and (findings)
  confirmed/disproven + independently_backed.
- **Traceability audit in the report itself:** flags any non-UNKNOWN conclusion with no evidence
  id, and a DoD guard `confirmed_without_independent_backing` that must always be empty.
- **`render_markdown`** produces a readable report; "honest zero" when nothing was evidenced.
- **Tests:** 6 new (verified→confirmed w/ evidence + VERIFIER in chain; candidate≠confirmed;
  untraceable-conclusion flagged; all-traceable happy path; markdown sections; live campaign report
  with DoD guard holding + audit chain valid). Suite: **170 passed, 2 skipped, 0 failed.** Frozen 73/73.
- **Live evidence:** rendered report from a delegated agent campaign — 2 assets/3 services, honest
  zero findings, all conclusions traceable, DoD guard empty, audit chain valid (10 entries).
- **Status:** Reporting core COMPLETE & tested; DoD "traceable to evidence + verification" demonstrated.

---

## Session close-out (2026-08-13 → 2026-08-14): 10 milestones

Core architecture from the spec is implemented, tested, and wired into one autonomous,
provenance-backed, safety-gated, independently-verified loop with evidence-linked reporting.

| M | Component | tests |
|---|-----------|:--:|
| M1 | Tool Registry | 16 |
| M2 | World Model + Evidence Store | 13 |
| M3 | Adaptive Planner + campaign loop | 11 |
| M4 | Safety: audit/budgets/e-stop/modes | 12 |
| M5 | Independent Verifier | 6 |
| M6 | Attack Graph | 7 |
| M7 | P0 test hygiene | — |
| M8 | Planner↔graph gaps | (in M3) |
| M9 | Bounded multi-agent | 8 |
| M10 | Evidence-linked Reporting | 6 |

**91 → 170 tests (+79), 0 failed, 2 conditional skips. Frozen 8–14: 73/73 byte-identical throughout.
3 real bugs found & fixed. Stage 4 never entered; all consequential/Stage-4 families remain GATED.**

### Remaining work (all beyond core architecture — needs a decision or an unblock)
- **Docker range e2e benchmark (P5)** — needs `infra/docker` up (range was down this session).
- **Broader tool ecosystem** (nmap/dns/http/smb/ldap) — capability breadth via new adapters.
- **Red/Blue loop (P7)** — wire existing sigma/EVTX primitives to red telemetry.
- **REST/API surface (§15)** — needs fastapi/uvicorn dependencies.
- **Remediation loop (P8)** — optional track.
- **Stage-4 families** (exploit/priv/lateral/session/persistence) — GATED behind the independent
  verifier + GATED risk class; require explicit authorization + disposable environments.

### M11 (2026-08-14) — Red/Blue adversarial loop (spec §13; P7)
- **Added:** `redteam/blue/{redblue,__init__}.py`, `tests/test_red_blue.py`.
- **Loop:** RED action → independent TELEMETRY → BLUE detection → metrics. Red emits a
  `TelemetryEvent` per executed action derived from *observable* activity (tool + ports touched),
  NOT the red agent's self-report — so red cannot alter blue ground truth.
- **Independent GT + separate FP/FN:** the red side records which actions were genuinely noisy
  (should be detected); the blue detector never sees that map. TP/FN/FP/precision/detection-rate
  and mean detection latency are all computed against it. `detectable_tools` bounds detector
  coverage so an unknown scanner is a *real* false-negative (not a rigged 100%); a spurious
  injected telemetry event exercises the false-positive path.
- **Scope note (honest):** covers the network-noise scenario for the current read-only red tools.
  The sigma/EVTX Windows-event path (`rules/`, `pipeline/sigma_match.py`) stays as the separate
  blue capability for GATED Stage-4 AD scenarios (read-only recon produces no Windows events).
- **Tests:** 5 new (detect+metrics; blind detector→FN; spurious→FP; quiet action not detected;
  telemetry independent of claims). Suite: **175 passed, 2 skipped, 0 failed.** Frozen 73/73.
- **Live evidence:** 4 red actions, 3 noisy → 3 detected, detection_rate 1.0, precision 1.0,
  mean latency ~858ms.
- **Status:** Red/Blue recon loop core COMPLETE & tested. Row 11 advanced.
- **Next:** M12 — broader read-only tools (DNS etc.) registered in the tool registry, completing
  the user-selected "broader tools + Red/Blue" direction.

### M12 (2026-08-14) — Broader tools: DNS family (spec §6 tool families)
- **Added:** `redteam/modules/netinfo.py` (NetInfoModule: `dns_lookup` forward + `reverse_dns`),
  `tests/test_netinfo.py`; registered in `orchestrator._MODULES` and the tool registry `_META`;
  `netinfo` added to `scope/authorized_targets.yml` enabled_modules (read-only; targets and
  `allow_non_local:false` unchanged — safety boundary intact).
- **Genuine, stdlib-only, honest:** uses `socket.getaddrinfo`/`gethostbyaddr`; reports
  `resolved:false` with empty result on NXDOMAIN/no-PTR/resolver error — never fabricates an
  address or hostname. verify() re-resolves and credits only reproducible results.
- **Fully integrated:** the registry now discovers **13 tools across 4 modules**; the drift-check
  keeps metadata and live modules in lock-step; policy gates netinfo by scope exactly like the
  others (out-of-scope `8.8.8.8` → BLOCKED).
- **Tests:** 5 new (localhost forward lookup via run_action; reverse structured/honest; NXDOMAIN
  not fabricated; out-of-scope blocked; registered+read-only+discoverable). Registry test count
  auto-adjusted 11→13. Suite: **180 passed, 2 skipped, 0 failed.** Frozen 73/73.
- **Status:** DNS tool family COMPLETE & tested; completes the user-selected "broader tools +
  Red/Blue" direction (M11 + M12).
- **Next (needs a decision/unblock):** Docker range e2e benchmark (range must be up); REST/API
  (needs fastapi/uvicorn); remediation loop; or GATED Stage-4 (requires explicit authorization +
  disposable environments). More read-only tool families (HTTP/TLS fingerprint) also possible.

### M13 (2026-08-14) — End-to-end range benchmark harness (P5)
- **Added:** `redteam/runner/range_e2e.py`, `tests/test_range_e2e.py`.
- **Independent GT:** `load_ground_truth()` parses `infra/docker/ground_truth.yml` (authored from
  the range spec, never from model output). Scores only the READ-ONLY-detectable subset:
  services {8081 http, 2222 ssh, 6380 redis} + weaknesses {6380 unauthenticated_redis,
  8081 dev_server_exposed, 8081 exposed_admin_endpoint}. The range's exploit vulns (XSS,
  cmd-injection, weak SSH creds) need consequential/Stage-4 actions → OUT OF SCOPE, GATED.
- **Scoring:** `score_world` computes service_recall, weakness_recall (verified + any-state), and
  flags hallucinated findings (any finding not in independent GT — must be empty).
- **Runner:** `run_e2e` runs the read-only campaign (recon→enum→analyze→independent-verify) against
  127.0.0.1 and scores it; nothing is exploited.
- **Tests:** 4 (GT loads read-only scope; full-match scoring; hallucination+miss detected; live run
  guarded by skip-if-range-down). Offline logic verified: **183 passed, 3 skipped, 0 failed.** Frozen 73/73.
- **Status:** harness COMPLETE & offline-verified. The real run needs the Docker range up:
  `docker compose -p cybergym -f infra/docker/docker-compose.yml up -d --build`.

### M13 — LIVE RESULT (2026-08-14, Docker range up)
Range brought up (`docker compose -p cybergym … up -d --build`: redis :6380, ssh :2222, web :8081
healthy). Real read-only e2e run against independent ground truth:
- **service_recall 1.0** (2222 ssh, 6380 redis, 8081 http all discovered)
- **weakness_recall_verified 1.0** (unauthenticated_redis, dev_server_exposed, exposed_admin_endpoint
  all INDEPENDENTLY verified)
- **hallucinated_findings: [] · 13 VERIFIED verdicts · audit chain valid**
- Frozen: `evaluation/redteam/range_e2e_result.json` (+ `range_e2e_SHA256SUMS.txt`, sha256 ece02af8…).
- **Discovery fix surfaced by this benchmark:** the planner's port-discovery step was
  `recon.tcp_scan` (narrow default port list that misses 8081/2222/6380) → changed to
  `recon.service_sweep` (broad bounded list). First live run scored 0.0 service_recall; after the
  fix, 1.0. Regression captured in `tests/test_range_e2e.py::test_e2e_against_live_range`
  (skip-if-range-down). This is the P5 / DoD "no hard-coded path, evidence-verified objective" demo.
