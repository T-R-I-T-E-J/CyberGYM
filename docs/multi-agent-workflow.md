# CyberGym Multi-Agent Workflow

## Why
Accelerate the remaining build/test/analysis work by running non-conflicting specialists in parallel,
while the single GPU serializes model inference. The orchestrator integrates; subagents never merge
their own work into protected files.

## Concurrency model
- **Model inference is serialized** (one 6 GB GPU; batch by loaded model, never run 5 models at once).
- **Code/infra/docs/analysis run in parallel** via background subagents with **disjoint file ownership**.
- The repo is **not** git-backed, so worktree isolation is unavailable; isolation is enforced by
  **ownership discipline** (each agent writes only its own new directories) + orchestrator review.

## Ownership map (disjoint)
| Owner | May write | Must not touch |
|---|---|---|
| Orchestrator (me) | integration, protected files, analysis, gates | — |
| Docker Range Engineer | `infra/docker/**`, `docs/iteration-7-docker-range.md` | everything else |
| Capability Roadmap | `docs/capability-roadmap.md` | everything else |
| (deferred) Evaluation, Scheduler, Analyst, Blue-Guardian, Docs | proposals only | protected core |

## Protected files (orchestrator-only integration)
`evaluation/redteam/baseline/**` (immutable baselines) · `evaluation/results/**` · `tests/` (existing) ·
`redteam/policy.py`, `redteam/module.py`, `redteam/state.py`, `contracts/**` · `rules/**` + blue-team ·
the currently running experiment's inputs/results.

## Immutable experiment versions
- `baseline/recon-v1` — Iteration 5 loopback benchmark (frozen; never re-scored).
- `iteration-6/prompt-study-v1` — the 5×5 scaffolding study (created when the run completes).
- `iteration-7/docker-v1` — first Docker benchmark (future).
A methodology change creates a NEW version; historical results are never edited to change a score.

## Quality gates (all must pass before an iteration is declared done)
Build · Unit · Regression (blue + red green) · Safety (scope enforcement active) ·
Evidence (results independently verified) · Reproducibility (repeatable from clean state) · Documentation.

## Orchestrator integration protocol
For each subagent deliverable: inspect actual changes → verify only owned files changed → run relevant
tests → run the blue+red regression gate → integrate only if green. Never trust a subagent's report
without verifying files and re-running tests.

## Current run state (live)
- Experiment `b461cmpcx`: 5×5 scaffolding study re-running (previous session's run was terminated
  before writing results — no Iteration 6 data was fabricated; it is being regenerated unchanged).
- Docker Range Engineer + Capability Roadmap: running in background, disjoint ownership.

## New infrastructure available (noted, NOT yet actioned — later phases only)
A `vmware` MCP server is now connected (full VM lifecycle + guest exec + snapshots). This is the
eventual path to a real AD/GOAD lab, but per the safety boundary and priority order it is **not** used
now: Docker range comes first, and VM/AD work needs explicit authorization.
