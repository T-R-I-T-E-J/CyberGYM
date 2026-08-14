# CyberGym — Current State (Phase 0.5, Iteration 1 Audit)

**Date:** 2026-08-08
**Method:** Verified by execution, not by reading the README. All numbers below come from
running the system on this machine (RTX 4050 6 GB, 16 GB RAM, Ollama 0.32.6).

This is the **baseline** every future Phase 0.5 iteration is measured against.

---

## 1. Environment (verified)

| Component | Version / value |
|---|---|
| Python | 3.12 (`.venv`) |
| openai | 2.53.0 |
| python-evtx | 0.8.1 |
| PyYAML | 6.0.3 |
| rich | 15.0.0 |
| Ollama | 0.32.6 (service on `localhost:11434`) |
| GPU | RTX 4050 Laptop, 6 GB, driver 591.74 (CUDA active) |
| Models | 5 aliased: `sec`, `coder`, `reasoner`, `redteam`, `agent` (all Q4_K_M) |

---

## 2. Architecture & execution flow (LOCKED per spec §2)

```
raw log (.evtx/.json/.jsonl)
  → evtx_to_json.load_events        parse + normalize
  → enrich.enrich_events            resolve AD GUIDs (mode: inline | notes)
  → sigma_match.evaluate            DETERMINISTIC verdict (owns malicious/benign)
  → analyze.run                     LLM tasks, grounded on the deterministic verdict
```

The deterministic engine owns the verdict; LLMs own narrative/analysis. Confirmed implemented.

### Components
| File | Lines | Responsibility |
|---|---|---|
| `pipeline/evtx_to_json.py` | 102 | EVTX/JSON/JSONL → normalized events; size caps (`max_events`, `max_chars`) |
| `pipeline/enrich.py` | 80 | GUID resolution; `inline` (reasoning) vs `notes` (pristine for detection) |
| `pipeline/sigma_match.py` | 203 | Minimal in-memory Sigma matcher + count-aggregation; verdict |
| `pipeline/models.py` | 78 | Ollama OpenAI-compat client; task→model routing; `strip_think` |
| `pipeline/analyze.py` | 129 | CLI orchestration; grounds `triage`/`report` with the verdict |
| `pipeline/_validate_routing.py` | 37 | One-off routing comparison (NOT a test) |

---

## 3. Current commands

```
python pipeline/analyze.py <log> --task verdict   # deterministic, no LLM
python pipeline/analyze.py <log> --task triage     # grounded by verdict
python pipeline/analyze.py <log> --task mitre|detect|report|hunt|next
python pipeline/analyze.py <log> --task all
```

Input: `.evtx` / `.json` / `.jsonl`. Output: rich text to stdout; `detect`→`detections/*.sigma.yml`,
`report`→`reports/*.report.md`.

---

## 4. Current model routing (config.yaml)

| Task | Model | Notes |
|---|---|---|
| triage | reasoner | for reasoning output; verdict comes from rules, not this |
| mitre | sec | |
| detect | coder | |
| report | sec → refined by reasoner | |
| hunt | reasoner | |
| next | redteam | |

Temperature 0. `num_ctx` 4096. **Not yet benchmarked** (spec §17 — future iteration).

---

## 5. Current detection rules (6)

| Rule | Technique | Level | Type |
|---|---|---|---|
| DCSync (non-DC account) | T1003.006 | high | per-event |
| Kerberoasting (RC4 TGS) | T1558.003 | medium | per-event |
| Password spray | T1110.003 | high | **aggregation** (≥5 distinct users) |
| AS-REP roasting | T1558.004 | high | per-event |
| SPN added | T1558.003/T1098 | medium | per-event |
| GPO modification | T1484.001 | medium | per-event |

---

## 6. Baseline test results (executed)

### Deterministic engine vs full EVTX-ATTACK-SAMPLES corpus
| Metric | Value |
|---|---|
| Corpus files (.evtx) | **278** |
| Parsed OK | **278 (0 parse errors)** |
| Determinism (same input ×5) | **IDENTICAL** ✅ |
| Verdicts | BENIGN 275 · SUSPICIOUS 1 · MALICIOUS 2 |
| Scan time | 164.6 s (~0.59 s/file) |

**Files that triggered (only 3, all built against this session):**
- `CA_DCSync_4662.evtx` → MALICIOUS (DCSync)
- `kerberos_pwd_spray_4771.evtx` → MALICIOUS (Password spray)
- `ACL_ForcePwd_SPNAdd_...evtx` → SUSPICIOUS (GPO modification)

Rules with **0 corpus hits:** Kerberoasting, AS-REP roasting, SPN-added (no matching sample present).

### LLM layer (established earlier this session, by execution)
- Verdict stability: **UNSTABLE** — one-shot triage verdicts flip between runs even at temp 0.
  (This is *why* the deterministic engine owns the verdict.)
- Hallucination: observed — `reasoner` invented "RC4 encryption / failed attempts" not in DCSync events.
- Latency: `reasoner` triage slow (tens of seconds); model swap reloads weights on the 6 GB GPU.

---

## 7. What works
- Parser is robust on **well-formed** EVTX: 278/278 parsed, 0 crashes.
- Deterministic verdict is **stable and explainable** (rule + ATT&CK tag + matched events).
- Count-aggregation works (password spray).
- Task-dependent enrichment keeps detection fields pristine while aiding LLM reasoning.
- Input size caps prevent context-overflow crashes.

## 8. What fails / is missing
- **Coverage is extremely narrow.** 3 of 278 attack samples detected → large **false-negative** surface.
- **False-positive rate is UNMEASURABLE.** The corpus is 100% malicious samples; there is **no benign
  dataset**, so precision/FP cannot be computed yet (spec §6, §29).
- **Zero automated tests.** No pytest suite; `_validate_routing.py` is a throwaway.
- **No structured output.** Everything is free-text/markdown; no JSON envelope (spec §39–52).
- **No error taxonomy / retry / timeout policy** (spec §15–16). `load_events` raises; `analyze` calls
  `sys.exit(1)` on missing file/empty parse — a parse failure is not yet a structured ERROR result.
- **No prompt versioning** (spec §20). **No model-routing benchmark** (spec §17).
- Parser **untested** on malformed/empty/corrupt/oversized inputs (spec §8) — only happy-path proven.

## 9. Known bugs (all FIXED this session — must become regression tests in Iter 2/3)
| ID | Bug | Status |
|---|---|---|
| BUG-001 | Enrichment annotation contaminated Sigma field values | fixed (task-dependent enrichment) |
| BUG-002 | Generated Sigma mis-tagged DCSync as Kerberoasting (T1558.003) | fixed (prompt) |
| BUG-003 | 15k-token prompt crashed pipeline (context overflow) | fixed (max_events/max_chars) |
| BUG-004 | Enrichment-format change regressed DCSync triage detection | fixed (inline mode) |
| BUG-005 | LLM hallucinated RC4/"failed attempts" not in evidence | mitigated (grounding); needs test |

## 10. Known limitations (prioritized for Phase 0.5)
1. No benign corpus → cannot measure false positives. **Blocker for a real Foundation Score.**
2. Rule coverage tiny (6 rules, 3 techniques with samples).
3. No test framework, no golden dataset, no evaluator.
4. Outputs not machine-readable (no JSON contract).
5. No robustness/security (prompt-injection) testing.
6. LLM latency + single-GPU model-swap cost limits benchmark throughput.

---

## 11. Iteration 1 verdict
Foundation is **architecturally sound and deterministic where it must be**, but **not yet measurable**:
no benign data, no tests, no structured output. Proceed to **Iteration 2** (test framework + test-case
schema + golden dataset structure) — with a benign-fixture set as the top priority, since FP rate is the
single biggest measurement gap.
