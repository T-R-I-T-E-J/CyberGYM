# Local AI CyberGym

A local, AI-driven cyber range for incident-response simulation, built around Active Directory.
Runs on a 16 GB laptop (RTX 4050 6 GB) using five local security LLMs served by **Ollama**.

**Phase 0 (this repo):** a *data-driven* analysis layer — feed real AD attack logs to the models and
have them triage, map to MITRE ATT&CK, author Sigma detections, and write IR reports. No VMs required.

## The models

| Alias | Model | Role |
|-------|-------|------|
| `sec` | Foundation-Sec-8B-Instruct | Triage, MITRE mapping, IR reports |
| `coder` | Qwen2.5-Coder-7B-Instruct | Sigma / YARA rule generation |
| `reasoner` | DeepSeek-R1-Distill-Qwen-7B | Root-cause reasoning, threat hunting |
| `redteam` | DeepHat-V1-7B | Attacker's next-move analysis |
| `agent` | granite-4.1-8b | Structured / JSON orchestration |

All are Q4_K_M GGUF, aliased in Ollama via `ollama cp`. Context is capped at 2048 (`config.yaml`) to
keep as many layers as possible on the 6 GB GPU.

## Setup

```powershell
cd C:\Users\trite\Documents\cybergym
py -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

Ollama must be running (`ollama serve` / the tray app) with the five aliases present (`ollama list`).

## Architecture: deterministic verdict + LLM narrative

Validation showed that **one-shot LLM verdicts (malicious/benign) on subtle AD attacks flip
between runs — even at temperature 0** — so they cannot be the detection decision. Instead:

- **Curated Sigma rules in `rules\` own the verdict** (`sigma_match.py`) — a stable, explainable
  malicious/benign result. Example: the DCSync rule flags replication rights requested by a
  non-DC account (`SubjectUserName` not ending in `$`), every run.
- **The LLMs own the analysis around it** — triage narrative, MITRE mapping, IR reports, hunting.
  `triage` and `report` are *grounded* with the deterministic verdict as authoritative ground truth.

## Usage

```powershell
# Deterministic, rule-based verdict (no LLM, instant, stable)
python pipeline\analyze.py <logfile> --task verdict

# LLM analysis tasks
python pipeline\analyze.py <logfile> --task triage   # grounded by the verdict
python pipeline\analyze.py <logfile> --task mitre
python pipeline\analyze.py <logfile> --task detect   # -> detections\*.sigma.yml
python pipeline\analyze.py <logfile> --task report   # grounded; -> reports\*.report.md
python pipeline\analyze.py <logfile> --task hunt
python pipeline\analyze.py <logfile> --task next
python pipeline\analyze.py <logfile> --task all      # verdict + every LLM task
```

Drop logs into `logs\` or point at a dataset file directly. Add detections by dropping Sigma
`.yml` files into `rules\` (the matcher supports field match, `contains`/`startswith`/`endswith`,
and boolean conditions; `count()` aggregation is not yet supported).

## Datasets (AD attack focus)

Cloned into `datasets\` (gitignored):

- **EVTX-ATTACK-SAMPLES** — EVTX mapped to ATT&CK (Kerberoasting, DCSync, AS-REP, lateral movement).
- **Security-Datasets (Mordor)** — full AD attack-chain datasets as JSON.

## Roadmap

- **Phase 0 — now:** data-driven analysis layer (this repo).
- **Phase 1:** VMware Workstation + GOAD-Light (DC + server), Sysmon + Windows Event Forwarding →
  live telemetry into `logs\`; add a mail server and Wazuh (lightweight SIEM).
- **Phase 2:** lift the range to Azure/AWS (GOAD/Ludus), full always-on range + Security Onion.
