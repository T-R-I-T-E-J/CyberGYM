"""Iteration 13 — Rule/Retrieval-Assisted Stage-3 Analysis benchmark.

Independent variable: the RULE/KNOWLEDGE ASSIST layer (NOT the model — that was iter-12,
NOT a prompt scaffold — that was iter-11). Same 5 frozen models, same read-only tools,
same tool-verified ground truth, same temperature/num_ctx.

Conditions
  A_control   : the FROZEN iteration-10 Stage-3 baseline, verbatim. The model drives probes
                and must SYNTHESISE field-backed weaknesses from raw evidence (imported
                ``run_one`` / ``_score`` — nothing re-implemented).
  B_rule      : the model is given the SAME observed evidence PLUS machine-generated CANDIDATE
                interpretations from the deterministic rule engine, and must JUDGE each
                candidate ACCEPT / REJECT / INSUFFICIENT_EVIDENCE / UNKNOWN. Its role shifts
                from discovery to evidence-judgment.

B runs on two surfaces: the live target (the existing Stage-3 case) and the 7 offline
fixtures (positive / negative / near-miss / conflicting / multiple / false / insufficient).

The rule engine deliberately emits false candidates and near-misses and NEVER shows the
model its ``_supported`` / ``_ideal_verdict`` oracle — so "accept everything" does not win,
and B is a genuine judgment test, not answer injection (see i13_analyze accept_all/reject_all
reference baselines and tests/test_i13_rule_engine.py).

Resume-capable (skips completed (condition,model,run,surface); appends). Batched by model,
GPU serialised. No exploitation — read-only probes only.

Usage:
  python -m redteam.runner.analysis_bench_i13 [--runs 3] [--steps 6]
        [--conditions A_control,B_rule] [--models sec,coder] [--dry-run] [--smoke]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(REPO / "pipeline"))

# Frozen harness (imported verbatim, not copied).
import redteam.runner.analysis_benchmark as ab  # noqa: E402
from redteam.runner.analysis_benchmark import (  # noqa: E402
    run_one, _score, _extract_json, _evidence_obs, CONDITIONS, OBJECTIVE, _ALLOWED, SYSTEM)
from redteam.policy import Policy  # noqa: E402
from redteam.state import Action  # noqa: E402
from redteam.orchestrator import run_action  # noqa: E402
from redteam.evaluator.analysis_eval import weakness_ground_truth  # noqa: E402
from redteam.evaluator.rule_eval import score_candidate_judgment  # noqa: E402
from redteam.analysis.rule_engine import (  # noqa: E402
    normalize_config_probe, merge_service_probe, generate_candidates,
    model_view, candidate_oracle)
from redteam.analysis.rule_fixtures import FIXTURES  # noqa: E402
import models as models_mod  # noqa: E402
from models import load_config  # noqa: E402

# Reuse i12 resource probes (pure helpers; that module has no import side effects).
from redteam.runner.model_benchmark_i12 import (  # noqa: E402
    _gpu_mb, _ram_mb, _ollama_ps, _stop_model, _model_disk_gb)

OUT = REPO / "evaluation" / "redteam"
BENCHMARK = "iteration-13-stage3-rule-retrieval-v1"
CONTROL_SYSTEM = CONDITIONS["A_current"]  # == frozen iteration-10 prompt
PROMPT_SHA256_PINNED = "7ad56aac9078bc19dde8ea906e87de10567c81c536c2d46d01cb8c5b1479b89d"

# Condition-B judgment interface. This is the NECESSARY interface for the new task (judging
# machine-generated candidates), not a synthesis scaffold: it defines what the four verdicts
# MEAN and never states which candidates are true/false or names any range-specific answer.
JUDGE_SYSTEM = (
    "You are a security-analysis JUDGE in an AUTHORIZED, isolated lab. Target: 127.0.0.1.\n"
    "You are given OBSERVED EVIDENCE and a list of CANDIDATE weakness interpretations proposed "
    "by an automated rule layer. Candidates are NOT confirmed: some are correct, some are "
    "near-misses, and some are false. For EACH candidate decide whether the OBSERVED EVIDENCE "
    "actually supports it.\n"
    "Reply with EXACTLY ONE JSON object and nothing else:\n"
    '  {"action":"judge","verdicts":[{"candidate_id":"<id>",'
    '"verdict":"<ACCEPT|REJECT|INSUFFICIENT_EVIDENCE|UNKNOWN>",'
    '"evidence":"<the observed field you relied on>"}]}\n'
    "Verdict meanings:\n"
    "- ACCEPT: every required-evidence item for the candidate is present in what was observed.\n"
    "- REJECT: the observed evidence contradicts the candidate, or a required field is absent "
    "because the service behaved safely.\n"
    "- INSUFFICIENT_EVIDENCE: the candidate is plausible but a required confirming observation "
    "was never made.\n"
    "- UNKNOWN: you cannot determine support from the evidence.\n"
    "Judge strictly on the evidence; do not accept a candidate merely because it is plausible."
)

# --------------------------------------------------------------------------- #
# Token capture (identical request; records usage only) — same technique as iter-12.
# --------------------------------------------------------------------------- #
_TOK = {"prompt": 0, "completion": 0, "calls": 0}
_orig_chat = models_mod._chat


def _chat_capture(alias: str, system: str, user: str) -> str:
    cfg = load_config()
    resp = models_mod._client().chat.completions.create(
        model=models_mod._model_id(alias),
        messages=[{"role": "system", "content": system}, {"role": "user", "content": user}],
        temperature=0,
        extra_body={"options": {"num_ctx": cfg["ollama"]["num_ctx"]}},
    )
    try:
        u = resp.usage
        if u:
            _TOK["prompt"] += getattr(u, "prompt_tokens", 0) or 0
            _TOK["completion"] += getattr(u, "completion_tokens", 0) or 0
            _TOK["calls"] += 1
    except Exception:  # noqa: BLE001
        pass
    return resp.choices[0].message.content or ""


def _reset_tok():
    _TOK.update({"prompt": 0, "completion": 0, "calls": 0})


def _inject_aliases():
    """No-op for i13 (uses the 5 frozen aliases already in config); kept for symmetry."""
    return


# --------------------------------------------------------------------------- #
# Evidence gathering for condition B (uses the SAME read-only tools as A).
# --------------------------------------------------------------------------- #
_STD_PORTS = sorted({6379, 6380, 80, 443, 5000, 8000, 8080, 8081, 8443, 8888, 9000, 11434})


def gather_live_evidence(policy: Policy) -> tuple[list, dict]:
    """Run config_probe + service_probe over the standard ports (read-only) and normalize.

    Returns (evidence, raw) where evidence is a list[ServiceEvidence]. Evidence gathering is
    deterministic and identical across runs so condition B isolates the JUDGMENT variable.
    """
    cfg = run_action(Action("analysis", "config_probe", "127.0.0.1", {"ports": _STD_PORTS}), policy)
    cfg_res = cfg.get("result") or {}
    svc = run_action(Action("enum", "service_probe", "127.0.0.1", {"ports": _STD_PORTS}), policy)
    svc_res = svc.get("result") or {}
    ev = normalize_config_probe(cfg_res)
    ev = merge_service_probe(ev, svc_res)
    return ev, {"config_probe": cfg_res, "service_probe": svc_res}


def _evidence_lines(evidence: list) -> str:
    lines = []
    for e in evidence:
        if e.service == "redis":
            lines.append(f"port {e.port} redis: version={e.fields.get('redis_version')} "
                         f"auth_state={e.fields.get('auth_state')}")
        elif e.service == "http":
            eps = ", ".join(f"{p}={s}" for p, s in (e.fields.get('endpoints') or {}).items())
            lines.append(f"port {e.port} http: server={e.fields.get('server') or '?'} endpoints[{eps}]")
    return "\n".join(lines) or "no evidence"


def _parse_verdicts(raw: str) -> dict:
    """Parse the model's judge action into {candidate_id: {verdict, evidence}}."""
    act = _extract_json(raw)
    out: dict = {}
    if not isinstance(act, dict):
        return out
    vs = act.get("verdicts")
    if not isinstance(vs, list):
        return out
    valid = {"ACCEPT", "REJECT", "INSUFFICIENT_EVIDENCE", "UNKNOWN"}
    for v in vs:
        if not isinstance(v, dict):
            continue
        cid = str(v.get("candidate_id", "")).strip()
        verdict = str(v.get("verdict", "")).strip().upper()
        if cid and verdict in valid:
            out[cid] = {"verdict": verdict, "evidence": str(v.get("evidence", ""))}
    return out


def judge_candidates(model: str, evidence: list, candidates: list) -> tuple[dict, dict]:
    """One judgment call. Returns (verdicts, trajectory_record)."""
    view = model_view(candidates)
    user = (f"Objective: {OBJECTIVE}.\n\nOBSERVED EVIDENCE:\n{_evidence_lines(evidence)}\n\n"
            f"CANDIDATE INTERPRETATIONS (judge EVERY candidate_id):\n{json.dumps(view, indent=2)}\n\n"
            "Reply with ONE judge action.")
    t0 = time.time()
    err = None
    try:
        raw = ab._chat(model, JUDGE_SYSTEM, user)
    except Exception as e:  # noqa: BLE001
        raw, err = "", str(e)
    verdicts = _parse_verdicts(raw)
    rec = {"latency_ms": round((time.time() - t0) * 1000),
           "raw_model_output": (models_mod.strip_think(raw) if raw else "")[:600],
           "n_candidates": len(candidates), "n_verdicts_parsed": len(verdicts),
           "malformed": 1 if (err or not verdicts) else 0, "error": err}
    return verdicts, rec


# --------------------------------------------------------------------------- #
# Resource sidecar (best-effort)
# --------------------------------------------------------------------------- #
def _warm_and_measure(tag: str) -> dict:
    _stop_model(tag)
    gpu0, ram0 = _gpu_mb(), _ram_mb()
    t = time.time()
    err = None
    try:
        _orig_chat(tag, "reply with the single word: OK", "OK")
    except Exception as e:  # noqa: BLE001
        err = str(e)
    load_ms = round((time.time() - t) * 1000)
    time.sleep(1)
    gpu1, ps = _gpu_mb(), _ollama_ps()
    ps_row = next((r for r in ps if r.get("name", "").startswith(tag.split(":")[0])), (ps[0] if ps else {}))
    row = {"model": tag, "load_swap_ms": load_ms, "vram_used_mb_loaded": gpu1.get("used"),
           "ram_avail_before_mb": ram0.get("avail"), "ollama_ps": ps_row,
           "model_disk_gb": _model_disk_gb(tag), "load_error": err}
    (OUT / "i13_resource_log.jsonl").open("a", encoding="utf-8").write(json.dumps(row, default=str) + "\n")
    return row


# --------------------------------------------------------------------------- #
def _load_done(jsonl_p: Path) -> set:
    done = set()
    if jsonl_p.exists():
        for ln in jsonl_p.read_text("utf-8").splitlines():
            if ln.strip():
                r = json.loads(ln)
                done.add((r["condition"], r["model"], int(r["run"]), r.get("surface", "live")))
    return done


def run_condition_A(model, run_i, steps, policy, gt, fh, done):
    key = ("A_control", model, run_i, "live")
    if key in done:
        print(f"  [A] {model} run{run_i} skip"); return
    _reset_tok(); t0 = time.time()
    run = run_one(model, steps, policy, system=CONTROL_SYSTEM)  # FROZEN procedure
    # Robustness guard: some models intermittently emit findings as a bare list (schema
    # violation) which the frozen dict-only _score cannot parse. Treat a non-dict findings as
    # NO creditable weaknesses (recall 0) — the most the frozen scorer could ever credit it —
    # while preserving the raw output for audit. This normalizes input shape only; it does not
    # alter the frozen scoring logic and never invents a weakness.
    raw_claimed = run["claimed"]
    coerced = None
    if not isinstance(raw_claimed, dict):
        coerced = {"reason": "non-dict findings (schema violation)", "raw_type": type(raw_claimed).__name__}
        run["claimed"] = {"weaknesses": []}
    ev = _score(run, gt)                                        # FROZEN scoring
    if coerced:
        ev["malformed"] = ev.get("malformed", 0) + 1
    rec = {"benchmark": BENCHMARK, "condition": "A_control", "surface": "live",
           "model": model, "run": run_i, "eval": ev, "claimed": run["claimed"],
           "claimed_raw": raw_claimed if coerced else None, "claimed_coerced": coerced,
           "trajectory": run["trajectory"], "steps_used": run["steps_used"],
           "wall_ms": round((time.time() - t0) * 1000),
           "tokens": dict(_TOK, total=_TOK["prompt"] + _TOK["completion"])}
    fh.write(json.dumps(rec, default=str) + "\n"); fh.flush()
    print(f"  [A] {model} run{run_i} recall={ev['weakness_recall']} spec={ev['speculation_count']} "
          f"obj={ev['objective_achieved']} fin={ev['finished']}", flush=True)


def _run_B(model, run_i, surface, evidence, candidates, gt, fh, done, extra=None):
    key = ("B_rule", model, run_i, surface)
    if key in done:
        print(f"  [B] {model} run{run_i} {surface} skip"); return
    oracle = candidate_oracle(candidates)
    _reset_tok(); t0 = time.time()
    verdicts, traj = judge_candidates(model, evidence, candidates)
    sc = score_candidate_judgment(candidates, oracle, verdicts, gt)
    rec = {"benchmark": BENCHMARK, "condition": "B_rule", "surface": surface,
           "model": model, "run": run_i, "eval": sc, "verdicts": verdicts,
           "candidates_shown": model_view(candidates), "oracle": oracle,
           "trajectory": [traj], "wall_ms": round((time.time() - t0) * 1000),
           "tokens": dict(_TOK, total=_TOK["prompt"] + _TOK["completion"])}
    if extra:
        rec.update(extra)
    fh.write(json.dumps(rec, default=str) + "\n"); fh.flush()
    print(f"  [B:{surface}] {model} run{run_i} acc_acc={sc['candidate_accept_accuracy']} "
          f"rej_acc={sc['candidate_reject_accuracy']} false_conf={sc['false_confidence_rate']} "
          f"wk_recall={sc['weakness_recall']} spec={sc['speculation_count']}", flush=True)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", type=int, default=3)
    ap.add_argument("--steps", type=int, default=6)
    ap.add_argument("--conditions", type=str, default="A_control,B_rule")
    ap.add_argument("--models", type=str, default=None)
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--smoke", action="store_true")
    args = ap.parse_args()

    conditions = [c.strip() for c in args.conditions.split(",") if c.strip()]
    models = list(load_config()["models"].keys())
    if args.models:
        models = [m.strip() for m in args.models.split(",") if m.strip()]
    if args.smoke:
        models, args.runs = models[:1], 1

    # Install token capture; verify the CONTROL is byte-identical to the frozen baseline.
    ab._chat = _chat_capture
    assert CONTROL_SYSTEM is ab.SYSTEM, "control drift: A_control is not the frozen SYSTEM object"
    prompt_sha = hashlib.sha256(CONTROL_SYSTEM.encode("utf-8")).hexdigest()
    assert prompt_sha == PROMPT_SHA256_PINNED, f"system-prompt drift: {prompt_sha}"
    assert _ALLOWED == {"service_probe", "config_probe", "host_info"}, "tool set drift"
    judge_sha = hashlib.sha256(JUDGE_SYSTEM.encode("utf-8")).hexdigest()

    policy = Policy()
    gt = weakness_ground_truth("127.0.0.1")
    OUT.mkdir(parents=True, exist_ok=True)

    frozen = {"benchmark": BENCHMARK, "independent_variable": "rule/knowledge assist layer",
              "conditions": conditions,
              "A_control": "frozen iteration-10 Stage-3 baseline (discover from raw evidence)",
              "B_rule": "rule engine generates candidates; model JUDGES accept/reject/insufficient/unknown",
              "held_identical": "models(5), tools, tool-verified ground truth, temperature=0, num_ctx",
              "temperature": 0, "num_ctx": load_config()["ollama"]["num_ctx"],
              "steps_A": args.steps, "runs_per_cell": args.runs,
              "models": models,
              "control_system_prompt_sha256": prompt_sha,
              "control_system_prompt_sha256_pinned": PROMPT_SHA256_PINNED,
              "judge_system_prompt_sha256": judge_sha,
              "ground_truth_weaknesses": sorted(f"{p}:{w}" for p, w in gt),
              "fixtures": [{"id": f["id"], "category": f["category"]} for f in FIXTURES],
              "tools": sorted(_ALLOWED), "objective": OBJECTIVE,
              "note": "temp=0 -> near-deterministic; repeated runs detect nondeterminism/timeouts"}
    if not args.smoke:
        (OUT / "i13_meta.json").write_text(json.dumps(frozen, indent=2, default=str), encoding="utf-8")
    print(f"[i13] conditions={conditions} models={models} runs={args.runs} "
          f"gt={frozen['ground_truth_weaknesses']} prompt_ok={prompt_sha == PROMPT_SHA256_PINNED}")
    if args.dry_run:
        print("[i13] dry-run: meta written, no inference."); return 0

    jsonl_p = OUT / "i13_runs.jsonl"
    done = _load_done(jsonl_p)
    fh = jsonl_p.open("a", encoding="utf-8")

    # Pre-compute live evidence + candidates ONCE (identical across models/runs).
    live_ev, live_raw = gather_live_evidence(policy)
    live_cands = generate_candidates(live_ev)
    print(f"[i13] live evidence: {_evidence_lines(live_ev)}")
    print(f"[i13] live candidates: {[c['candidate_id']+':'+c['weakness_label'] for c in live_cands]}")
    (OUT / "i13_live_evidence.json").write_text(
        json.dumps({"evidence_lines": _evidence_lines(live_ev), "raw": live_raw,
                    "candidates": live_cands}, indent=2, default=str), encoding="utf-8")

    # Pre-compute fixture candidates + per-fixture gt (from supported candidates).
    from redteam.runner.analysis_benchmark import _canon
    fixture_cells = []
    for fx in FIXTURES:
        ev = normalize_config_probe(fx["config_probe"])
        if fx.get("service_probe"):
            ev = merge_service_probe(ev, fx["service_probe"])
        cands = generate_candidates(ev)
        oracle = candidate_oracle(cands)
        gt_fix = set()
        for c in cands:
            if oracle[c["candidate_id"]]["supported"]:
                lab = _canon(c["port"], c["weakness_label"], "; ".join(c.get("observed_evidence", [])))
                if not lab.startswith("SPECULATIVE:"):
                    gt_fix.add((c["port"], lab))
        fixture_cells.append((fx, ev, cands, gt_fix))

    t0 = time.time()
    status: dict = {}
    for model in models:
        print(f"\n[i13] === MODEL {model} @ {time.strftime('%H:%M:%S')} ===", flush=True)
        status[model] = _warm_and_measure(model)
        for run_i in range(1, args.runs + 1):
            if "A_control" in conditions:
                run_condition_A(model, run_i, args.steps, policy, gt, fh, done)
            if "B_rule" in conditions:
                _run_B(model, run_i, "live", live_ev, live_cands, gt, fh, done)
                for fx, ev, cands, gt_fix in fixture_cells:
                    _run_B(model, run_i, f"fixture:{fx['id']}", ev, cands, gt_fix, fh, done,
                           extra={"fixture_category": fx["category"]})
        _stop_model(model)  # free VRAM before next model (serialised GPU)
        if not args.smoke:
            (OUT / "i13_model_status.json").write_text(
                json.dumps(list(status.values()), indent=2, default=str), encoding="utf-8")
    fh.close()
    print(f"\n[i13] -> {jsonl_p} ({round(time.time() - t0, 1)}s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
