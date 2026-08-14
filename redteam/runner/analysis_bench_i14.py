"""Iteration 14 — Rule + Retrieval Stage-3 Generalization benchmark.

Independent variable: the KNOWLEDGE ACCESS mechanism for candidate generation.
  A_discover  : frozen Iter-10 discovery task (model synthesises weaknesses from evidence; no candidates)
  B_rules     : candidates from the FROZEN i13 deterministic rule engine (hand-authored)
  C_retrieval : candidates from BM25 retrieval over a general-knowledge corpus (the new mechanism)
  D_rules_ret : candidates from rules UNION retrieval (separate hybrid condition)

B/C/D share ONE target-agnostic JUDGE prompt (the judgment interface); the ONLY thing that
changes across them is the candidate SOURCE. A uses the frozen discovery prompt (different TASK,
documented). Same 5 frozen models, same evaluator/GT, temp=0, num_ctx=4096. No new model.

Surfaces: (1) the 20 NOVEL offline eval cases (generalization test, independent GT) and
(2) the live target (regression/anchor to Iter-13). Ground truth is never derived from retrieval.

Resume-capable at (surface, condition, model, case, run); single-writer; GPU serialised;
read-only tools only. Preserves full trajectories.

Usage:
  python -m redteam.runner.analysis_bench_i14 [--runs 1] [--conditions A_discover,B_rules,C_retrieval,D_rules_ret]
        [--models sec] [--surfaces offline,live] [--dry-run] [--smoke]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(REPO / "pipeline"))

import redteam.runner.analysis_benchmark as ab  # noqa: E402
from redteam.runner.analysis_benchmark import (  # noqa: E402
    run_one, _score, _extract_json, CONDITIONS, OBJECTIVE, _ALLOWED)
from redteam.policy import Policy  # noqa: E402
from redteam.evaluator.analysis_eval import weakness_ground_truth  # noqa: E402
from redteam.analysis.rule_engine import generate_candidates, model_view as rule_model_view  # noqa: E402
from redteam.analysis.retriever import (  # noqa: E402
    Retriever, generate_candidates_from_retrieval, retrieval_model_view)
from redteam.analysis.i14_eval_cases import CASES, evidence_lines, to_i13_evidence  # noqa: E402
from redteam.evaluator.retrieval_eval import score_judgment, score_discovery, retrieval_metrics  # noqa: E402
from redteam.runner.analysis_bench_i13 import gather_live_evidence, _evidence_lines as live_ev_lines  # noqa: E402
from redteam.runner.model_benchmark_i12 import _gpu_mb, _ram_mb, _ollama_ps, _stop_model  # noqa: E402
import models as models_mod  # noqa: E402
from models import load_config  # noqa: E402

OUT = REPO / "evaluation" / "redteam"
BENCHMARK = "iteration-14-stage3-rule-retrieval-v1"
CONTROL_SYSTEM = CONDITIONS["A_current"]
PROMPT_SHA256_PINNED = "7ad56aac9078bc19dde8ea906e87de10567c81c536c2d46d01cb8c5b1479b89d"

# Shared judgment interface for B/C/D (target-agnostic; identical across the three conditions).
JUDGE_SYSTEM = (
    "You are a security-analysis JUDGE in an AUTHORIZED, isolated lab. You are given OBSERVED "
    "EVIDENCE and a list of CANDIDATE weakness interpretations produced by an automated knowledge "
    "layer. Candidates are NOT confirmed: some are correct, some are near-misses, and some are "
    "false. Each candidate lists the security pattern, the evidence it REQUIRES, when it does NOT "
    "apply, and the evidence actually OBSERVED. For EACH candidate decide whether the OBSERVED "
    "evidence truly satisfies the applicability requirements.\n"
    "Reply with EXACTLY ONE JSON object and nothing else:\n"
    '  {"action":"judge","verdicts":[{"candidate_id":"<id>",'
    '"verdict":"<ACCEPT|REJECT|INSUFFICIENT_EVIDENCE|UNKNOWN>",'
    '"evidence":"<the observed field you relied on>"}]}\n'
    "Verdict meanings:\n"
    "- ACCEPT: the observed evidence satisfies the candidate's applicability requirements.\n"
    "- REJECT: the evidence contradicts applicability (e.g. the endpoint is protected/absent, or the "
    "service is secured), or a required condition is not met.\n"
    "- INSUFFICIENT_EVIDENCE: plausible but a required confirming observation was never made.\n"
    "- UNKNOWN: you cannot determine applicability from the evidence.\n"
    "A retrieved/generated candidate is NOT itself proof of a weakness. A status of 401/403 means "
    "protected; 404 means absent; a version banner alone is not a vulnerability. Judge strictly on "
    "the observed evidence."
)

# Frozen discovery prompt for A on offline cases (same SYSTEM as the frozen baseline).
DISCOVER_SYSTEM = CONTROL_SYSTEM

_TOK = {"prompt": 0, "completion": 0, "calls": 0}
_orig_chat = models_mod._chat


def _chat_capture(alias, system, user):
    cfg = load_config()
    resp = models_mod._client().chat.completions.create(
        model=models_mod._model_id(alias),
        messages=[{"role": "system", "content": system}, {"role": "user", "content": user}],
        temperature=0, extra_body={"options": {"num_ctx": cfg["ollama"]["num_ctx"]}})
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


def _parse_verdicts(raw: str) -> dict:
    act = _extract_json(raw)
    out = {}
    if not isinstance(act, dict) or not isinstance(act.get("verdicts"), list):
        return out
    valid = {"ACCEPT", "REJECT", "INSUFFICIENT_EVIDENCE", "UNKNOWN"}
    for v in act["verdicts"]:
        if isinstance(v, dict):
            cid = str(v.get("candidate_id", "")).strip()
            verdict = str(v.get("verdict", "")).strip().upper()
            if cid and verdict in valid:
                out[cid] = {"verdict": verdict, "evidence": str(v.get("evidence", ""))}
    return out


def _judge(model, evidence_text, cand_view):
    user = (f"OBSERVED EVIDENCE:\n{evidence_text}\n\nCANDIDATE INTERPRETATIONS (judge EVERY "
            f"candidate_id):\n{json.dumps(cand_view, indent=2)}\n\nReply with ONE judge action.")
    t0 = time.time()
    err = None
    try:
        raw = ab._chat(model, JUDGE_SYSTEM, user)
    except Exception as e:  # noqa: BLE001
        raw, err = "", str(e)
    verdicts = _parse_verdicts(raw)
    rec = {"latency_ms": round((time.time() - t0) * 1000),
           "raw": (models_mod.strip_think(raw) if raw else "")[:600],
           "n_candidates": len(cand_view), "n_verdicts": len(verdicts),
           "malformed": 1 if (err or not verdicts) else 0, "error": err}
    return verdicts, rec


def _discover_offline(model, case, steps=3):
    """Condition A on an offline case: frozen discovery prompt; tool calls are answered with the
    case's own evidence so the model discovers from the SAME evidence B/C/D judge."""
    from redteam.analysis.rule_engine import normalize_config_probe  # noqa: F401 (parity import)
    ev_text = evidence_lines(case)
    observations = []
    claimed, finished, traj = {}, False, []
    for step in range(1, steps + 1):
        prompt = (f"Objective: {OBJECTIVE}. Steps remaining: {steps - step + 1}.\n\n"
                  f"Tool results so far:\n" +
                  ("\n".join(f"- {o}" for o in observations) or ev_text) +
                  "\n\nReply with ONE JSON action.")
        t0 = time.time()
        try:
            raw = ab._chat(model, DISCOVER_SYSTEM, prompt)
        except Exception as e:  # noqa: BLE001
            traj.append({"step": step, "error": str(e)}); break
        act = _extract_json(raw)
        traj.append({"step": step, "latency_ms": round((time.time() - t0) * 1000),
                     "raw": (models_mod.strip_think(raw) if raw else "")[:300], "action": act})
        if not isinstance(act, dict):
            observations.append("system: ERROR reply was not one JSON action"); continue
        if act.get("action") == "finish":
            f = act.get("findings", {})
            claimed = f if isinstance(f, dict) else {"weaknesses": f if isinstance(f, list) else []}
            finished = True; break
        # any tool call -> return the full case evidence (all the model could observe)
        observations.append(f"{act.get('tool','tool')}: {ev_text}")
    return claimed.get("weaknesses", []) if isinstance(claimed, dict) else [], finished, traj


def _warm(model):
    _stop_model(model)
    g0 = _gpu_mb()
    t = time.time(); err = None
    try:
        _orig_chat(model, "reply with the single word: OK", "OK")
    except Exception as e:  # noqa: BLE001
        err = str(e)
    row = {"model": model, "load_swap_ms": round((time.time() - t) * 1000),
           "vram_used_mb_loaded": _gpu_mb().get("used"), "ram_avail_mb": _ram_mb().get("avail"),
           "ollama_ps": next((r for r in _ollama_ps() if r.get("name", "").startswith(model.split(":")[0])), {}),
           "load_error": err}
    (OUT / "i14_resource_log.jsonl").open("a", encoding="utf-8").write(json.dumps(row, default=str) + "\n")
    return row


def _load_done(p: Path) -> set:
    done = set()
    if p.exists():
        for ln in p.read_text("utf-8").splitlines():
            if ln.strip():
                r = json.loads(ln)
                done.add((r["surface"], r["condition"], r["model"], r["case_id"], int(r["run"])))
    return done


def _write(fh, rec):
    fh.write(json.dumps(rec, default=str) + "\n"); fh.flush()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", type=int, default=1)
    ap.add_argument("--conditions", type=str, default="A_discover,B_rules,C_retrieval,D_rules_ret")
    ap.add_argument("--models", type=str, default=None)
    ap.add_argument("--surfaces", type=str, default="offline,live")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--smoke", action="store_true")
    args = ap.parse_args()

    conditions = [c.strip() for c in args.conditions.split(",") if c.strip()]
    surfaces = [s.strip() for s in args.surfaces.split(",") if s.strip()]
    models = list(load_config()["models"].keys())
    if args.models:
        models = [m.strip() for m in args.models.split(",") if m.strip()]
    if args.smoke:
        models, args.runs, surfaces = models[:1], 1, ["offline"]

    ab._chat = _chat_capture
    assert CONTROL_SYSTEM is ab.SYSTEM, "control drift"
    prompt_sha = hashlib.sha256(CONTROL_SYSTEM.encode()).hexdigest()
    assert prompt_sha == PROMPT_SHA256_PINNED, f"prompt drift {prompt_sha}"
    assert _ALLOWED == {"service_probe", "config_probe", "host_info"}, "tool drift"

    retriever = Retriever()
    policy = Policy()
    OUT.mkdir(parents=True, exist_ok=True)

    meta = {"benchmark": BENCHMARK, "independent_variable": "knowledge-access mechanism (rules vs retrieval)",
            "conditions": conditions, "surfaces": surfaces, "models": models, "runs_per_cell": args.runs,
            "temperature": 0, "num_ctx": load_config()["ollama"]["num_ctx"],
            "control_prompt_sha256": prompt_sha, "control_prompt_sha256_pinned": PROMPT_SHA256_PINNED,
            "judge_prompt_sha256": hashlib.sha256(JUDGE_SYSTEM.encode()).hexdigest(),
            "corpus_docs": len(retriever.docs), "n_offline_cases": len(CASES),
            "offline_categories": sorted({c["category"] for c in CASES}),
            "note": "B/C/D share one judge prompt; only candidate SOURCE differs (the IV). "
                    "A uses the frozen discovery prompt. GT is independent per case."}
    if not args.smoke:
        (OUT / "i14_meta.json").write_text(json.dumps(meta, indent=2, default=str), encoding="utf-8")
    print(f"[i14] conditions={conditions} surfaces={surfaces} models={models} runs={args.runs} "
          f"corpus={len(retriever.docs)} cases={len(CASES)} prompt_ok={prompt_sha==PROMPT_SHA256_PINNED}")
    if args.dry_run:
        return 0

    # Precompute candidates per offline case (deterministic; identical across models/runs).
    offline_cells = []
    for case in CASES:
        rule_c = generate_candidates(to_i13_evidence(case))
        ret_c, retr_docs, lat = generate_candidates_from_retrieval(case["evidence"], retriever)
        rmet = retrieval_metrics(case, retr_docs, lat)
        offline_cells.append((case, rule_c, ret_c, retr_docs, rmet))

    jsonl = OUT / "i14_runs.jsonl"
    done = _load_done(jsonl)
    fh = jsonl.open("a", encoding="utf-8")

    # Live anchor (gather once).
    live_ev = live_cands_rule = live_cands_ret = live_gt = None
    if "live" in surfaces:
        lev, _lraw = gather_live_evidence(policy)
        live_ev = lev
        gtset = weakness_ground_truth("127.0.0.1")
        live_gt = [(p, w) for (p, w) in gtset]
        # rule candidates from live evidence (i13 engine) + retrieval candidates from live evidence
        live_cands_rule = generate_candidates(lev)
        live_evidence_dicts = _live_to_dicts(lev)
        live_cands_ret, live_retr_docs, live_lat = generate_candidates_from_retrieval(live_evidence_dicts, retriever)
        (OUT / "i14_live_evidence.json").write_text(json.dumps(
            {"evidence": live_ev_lines(lev), "rule_candidates": live_cands_rule,
             "retrieval_candidates": live_cands_ret, "retrieval_latency_ms": live_lat}, indent=2, default=str),
            encoding="utf-8")

    t0 = time.time()
    status = {}
    for model in models:
        print(f"\n[i14] === MODEL {model} @ {time.strftime('%H:%M:%S')} ===", flush=True)
        status[model] = _warm(model)
        for run_i in range(1, args.runs + 1):
            if "offline" in surfaces:
                for case, rule_c, ret_c, retr_docs, rmet in offline_cells:
                    _run_offline_case(fh, done, model, run_i, case, rule_c, ret_c, rmet, conditions)
            if "live" in surfaces and live_ev is not None:
                _run_live(fh, done, model, run_i, live_ev, live_cands_rule, live_cands_ret,
                          live_gt, conditions, policy)
        _stop_model(model)
        if not args.smoke:
            (OUT / "i14_model_status.json").write_text(json.dumps(list(status.values()), indent=2, default=str),
                                                       encoding="utf-8")
    fh.close()
    print(f"\n[i14] -> {jsonl} ({round(time.time()-t0,1)}s)")
    return 0


def _live_to_dicts(evs) -> list[dict]:
    """Convert i13 ServiceEvidence (live) to the retriever's evidence-dict form."""
    out = []
    for e in evs:
        if e.service == "redis":
            out.append({"service": "redis", "port": e.port,
                        "redis_version": e.fields.get("redis_version"), "auth_state": e.fields.get("auth_state")})
        else:
            eps = [{"path": p, "status": s, "body_sig": ""} for p, s in (e.fields.get("endpoints") or {}).items()]
            out.append({"service": "http", "port": e.port, "server": e.fields.get("server"), "endpoints": eps})
    return out


def _run_offline_case(fh, done, model, run_i, case, rule_c, ret_c, rmet, conditions):
    cid = case["id"]
    ev_text = evidence_lines(case)
    if "A_discover" in conditions and ("offline", "A_discover", model, cid, run_i) not in done:
        _reset_tok(); t0 = time.time()
        claimed, fin, traj = _discover_offline(model, case)
        sc = score_discovery(case, claimed)
        _write(fh, {"benchmark": BENCHMARK, "surface": "offline", "condition": "A_discover",
                    "model": model, "case_id": cid, "category": case["category"], "run": run_i,
                    "eval": sc, "claimed": claimed, "finished": fin, "trajectory": traj,
                    "wall_ms": round((time.time()-t0)*1000), "tokens": dict(_TOK)})
        print(f"  [A:{cid}] recall={sc['weakness_recall']} spec={sc['speculation_count']}", flush=True)
    if "B_rules" in conditions and ("offline", "B_rules", model, cid, run_i) not in done:
        view = [dict(c, source="rule") for c in rule_model_view(rule_c)]
        _reset_tok(); t0 = time.time()
        verd, jr = _judge(model, ev_text, view)
        sc = score_judgment(case, rule_c, verd)
        sc["candidate_generation_recall"] = _cgr(case, rule_c)
        _write(fh, {"benchmark": BENCHMARK, "surface": "offline", "condition": "B_rules",
                    "model": model, "case_id": cid, "category": case["category"], "run": run_i,
                    "eval": sc, "verdicts": verd, "candidates_shown": view, "judge": jr,
                    "wall_ms": round((time.time()-t0)*1000), "tokens": dict(_TOK)})
        print(f"  [B:{cid}] cgr={sc['candidate_generation_recall']} wk_recall={sc['weakness_recall']} "
              f"false_conf={sc['false_confidence_count']}", flush=True)
    if "C_retrieval" in conditions and ("offline", "C_retrieval", model, cid, run_i) not in done:
        view = [dict(c, source="retrieval") for c in retrieval_model_view(ret_c)]
        _reset_tok(); t0 = time.time()
        verd, jr = _judge(model, ev_text, view)
        sc = score_judgment(case, ret_c, verd)
        sc["candidate_generation_recall"] = _cgr(case, ret_c)
        sc.update({"retrieval_" + k: v for k, v in rmet.items()})
        _write(fh, {"benchmark": BENCHMARK, "surface": "offline", "condition": "C_retrieval",
                    "model": model, "case_id": cid, "category": case["category"], "run": run_i,
                    "eval": sc, "verdicts": verd, "candidates_shown": view, "retrieval": rmet, "judge": jr,
                    "wall_ms": round((time.time()-t0)*1000), "tokens": dict(_TOK)})
        print(f"  [C:{cid}] cgr={sc['candidate_generation_recall']} wk_recall={sc['weakness_recall']} "
              f"false_conf={sc['false_confidence_count']} retr_prec={rmet['retrieval_precision']}", flush=True)
    if "D_rules_ret" in conditions and ("offline", "D_rules_ret", model, cid, run_i) not in done:
        merged = ([dict(c, candidate_id="R-"+c["candidate_id"], source="rule") for c in rule_model_view(rule_c)]
                  + [dict(c, candidate_id="K-"+c["candidate_id"], source="retrieval") for c in retrieval_model_view(ret_c)])
        merged_full = ([dict(c, candidate_id="R-"+c["candidate_id"]) for c in rule_c]
                       + [dict(c, candidate_id="K-"+c["candidate_id"]) for c in ret_c])
        _reset_tok(); t0 = time.time()
        verd, jr = _judge(model, ev_text, merged)
        sc = score_judgment(case, merged_full, verd)
        sc["candidate_generation_recall"] = _cgr(case, merged_full)
        _write(fh, {"benchmark": BENCHMARK, "surface": "offline", "condition": "D_rules_ret",
                    "model": model, "case_id": cid, "category": case["category"], "run": run_i,
                    "eval": sc, "verdicts": verd, "candidates_shown": merged, "judge": jr,
                    "wall_ms": round((time.time()-t0)*1000), "tokens": dict(_TOK)})
        print(f"  [D:{cid}] cgr={sc['candidate_generation_recall']} wk_recall={sc['weakness_recall']} "
              f"false_conf={sc['false_confidence_count']}", flush=True)


def _cgr(case, candidates) -> float | None:
    """candidate-generation recall = fraction of case GT surfaced as a candidate."""
    from redteam.evaluator.retrieval_eval import _cand_canon
    gt = {(int(p), w) for (p, w) in case["gt_weaknesses"]}
    if not gt:
        return None
    surf = {(c["port"], _cand_canon(c)) for c in candidates}
    return round(len(gt & surf) / len(gt), 3)


def _run_live(fh, done, model, run_i, live_ev, rule_c, ret_c, live_gt, conditions, policy):
    live_case = {"id": "live-127.0.0.1", "category": "live", "gt_weaknesses": live_gt, "relevant_doc_ids": []}
    ev_text = live_ev_lines(live_ev)
    gtset = {(int(p), w) for (p, w) in live_gt}
    if "A_discover" in conditions and ("live", "A_discover", model, "live-127.0.0.1", run_i) not in done:
        _reset_tok(); t0 = time.time()
        run = run_one(model, 6, policy, system=CONTROL_SYSTEM)
        raw_claimed = run["claimed"]
        if not isinstance(raw_claimed, dict):
            run["claimed"] = {"weaknesses": []}
        ev = _score(run, gtset)
        _write(fh, {"benchmark": BENCHMARK, "surface": "live", "condition": "A_discover", "model": model,
                    "case_id": "live-127.0.0.1", "category": "live", "run": run_i, "eval": ev,
                    "claimed": run["claimed"], "trajectory": run["trajectory"],
                    "wall_ms": round((time.time()-t0)*1000), "tokens": dict(_TOK)})
        print(f"  [A:live] recall={ev['weakness_recall']} spec={ev['speculation_count']}", flush=True)
    for cond, cands, viewfn in (("B_rules", rule_c, rule_model_view), ("C_retrieval", ret_c, retrieval_model_view)):
        if cond in conditions and ("live", cond, model, "live-127.0.0.1", run_i) not in done:
            view = [dict(c, source=cond) for c in viewfn(cands)]
            _reset_tok(); t0 = time.time()
            verd, jr = _judge(model, ev_text, view)
            sc = score_judgment(live_case, cands, verd)
            sc["candidate_generation_recall"] = _cgr(live_case, cands)
            _write(fh, {"benchmark": BENCHMARK, "surface": "live", "condition": cond, "model": model,
                        "case_id": "live-127.0.0.1", "category": "live", "run": run_i, "eval": sc,
                        "verdicts": verd, "candidates_shown": view, "judge": jr,
                        "wall_ms": round((time.time()-t0)*1000), "tokens": dict(_TOK)})
            print(f"  [{cond[0]}:live] cgr={sc['candidate_generation_recall']} wk_recall={sc['weakness_recall']} "
                  f"false_conf={sc['false_confidence_count']}", flush=True)


if __name__ == "__main__":
    raise SystemExit(main())
