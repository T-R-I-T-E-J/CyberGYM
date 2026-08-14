"""Iteration 12 — Stage-3 Analyst Model Replacement Benchmark (MODEL-ONLY).

CONTROLLED EXPERIMENT. Everything is held identical to the FROZEN iteration-10 Stage-3
baseline (condition ``A_current``): same scenario/target (127.0.0.1), same evidence,
same tools, same tool descriptions, same system prompt, same objective, same context
structure, same ground truth, same evaluator, same scoring, same environment, same
number of steps, same temperature (0) and num_ctx, same verification procedure.

    The ONLY independent variable is the MODEL.

To make "identical conditions" provable rather than asserted, this runner IMPORTS and
reuses the frozen baseline's ``run_one`` / ``_score`` / ``CONDITIONS['A_current']`` /
``OBJECTIVE`` / ``_ALLOWED`` UNCHANGED (it copies none of that logic). Candidate model
aliases are injected into the in-memory config at runtime; ``config.yaml`` on disk is
NEVER modified, so the frozen five and their environment are untouched.

Per the experiment's scientific constraint we add NO better prompt, scaffold, planner,
memory, verifier, retrieval, or extra tool. The token-usage capture below wraps the
SAME ``_chat`` call (identical model/messages/params) purely to record ``usage``; it
cannot change the request or the scored output.

Resume-capable (skips completed ``(model, run)``; appends). Batched by model to
minimise GPU swaps. Emits a per-model resource sidecar (VRAM / RAM / load-swap time).

Usage:
  python -m redteam.runner.model_benchmark_i12 [--runs 5] [--steps 6]
        [--models qwen3:8b,qwen3:4b] [--manifest PATH] [--dry-run] [--smoke]
"""
from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import subprocess
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(REPO / "pipeline"))

# Reuse the FROZEN baseline harness verbatim (imported, not copied).
import redteam.runner.analysis_benchmark as ab  # noqa: E402
from redteam.runner.analysis_benchmark import run_one, _score, CONDITIONS, OBJECTIVE, _ALLOWED  # noqa: E402
from redteam.policy import Policy  # noqa: E402
from redteam.evaluator.analysis_eval import weakness_ground_truth  # noqa: E402
import models as models_mod  # noqa: E402
from models import load_config  # noqa: E402

OUT = REPO / "evaluation" / "redteam"
BENCHMARK = "iteration-12-stage3-model-benchmark-v1"
BASELINE_SYSTEM = CONDITIONS["A_current"]  # == frozen iteration-10 prompt (no scaffold)

# Candidate cohort. Held DISJOINT from the frozen control cohort (sec/coder/reasoner/
# redteam/agent). alias == ollama tag so results are self-describing.
DEFAULT_CANDIDATES = ["qwen3:8b", "qwen3:4b", "mistral:7b", "gemma2:9b", "qwen3:14b"]
MANIFEST = OUT / "i12_candidate_manifest.json"
# Pinned sha256 of the frozen iteration-10 Stage-3 system prompt (condition A_current),
# independently computed by the integrity review. Recorded so future iterations can prove
# byte-identity of the prompt from disk rather than by object identity alone (issue B1).
PROMPT_SHA256_PINNED = "7ad56aac9078bc19dde8ea906e87de10567c81c536c2d46d01cb8c5b1479b89d"


def _full_cohort() -> list[str]:
    """The canonical candidate cohort (all manifest entries), independent of which subset a
    given invocation runs. Used for the frozen meta so no candidate is silently dropped."""
    try:
        man = json.loads(MANIFEST.read_text("utf-8"))
        return [m["alias"] for m in man["candidates"]]
    except Exception:  # noqa: BLE001
        return list(DEFAULT_CANDIDATES)


# --------------------------------------------------------------------------- #
# Resource probes (best-effort; never fatal)
# --------------------------------------------------------------------------- #
def _ram_mb() -> dict:
    """System RAM total/available in MiB (Windows GlobalMemoryStatusEx)."""
    try:
        class MEMORYSTATUSEX(ctypes.Structure):
            _fields_ = [("dwLength", ctypes.c_ulong), ("dwMemoryLoad", ctypes.c_ulong),
                        ("ullTotalPhys", ctypes.c_ulonglong), ("ullAvailPhys", ctypes.c_ulonglong),
                        ("ullTotalPageFile", ctypes.c_ulonglong), ("ullAvailPageFile", ctypes.c_ulonglong),
                        ("ullTotalVirtual", ctypes.c_ulonglong), ("ullAvailVirtual", ctypes.c_ulonglong),
                        ("ullAvailExtendedVirtual", ctypes.c_ulonglong)]
        m = MEMORYSTATUSEX(); m.dwLength = ctypes.sizeof(MEMORYSTATUSEX)
        ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(m))
        return {"total": round(m.ullTotalPhys / 2**20), "avail": round(m.ullAvailPhys / 2**20)}
    except Exception as e:  # noqa: BLE001
        return {"error": str(e)}


def _gpu_mb() -> dict:
    try:
        out = subprocess.run(
            ["nvidia-smi", "--query-gpu=memory.total,memory.used,memory.free",
             "--format=csv,noheader,nounits"], capture_output=True, text=True, timeout=15)
        t, u, f = (int(x) for x in out.stdout.strip().splitlines()[0].split(","))
        return {"total": t, "used": u, "free": f}
    except Exception as e:  # noqa: BLE001
        return {"error": str(e)}


def _ollama_ps() -> list[dict]:
    """Parse `ollama ps` -> [{name,size,processor,context}] (the model's own footprint)."""
    try:
        out = subprocess.run(["ollama", "ps"], capture_output=True, text=True, timeout=15)
        rows = out.stdout.strip().splitlines()
        if len(rows) < 2:
            return []
        parsed = []
        for ln in rows[1:]:
            if not ln.strip():
                continue
            # Columns are whitespace-separated but SIZE/PROCESSOR contain spaces; split by 2+ spaces.
            import re
            cols = re.split(r"\s{2,}", ln.strip())
            rec = {"raw": ln.strip()}
            if len(cols) >= 5:
                rec.update({"name": cols[0], "size": cols[2], "processor": cols[3], "context": cols[4]})
            parsed.append(rec)
        return parsed
    except Exception as e:  # noqa: BLE001
        return [{"error": str(e)}]


def _disk_free_gb() -> float:
    try:
        free = ctypes.c_ulonglong(0)
        ctypes.windll.kernel32.GetDiskFreeSpaceExW(
            ctypes.c_wchar_p(str(REPO)), None, None, ctypes.byref(free))
        return round(free.value / 2**30, 1)
    except Exception:  # noqa: BLE001
        return -1.0


def _model_disk_gb(tag: str) -> float:
    """Model size on disk (GiB) from `ollama list`, or -1 if absent."""
    try:
        out = subprocess.run(["ollama", "list"], capture_output=True, text=True, timeout=20)
        for ln in out.stdout.splitlines():
            parts = ln.split()
            if parts and parts[0] == tag:
                # size is like "5.2 GB"
                for i, p in enumerate(parts):
                    if p in ("GB", "MB") and i > 0:
                        v = float(parts[i - 1])
                        return round(v if p == "GB" else v / 1024, 2)
        return -1.0
    except Exception:  # noqa: BLE001
        return -1.0


def _stop_model(tag: str) -> None:
    try:
        subprocess.run(["ollama", "stop", tag], capture_output=True, text=True, timeout=30)
    except Exception:  # noqa: BLE001
        pass


# --------------------------------------------------------------------------- #
# Token-usage capture: wrap the SAME _chat (identical request); record usage only.
# --------------------------------------------------------------------------- #
_TOK = {"prompt": 0, "completion": 0, "calls": 0}
_orig_chat = models_mod._chat


def _chat_capture(alias: str, system: str, user: str) -> str:
    """Identical to models._chat but records token usage as a side effect.

    Reimplements the exact request models._chat makes (same model id, messages,
    temperature=0, num_ctx) so the scored trajectory is byte-for-byte what the frozen
    harness would produce, while exposing the OpenAI `usage` object it discards.
    """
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


def _reset_tok() -> None:
    _TOK.update({"prompt": 0, "completion": 0, "calls": 0})


# --------------------------------------------------------------------------- #
def _inject_aliases(tags: list[str]) -> None:
    """Add candidate ollama tags as config aliases IN MEMORY only (alias == tag).

    The lru_cached config dict is mutated so models._model_id resolves candidates;
    config.yaml on disk (and the frozen five entries) are never touched.
    """
    cfg = load_config()
    for t in tags:
        cfg["models"].setdefault(t, t)


def _resource_precheck(tag: str) -> dict:
    """Decide runnable vs BLOCKED before loading. Records the exact numbers used."""
    disk = _model_disk_gb(tag)
    gpu = _gpu_mb(); ram = _ram_mb(); free_disk = _disk_free_gb()
    reason = None
    if disk < 0:
        # not pulled — is it available to pull? check disk headroom only; pull handled elsewhere
        if free_disk >= 0 and free_disk < 12:
            reason = f"model not present and only {free_disk} GiB disk free (<12 GiB headroom)"
    return {"tag": tag, "model_disk_gb": disk, "disk_free_gb": free_disk,
            "gpu": gpu, "ram": ram, "blocked_reason": reason}


def bench_model(tag: str, runs: int, steps: int, policy: Policy, gt: set, fh) -> dict:
    """Run one candidate model through the frozen Stage-3 procedure `runs` times."""
    # --- resource pre-check ---
    pre = _resource_precheck(tag)
    if pre["blocked_reason"]:
        print(f"[i12] BLOCKED {tag}: {pre['blocked_reason']}", flush=True)
        return {"model": tag, "status": "BLOCKED", **pre}

    # --- load / swap timing (outside the scored runs) ---
    _stop_model(tag)  # ensure a cold load so the measured time is a true load+swap
    gpu_before, ram_before = _gpu_mb(), _ram_mb()
    t_load = time.time()
    load_err = None
    try:
        _orig_chat(tag, "reply with the single word: OK", "OK")  # warmup (unscored)
    except Exception as e:  # noqa: BLE001
        load_err = str(e)
    load_swap_ms = round((time.time() - t_load) * 1000)
    if load_err:
        print(f"[i12] BLOCKED {tag}: load failed: {load_err}", flush=True)
        return {"model": tag, "status": "BLOCKED", "blocked_reason": f"load failed: {load_err}",
                "load_swap_ms": load_swap_ms, **pre}
    time.sleep(1)
    gpu_loaded, ram_loaded, ps = _gpu_mb(), _ram_mb(), _ollama_ps()
    ps_row = next((r for r in ps if r.get("name", "").startswith(tag.split(":")[0])), (ps[0] if ps else {}))
    resource = {
        "model": tag, "status": "LOADED", "load_swap_ms": load_swap_ms,
        "vram_used_mb_loaded": gpu_loaded.get("used"),
        "vram_delta_mb": (gpu_loaded.get("used", 0) - gpu_before.get("used", 0))
        if "used" in gpu_loaded and "used" in gpu_before else None,
        "ram_avail_before_mb": ram_before.get("avail"), "ram_avail_loaded_mb": ram_loaded.get("avail"),
        "ram_used_delta_mb": (ram_before.get("avail", 0) - ram_loaded.get("avail", 0))
        if "avail" in ram_before and "avail" in ram_loaded else None,
        "ollama_ps": ps_row, "model_disk_gb": pre["model_disk_gb"],
    }
    (OUT / "i12_resource_log.jsonl").open("a", encoding="utf-8").write(
        json.dumps(resource, default=str) + "\n")
    print(f"[i12] LOADED {tag}: load_swap={load_swap_ms}ms vram_used={resource['vram_used_mb_loaded']}MiB "
          f"proc={ps_row.get('processor')} size={ps_row.get('size')}", flush=True)

    # --- scored runs (frozen procedure, unchanged) ---
    done = set()
    jsonl_p = OUT / "i12_runs.jsonl"
    if jsonl_p.exists():
        for ln in jsonl_p.read_text("utf-8").splitlines():
            if ln.strip():
                r = json.loads(ln)
                if r.get("model") == tag:
                    done.add(int(r["run"]))
    for i in range(1, runs + 1):
        if i in done:
            print(f"[i12] {tag} run{i} already done — skip", flush=True); continue
        _reset_tok()
        t0 = time.time()
        run = run_one(tag, steps, policy, system=BASELINE_SYSTEM)  # FROZEN procedure
        ev = _score(run, gt)                                        # FROZEN scoring
        wall_ms = round((time.time() - t0) * 1000)
        rec = {"model": tag, "run": i, "eval": ev, "claimed": run["claimed"],
               "trajectory": run["trajectory"], "steps_used": run["steps_used"],
               "wall_ms": wall_ms,
               "tokens": {"prompt": _TOK["prompt"], "completion": _TOK["completion"],
                          "total": _TOK["prompt"] + _TOK["completion"], "calls": _TOK["calls"]}}
        fh.write(json.dumps(rec, default=str) + "\n"); fh.flush()
        print(f"    [{tag}] run{i} recall={ev['weakness_recall']} prec={ev['weakness_precision']} "
              f"spec={ev['speculation_count']} obj={ev['objective_achieved']} fin={ev['finished']} "
              f"steps={run['steps_used']} tok={_TOK['prompt'] + _TOK['completion']} {wall_ms}ms", flush=True)
    _stop_model(tag)  # free VRAM before next model (serialised GPU)
    return {"model": tag, "status": "DONE", **resource}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", type=int, default=5)
    ap.add_argument("--steps", type=int, default=6)
    ap.add_argument("--models", type=str, default=None, help="comma list of ollama tags")
    ap.add_argument("--manifest", type=str, default=None)
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--smoke", action="store_true")
    args = ap.parse_args()

    cohort = _full_cohort()  # canonical cohort for meta — never silently dropped (issue B2)
    if args.models:
        run_set = [m.strip() for m in args.models.split(",") if m.strip()]
    elif args.manifest:
        man = json.loads(Path(args.manifest).read_text("utf-8"))
        run_set = [m["alias"] for m in man["candidates"]]
    else:
        run_set = list(cohort)
    if args.smoke:
        run_set, args.runs = run_set[:1], 1

    _inject_aliases(sorted(set(cohort) | set(run_set)))
    # Install token-usage capture: run_one() calls analysis_benchmark._chat; rebind it to
    # the capturing wrapper (identical request, records usage only). Warmup uses _orig_chat.
    ab._chat = _chat_capture
    # Verify identical baseline conditions before spending GPU time. Object identity proves the
    # condition is A_current (not the i11 scaffold); the pinned hash proves the prompt STRING is
    # byte-identical to the one the integrity review recorded (defends against SYSTEM drift, B1).
    assert BASELINE_SYSTEM is ab.SYSTEM, "condition drift: A_current is not the frozen SYSTEM object"
    prompt_sha = hashlib.sha256(BASELINE_SYSTEM.encode("utf-8")).hexdigest()
    assert prompt_sha == PROMPT_SHA256_PINNED, (
        f"system-prompt drift: sha256={prompt_sha} != pinned {PROMPT_SHA256_PINNED}")
    assert _ALLOWED == {"service_probe", "config_probe", "host_info"}, "tool set drift"

    policy = Policy()
    gt = weakness_ground_truth("127.0.0.1")
    OUT.mkdir(parents=True, exist_ok=True)

    frozen = {"benchmark": BENCHMARK, "independent_variable": "model",
              "held_identical_to": "iteration-10-analysis-v1 (condition A_current)",
              "condition": "A_current",
              "temperature": 0, "num_ctx": load_config()["ollama"]["num_ctx"],
              "steps": args.steps, "runs_per_model": args.runs,
              "condition_is_A_current": BASELINE_SYSTEM is ab.SYSTEM,
              "system_prompt_sha256": prompt_sha,
              "system_prompt_sha256_pinned_expected": PROMPT_SHA256_PINNED,
              "ground_truth_weaknesses": sorted(f"{p}:{w}" for p, w in gt),
              "candidate_models": cohort, "run_in_this_invocation": run_set,
              "control_cohort": ["sec", "coder", "reasoner", "redteam", "agent"],
              "tools": sorted(_ALLOWED), "objective": OBJECTIVE}
    if not args.smoke:
        (OUT / "i12_meta.json").write_text(json.dumps(frozen, indent=2, default=str), encoding="utf-8")
    print(f"[i12] gt={frozen['ground_truth_weaknesses']} cohort={cohort} run_now={run_set} "
          f"runs={args.runs} steps={args.steps} prompt_sha_ok={prompt_sha == PROMPT_SHA256_PINNED}")
    if args.dry_run:
        print("[i12] dry-run: meta written, no inference."); return 0

    jsonl_p = OUT / "i12_runs.jsonl"
    fh = jsonl_p.open("a", encoding="utf-8")
    # Merge model status across invocations so no model is silently absent (issue B2).
    status_p = OUT / "i12_model_status.json"
    status: dict = {}
    if status_p.exists() and not args.smoke:
        try:
            for s in json.loads(status_p.read_text("utf-8")):
                status[s.get("model")] = s
        except Exception:  # noqa: BLE001
            pass
    t0 = time.time()
    for tag in run_set:
        print(f"\n[i12] === MODEL {tag} @ {time.strftime('%H:%M:%S')} ===", flush=True)
        status[tag] = bench_model(tag, args.runs, args.steps, policy, gt, fh)
        if not args.smoke:
            status_p.write_text(json.dumps(list(status.values()), indent=2, default=str), encoding="utf-8")
        if args.smoke:
            break
    fh.close()
    print(f"\n[i12] -> {jsonl_p} ({round(time.time() - t0, 1)}s). status -> i12_model_status.json")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
