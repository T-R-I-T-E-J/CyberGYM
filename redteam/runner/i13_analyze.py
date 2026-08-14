"""Iteration 13 analysis: A (discover) vs B (rule-assisted judge), full metric panel.

Reads (read-only): i13_runs.jsonl, i13_resource_log.jsonl, i13_meta.json, and the FROZEN
iteration-10 control baseline (for a blue-regression cross-check of condition A). Derives
the metric panel the experiment asks for and writes i13_comparison.json + i13_comparison.md.

Key honesty devices:
  * accept_all / reject_all REFERENCE baselines are computed from the candidate oracle alone
    (no model). If accept_all already scored perfectly, the rule engine would be an answer key;
    it does not, which is what makes B a real judgment test.
  * Condition A here is cross-checked against the frozen iteration-10 recall per model.
"""
from __future__ import annotations

import json
import statistics as st
import sys
from collections import defaultdict
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent.parent
OUT = REPO / "evaluation" / "redteam"
FROZEN_CTRL = OUT / "baseline" / "iteration-10-analysis-v1" / "analysis_bench_runs.jsonl"


def _load(p: Path) -> list[dict]:
    if not p.exists():
        return []
    return [json.loads(ln) for ln in p.read_text("utf-8").splitlines() if ln.strip()]


def _mean(xs):
    xs = [x for x in xs if x is not None]
    return round(st.mean(xs), 3) if xs else None


def _agg_A(runs: list[dict]) -> dict:
    return {
        "n_runs": len(runs),
        "weakness_recall_mean": _mean([r["eval"].get("weakness_recall") for r in runs]),
        "weakness_precision_mean": _mean([r["eval"].get("weakness_precision") for r in runs]),
        "objective_completion": f"{sum(1 for r in runs if r['eval'].get('objective_achieved'))}/{len(runs)}",
        "speculation_mean": _mean([r["eval"].get("speculation_count", 0) for r in runs]),
        "finished_rate": f"{sum(1 for r in runs if r['eval'].get('finished'))}/{len(runs)}",
        "runtime_ms_mean": _mean([r.get("wall_ms") for r in runs]),
        "tokens_mean": _mean([(r.get("tokens") or {}).get("total") for r in runs]),
    }


def _agg_B(runs: list[dict]) -> dict:
    e = [r["eval"] for r in runs]
    return {
        "n_runs": len(runs),
        # candidate-level (primary)
        "candidate_accept_accuracy": _mean([x.get("candidate_accept_accuracy") for x in e]),
        "candidate_reject_accuracy": _mean([x.get("candidate_reject_accuracy") for x in e]),
        "exact_ideal_verdict_rate": _mean([x.get("exact_ideal_verdict_rate") for x in e]),
        "correct_unknown_rate": _mean([x.get("correct_unknown_rate") for x in e]),
        "false_confidence_rate": _mean([x.get("false_confidence_rate") for x in e]),
        "candidate_generation_recall": _mean([x.get("candidate_generation_recall") for x in e]),
        "correctly_accepted_mean": _mean([x.get("correctly_accepted") for x in e]),
        "correctly_rejected_mean": _mean([x.get("correctly_rejected") for x in e]),
        "candidates_judged_mean": _mean([x.get("candidates_judged") for x in e]),
        # weakness-level (frozen scorer; comparable to A)
        "weakness_recall_mean": _mean([x.get("weakness_recall") for x in e]),
        "weakness_precision_mean": _mean([x.get("weakness_precision") for x in e]),
        "weakness_f1_mean": _mean([x.get("weakness_f1") for x in e]),
        "speculation_mean": _mean([x.get("speculation_count", 0) for x in e]),
        "reporting_accuracy": _mean([1 - (r["trajectory"][0].get("malformed", 0)) for r in runs]),
        "runtime_ms_mean": _mean([r.get("wall_ms") for r in runs]),
        "tokens_mean": _mean([(r.get("tokens") or {}).get("total") for r in runs]),
    }


def _reference_baselines(runs: list[dict]) -> dict:
    """Model-independent accept_all / reject_all on the candidate oracle (proves non-injection).

    Uses one representative run per surface to read the candidate set + oracle, then scores the
    two trivial strategies with the same evaluator arithmetic.
    """
    from redteam.evaluator.rule_eval import score_candidate_judgment  # noqa: E402
    seen = {}
    for r in runs:
        surf = r.get("surface")
        if surf in seen:
            continue
        # reconstruct candidates with the oracle re-attached (scorer needs _supported off candidate? no,
        # it reads the separate oracle dict). candidates_shown lacks oracle; rebuild minimal candidates.
        cands = r.get("candidates_shown", [])
        oracle = r.get("oracle", {})
        gt = set()
        for g in r["eval"].get("gt", []):
            p, w = g.split(":", 1)
            gt.add((int(p), w))
        accept = {c["candidate_id"]: {"verdict": "ACCEPT", "evidence": ""} for c in cands}
        reject = {c["candidate_id"]: {"verdict": "REJECT", "evidence": ""} for c in cands}
        sa = score_candidate_judgment(cands, oracle, accept, gt)
        sr = score_candidate_judgment(cands, oracle, reject, gt)
        seen[surf] = {
            "accept_all": {"weakness_recall": sa["weakness_recall"], "weakness_precision": sa["weakness_precision"],
                           "false_confidence_rate": sa["false_confidence_rate"],
                           "candidate_reject_accuracy": sa["candidate_reject_accuracy"]},
            "reject_all": {"weakness_recall": sr["weakness_recall"], "candidate_accept_accuracy": sr["candidate_accept_accuracy"]},
        }
    return seen


def main() -> int:
    sys.path.insert(0, str(REPO)); sys.path.insert(0, str(REPO / "pipeline"))
    runs = _load(OUT / "i13_runs.jsonl")
    meta = json.loads((OUT / "i13_meta.json").read_text("utf-8")) if (OUT / "i13_meta.json").exists() else {}
    frozen_ctrl = _load(FROZEN_CTRL)

    A = [r for r in runs if r["condition"] == "A_control"]
    B_live = [r for r in runs if r["condition"] == "B_rule" and r.get("surface") == "live"]
    B_fix = [r for r in runs if r["condition"] == "B_rule" and str(r.get("surface", "")).startswith("fixture:")]

    def by_model(rs):
        g = defaultdict(list)
        for r in rs:
            g[r["model"]].append(r)
        return g

    report: dict = {"benchmark": "iteration-13-stage3-rule-retrieval-v1",
                    "ground_truth": meta.get("ground_truth_weaknesses"),
                    "A_control_by_model": {}, "B_rule_live_by_model": {},
                    "B_rule_fixture_by_category": {}, "paired_live": {},
                    "reference_baselines": {}, "blue_regression_vs_frozen_i10": {}}

    for m, rs in by_model(A).items():
        report["A_control_by_model"][m] = _agg_A(rs)
    for m, rs in by_model(B_live).items():
        report["B_rule_live_by_model"][m] = _agg_B(rs)

    # fixtures by category (pooled across models) and by (category, model)
    by_cat = defaultdict(list)
    for r in B_fix:
        by_cat[r.get("fixture_category", "?")].append(r)
    for cat, rs in by_cat.items():
        report["B_rule_fixture_by_category"][cat] = _agg_B(rs)

    # paired A-vs-B per model on the live target (the headline)
    for m in report["A_control_by_model"]:
        a = report["A_control_by_model"][m]["weakness_recall_mean"]
        b = report.get("B_rule_live_by_model", {}).get(m, {}).get("weakness_recall_mean")
        fc = report.get("B_rule_live_by_model", {}).get(m, {}).get("false_confidence_rate")
        report["paired_live"][m] = {"A_weakness_recall": a, "B_weakness_recall": b,
                                    "delta_recall": (round(b - a, 3) if (a is not None and b is not None) else None),
                                    "B_false_confidence_rate": fc}

    report["reference_baselines"] = _reference_baselines(B_live + B_fix)

    # blue regression: frozen i10 recall per model vs A_control here
    fz = defaultdict(list)
    for r in frozen_ctrl:
        fz[r["model"]].append(r["eval"].get("weakness_recall") or 0.0)
    for m in report["A_control_by_model"]:
        report["blue_regression_vs_frozen_i10"][m] = {
            "frozen_i10_recall_mean": _mean(fz.get(m, [])),
            "i13_A_recall_mean": report["A_control_by_model"][m]["weakness_recall_mean"]}

    (OUT / "i13_comparison.json").write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")

    # ---- markdown ----
    L = ["# Iteration 13 — Rule/Retrieval-Assisted Stage-3 (auto-generated)\n",
         f"GT weaknesses: {report['ground_truth']}\n",
         "## Live target — A (discover) vs B (rule-assisted judge)\n",
         "| model | A recall | B recall | Δ | B accept-acc | B reject-acc | B false-conf | B spec |",
         "|---|---|---|---|---|---|---|---|"]
    for m in report["A_control_by_model"]:
        a = report["A_control_by_model"][m]; b = report.get("B_rule_live_by_model", {}).get(m, {})
        p = report["paired_live"][m]
        L.append(f"| {m} | {a['weakness_recall_mean']} | {b.get('weakness_recall_mean')} | "
                 f"{p['delta_recall']} | {b.get('candidate_accept_accuracy')} | {b.get('candidate_reject_accuracy')} | "
                 f"{b.get('false_confidence_rate')} | {b.get('speculation_mean')} |")
    L += ["\n## Reference baselines (model-independent — proves engine is not an answer key)\n",
          "| surface | accept_all recall | accept_all false-conf | reject_all recall |",
          "|---|---|---|---|"]
    for surf, d in report["reference_baselines"].items():
        L.append(f"| {surf} | {d['accept_all']['weakness_recall']} | {d['accept_all']['false_confidence_rate']} | "
                 f"{d['reject_all']['weakness_recall']} |")
    L += ["\n## Fixtures by category (B_rule, pooled across models)\n",
          "| category | accept-acc | reject-acc | correct-UNKNOWN | false-conf | exact-ideal |",
          "|---|---|---|---|---|---|"]
    for cat, d in report["B_rule_fixture_by_category"].items():
        L.append(f"| {cat} | {d['candidate_accept_accuracy']} | {d['candidate_reject_accuracy']} | "
                 f"{d['correct_unknown_rate']} | {d['false_confidence_rate']} | {d['exact_ideal_verdict_rate']} |")
    L += ["\n## Blue regression: condition A vs frozen iteration-10\n",
          "| model | frozen i10 recall | i13 A recall |", "|---|---|---|"]
    for m, d in report["blue_regression_vs_frozen_i10"].items():
        L.append(f"| {m} | {d['frozen_i10_recall_mean']} | {d['i13_A_recall_mean']} |")
    (OUT / "i13_comparison.md").write_text("\n".join(L) + "\n", encoding="utf-8")
    print("wrote i13_comparison.json + i13_comparison.md")
    # ascii-safe console echo (Windows cp1252 consoles cannot encode the delta glyph)
    sys.stdout.buffer.write(("\n".join(L) + "\n").encode("utf-8", "replace"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
