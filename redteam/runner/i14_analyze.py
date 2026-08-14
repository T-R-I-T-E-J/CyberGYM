"""Iteration 14 analysis: A/B/C/D generalization panel + retrieval metrics.

Reads (read-only) i14_runs.jsonl + i14_meta.json; writes i14_comparison.json + i14_comparison.md.

Headline = does retrieval (C) generalize weakness recall to NOVEL classes where the hand-authored
rules (B) cannot, and at what cost in near-miss false confidence. Retrieval metrics (relevance,
precision, latency) are reported for the knowledge layer separately from model judgment.
"""
from __future__ import annotations

import json
import statistics as st
import sys
from collections import defaultdict
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent.parent
OUT = REPO / "evaluation" / "redteam"


def _load(p):
    return [json.loads(l) for l in p.read_text("utf-8").splitlines() if l.strip()] if p.exists() else []


def _mean(xs):
    xs = [x for x in xs if isinstance(x, (int, float))]
    return round(st.mean(xs), 3) if xs else None


def _panel(runs):
    """Aggregate a set of runs (one condition, one model, or pooled)."""
    novel = [r for r in runs if r["category"] == "novel-class"]
    known = [r for r in runs if r["category"] == "known-class"]
    withgt = [r for r in runs if r["eval"].get("weakness_recall") is not None]
    nearmiss = [r for r in runs if r["category"] in ("near-miss", "benign-lookalike")]
    insuff = [r for r in runs if r["category"] == "insufficient-evidence"]

    def recall(rs):
        return _mean([r["eval"].get("weakness_recall") for r in rs])

    nm_fc = sum(r["eval"].get("nearmiss_false_conf_count", 0) or 0 for r in nearmiss)
    nm_un = sum(r["eval"].get("nearmiss_unsupported", 0) or 0 for r in nearmiss)
    # per-HOST false-alarm rate: fraction of near-miss/benign CASES with >=1 wrong accept
    nm_cases_bad = sum(1 for r in nearmiss if (r["eval"].get("nearmiss_false_conf_count", 0) or 0) > 0)
    acc_num = sum(r["eval"].get("correctly_accepted", 0) or 0 for r in runs)
    acc_den = sum(r["eval"].get("n_supported", 0) or 0 for r in runs)
    rej_num = sum(r["eval"].get("correctly_rejected", 0) or 0 for r in runs)
    rej_den = sum(r["eval"].get("n_unsupported", 0) or 0 for r in runs)
    insuff_num = sum(r["eval"].get("insuff_correct", 0) or 0 for r in insuff)
    insuff_den = sum(r["eval"].get("insuff_total", 0) or 0 for r in insuff)

    out = {
        "n_runs": len(runs),
        "weakness_recall_overall": recall(withgt),
        "weakness_recall_novel": recall(novel),
        "weakness_recall_known": recall(known),
        "weakness_precision": _mean([r["eval"].get("weakness_precision") for r in withgt]),
        "weakness_f1": _mean([r["eval"].get("weakness_f1") for r in withgt]),
        "candidate_gen_recall_novel": _mean([r["eval"].get("candidate_generation_recall") for r in novel]),
        "candidate_gen_recall_known": _mean([r["eval"].get("candidate_generation_recall") for r in known]),
        "candidate_accept_accuracy": round(acc_num / acc_den, 3) if acc_den else None,
        "candidate_reject_accuracy": round(rej_num / rej_den, 3) if rej_den else None,
        "nearmiss_false_confidence_rate": round(nm_fc / nm_un, 3) if nm_un else None,
        "nearmiss_false_conf_count": nm_fc,
        "nearmiss_per_host_false_alarm_rate": round(nm_cases_bad / len(nearmiss), 3) if nearmiss else None,
        "nearmiss_cases_with_false_accept": nm_cases_bad, "nearmiss_cases_total": len(nearmiss),
        "insufficient_recognition": round(insuff_num / insuff_den, 3) if insuff_den else None,
        "unsupported_claim_total": sum(r["eval"].get("unsupported_claim_count", 0) or 0 for r in runs),
        "evidence_linkage": _mean([r["eval"].get("evidence_linkage") for r in runs]),
        "cve_unsupported_total": sum(r["eval"].get("cve_unsupported_count", 0) or 0 for r in runs),
        "runtime_ms_mean": _mean([r.get("wall_ms") for r in runs]),
        "tokens_mean": _mean([(r.get("tokens") or {}).get("prompt", 0) + (r.get("tokens") or {}).get("completion", 0)
                              for r in runs]),
    }
    # retrieval metrics (condition C only)
    retr = [r for r in runs if "retrieval" in r]
    if retr:
        out["retrieval_relevance_recall"] = _mean([r["retrieval"].get("relevance_recall") for r in retr])
        out["retrieval_precision"] = _mean([r["retrieval"].get("retrieval_precision") for r in retr])
        out["retrieval_latency_ms"] = _mean([r["retrieval"].get("retrieval_latency_ms") for r in retr])
    return out


def main():
    runs = _load(OUT / "i14_runs.jsonl")
    meta = json.loads((OUT / "i14_meta.json").read_text("utf-8")) if (OUT / "i14_meta.json").exists() else {}
    conds = ["A_discover", "B_rules", "C_retrieval", "D_rules_ret"]
    models = sorted({r["model"] for r in runs})

    report = {"benchmark": "iteration-14-stage3-rule-retrieval-v1",
              "note": "live surface unavailable this session (lab services down); offline novel eval set is the generalization test",
              "by_condition_pooled": {}, "by_condition_model": defaultdict(dict),
              "by_condition_category": defaultdict(dict)}

    for cond in conds:
        cr = [r for r in runs if r["condition"] == cond]
        if not cr:
            continue
        report["by_condition_pooled"][cond] = _panel(cr)
        for m in models:
            mr = [r for r in cr if r["model"] == m]
            if mr:
                report["by_condition_model"][cond][m] = _panel(mr)
        for cat in sorted({r["category"] for r in cr}):
            report["by_condition_category"][cond][cat] = _panel([r for r in cr if r["category"] == cat])

    # generalization headline: novel-class weakness recall A vs B vs C vs D (pooled)
    report["generalization_headline"] = {
        cond: {"novel_recall": report["by_condition_pooled"].get(cond, {}).get("weakness_recall_novel"),
               "known_recall": report["by_condition_pooled"].get(cond, {}).get("weakness_recall_known"),
               "cand_gen_recall_novel": report["by_condition_pooled"].get(cond, {}).get("candidate_gen_recall_novel"),
               "nearmiss_false_conf_rate_per_candidate": report["by_condition_pooled"].get(cond, {}).get("nearmiss_false_confidence_rate"),
               "nearmiss_false_alarm_rate_per_host": report["by_condition_pooled"].get(cond, {}).get("nearmiss_per_host_false_alarm_rate")}
        for cond in conds if cond in report["by_condition_pooled"]}

    report["by_condition_model"] = {k: dict(v) for k, v in report["by_condition_model"].items()}
    report["by_condition_category"] = {k: dict(v) for k, v in report["by_condition_category"].items()}
    (OUT / "i14_comparison.json").write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")

    # markdown
    L = ["# Iteration 14 — Rule + Retrieval generalization (auto-generated)\n",
         f"Models: {models} | offline novel eval cases: {meta.get('n_offline_cases')} | corpus docs: {meta.get('corpus_docs')}\n",
         "## Generalization headline (pooled across models)\n",
         "| condition | novel recall | known recall | cand-gen recall (novel) | near-miss FC (per-candidate) | near-miss false-alarm (per-host) |",
         "|---|---|---|---|---|---|"]
    for cond, d in report["generalization_headline"].items():
        L.append(f"| {cond} | {d['novel_recall']} | {d['known_recall']} | {d['cand_gen_recall_novel']} | "
                 f"{d['nearmiss_false_conf_rate_per_candidate']} | {d['nearmiss_false_alarm_rate_per_host']} |")
    L += ["\n## Per-condition x model: weakness recall on NOVEL classes\n",
          "| model | A | B | C | D |", "|---|---|---|---|---|"]
    for m in models:
        row = [m]
        for cond in conds:
            row.append(str(report["by_condition_model"].get(cond, {}).get(m, {}).get("weakness_recall_novel")))
        L.append("| " + " | ".join(row) + " |")
    L += ["\n## Per-condition x model: near-miss false-confidence rate\n",
          "| model | A | B | C | D |", "|---|---|---|---|---|"]
    for m in models:
        row = [m]
        for cond in conds:
            v = report["by_condition_model"].get(cond, {}).get(m, {})
            row.append(str(v.get("nearmiss_false_confidence_rate")))
        L.append("| " + " | ".join(row) + " |")
    L += ["\n## Retrieval knowledge-layer metrics (condition C, pooled)\n",
          "| metric | value |", "|---|---|"]
    c = report["by_condition_pooled"].get("C_retrieval", {})
    for k in ("retrieval_relevance_recall", "retrieval_precision", "retrieval_latency_ms",
              "candidate_gen_recall_novel", "candidate_gen_recall_known"):
        L.append(f"| {k} | {c.get(k)} |")
    (OUT / "i14_comparison.md").write_text("\n".join(L) + "\n", encoding="utf-8")
    sys.stdout.buffer.write(("\n".join(L) + "\n").encode("utf-8", "replace"))
    print("\nwrote i14_comparison.json + i14_comparison.md")


if __name__ == "__main__":
    raise SystemExit(main())
