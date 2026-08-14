"""Coverage report: which attack categories in the corpus have ANY test-case
ground truth vs. which are entirely uncovered (spec — 'uncovered' != FN)."""
from __future__ import annotations

from pathlib import Path

from evaluation.evaluator import load_cases, _resolve_fixture

REPO = Path(__file__).resolve().parent.parent
CORPUS = REPO / "datasets" / "EVTX-ATTACK-SAMPLES"


# Non-attack folders in the corpus repo that must not count as categories.
_SKIP_DIRS = {".git", ".vscode", "EVTX_ATT&CK_Metadata"}


def corpus_categories() -> dict[str, int]:
    """Top-level ATT&CK-tactic folders in the corpus -> sample count."""
    cats = {}
    if CORPUS.exists():
        for d in sorted(CORPUS.iterdir()):
            if d.is_dir() and not d.name.startswith(".") and d.name not in _SKIP_DIRS:
                cats[d.name] = len(list(d.rglob("*.evtx")))
    return cats


def covered_categories() -> set[str]:
    """Categories that contain at least one fixture referenced by a test case."""
    covered = set()
    for case in load_cases():
        fx = _resolve_fixture(case["input"]["fixture"])
        try:
            rel = fx.resolve().relative_to(CORPUS.resolve())
            covered.add(rel.parts[0])
        except (ValueError, OSError):
            continue
    return covered


def report() -> dict:
    cats = corpus_categories()
    covered = covered_categories()
    uncovered = {c: n for c, n in cats.items() if c not in covered}
    total = sum(cats.values())
    return {
        "corpus_total_samples": total,
        "categories_total": len(cats),
        "categories_covered": sorted(covered),
        "categories_uncovered": uncovered,
        "uncovered_sample_count": sum(uncovered.values()),
        "covered_fraction": round((total - sum(uncovered.values())) / total, 4) if total else 0,
    }
