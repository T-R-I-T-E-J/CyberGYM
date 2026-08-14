"""Freeze iteration-14 outputs into an immutable, hashed baseline directory.

Mirrors the i12/i13 freeze. Copies working i14 artifacts + source snapshots into
evaluation/redteam/baseline/iteration-14-stage3-rule-retrieval-v1/ with a SHA256SUMS.txt.
Idempotent.  Usage:  python -m redteam.runner.i14_freeze
"""
from __future__ import annotations

import hashlib
import shutil
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent.parent
OUT = REPO / "evaluation" / "redteam"
DEST = OUT / "baseline" / "iteration-14-stage3-rule-retrieval-v1"

ARTIFACTS = [
    "i14_meta.json", "i14_runs.jsonl", "i14_live_evidence.json", "i14_resource_log.jsonl",
    "i14_model_status.json", "i14_comparison.json", "i14_comparison.md",
    "i14_integrity_review.md", "i14_leakage_audit.md",
]
EXTRA = {
    "docs/iteration-14-report.md": "iteration-14-report.md",
    "redteam/analysis/knowledge_corpus.json": "src_knowledge_corpus.json",
    "redteam/analysis/retriever.py": "src_retriever.py",
    "redteam/analysis/i14_eval_cases.py": "src_i14_eval_cases.py",
    "redteam/analysis/i14_canon.py": "src_i14_canon.py",
    "redteam/evaluator/retrieval_eval.py": "src_retrieval_eval.py",
    "redteam/runner/analysis_bench_i14.py": "src_analysis_bench_i14.py",
    "tests/test_i14_retrieval.py": "src_test_i14_retrieval.py",
}


def _sha256(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def main() -> int:
    DEST.mkdir(parents=True, exist_ok=True)
    lines = []
    for name in ARTIFACTS:
        src = OUT / name
        if not src.exists():
            print(f"[freeze] SKIP missing {name}"); continue
        shutil.copy2(src, DEST / name)
        lines.append(f"{_sha256(DEST / name)}  {name}")
        print(f"[freeze] {name} ({(DEST/name).stat().st_size} bytes)")
    for rel, name in EXTRA.items():
        src = REPO / rel
        if not src.exists():
            print(f"[freeze] SKIP missing {rel}"); continue
        shutil.copy2(src, DEST / name)
        lines.append(f"{_sha256(DEST / name)}  {name}")
        print(f"[freeze] {name} ({(DEST/name).stat().st_size} bytes)")
    (DEST / "SHA256SUMS.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"[freeze] wrote {DEST/'SHA256SUMS.txt'} ({len(lines)} files)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
