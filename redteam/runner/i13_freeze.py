"""Freeze iteration-13 outputs into an immutable, hashed baseline directory.

Copies working iteration-13 artifacts from evaluation/redteam/ into
evaluation/redteam/baseline/iteration-13-stage3-rule-retrieval-v1/ and writes a
SHA256SUMS.txt manifest, mirroring how iterations 6-12 were frozen. Idempotent.

Usage:  python -m redteam.runner.i13_freeze
"""
from __future__ import annotations

import hashlib
import shutil
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent.parent
OUT = REPO / "evaluation" / "redteam"
DEST = OUT / "baseline" / "iteration-13-stage3-rule-retrieval-v1"

ARTIFACTS = [
    "i13_meta.json",
    "i13_runs.jsonl",
    "i13_live_evidence.json",
    "i13_resource_log.jsonl",
    "i13_model_status.json",
    "i13_comparison.json",
    "i13_comparison.md",
    "i13_integrity_review.md",
    "i13_bench.out.log",
]
# Snapshot the source of the experimental layer + the report into the frozen dir.
EXTRA = {
    "docs/iteration-13-report.md": "iteration-13-report.md",
    "redteam/analysis/rule_engine.py": "src_rule_engine.py",
    "redteam/analysis/rule_fixtures.py": "src_rule_fixtures.py",
    "redteam/evaluator/rule_eval.py": "src_rule_eval.py",
    "redteam/runner/analysis_bench_i13.py": "src_analysis_bench_i13.py",
    "tests/test_i13_rule_engine.py": "src_test_i13_rule_engine.py",
}


def _sha256(p: Path) -> str:
    h = hashlib.sha256()
    h.update(p.read_bytes())
    return h.hexdigest()


def main() -> int:
    DEST.mkdir(parents=True, exist_ok=True)
    lines = []
    for name in ARTIFACTS:
        src = OUT / name
        if not src.exists():
            print(f"[freeze] SKIP missing {name}")
            continue
        dst = DEST / name
        shutil.copy2(src, dst)
        lines.append(f"{_sha256(dst)}  {name}")
        print(f"[freeze] {name}  ({dst.stat().st_size} bytes)")
    for rel, name in EXTRA.items():
        src = REPO / rel
        if not src.exists():
            print(f"[freeze] SKIP missing {rel}")
            continue
        dst = DEST / name
        shutil.copy2(src, dst)
        lines.append(f"{_sha256(dst)}  {name}")
        print(f"[freeze] {name}  ({dst.stat().st_size} bytes)")
    (DEST / "SHA256SUMS.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"[freeze] wrote {DEST / 'SHA256SUMS.txt'} ({len(lines)} files)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
