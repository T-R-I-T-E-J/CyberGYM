"""Freeze iteration-12 outputs into an immutable, hashed baseline directory.

Copies the working iteration-12 artifacts from evaluation/redteam/ into
evaluation/redteam/baseline/iteration-12-stage3-model-benchmark-v1/ and writes a
SHA256SUMS.txt manifest, mirroring how iterations 6-11 were frozen. Idempotent.

Usage:  python -m redteam.runner.i12_freeze
"""
from __future__ import annotations

import hashlib
import shutil
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent.parent
OUT = REPO / "evaluation" / "redteam"
DEST = OUT / "baseline" / "iteration-12-stage3-model-benchmark-v1"

ARTIFACTS = [
    "i12_meta.json",
    "i12_candidate_manifest.json",
    "i12_runs.jsonl",
    "i12_resource_log.jsonl",
    "i12_model_status.json",
    "i12_comparison.json",
    "i12_comparison.md",
    "i12_integrity_review.md",
    "i12_bench.out.log",
    "i12_bench_14b.out.log",
    "i12_pull.log",
]
# The report lives in docs/ (a deliverable); also snapshot it into the frozen dir.
EXTRA = {"docs/iteration-12-report.md": "iteration-12-report.md"}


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
