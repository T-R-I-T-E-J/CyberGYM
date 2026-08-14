"""Make pipeline/, contracts/, evaluation/ importable in tests."""
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
for p in (REPO, REPO / "pipeline"):
    sys.path.insert(0, str(p))

DATASETS = REPO / "datasets" / "EVTX-ATTACK-SAMPLES"
DCSYNC = DATASETS / "Credential Access" / "CA_DCSync_4662.evtx"
