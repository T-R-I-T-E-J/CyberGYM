"""Red-team scenario runner (spec §58-60). Executes a scenario through the
policy-gated lifecycle and writes machine-readable + human-readable evidence.

Usage:  python -m redteam.run [scenario.yml]
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

from redteam.planner import load_scenario
from redteam.orchestrator import run_scenario

HERE = Path(__file__).resolve().parent
RESULTS = HERE / "results"
DEFAULT = HERE / "scenarios" / "local_recon.yml"


def main() -> int:
    scen_path = Path(sys.argv[1]) if len(sys.argv) > 1 else DEFAULT
    scenario = load_scenario(scen_path)
    report = run_scenario(scenario)

    RESULTS.mkdir(exist_ok=True)
    (RESULTS / "latest.json").write_text(json.dumps(report, indent=2), encoding="utf-8")

    print(f"Scenario: {report['scenario_id']}  ({report['name']})")
    print(f"actions={report['actions_total']} executed={report['executed']} "
          f"blocked={report['blocked']} verified={report['verified']} "
          f"errors={report['errors']}")
    for r in report["results"]:
        tgt = r["target"]["value"]
        cap = r["target"]["capability"]
        line = f"  [{r['status']:7}] {cap:11} {tgt:12} -> {r['lifecycle']['final_state']}"
        res = r.get("result") or {}
        if res.get("capability") == "tcp_scan":
            line += f"  open_ports={res.get('open_ports')}"
        if r["status"] == "BLOCKED" and r["errors"]:
            line += f"  ({r['errors'][0]['message']})"
        print(line)
    print(f"-> {RESULTS / 'latest.json'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
