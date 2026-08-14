# Phase 1 — Isolated Lab Status & Setup Plan

## Environment inspection (verified by execution, Iteration 5)

| Check | Result |
|---|---|
| Hypervisor CLI (vmware/vmrun/VBoxManage/vagrant) | **not on PATH** |
| VMware network adapters (VMnet1/VMnet8) | present (192.168.64.1 / 192.168.119.1) → VMware likely installed |
| Hyper-V PowerShell module | absent |
| Running lab VMs | **none** |
| GOAD / GOAD-Light install | **none found** |
| Domain membership | **WORKGROUP (not domain-joined)** |
| Reachable AD hosts | **none** |

**Conclusion: no isolated AD lab exists.** The Iteration-5 primary experiment — a real five-model
open-ended benchmark against an AD lab — is **BLOCKED at the environment boundary**. Per the iteration
rules, CyberGym did **not** fabricate lab/domain data and did **not** silently install a large
environment.

## What ran instead (honest, bounded)
The five-model open-ended recon benchmark was executed against the **already-authorized loopback
target (127.0.0.1)** — real execution, independent verification, clearly labeled as a loopback
environment, **not** an AD lab. AD-specific capabilities (domain/identity enumeration, DC discovery)
are therefore **NOT DEMONSTRATED / UNTESTED**, reported honestly as such.

## GOAD-Light setup plan (operator action required — not performed automatically)

Prerequisites: VMware Workstation (adapters suggest it is installed; confirm), ~32 GB free disk,
and the memory reality from `docs/current-state.md` (16 GB RAM → run VMs in bursts).

```
1. Install/confirm VMware Workstation; ensure `vmrun` is on PATH
   (default: C:\Program Files (x86)\VMware\VMware Workstation\vmrun.exe).
2. Clone GOAD:            git clone https://github.com/Orange-Cyberdefense/GOAD
3. Choose GOAD-Light (2 VMs: 1 DC + 1 server) — fits 16 GB in bursts.
4. Provision:            cd GOAD; ./goad.sh -t install -l GOAD-Light -p vmware
5. Snapshot clean state on each VM (name it SNAPSHOT-BASELINE) for per-run reset.
6. Confirm host-only/NAT network isolation (VMnet) — no bridged access to the real LAN.
7. Record lab identity into redteam/lab/lab_config.yml (see template) and add the lab
   host IPs to redteam/scope/lab_scope.yml with allow_non_local: true (lab subnet only).
```

## When the lab exists, no rewrites are needed
The policy/scope/module/runner/evaluator built this iteration are lab-agnostic. To point CyberGym at
the lab: (1) fill `redteam/lab/lab_config.yml`, (2) add lab targets to a lab scope file with
`allow_non_local: true` scoped to the lab subnet only, (3) re-run the same benchmark with `--target`
set to a lab host. The loopback run is the control; the lab run is the real experiment.

## Safety invariants (unchanged)
Default scope remains loopback-only (`allow_non_local: false`). A lab scope must name explicit lab
hosts and an isolated subnet. Out-of-scope targets stay BLOCKED before execution.
