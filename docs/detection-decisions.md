# Detection Rule Decisions (Phase 0.5, Iteration 3)

## DEC-001 — GPO Modification false positive (FP-GPO-001)

### Investigation (evidence, not assumption)
Compared the malicious GPO events (ACL_ForcePwd sample, 22× EventID 5136) against the benign
fixture (legitimate admin GPO change):

| Field | Malicious (ACL sample) | Benign (admin change) |
|---|---|---|
| ObjectClass | groupPolicyContainer (22/22) | groupPolicyContainer |
| AttributeLDAPDisplayName | versionNumber (22/22) | versionNumber |
| OperationType | %%14674 / %%14675 (add/delete pairs) | %%14674 |
| **SubjectUserName** | **bob** (regular user) | **domain-admin** |

**Finding:** the malicious and benign events are *field-identical* except for the actor. A GPO edit
always bumps `versionNumber`; that attribute alone carries **no** malicious signal. The only available
discriminator in this telemetry is **who** made the change.

### Decision — Option A (narrow via actor) + Option B (severity ceiling)
- **Option A:** the rule fires only when the modifying actor is **not** an authorized GPO administrator
  (an environment allowlist). Legitimate admins editing GPOs no longer alert.
- **Option B:** severity stays **SUSPICIOUS** (level: medium), not MALICIOUS — an unauthorized GPO edit
  is worth investigating, but `versionNumber` changes do not *prove* a malicious payload was pushed.

Rejected: deleting the rule (loses a real T1484.001 signal); raising severity (worsens the FP);
adding arbitrary conditions (no field evidence supports them — versionNumber is the only attribute seen).

### Why an allowlist is evidence-driven, not overfitting
The data proves the actor is the *only* discriminator, so an authorized-admin allowlist is the correct
mechanism — it is standard practice to baseline GPO administrators. To show it generalizes (not tuned to
one fixture), the GPO test matrix includes multiple unauthorized actors (`bob`, `eve`, `mallory`) that
all fire, a second authorized account (`svc-gpmgmt`) that does not, and a missing-actor case that
fail-safes to SUSPICIOUS (unknown ≠ trusted).

### Trade-off / residual risk
- A malicious *authorized* admin (or a compromised admin account) is **not** detected — this is an
  accepted, documented limit of single-event GPO telemetry. Catching it needs SYSVOL/gPCMachineExtension
  correlation, which is out of scope for Iteration 3 and recorded as a coverage gap.
- The allowlist is **environment-specific config**; the shipped values are examples to be customized.

## DEC-002 — SPN-added false positive (same class as DEC-001)

The false-positive suite exposed the same over-broad pattern in the SPN-added rule: it fired on a
**legitimate** SPN registration on a *computer* account. Evidence-driven discriminator: service SPNs
normally live on **computer/gMSA** accounts; an SPN written to a **user** object is the targeted
Kerberoasting-setup signature (T1558.003). Fix: exclude `ObjectClass: computer` from the rule. Verified:
SPN on a computer → BENIGN; SPN on a user → SUSPICIOUS. Same reasoning discipline as DEC-001, applied
consistently across rules (this is why the per-rule FP matrix matters — it finds the pattern everywhere).

## DEC-003 — Kerberoasting legitimate-RC4 false positive (Iteration 4 defensive fix)

Documented residual from Iteration 3: a single RC4 service ticket (EventID 4769, 0x17) is a weak
signal — legacy apps still negotiate RC4 — so the per-event rule false-positived on a legitimate
legacy app (`FP-KERB-002`). Fix: the rule now aggregates and fires only on **>= 3 distinct RC4
service names** (the roasting-sweep signature). A legacy app hitting one service stays BENIGN; an
attacker roasting many SPNs fires SUSPICIOUS. Residual: an environment with 3+ legacy RC4 services
could still FP — documented, acceptable, and better than per-event.

## Coverage policy (Iteration 3)
A corpus sample is a **false negative only** when a test case's ground truth says the current rules were
expected to detect it. All other undetected samples are **uncovered** — we make no detection claim about
them. Uncovered attack tactics (Lateral Movement, Privilege Escalation, Defense Evasion, Execution,
Persistence, Discovery, C2) are explicitly **out of current scope**; adding rules for them is a future
iteration, not a bug in this one.
