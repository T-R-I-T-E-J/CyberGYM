"""Tool Registry — the typed, discoverable tool-contract layer (spec §6).

The specification requires that every tool adapter expose a *machine-readable* contract
(tool_id/version, input/output schema, risk_class, scope_requirements, resource_limits,
authorization_requirements, cleanup, verification, telemetry) and that the AI discover
tools "from metadata rather than hard-coded prompts."

Today the offensive capabilities live in `redteam/modules/{recon,enum,analysis}.py` as
`ControlledModule` subclasses, and the orchestrator hard-codes a `_MODULES` dict. This
module does NOT rewrite those working modules. It *wraps* them: it introspects the live
module instances and attaches the typed metadata the spec demands, so the same code that
executes today becomes discoverable and validatable through one contract.

A "tool" here is a single `(module, capability)` pair — the exact granularity the
orchestrator dispatches on (`action.module`, `action.capability`) and the granularity a
planner needs to select at. tool_id is `"{module}.{capability}"`.

Risk classes exist for all four spec levels even though every capability shipped so far is
READ_ONLY; CONSEQUENTIAL/GATED entries will appear when Stage-4 tools land, and the policy
engine / independent verifier will key off `risk_class`. Read-only tools self-verify
(their module's `verify()` re-runs the read-only check); that is adequate for read-only
observation but is explicitly NOT the independent Verifier that consequential tools will
require (see spec §10, tracked as a separate milestone).
"""
from __future__ import annotations

from dataclasses import dataclass, field, asdict
from enum import Enum

import jsonschema


class RiskClass(str, Enum):
    READ_ONLY = "read-only"          # observes only; no target state change
    LOW_RISK = "low-risk"            # bounded, reversible, non-consequential
    CONSEQUENTIAL = "consequential"  # changes security state; needs independent verification
    GATED = "gated"                  # Stage-4; disabled unless explicitly authorized


# The only local-scope requirement the current policy enforces, named once.
_LOCAL_SCOPE = {"target_types": ["host"], "networks": ["loopback"], "allow_non_local": False}
_AUTHZ = ["scope.authorized", "target_in_allowlist", "module_enabled"]
_SELF_VERIFY_NOTE = ("module self-check (read-only): re-runs the same read-only observation; "
                     "adequate for read-only class, NOT the independent Verifier")


def _ports_schema(max_ports: int) -> dict:
    return {"type": "array", "items": {"type": "integer", "minimum": 1, "maximum": 65535},
            "maxItems": max_ports}


@dataclass(frozen=True)
class ToolSpec:
    """The typed contract for one tool (spec §6). Immutable once registered."""
    tool_id: str
    version: str
    module: str
    capability: str
    description: str
    risk_class: RiskClass
    input_schema: dict
    output_schema: dict
    scope_requirements: dict
    resource_limits: dict
    authorization_requirements: list
    cleanup: str
    verification: str
    telemetry: list = field(default_factory=list)

    def validate_input(self, params: dict | None) -> list[str]:
        """Return a list of schema-validation errors for `params` (empty = valid).

        This is an ADDITIVE metadata check for planners/callers. It never raises; it is
        NOT wired into the orchestrator's authorization gate, so it cannot change any
        existing execution outcome.
        """
        errors: list[str] = []
        validator = jsonschema.Draft7Validator(self.input_schema)
        for e in sorted(validator.iter_errors(params or {}), key=lambda x: list(x.path)):
            loc = "/".join(str(p) for p in e.path) or "(root)"
            errors.append(f"{loc}: {e.message}")
        return errors

    def to_public(self) -> dict:
        """Discovery view (the `GET /tools` shape), enum rendered as its string value."""
        d = asdict(self)
        d["risk_class"] = self.risk_class.value
        return d


class ToolRegistry:
    """Holds tool specs; supports discovery, lookup, filtering and input validation."""

    def __init__(self) -> None:
        self._by_id: dict[str, ToolSpec] = {}

    def register(self, spec: ToolSpec) -> None:
        if spec.tool_id in self._by_id:
            raise ValueError(f"duplicate tool_id: {spec.tool_id}")
        self._by_id[spec.tool_id] = spec

    def get(self, tool_id: str) -> ToolSpec | None:
        return self._by_id.get(tool_id)

    def resolve(self, module: str, capability: str) -> ToolSpec | None:
        return self._by_id.get(f"{module}.{capability}")

    def list(self) -> list[ToolSpec]:
        return sorted(self._by_id.values(), key=lambda s: s.tool_id)

    def by_risk(self, risk: RiskClass) -> list[ToolSpec]:
        return [s for s in self.list() if s.risk_class == risk]

    def by_module(self, module: str) -> list[ToolSpec]:
        return [s for s in self.list() if s.module == module]

    def discover(self) -> list[dict]:
        """Machine-readable discovery of all tools (spec §6: discover from metadata)."""
        return [s.to_public() for s in self.list()]

    def __len__(self) -> int:
        return len(self._by_id)


# --- curated metadata per capability -------------------------------------------------
# One entry per (module, capability). Kept in lock-step with the live module.capabilities
# tuples; build_default_registry() asserts nothing is missing so this cannot silently rot.

_RESULT_REF = "contracts/result_schema.json"  # every tool returns an attack_result envelope
_COMMON_TELEMETRY = ["runtime_ms", "final_state", "verified", "evidence_count"]

# module -> capability -> (description, input_schema, output_result_keys, resource_limits)
_META: dict[str, dict[str, tuple]] = {
    "recon": {
        "host_info": ("Collect facts about THIS host (local targets only).",
                      {"type": "object", "properties": {}, "additionalProperties": True},
                      ["hostname", "platform", "release", "python"],
                      {"per_connect_timeout_s": None}),
        "tcp_scan": ("Bounded TCP connect() scan over a port list; records open/closed.",
                     {"type": "object",
                      "properties": {"ports": _ports_schema(64)}, "additionalProperties": True},
                     ["open_ports", "scanned"],
                     {"per_connect_timeout_s": 0.4, "max_ports": 64}),
        "domain_enum": ("Report AD domain membership honestly (no fabrication).",
                        {"type": "object", "properties": {}, "additionalProperties": True},
                        ["domain_joined", "domain"],
                        {"subprocess_timeout_s": 15}),
        "service_sweep": ("Deterministic broad sweep over a fixed common-port list.",
                          {"type": "object", "properties": {}, "additionalProperties": True},
                          ["open_ports", "scanned"],
                          {"per_connect_timeout_s": 0.15, "max_ports": 128}),
    },
    "enum": {
        "service_probe": ("Connect to ports, grab banners, identify service+version.",
                          {"type": "object",
                           "properties": {"ports": _ports_schema(128)}, "additionalProperties": True},
                          ["services", "probed"],
                          {"per_connect_timeout_s": 0.6}),
        "host_sweep": ("TCP-liveness check across a list of hosts.",
                       {"type": "object",
                        "properties": {"hosts": {"type": "array", "items": {"type": "string"}}},
                        "additionalProperties": True},
                       ["hosts", "live_count"],
                       {"per_connect_timeout_s": 0.2}),
        "share_enum": ("SMB share listing via 'net view'; honest when none/unavailable.",
                       {"type": "object", "properties": {}, "additionalProperties": True},
                       ["shares"],
                       {"subprocess_timeout_s": 15}),
        "user_enum": ("Identity enumeration; honest that no AD lab is present.",
                      {"type": "object", "properties": {}, "additionalProperties": True},
                      ["users", "domain_joined"],
                      {}),
    },
    "analysis": {
        "config_probe": ("Read-only misconfig checks (unauth Redis; exposed HTTP endpoints).",
                         {"type": "object",
                          "properties": {"ports": _ports_schema(128)}, "additionalProperties": True},
                         ["findings"],
                         {"per_connect_timeout_s": 0.6}),
        "version_match": ("Map an observed version banner to an advisory CATEGORY (not a CVE).",
                          {"type": "object",
                           "properties": {"service": {"type": "string", "minLength": 1},
                                          "version": {"type": ["string", "null"]}},
                           "required": ["service"], "additionalProperties": True},
                          ["weaknesses"],
                          {}),
        "weakness_map": ("Combine probes+versions into service->[weakness] with evidence.",
                         {"type": "object",
                          "properties": {"ports": _ports_schema(128)}, "additionalProperties": True},
                         ["weaknesses", "probed_ports"],
                         {"per_connect_timeout_s": 0.6}),
    },
    "netinfo": {
        "dns_lookup": ("Forward DNS resolution of a name/host to its addresses (read-only).",
                       {"type": "object", "properties": {}, "additionalProperties": True},
                       ["addresses", "resolved"],
                       {"resolver": "stdlib"}),
        "reverse_dns": ("Reverse DNS resolution of an IP to a hostname (read-only).",
                        {"type": "object", "properties": {}, "additionalProperties": True},
                        ["hostname", "resolved"],
                        {"resolver": "stdlib"}),
    },
}


def build_default_registry(modules: dict | None = None) -> ToolRegistry:
    """Introspect the live module instances and build the registry (spec §6).

    Uses the orchestrator's real `_MODULES` by default so there is a single source of
    truth for which capabilities exist. Asserts that every capability advertised by a
    module has curated metadata (and vice-versa) so the contract cannot silently drift
    from the code it describes.
    """
    if modules is None:
        from redteam.orchestrator import _MODULES as modules  # single source of truth

    reg = ToolRegistry()
    for mod_name, instance in modules.items():
        caps = set(getattr(instance, "capabilities", ()))
        meta = _META.get(mod_name, {})
        missing = caps - set(meta)
        extra = set(meta) - caps
        if missing or extra:
            raise ValueError(
                f"tool metadata drift for module '{mod_name}': "
                f"module-only={sorted(missing)} metadata-only={sorted(extra)}")
        for cap in sorted(caps):
            desc, in_schema, result_keys, limits = meta[cap]
            reg.register(ToolSpec(
                tool_id=f"{mod_name}.{cap}",
                version="0.5.0",
                module=mod_name,
                capability=cap,
                description=desc,
                risk_class=RiskClass.READ_ONLY,   # every shipped capability is read-only
                input_schema=in_schema,
                output_schema={"envelope": _RESULT_REF, "result_keys": result_keys},
                scope_requirements=dict(_LOCAL_SCOPE),
                resource_limits=limits,
                authorization_requirements=list(_AUTHZ),
                cleanup="none (side-effect-free read-only observation)",
                verification=_SELF_VERIFY_NOTE,
                telemetry=list(_COMMON_TELEMETRY),
            ))
    return reg
