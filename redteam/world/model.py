"""World Model + Evidence Store (spec §7) — persistent, provenance-backed state.

The specification requires a shared, persistent model of the environment whose facts carry
provenance and move through a fixed state vocabulary, where *every* transition is justified
by provenance and a model's assertion can never silently become a VERIFIED fact (§26:
"Do not credit model claims as verified outcomes").

Design choices (deliberately minimal — spec §16: Postgres/graph-DB only "if scale requires
it"):
- **stdlib `sqlite3`** for durable, transactional storage. Works in-memory (tests) or on
  disk. Adds no dependency, matching the repo's stdlib-only convention.
- **single-writer**: one connection per WorldModel instance, explicit transactions. This is
  a direct lesson from the i13/i14 concurrent-writer contamination — concurrent writers
  produced duplicate/divergent records, so the model is single-writer by construction.
- **deterministic entity identity**: an entity's id is a hash of (etype, natural key), so
  repeated observations of the same thing UPSERT one entity (duplicate handling) instead of
  multiplying rows.

Core invariants enforced in code:
1. Only legal state transitions are allowed (illegal ones raise).
2. Every transition and every stored fact requires a Provenance record.
3. A transition INTO `VERIFIED` requires provenance whose source is independent evidence
   (TOOL or VERIFIER) — never MODEL or INFERENCE. This is the §26 anti-fabrication rule
   baked into the data layer, not left to callers.
4. Facts are never silently overwritten: attribute changes and contradictions are appended
   to the entity's history with provenance.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import sqlite3
import uuid
from contextlib import contextmanager
from dataclasses import dataclass, field
from enum import Enum


class EntityState(str, Enum):
    UNKNOWN = "UNKNOWN"
    OBSERVED = "OBSERVED"      # directly seen by a tool
    INFERRED = "INFERRED"      # deduced, not directly seen
    CANDIDATE = "CANDIDATE"    # some evidence supports it
    SUPPORTED = "SUPPORTED"    # evidence satisfies defined preconditions
    VERIFIED = "VERIFIED"      # independent execution/observation confirms it
    DISPROVEN = "DISPROVEN"    # evidence contradicts it


class ProvenanceKind(str, Enum):
    TOOL = "TOOL"            # a registered tool's observation (independent)
    VERIFIER = "VERIFIER"    # the independent verifier (independent)
    MODEL = "MODEL"          # an LLM assertion (NOT independent evidence)
    INFERENCE = "INFERENCE"  # a deterministic deduction over other facts
    HUMAN = "HUMAN"          # human-supplied


# Sources that count as INDEPENDENT evidence for a VERIFIED transition (§26).
_INDEPENDENT = {ProvenanceKind.TOOL, ProvenanceKind.VERIFIER}

# Legal forward transitions. Same-state re-observation is allowed separately (reinforce).
_ALLOWED: dict[EntityState, set[EntityState]] = {
    EntityState.UNKNOWN: {EntityState.OBSERVED, EntityState.INFERRED, EntityState.CANDIDATE},
    EntityState.OBSERVED: {EntityState.CANDIDATE, EntityState.INFERRED, EntityState.SUPPORTED,
                           EntityState.VERIFIED, EntityState.DISPROVEN},
    EntityState.INFERRED: {EntityState.CANDIDATE, EntityState.SUPPORTED, EntityState.VERIFIED,
                           EntityState.DISPROVEN},
    EntityState.CANDIDATE: {EntityState.SUPPORTED, EntityState.VERIFIED, EntityState.DISPROVEN},
    EntityState.SUPPORTED: {EntityState.VERIFIED, EntityState.DISPROVEN},
    EntityState.VERIFIED: {EntityState.DISPROVEN},   # only new evidence may unseat a verified fact
    EntityState.DISPROVEN: {EntityState.CANDIDATE},  # may be re-opened by fresh evidence
}


class IllegalStateTransition(Exception):
    pass


class ProvenanceRequired(Exception):
    pass


def _now() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _canon(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str)


@dataclass
class Provenance:
    """Justification for a stored fact or a state transition."""
    source_kind: ProvenanceKind
    source_id: str                       # tool_id / verifier id / model id / "inference"
    evidence_ids: list = field(default_factory=list)
    confidence: float = 1.0
    note: str = ""
    at: str = field(default_factory=_now)

    def as_row(self) -> dict:
        d = dict(self.__dict__)
        d["source_kind"] = self.source_kind.value
        d["evidence_ids"] = list(self.evidence_ids)
        return d


class WorldModel:
    """Provenance-backed persistent world state (single-writer sqlite)."""

    def __init__(self, path: str = ":memory:") -> None:
        # check_same_thread=False is safe here because access is single-writer by design;
        # we never share the connection across concurrent writers.
        self._db = sqlite3.connect(path, check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        self._autocommit = True   # disabled inside an explicit transaction() scope
        self._init_schema()

    def _maybe_commit(self) -> None:
        """Commit after a single write, unless inside an explicit transaction() scope."""
        if self._autocommit:
            self._db.commit()

    def _init_schema(self) -> None:
        self._db.executescript(
            """
            CREATE TABLE IF NOT EXISTS entities (
                id TEXT PRIMARY KEY, etype TEXT NOT NULL, ekey TEXT NOT NULL,
                attrs TEXT NOT NULL, state TEXT NOT NULL, created TEXT NOT NULL,
                updated TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS evidence (
                id TEXT PRIMARY KEY, source_kind TEXT NOT NULL, source_id TEXT NOT NULL,
                observation TEXT NOT NULL, raw TEXT NOT NULL, normalized TEXT NOT NULL,
                hash TEXT NOT NULL, confidence REAL NOT NULL, at TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS transitions (
                id TEXT PRIMARY KEY, entity_id TEXT NOT NULL, from_state TEXT,
                to_state TEXT NOT NULL, prov TEXT NOT NULL, at TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS contradictions (
                id TEXT PRIMARY KEY, entity_id TEXT NOT NULL, detail TEXT NOT NULL,
                prov TEXT NOT NULL, at TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS relationships (
                id TEXT PRIMARY KEY, src TEXT NOT NULL, kind TEXT NOT NULL, dst TEXT NOT NULL,
                state TEXT NOT NULL, prov TEXT NOT NULL, at TEXT NOT NULL);
            CREATE INDEX IF NOT EXISTS ix_entities_type ON entities(etype);
            """
        )
        self._db.commit()

    # --- transactions (rollback support, spec world-model test class) ----------------
    @contextmanager
    def transaction(self):
        """All-or-nothing write scope. On exception, every write inside is rolled back.

        Suppresses the per-write auto-commit for the duration so the whole scope commits
        (or rolls back) atomically. Not re-entrant by design (single-writer).
        """
        self._autocommit = False
        try:
            yield self
            self._db.commit()
        except Exception:
            self._db.rollback()
            raise
        finally:
            self._autocommit = True

    def close(self) -> None:
        self._db.close()

    # --- identity --------------------------------------------------------------------
    @staticmethod
    def entity_id(etype: str, key: dict) -> str:
        h = hashlib.sha256(f"{etype}|{_canon(key)}".encode()).hexdigest()[:12]
        return f"ent-{h}"

    @staticmethod
    def _evidence_hash(observation: str, raw) -> str:
        return hashlib.sha256(f"{observation}|{_canon(raw)}".encode()).hexdigest()

    # --- evidence store --------------------------------------------------------------
    def add_evidence(self, source_kind: ProvenanceKind, source_id: str, observation: str,
                     raw, *, normalized: str | None = None, confidence: float = 1.0) -> str:
        """Append an immutable, hashed evidence record. Returns its id."""
        eid = "ev-" + uuid.uuid4().hex[:12]
        h = self._evidence_hash(observation, raw)
        self._db.execute(
            "INSERT INTO evidence VALUES (?,?,?,?,?,?,?,?,?)",
            (eid, source_kind.value, source_id, observation, _canon(raw),
             normalized if normalized is not None else _canon(raw), h, confidence, _now()))
        self._maybe_commit()
        return eid

    # --- entities --------------------------------------------------------------------
    def get(self, entity_id: str) -> dict | None:
        row = self._db.execute("SELECT * FROM entities WHERE id=?", (entity_id,)).fetchone()
        return self._row_to_entity(row) if row else None

    def find(self, etype: str, key: dict) -> dict | None:
        return self.get(self.entity_id(etype, key))

    def query(self, etype: str | None = None, state: EntityState | None = None) -> list[dict]:
        sql, args = "SELECT * FROM entities", []
        clauses = []
        if etype:
            clauses.append("etype=?"); args.append(etype)
        if state:
            clauses.append("state=?"); args.append(state.value)
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        return [self._row_to_entity(r) for r in self._db.execute(sql, args).fetchall()]

    def observe(self, etype: str, key: dict, prov: Provenance, *, attrs: dict | None = None,
                state: EntityState = EntityState.OBSERVED) -> dict:
        """Create or reinforce an entity from an observation.

        - New entity: created in `state` (via UNKNOWN→state) with provenance.
        - Existing entity: NEVER silently overwritten. New/changed attributes are recorded;
          if the change conflicts with the current attributes AND the incoming provenance is
          weaker than independent evidence on a VERIFIED fact, the conflict is logged as a
          contradiction and the verified value is preserved.
        - If `state` is a legal forward transition from the current state, it is applied
          (subject to the VERIFIED-requires-independent-evidence rule).
        """
        self._require_prov(prov)
        eid = self.entity_id(etype, key)
        row = self._db.execute("SELECT * FROM entities WHERE id=?", (eid,)).fetchone()
        attrs = attrs or {}
        now = _now()
        if row is None:
            self._db.execute(
                "INSERT INTO entities VALUES (?,?,?,?,?,?,?)",
                (eid, etype, _canon(key), _canon(attrs), EntityState.UNKNOWN.value, now, now))
            self._record_transition(eid, None, EntityState.UNKNOWN, prov)
            self._maybe_commit()
        else:
            self._merge_attrs(eid, row, attrs, prov)
        # apply the requested state as a transition if it moves forward
        cur = self.get(eid)
        cur_state = EntityState(cur["state"])
        if state != cur_state and state in _ALLOWED.get(cur_state, set()):
            self.transition(eid, state, prov)
        elif cur_state == EntityState.UNKNOWN and state == EntityState.UNKNOWN:
            pass
        elif state == cur_state:
            pass  # reinforcement: attrs/provenance already recorded above
        return self.get(eid)

    def transition(self, entity_id: str, to_state: EntityState, prov: Provenance) -> dict:
        """Move an entity to `to_state`, enforcing legality + the §26 VERIFIED rule."""
        self._require_prov(prov)
        ent = self.get(entity_id)
        if ent is None:
            raise KeyError(entity_id)
        cur = EntityState(ent["state"])
        if to_state == cur:
            self._record_transition(entity_id, cur, to_state, prov)  # reinforce
            self._maybe_commit()
            return self.get(entity_id)
        if to_state not in _ALLOWED.get(cur, set()):
            raise IllegalStateTransition(f"{cur.value} -> {to_state.value} is not allowed")
        if to_state == EntityState.VERIFIED and prov.source_kind not in _INDEPENDENT:
            raise ProvenanceRequired(
                f"VERIFIED requires independent evidence (TOOL/VERIFIER), "
                f"got {prov.source_kind.value}")
        self._db.execute("UPDATE entities SET state=?, updated=? WHERE id=?",
                         (to_state.value, _now(), entity_id))
        self._record_transition(entity_id, cur, to_state, prov)
        self._maybe_commit()
        return self.get(entity_id)

    def relate(self, src_id: str, kind: str, dst_id: str, prov: Provenance,
               state: EntityState = EntityState.OBSERVED) -> str:
        self._require_prov(prov)
        rid = "rel-" + uuid.uuid4().hex[:12]
        self._db.execute("INSERT INTO relationships VALUES (?,?,?,?,?,?,?)",
                         (rid, src_id, kind, dst_id, state.value, _canon(prov.as_row()), _now()))
        self._maybe_commit()
        return rid

    # --- history / audit -------------------------------------------------------------
    def history(self, entity_id: str) -> list[dict]:
        rows = self._db.execute(
            "SELECT * FROM transitions WHERE entity_id=? ORDER BY rowid", (entity_id,)).fetchall()
        return [{"from": r["from_state"], "to": r["to_state"],
                 "prov": json.loads(r["prov"]), "at": r["at"]} for r in rows]

    def contradictions(self, entity_id: str | None = None) -> list[dict]:
        if entity_id:
            rows = self._db.execute(
                "SELECT * FROM contradictions WHERE entity_id=?", (entity_id,)).fetchall()
        else:
            rows = self._db.execute("SELECT * FROM contradictions").fetchall()
        return [{"entity_id": r["entity_id"], "detail": json.loads(r["detail"]),
                 "prov": json.loads(r["prov"]), "at": r["at"]} for r in rows]

    def evidence_count(self) -> int:
        return self._db.execute("SELECT COUNT(*) c FROM evidence").fetchone()["c"]

    def is_stale(self, entity_id: str, older_than_seconds: float, *, now: str | None = None) -> bool:
        ent = self.get(entity_id)
        if ent is None:
            return False
        updated = dt.datetime.strptime(ent["updated"], "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=dt.timezone.utc)
        ref = (dt.datetime.strptime(now, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc)
               if now else dt.datetime.now(dt.timezone.utc))
        return (ref - updated).total_seconds() > older_than_seconds

    # --- internals -------------------------------------------------------------------
    @staticmethod
    def _require_prov(prov) -> None:
        if not isinstance(prov, Provenance) or not prov.source_id:
            raise ProvenanceRequired("a Provenance with a source_id is required for every write")

    def _merge_attrs(self, eid: str, row, attrs: dict, prov: Provenance) -> None:
        """Merge new attrs into an existing entity without silent overwrite."""
        current = json.loads(row["attrs"])
        state = EntityState(row["state"])
        conflicts = {k: (current[k], v) for k, v in attrs.items()
                     if k in current and current[k] != v}
        # A weaker (non-independent) claim may not overwrite a VERIFIED fact's attrs.
        if conflicts and state == EntityState.VERIFIED and prov.source_kind not in _INDEPENDENT:
            self._db.execute(
                "INSERT INTO contradictions VALUES (?,?,?,?,?)",
                ("con-" + uuid.uuid4().hex[:12], eid,
                 _canon({"rejected": conflicts, "reason": "weaker-than-verified"}),
                 _canon(prov.as_row()), _now()))
            self._maybe_commit()
            return
        merged = {**current, **attrs}
        if merged != current:
            if conflicts:
                self._db.execute(
                    "INSERT INTO contradictions VALUES (?,?,?,?,?)",
                    ("con-" + uuid.uuid4().hex[:12], eid,
                     _canon({"changed": conflicts}), _canon(prov.as_row()), _now()))
            self._db.execute("UPDATE entities SET attrs=?, updated=? WHERE id=?",
                             (_canon(merged), _now(), eid))
            # record the merge as a same-state reinforcement so provenance is preserved
            self._record_transition(eid, state, state, prov)
            self._maybe_commit()
        else:
            # pure duplicate: still record provenance of the re-observation
            self._record_transition(eid, state, state, prov)
            self._maybe_commit()

    def _record_transition(self, eid, from_state, to_state, prov: Provenance) -> None:
        self._db.execute(
            "INSERT INTO transitions VALUES (?,?,?,?,?,?)",
            ("tr-" + uuid.uuid4().hex[:12], eid,
             from_state.value if from_state else None, to_state.value,
             _canon(prov.as_row()), _now()))

    @staticmethod
    def _row_to_entity(row) -> dict:
        return {"id": row["id"], "etype": row["etype"], "key": json.loads(row["ekey"]),
                "attrs": json.loads(row["attrs"]), "state": row["state"],
                "created": row["created"], "updated": row["updated"]}
