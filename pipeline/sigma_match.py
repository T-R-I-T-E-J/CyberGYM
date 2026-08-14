"""Minimal in-memory Sigma matcher for a deterministic verdict layer.

This is NOT a full Sigma engine. It supports the subset needed for the curated
AD rules in `rules/`: named selection blocks (field == value, or field == any of
a list), the `contains` / `startswith` / `endswith` modifiers, and boolean
`condition` expressions over selection names (`and`, `or`, `not`, parentheses,
plus `all of them` / `1 of them`). Aggregation (`count()`) is intentionally not
supported and such rules are skipped with a note.

The point of this layer: rules give a STABLE malicious/benign verdict, unlike the
one-shot LLM verdicts which were shown to flip between runs.
"""
from __future__ import annotations

import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
RULES_DIR = ROOT / "rules"

_LEVEL_RANK = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def _flatten(event: dict) -> dict:
    """Merge top-level fields + EventData into one flat dict for matching."""
    flat: dict = {}
    for k, v in event.items():
        if k == "EventData" and isinstance(v, dict):
            flat.update(v)
        elif k.startswith("_"):  # skip enrichment notes like _ResolvedGUIDs
            continue
        else:
            flat[k] = v
    return flat


def _field_value(flat: dict, field: str):
    for fk, fv in flat.items():
        if fk.lower() == field.lower():
            return fv
    return None


def _match_field(value, expected, modifier: str | None) -> bool:
    if value is None:
        return False
    ev = str(value).lower()
    options = expected if isinstance(expected, list) else [expected]
    for exp in options:
        e = str(exp).lower()
        if modifier == "contains" and e in ev:
            return True
        if modifier == "startswith" and ev.startswith(e):
            return True
        if modifier == "endswith" and ev.endswith(e):
            return True
        if modifier is None and ev == e:
            return True
    return False


def _match_selection(flat: dict, selection: dict) -> bool:
    # All keys in a selection must match (AND); a list value within a key is OR.
    for key, expected in selection.items():
        field, _, modifier = key.partition("|")
        if not _match_field(_field_value(flat, field), expected, modifier or None):
            return False
    return True


def _eval_condition(cond: str, sel: dict[str, bool]) -> bool:
    cond = cond.strip()
    vals = list(sel.values())
    if cond == "all of them":
        return all(vals)
    if cond in ("1 of them", "any of them"):
        return any(vals)
    m = re.fullmatch(r"(1|all) of (\w+)\*?", cond)
    if m:
        n, pref = m.group(1), m.group(2).rstrip("*")
        subset = [v for k, v in sel.items() if k.startswith(pref)]
        return any(subset) if n == "1" else all(subset)

    # General boolean expression over selection names.
    expr = cond
    for name in sorted(sel, key=len, reverse=True):
        expr = re.sub(rf"\b{re.escape(name)}\b", str(sel[name]), expr)
    # Only allow a safe boolean grammar before eval.
    if not re.fullmatch(r"[\s()TrueFalsandotr]*", expr):
        return False
    try:
        return bool(eval(expr, {"__builtins__": {}}, {}))
    except Exception:
        return False


def _rule_matches_event(rule: dict, flat: dict) -> bool:
    detection = rule.get("detection", {})
    condition = detection.get("condition", "")
    if "|" in condition or "count(" in condition:  # aggregation unsupported
        return False
    sel_results = {
        name: _match_selection(flat, block)
        for name, block in detection.items()
        if name != "condition" and isinstance(block, dict)
    }
    if not sel_results:
        return False
    return _eval_condition(condition, sel_results)


def load_rules(rules_dir: Path = RULES_DIR) -> list[dict]:
    rules = []
    for path in sorted(rules_dir.glob("*.yml")):
        try:
            rules.append(yaml.safe_load(path.read_text(encoding="utf-8")))
        except yaml.YAMLError:
            continue
    return rules


# Aggregation condition, e.g.  `selection | count(TargetUserName) >= 5`
_AGG_RE = re.compile(r"^\s*(\w+)\s*\|\s*count\(\s*(\w+)\s*\)\s*(>=|>|==)\s*(\d+)\s*$")


def _match_record(rule: dict, matches: list, **extra) -> None:
    matches.append({
        "rule": rule.get("title", "unknown"),
        "level": rule.get("level", "medium"),
        "tags": rule.get("tags", []),
        **extra,
    })


def _agg_matches(rule: dict, events: list[dict]) -> tuple[bool, str]:
    """Corpus-level aggregation: count distinct FIELD among events matching a
    selection, compared to a threshold. Returns (matched, detail)."""
    cond = rule.get("detection", {}).get("condition", "")
    m = _AGG_RE.match(cond)
    if not m:
        return False, ""
    selname, field, op, n = m.group(1), m.group(2), m.group(3), int(m.group(4))
    selection = rule["detection"].get(selname, {})
    distinct = set()
    for e in events:
        flat = _flatten(e)
        if _match_selection(flat, selection):
            val = _field_value(flat, field)
            if val is not None:
                distinct.add(str(val))
    c = len(distinct)
    ok = (c >= n) if op == ">=" else (c > n) if op == ">" else (c == n)
    return ok, f"{c} distinct {field}"


def evaluate(events: list[dict], rules: list[dict] | None = None) -> dict:
    """Return a deterministic verdict over the events.

    { verdict, matches: [{rule, level, tags, event_index?, detail?}], top_level }
    """
    rules = rules if rules is not None else load_rules()
    matches: list = []

    # Corpus-level aggregation rules first (password spray, etc.)
    for rule in rules:
        if _AGG_RE.match(rule.get("detection", {}).get("condition", "")):
            ok, detail = _agg_matches(rule, events)
            if ok:
                _match_record(rule, matches, event_index=-1, detail=detail)

    # Per-event rules.
    for idx, event in enumerate(events):
        flat = _flatten(event)
        for rule in rules:
            if _rule_matches_event(rule, flat):
                _match_record(rule, matches, event_index=idx)

    if matches:
        top = max(matches, key=lambda m: _LEVEL_RANK.get(m["level"], 2))["level"]
        verdict = "MALICIOUS" if _LEVEL_RANK.get(top, 2) >= 3 else "SUSPICIOUS"
    else:
        top = None
        verdict = "BENIGN"
    return {"verdict": verdict, "matches": matches, "top_level": top}


def summarize(result: dict) -> str:
    """Compact text summary suitable for grounding an LLM prompt or CLI output."""
    if not result["matches"]:
        return "DETERMINISTIC VERDICT: BENIGN (no curated detection rules matched)."
    lines = [f"DETERMINISTIC VERDICT: {result['verdict']} (top severity: {result['top_level']})",
             "Matched rules:"]
    seen = set()
    for m in result["matches"]:
        key = m["rule"]
        if key in seen:
            continue
        seen.add(key)
        tags = " ".join(t for t in m["tags"] if t.startswith("attack.t"))
        lines.append(f"  - {m['rule']} [{m['level']}] {tags}")
    return "\n".join(lines)
