"""Rule loading and assertion evaluation.

An assertion evaluates to True (pass), False (fail) or None (unknown until apply), plus what was
observed. Paths fan out over lists with ``*``; an empty fan-out fails, because a block that is not
configured at all (no ``vpc_config``, no ``encryption_config``) must not pass vacuously.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

OPS = ("eq", "ne", "in", "not_in", "gte", "lte", "exists", "contains", "not_contains")
MISSING = object()
REDACTED = "(sensitive)"


@dataclass
class Assertion:
    path: str
    op: str
    value: Any
    any: bool = False

    @classmethod
    def parse(cls, d: dict) -> Assertion:
        ops = [k for k in d if k in OPS]
        if "path" not in d or len(ops) != 1:
            raise ValueError(f"assertion needs a path and exactly one of {OPS}: {d}")
        unknown_keys = set(d) - {"path", "any", *OPS}
        if unknown_keys:
            raise ValueError(f"unknown assertion keys {sorted(unknown_keys)}: {d}")
        return cls(d["path"], ops[0], d[ops[0]], bool(d.get("any", False)))

    def paths(self) -> list[str]:
        return [self.path.split(".")[0]]


@dataclass
class Rule:
    id: str
    title: str
    resource: list[str]
    controls: list[str]
    assertions: list[Assertion] = field(default_factory=list)
    when: list[Assertion] = field(default_factory=list)
    related: dict | None = None
    check: str | None = None

    def attributes(self) -> set[str]:
        """Top-level attributes this rule reads on its own resource (used to rate drift)."""
        out = {a.path.split(".")[0] for a in self.assertions + self.when}
        if self.related and self.related.get("ref"):
            out.add(self.related["ref"])
        if self.check:
            out.add("policy")
        return out


def load_rules(path: str | Path) -> tuple[list[Rule], dict]:
    doc = yaml.safe_load(Path(path).read_text())
    rules, seen = [], set()
    for d in doc.get("rules", []):
        if d["id"] in seen:
            raise ValueError(f"duplicate rule id {d['id']}")
        seen.add(d["id"])
        related = d.get("related")
        if related:
            if bool(related.get("via")) == bool(related.get("ref")):
                raise ValueError(f"{d['id']}: related needs exactly one of via/ref")
            related = {**related, "assert": [Assertion.parse(a) for a in related.get("assert", [])]}
        if not (d.get("assert") or related or d.get("check")):
            raise ValueError(f"{d['id']}: rule has nothing to check")
        rules.append(
            Rule(
                id=d["id"],
                title=d["title"],
                resource=[d["resource"]] if isinstance(d["resource"], str) else list(d["resource"]),
                controls=list(d.get("controls", [])),
                assertions=[Assertion.parse(a) for a in d.get("assert", [])],
                when=[Assertion.parse(a) for a in d.get("when", [])],
                related=related,
                check=d.get("check"),
            )
        )
    return rules, dict(doc.get("params", {}))


def resolve(values: Any, unknown: Any, sensitive: Any, path: str) -> list[tuple[Any, bool, bool]]:
    """Follow a dotted path; returns (value, is_unknown, is_sensitive) per fanned-out item."""
    items = [(values, unknown, sensitive)]
    for part in path.split("."):
        nxt = []
        for v, u, s in items:
            if u is True:
                nxt.append((None, True, s is True))
                continue
            if part == "*":
                if isinstance(v, list):
                    nxt += [(x, _child(u, i), _child(s, i)) for i, x in enumerate(v)]
                continue
            key: Any = int(part) if part.isdigit() and isinstance(v, list) else part
            try:
                child = v[key]
            except (KeyError, IndexError, TypeError):
                child = MISSING
            nxt.append((child, _child(u, key), _child(s, key)))
        items = nxt
    return [(v, u is True, s is True) for v, u, s in items]


def _child(meta: Any, key: Any) -> Any:
    if meta is True:
        return True
    try:
        return meta[key]
    except (KeyError, IndexError, TypeError):
        return False


def _param(expected: Any, params: dict) -> Any:
    if isinstance(expected, dict) and set(expected) == {"param"}:
        if expected["param"] not in params:
            raise KeyError(f"rule parameter {expected['param']!r} is not defined")
        return params[expected["param"]]
    return expected


def _contains(v: Any, expected: Any) -> bool:
    if isinstance(expected, dict):
        if isinstance(v, dict):
            return all(v.get(k) == x for k, x in expected.items())
        return isinstance(v, list) and any(_contains(i, expected) for i in v)
    if isinstance(v, (list, tuple, set)):
        return expected in v
    return isinstance(v, str) and isinstance(expected, str) and expected in v


def _test(op: str, v: Any, expected: Any) -> bool:
    if op == "exists":
        present = v is not MISSING and v is not None and v != ""
        return present if expected else not present
    if v is MISSING:
        return op in ("ne", "not_in", "not_contains")
    if op == "eq":
        return v == expected
    if op == "ne":
        return v != expected
    if op == "in":
        return v in expected
    if op == "not_in":
        return v not in expected
    if op in ("gte", "lte"):
        if isinstance(v, bool) or not isinstance(v, (int, float)):
            return False
        return v >= expected if op == "gte" else v <= expected
    if op == "contains":
        return _contains(v, expected)
    if op == "not_contains":
        return not _contains(v, expected)
    raise ValueError(op)


def _show(v: Any, sens: bool) -> str:
    if sens:
        return REDACTED
    if v is MISSING:
        return "(not set)"
    return repr(v)


def check(a: Assertion, values: dict, unknown: Any, sensitive: Any, params: dict) -> tuple[bool | None, str]:
    expected = _param(a.value, params)
    items = resolve(values, unknown, sensitive, a.path)
    if not items:
        return False, f"{a.path}: no such block (expected {a.op} {expected!r})"
    results = []
    for v, unk, _ in items:
        if unk:
            # A value computed at apply time is set, whatever it turns out to be; anything else is undecided.
            results.append(True if a.op == "exists" and expected else None)
        else:
            results.append(_test(a.op, v, expected))
    ok = any(r is True for r in results) if a.any else all(r is True for r in results)
    if ok:
        status: bool | None = True
    elif (a.any and None in results) or (not a.any and False not in results):
        status = None
    else:
        status = False
    shown = ", ".join(_show(v, s) if not u else "(known after apply)" for v, u, s in items)
    return status, f"{a.path} = {shown} (expected {a.op} {expected!r})"


def combine(statuses: list[bool | None]) -> bool | None:
    if any(s is False for s in statuses):
        return False
    if any(s is None for s in statuses):
        return None
    return True
