"""Roll findings up to framework controls.

Each control in scope ends up in exactly one state:

* ``failing``: at least one mapped rule fails on some resource
* ``pending``: nothing fails, but a value is only known after apply
* ``satisfied_with_exceptions``: passes only because of an active waiver
* ``satisfied``: every mapped rule passes on every resource it applies to
* ``not_applicable``: mapped rules exist but no resource in this plan is in their scope
* ``manual``: no rule can prove it; the catalog names the evidence to collect
* ``not_covered``: neither a rule nor a manual evidence item: a gap in the programme
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import yaml

from evidence.evaluate import Result
from evidence.rules import Rule

ORDER = ["failing", "pending", "satisfied_with_exceptions", "satisfied", "not_applicable", "manual", "not_covered"]


@dataclass
class Catalog:
    frameworks: dict
    scopes: dict

    @classmethod
    def load(cls, path: str | Path) -> Catalog:
        doc = yaml.safe_load(Path(path).read_text())
        return cls(doc["frameworks"], doc.get("scopes", {}))

    def keys(self) -> set[str]:
        return {f"{fw}:{cid}" for fw, d in self.frameworks.items() for cid in d["controls"]}

    def validate(self, rules: list[Rule]) -> list[str]:
        """Control ids referenced by rules that the catalog does not define (usually typos)."""
        known = self.keys()
        return sorted({f"{r.id} -> {c}" for r in rules for c in r.controls if c not in known})

    def in_scope(self, classification: str | None) -> list[str]:
        if classification and classification in self.scopes:
            return list(self.scopes[classification])
        return list(self.frameworks)


def coverage(result: Result, rules: list[Rule], catalog: Catalog, frameworks: list[str]) -> dict:
    by_control: dict[str, list[str]] = {}
    for r in rules:
        for c in r.controls:
            by_control.setdefault(c, []).append(r.id)
    statuses_by_rule: dict[str, set[str]] = {}
    for f in result.findings:
        statuses_by_rule.setdefault(f.rule, set()).add(f.status)
    out = {}
    for fw in frameworks:
        spec = catalog.frameworks[fw]
        controls = []
        for cid, meta in spec["controls"].items():
            key = f"{fw}:{cid}"
            mapped = by_control.get(key, [])
            seen = set().union(*(statuses_by_rule.get(rid, set()) for rid in mapped)) if mapped else set()
            if not mapped:
                state = "manual" if meta.get("manual") else "not_covered"
            elif not seen:
                state = "not_applicable"
            elif "fail" in seen:
                state = "failing"
            elif "unknown" in seen:
                state = "pending"
            elif "waived" in seen:
                state = "satisfied_with_exceptions"
            else:
                state = "satisfied"
            controls.append({"control": cid, "title": meta["title"], "state": state, "rules": mapped, "manual": meta.get("manual")})
        controls.sort(key=lambda c: ORDER.index(c["state"]))
        summary = {s: sum(c["state"] == s for c in controls) for s in ORDER}
        out[fw] = {"name": spec["name"], "summary": summary, "controls": controls}
    return out
