"""Out-of-band changes found by `terraform plan -refresh-only` (the plan's `resource_drift`).

Terraform reports *that* something changed. For an auditor the question is whether the change
touched a control: a console edit that turned off deletion protection matters; a retagged VPC
does not. Each drifted resource is rated by whether the changed attributes are ones a rule reads,
and the resource's own rules are re-run on the recorded state and on the real-world state to name
the rules the drift broke.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any

from evidence.evaluate import applies
from evidence.plan import Plan
from evidence.rules import Rule, combine
from evidence.rules import check as check_assertion

IGNORED = {"tags", "tags_all"}


def changed_paths(before: Any, after: Any, prefix: str = "") -> list[str]:
    if isinstance(before, dict) and isinstance(after, dict):
        out = []
        for k in sorted(set(before) | set(after)):
            out += changed_paths(before.get(k), after.get(k), f"{prefix}.{k}" if prefix else k)
        return out
    if isinstance(before, list) and isinstance(after, list) and len(before) == len(after):
        out = []
        for i, (b, a) in enumerate(zip(before, after, strict=True)):
            out += changed_paths(b, a, f"{prefix}.{i}")
        return out
    return [] if before == after else [prefix]


@dataclass
class Drift:
    address: str
    type: str
    changed: list[str]
    security_relevant: bool
    broken_rules: list[str]
    detail: list[str]


def analyse(plan: Plan, rules: list[Rule], params: dict) -> list[Drift]:
    out = []
    for before, after in plan.drift:
        paths = changed_paths(before.values, after.values)
        if not paths:
            continue
        mine = [r for r in rules if before.type in r.resource and r.assertions]
        read = set().union(*(r.attributes() for r in mine)) if mine else set()
        tops = {p.split(".")[0] for p in paths}
        broken, detail = [], []
        for rule in mine:
            if not applies(rule, after, params):
                continue
            was = combine([check_assertion(a, before.values, before.unknown, before.sensitive, params)[0] for a in rule.assertions])
            res = [check_assertion(a, after.values, after.unknown, after.sensitive, params) for a in rule.assertions]
            now = combine([s for s, _ in res])
            if was is True and now is False:
                broken.append(rule.id)
                detail += [f"{rule.id}: {d}" for s, d in res if s is False]
        out.append(Drift(before.address, before.type, paths, bool(tops & read) or bool(broken), broken, detail))
    out.sort(key=lambda d: (not d.broken_rules, not d.security_relevant, d.address))
    return out


def summarise(drifts: list[Drift]) -> dict:
    return {
        "drifted": len(drifts),
        "security_relevant": sum(d.security_relevant for d in drifts),
        "broken_rules": sorted({r for d in drifts for r in d.broken_rules}),
        "cosmetic_only": [d.address for d in drifts if set(p.split(".")[0] for p in d.changed) <= IGNORED],
        "resources": [asdict(d) for d in drifts],
    }
