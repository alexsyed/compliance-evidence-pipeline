"""Run rules over a plan and produce findings."""

from __future__ import annotations

import datetime as dt
from dataclasses import asdict, dataclass, field

from evidence import rules as R
from evidence.checks import BUILTINS
from evidence.plan import Plan, Resource
from evidence.waivers import Waiver

STATUS = {True: "pass", False: "fail", None: "unknown"}


@dataclass
class Finding:
    rule: str
    title: str
    address: str
    status: str
    detail: list[str]
    controls: list[str]
    waiver: str | None = None


@dataclass
class Result:
    findings: list[Finding]
    not_applicable: list[str]
    problems: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    def failing(self) -> list[Finding]:
        return [f for f in self.findings if f.status == "fail"]

    def counts(self) -> dict[str, int]:
        out = {s: 0 for s in ("pass", "fail", "unknown", "waived")}
        for f in self.findings:
            out[f.status] += 1
        return out

    def gate(self, strict_unknown: bool = False) -> bool:
        """True when the plan may be applied."""
        return not self.failing() and not self.problems and not (strict_unknown and any(f.status == "unknown" for f in self.findings))

    def to_dict(self) -> dict:
        return {
            "counts": self.counts(),
            "findings": [asdict(f) for f in self.findings],
            "not_applicable": self.not_applicable,
            "problems": self.problems,
            "warnings": self.warnings,
        }


def _assert_all(assertions: list[R.Assertion], r: Resource, params: dict) -> tuple[bool | None, list[str]]:
    results = [R.check(a, r.values, r.unknown, r.sensitive, params) for a in assertions]
    return R.combine([s for s, _ in results]), [d for s, d in results if s is not True]


def applies(rule: R.Rule, r: Resource, params: dict) -> bool:
    # An undecidable `when` keeps the resource in scope: better an "unknown" than a silent skip.
    return all(R.check(a, r.values, r.unknown, r.sensitive, params)[0] is not False for a in rule.when)


def check_resource(rule: R.Rule, r: Resource, plan: Plan, params: dict) -> tuple[bool | None, list[str]]:
    statuses, detail = [], []
    if rule.assertions:
        s, d = _assert_all(rule.assertions, r, params)
        statuses.append(s)
        detail += d
    if rule.related:
        rel = rule.related
        linked = plan.related(r, rel["type"], via=rel.get("via"), ref=rel.get("ref"))
        if not linked:
            statuses.append(False)
            detail.append(f"no {rel['type']} linked to this resource")
        else:
            best: tuple[bool | None, list[str]] | None = None
            for q in linked:
                s, d = _assert_all(rel["assert"], q, params)
                d = [f"{q.address}: {x}" for x in d]
                rank = {True: 2, None: 1, False: 0}
                if best is None or rank[s] > rank[best[0]]:
                    best = (s, d)
            statuses.append(best[0])
            detail += best[1]
    if rule.check:
        if rule.check not in BUILTINS:
            raise KeyError(f"{rule.id}: unknown built-in check {rule.check!r}")
        s, d = BUILTINS[rule.check](r)
        statuses.append(s)
        if s is not True:
            detail += d
    return R.combine(statuses), detail


def evaluate(plan: Plan, rules: list[R.Rule], params: dict, waivers: list[Waiver] | None = None, today: dt.date | None = None) -> Result:
    today = today or dt.date.today()
    waivers = waivers or []
    findings, not_applicable, used = [], [], set()
    problems, warnings = [], []
    for rule in rules:
        targets = [r for r in plan.by_type(rule.resource) if applies(rule, r, params)]
        if not targets:
            not_applicable.append(rule.id)
            continue
        for r in targets:
            status, detail = check_resource(rule, r, plan, params)
            f = Finding(rule.id, rule.title, r.address, STATUS[status], detail, rule.controls)
            if f.status == "fail":
                for w in waivers:
                    if w.matches(rule.id, r.address):
                        used.add(w.id)
                        if w.expired(today):
                            problems.append(f"waiver {w.id} for {rule.id} on {r.address} expired on {w.expires} ({w.ticket})")
                        else:
                            f.status, f.waiver = "waived", w.id
                            f.detail.append(f"waived by {w.id} until {w.expires}: {w.reason} (approved by {w.approver}, {w.ticket})")
                        break
            findings.append(f)
    for w in waivers:
        if w.id not in used:
            warnings.append(f"waiver {w.id} ({w.rule} on {w.resource}) matches no failing resource: remove it")
        elif not w.expired(today) and (w.expires - today).days <= 14:
            warnings.append(f"waiver {w.id} expires on {w.expires}")
    return Result(findings, not_applicable, problems, warnings)
