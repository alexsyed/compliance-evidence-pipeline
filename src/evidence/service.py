"""Loads the policy set once and runs a full evaluation: findings, coverage, drift, evidence inputs."""

from __future__ import annotations

import datetime as dt
import os
import subprocess
from dataclasses import dataclass
from pathlib import Path

from evidence import __version__, drift
from evidence.bundle import file_sha256
from evidence.coverage import Catalog, coverage
from evidence.evaluate import Result, evaluate
from evidence.plan import Plan
from evidence.rules import Rule, load_rules
from evidence.waivers import Waiver
from evidence.waivers import load as load_waivers


@dataclass
class Policies:
    root: Path
    rules: list[Rule]
    params: dict
    catalog: Catalog
    waivers: list[Waiver]

    @classmethod
    def load(cls, root: str | Path | None = None) -> Policies:
        root = Path(root or os.environ.get("EVIDENCE_POLICIES", "policies"))
        rules, params = load_rules(root / "rules.yaml")
        catalog = Catalog.load(root / "controls.yaml")
        unknown = catalog.validate(rules)
        if unknown:
            raise ValueError(f"rules reference controls missing from controls.yaml: {unknown}")
        waivers = load_waivers(root / "waivers.yaml") if (root / "waivers.yaml").exists() else []
        known = {r.id for r in rules}
        orphans = [w.id for w in waivers if w.rule not in known]
        if orphans:
            raise ValueError(f"waivers for rules that do not exist: {orphans}")
        return cls(root, rules, params, catalog, waivers)

    def hashes(self) -> dict[str, str]:
        return {f"policies/{p.name}": file_sha256(p) for p in sorted(self.root.glob("*.yaml"))}


@dataclass
class Evaluation:
    plan: Plan
    result: Result
    frameworks: list[str]
    coverage: dict
    drift: dict


def run(plan: Plan, policies: Policies, frameworks: list[str] | None = None, today: dt.date | None = None) -> Evaluation:
    result = evaluate(plan, policies.rules, policies.params, policies.waivers, today)
    fws = frameworks or policies.catalog.in_scope(plan.data_classification())
    unknown = [f for f in fws if f not in policies.catalog.frameworks]
    if unknown:
        raise ValueError(f"unknown frameworks {unknown}; known: {sorted(policies.catalog.frameworks)}")
    cov = coverage(result, policies.rules, policies.catalog, fws)
    return Evaluation(plan, result, fws, cov, drift.summarise(drift.analyse(plan, policies.rules, policies.params)))


def git_commit() -> str | None:
    try:
        return subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True, text=True, check=True, timeout=5).stdout.strip() or None
    except (OSError, subprocess.SubprocessError):
        return None


def evidence_inputs(ev: Evaluation, policies: Policies) -> dict[str, str]:
    return {"plan": ev.plan.raw_sha256, **policies.hashes()}


def evidence_context(ev: Evaluation, environment: str | None = None) -> dict:
    return {
        "environment": environment,
        "data_classification": ev.plan.data_classification(),
        "frameworks": ev.frameworks,
        "terraform_version": ev.plan.terraform_version,
        "evaluator_version": __version__,
        "git_commit": git_commit(),
        "drifted_resources": ev.drift["drifted"],
    }
