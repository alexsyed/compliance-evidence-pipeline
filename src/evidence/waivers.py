"""Time-boxed exceptions with an owner, a ticket and an expiry date."""

from __future__ import annotations

import datetime as dt
from dataclasses import dataclass
from fnmatch import fnmatchcase
from pathlib import Path

import yaml

REQUIRED = ("id", "rule", "resource", "reason", "approver", "ticket", "expires")


@dataclass(frozen=True)
class Waiver:
    id: str
    rule: str
    resource: str
    reason: str
    approver: str
    ticket: str
    expires: dt.date

    def matches(self, rule: str, address: str) -> bool:
        return self.rule == rule and fnmatchcase(address, self.resource)

    def expired(self, today: dt.date) -> bool:
        return today > self.expires


def parse(items: list[dict]) -> list[Waiver]:
    out, seen = [], set()
    for d in items or []:
        missing = [k for k in REQUIRED if not d.get(k)]
        if missing:
            raise ValueError(f"waiver {d.get('id', '?')} is missing {missing}")
        if d["id"] in seen:
            raise ValueError(f"duplicate waiver id {d['id']}")
        seen.add(d["id"])
        expires = d["expires"] if isinstance(d["expires"], dt.date) else dt.date.fromisoformat(str(d["expires"]))
        out.append(Waiver(d["id"], d["rule"], d["resource"], d["reason"], d["approver"], d["ticket"], expires))
    return out


def load(path: str | Path) -> list[Waiver]:
    return parse((yaml.safe_load(Path(path).read_text()) or {}).get("waivers", []))
