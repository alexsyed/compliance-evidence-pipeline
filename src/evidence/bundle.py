"""A tamper-evident evidence log.

Every evaluation that matters (each merge to main, each production apply) is written as a bundle:
findings, control coverage, and a manifest holding the SHA-256 of every input (plan, rules, catalog,
waivers) and output file, the git commit, and the id of the previous bundle. A bundle's id is the
hash of its canonical manifest, so changing any file, or removing or reordering a bundle, breaks
`verify`. The plan itself is not stored, only its hash: plans can contain secrets.

The log answers the auditor's sampling question ("show me the state of control 10.5.1 on
2026-09-14") from records that could not have been edited afterwards without detection. Ship the
store to a bucket with Object Lock (see terraform/modules/audit-logging) for the guarantee to hold
against an administrator as well.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
from pathlib import Path

INDEX = "index.jsonl"


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str).encode()


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def file_sha256(path: str | Path) -> str:
    return sha256(Path(path).read_bytes())


class Store:
    def __init__(self, root: str | Path):
        self.root = Path(root)

    def entries(self) -> list[dict]:
        idx = self.root / INDEX
        if not idx.exists():
            return []
        return [json.loads(line) for line in idx.read_text().splitlines() if line.strip()]

    def head(self) -> str | None:
        e = self.entries()
        return e[-1]["id"] if e else None

    def write(self, findings: dict, coverage: dict, inputs: dict[str, str], context: dict, now: dt.datetime | None = None) -> str:
        """Append a bundle; `inputs` maps input names to their SHA-256."""
        now = now or dt.datetime.now(dt.UTC)
        outputs = {"findings.json": canonical(findings), "coverage.json": canonical(coverage)}
        manifest = {
            "schema": 1,
            "created_at": now.isoformat(timespec="seconds"),
            "previous": self.head(),
            "inputs": dict(sorted(inputs.items())),
            "outputs": {k: sha256(v) for k, v in outputs.items()},
            "context": context,
            "summary": findings.get("counts", {}),
        }
        bid = sha256(canonical(manifest))
        d = self.root / bid
        d.mkdir(parents=True, exist_ok=False)
        for name, data in outputs.items():
            (d / name).write_bytes(data)
        (d / "manifest.json").write_bytes(canonical(manifest))
        with (self.root / INDEX).open("a") as f:
            f.write(json.dumps({"id": bid, "previous": manifest["previous"], "created_at": manifest["created_at"]}) + "\n")
        return bid

    def read(self, bid: str) -> dict:
        d = self.root / bid
        return {name: json.loads((d / f"{name}.json").read_text()) for name in ("manifest", "findings", "coverage")}

    def verify(self) -> list[str]:
        """Problems found re-deriving every id and link; empty means the log is intact."""
        problems, previous = [], None
        for n, e in enumerate(self.entries()):
            d = self.root / e["id"]
            if not (d / "manifest.json").exists():
                problems.append(f"#{n} {e['id'][:12]}: bundle missing")
                previous = e["id"]
                continue
            raw = (d / "manifest.json").read_bytes()
            manifest = json.loads(raw)
            if sha256(canonical(manifest)) != e["id"]:
                problems.append(f"#{n} {e['id'][:12]}: manifest does not hash to its id")
            if manifest.get("previous") != previous or e.get("previous") != previous:
                problems.append(f"#{n} {e['id'][:12]}: chain broken (expected previous {str(previous)[:12]})")
            for name, digest in manifest["outputs"].items():
                p = d / name
                if not p.exists() or file_sha256(p) != digest:
                    problems.append(f"#{n} {e['id'][:12]}: {name} altered or missing")
            previous = e["id"]
        return problems
