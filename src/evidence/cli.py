from __future__ import annotations

import argparse
import datetime as dt
import json
import sys
from pathlib import Path

from evidence import report, service
from evidence.bundle import Store
from evidence.plan import Plan


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="evidence", description="Compliance evidence from Terraform plans")
    p.add_argument("--policies", default=None, help="directory with rules.yaml, controls.yaml, waivers.yaml")
    sub = p.add_subparsers(dest="cmd", required=True)

    e = sub.add_parser("evaluate", help="evaluate a plan; exits 1 when the gate fails")
    e.add_argument("plan", help="terraform show -json <planfile> output")
    e.add_argument("--framework", action="append", help="limit to a framework (repeatable); default from data_classification")
    e.add_argument("--strict-unknown", action="store_true", help="also fail on values only known after apply")
    e.add_argument("--format", choices=["md", "json"], default="md")
    e.add_argument("--today", default=None, help="evaluation date for waiver expiry (YYYY-MM-DD)")
    e.add_argument("--record", metavar="STORE", help="append an evidence bundle to this store")
    e.add_argument("--environment", default=None)

    d = sub.add_parser("drift", help="rate drift in a refresh-only plan; exits 1 when drift broke a rule")
    d.add_argument("plan")

    v = sub.add_parser("verify", help="re-derive every bundle id and link in an evidence store")
    v.add_argument("store")

    s = sub.add_parser("serve")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8793)

    args = p.parse_args(argv)

    if args.cmd == "verify":
        problems = Store(args.store).verify()
        print("\n".join(problems) if problems else f"intact: {len(Store(args.store).entries())} bundles")
        return 1 if problems else 0
    if args.cmd == "serve":
        import uvicorn

        uvicorn.run("evidence.api:app", host=args.host, port=args.port)
        return 0

    pol = service.Policies.load(args.policies)
    plan = Plan.load(Path(args.plan))
    if args.cmd == "drift":
        ev = service.run(plan, pol)
        print(json.dumps(ev.drift, indent=2))
        return 1 if ev.drift["broken_rules"] else 0

    today = dt.date.fromisoformat(args.today) if args.today else None
    ev = service.run(plan, pol, args.framework, today)
    res = ev.result.to_dict()
    if args.record:
        bid = Store(args.record).write(res, ev.coverage, service.evidence_inputs(ev, pol), service.evidence_context(ev, args.environment))
        print(f"recorded bundle {bid}", file=sys.stderr)
    if args.format == "json":
        print(json.dumps({"gate": ev.result.gate(args.strict_unknown), "result": res, "coverage": ev.coverage, "drift": ev.drift}, indent=2))
    else:
        print(report.render(res, ev.coverage, ev.drift))
    return 0 if ev.result.gate(args.strict_unknown) else 1


if __name__ == "__main__":
    sys.exit(main())
