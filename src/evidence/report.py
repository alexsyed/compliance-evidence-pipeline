"""Markdown for pull-request comments and audit packets."""

from __future__ import annotations

ICON = {
    "failing": "FAIL",
    "pending": "pending",
    "satisfied_with_exceptions": "waived",
    "satisfied": "ok",
    "not_applicable": "n/a",
    "manual": "manual",
    "not_covered": "GAP",
}


def render(result: dict, coverage: dict, drift: dict | None = None, title: str = "Compliance evidence") -> str:
    c = result["counts"]
    out = [f"# {title}", "", f"**{c['fail']} failing**, {c['unknown']} pending, {c['waived']} waived, {c['pass']} passing checks.", ""]
    for p in result["problems"]:
        out.append(f"- :x: {p}")
    for w in result["warnings"]:
        out.append(f"- warning: {w}")
    fails = [f for f in result["findings"] if f["status"] in ("fail", "unknown")]
    if fails:
        out += ["", "## Findings", "", "| status | rule | resource | detail |", "|---|---|---|---|"]
        for f in sorted(fails, key=lambda f: (f["status"] != "fail", f["rule"], f["address"])):
            out.append(f"| {f['status']} | {f['rule']} {f['title']} | `{f['address']}` | {'; '.join(f['detail'])} |")
    for cov in coverage.values():
        s = cov["summary"]
        line = ", ".join(f"{n} {ICON[k]}" for k, n in s.items() if n)
        out += ["", f"## {cov['name']}", "", line, "", "| control | state | rules / evidence |", "|---|---|---|"]
        for ctl in cov["controls"]:
            ev = ", ".join(ctl["rules"]) or (ctl["manual"] or "none")
            out.append(f"| {ctl['control']} {ctl['title']} | {ICON[ctl['state']]} | {ev} |")
    if drift and drift["drifted"]:
        out += ["", "## Drift", "", f"{drift['drifted']} resources drifted, {drift['security_relevant']} touching controls."]
        for d in drift["resources"]:
            mark = f" breaks {', '.join(d['broken_rules'])}" if d["broken_rules"] else (" (control attribute)" if d["security_relevant"] else "")
            out.append(f"- `{d['address']}`: {', '.join(d['changed'])}{mark}")
    return "\n".join(out) + "\n"
