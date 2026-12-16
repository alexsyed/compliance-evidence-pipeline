"""Built-in checks for logic that assertions cannot express."""

from __future__ import annotations

import json
from collections.abc import Callable

from evidence.plan import Resource


def _as_list(x) -> list:
    return x if isinstance(x, list) else [x]


def iam_no_admin_wildcard(r: Resource) -> tuple[bool | None, list[str]]:
    """Fails an Allow statement granting every action on every resource.

    `NotAction` with `Resource: "*"` counts too: "everything except X" on everything is admin in practice.
    """
    if r.unknown is True or (isinstance(r.unknown, dict) and r.unknown.get("policy")):
        return None, ["policy document known after apply"]
    doc = r.values.get("policy")
    if not doc:
        return True, ["no inline policy document"]
    try:
        policy = json.loads(doc) if isinstance(doc, str) else doc
    except json.JSONDecodeError:
        return None, ["policy is not valid JSON"]
    problems = []
    for i, st in enumerate(_as_list(policy.get("Statement", []))):
        if st.get("Effect") != "Allow":
            continue
        resources = _as_list(st.get("Resource", []))
        if "*" not in resources:
            continue
        sid = st.get("Sid", f"#{i}")
        if any(a in ("*", "*:*") for a in _as_list(st.get("Action", []))):
            problems.append(f"statement {sid} allows Action '*' on Resource '*'")
        if "NotAction" in st:
            problems.append(f"statement {sid} allows everything except {_as_list(st['NotAction'])} on Resource '*'")
    return (False, problems) if problems else (True, ["no wildcard admin statements"])


BUILTINS: dict[str, Callable[[Resource], tuple[bool | None, list[str]]]] = {
    "iam_no_admin_wildcard": iam_no_admin_wildcard,
}
