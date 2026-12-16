"""Reads `terraform show -json` output into resources the rules can inspect.

Three things make plans harder than they look:

* Values only known after apply (ids, ARNs) appear in ``after_unknown``, not ``after``. A bucket's
  encryption resource points at ``aws_s3_bucket.trail.id``, which is unknown at plan time, so
  relationships are resolved from the *configuration's* references, falling back to known values
  for resources that already exist.
* ``for_each``/``count`` resources carry an index in their address (``aws_subnet.private["a"]``)
  but appear once, unindexed, in the configuration.
* Sensitive values are marked in ``after_sensitive``; evidence must never copy them out.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

NON_RESOURCE_ROOTS = {"var", "local", "module", "data", "each", "count", "path", "self", "terraform"}
_ADDR = re.compile(r"^(?P<prefix>(?:module\.[^.\[]+(?:\[[^\]]+\])?\.)*)(?P<type>[^.\[]+)\.(?P<name>[^.\[]+)(?:\[(?P<index>[^\]]+)\])?$")


@dataclass
class Resource:
    address: str
    type: str
    name: str
    module: str = ""
    index: str | None = None
    values: dict = field(default_factory=dict)
    unknown: Any = field(default_factory=dict)
    sensitive: Any = field(default_factory=dict)
    actions: list[str] = field(default_factory=list)

    @property
    def local(self) -> str:
        """Address inside its module, without index: how the configuration refers to it."""
        return f"{self.type}.{self.name}"

    @property
    def config_key(self) -> str:
        return f"{_strip_indexes(self.module)}.{self.local}" if self.module else self.local


def _strip_indexes(module: str) -> str:
    return re.sub(r"\[[^\]]+\]", "", module)


def parse_address(address: str) -> tuple[str, str, str, str | None]:
    m = _ADDR.match(address)
    if not m:
        raise ValueError(f"not a managed resource address: {address}")
    return m["prefix"].rstrip("."), m["type"], m["name"], m["index"]


def _resource_ref(ref: str) -> str | None:
    """`aws_s3_bucket.trail.id` -> `aws_s3_bucket.trail`; variables, locals and module outputs -> None."""
    parts = re.sub(r"\[[^\]]*\]", "", ref).split(".")
    if len(parts) < 2 or parts[0] in NON_RESOURCE_ROOTS:
        return None
    return f"{parts[0]}.{parts[1]}"


def _walk_config(module: dict, prefix: str, out: dict[str, dict[str, list[str]]]) -> None:
    for res in module.get("resources", []):
        if res.get("mode", "managed") != "managed":
            continue
        refs = {}
        for attr, expr in (res.get("expressions") or {}).items():
            if isinstance(expr, dict) and expr.get("references"):
                refs[attr] = sorted({r for r in map(_resource_ref, expr["references"]) if r})
        out[f"{prefix}.{res['address']}" if prefix else res["address"]] = refs
    for name, call in (module.get("module_calls") or {}).items():
        _walk_config(call.get("module", {}), f"{prefix}.module.{name}" if prefix else f"module.{name}", out)


@dataclass
class Plan:
    resources: list[Resource]
    drift: list[tuple[Resource, Resource]]
    refs: dict[str, dict[str, list[str]]]
    terraform_version: str = ""
    raw_sha256: str = ""

    @classmethod
    def load(cls, source: str | Path | dict) -> Plan:
        if isinstance(source, dict):
            doc, raw = source, json.dumps(source, sort_keys=True).encode()
        else:
            raw = Path(source).read_bytes()
            doc = json.loads(raw)
        if "resource_changes" not in doc and "planned_values" not in doc:
            raise ValueError("not a plan: expected `terraform show -json <planfile>` output")
        import hashlib

        resources = [r for r in (_from_change(c, "after") for c in doc.get("resource_changes", [])) if r]
        drift = []
        for c in doc.get("resource_drift", []):
            before, after = _from_change(c, "before"), _from_change(c, "after")
            if before and after:
                drift.append((before, after))
        refs: dict[str, dict[str, list[str]]] = {}
        _walk_config((doc.get("configuration") or {}).get("root_module", {}), "", refs)
        return cls(resources, drift, refs, doc.get("terraform_version", ""), hashlib.sha256(raw).hexdigest())

    def by_type(self, types: str | list[str]) -> list[Resource]:
        types = [types] if isinstance(types, str) else types
        return [r for r in self.resources if r.type in types]

    def data_classification(self) -> str | None:
        """The environment's data class, read from provider default tags (tags_all) on any resource."""
        for r in self.resources:
            tags = r.values.get("tags_all") or {}
            if isinstance(tags, dict) and tags.get("data_classification"):
                return tags["data_classification"]
        return None

    def related(self, r: Resource, type_: str, via: str | None = None, ref: str | None = None) -> list[Resource]:
        """Resources of `type_` linked to `r`: pointing at it through attribute `via`, or pointed at by `r.ref`."""
        same_module = [q for q in self.by_type(type_) if q.module == r.module]
        if via:
            return [q for q in same_module if self._points_at(q, via, r)]
        if ref:
            return [q for q in same_module if self._points_at(r, ref, q)]
        raise ValueError("related needs via or ref")

    def _points_at(self, src: Resource, attr: str, dst: Resource) -> bool:
        if dst.local in self.refs.get(src.config_key, {}).get(attr, []):
            return src.index is None or dst.index is None or src.index == dst.index
        value = src.values.get(attr)
        return value is not None and value in {dst.values.get(k) for k in ("id", "bucket", "name", "arn")} - {None}


def _from_change(change: dict, side: str) -> Resource | None:
    if change.get("mode", "managed") != "managed":
        return None
    c = change.get("change", {})
    actions = c.get("actions", [])
    if side == "after" and actions == ["delete"]:
        return None
    values = c.get(side)
    if values is None:
        return None
    module, type_, name, index = parse_address(change["address"])
    return Resource(
        address=change["address"],
        type=change.get("type", type_),
        name=change.get("name", name),
        module=change.get("module_address", module),
        index=index,
        values=values,
        unknown=c.get(f"{side}_unknown", {}) or {},
        sensitive=c.get(f"{side}_sensitive", {}) or {},
        actions=actions,
    )
