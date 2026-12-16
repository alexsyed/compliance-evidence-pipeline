"""HTTP service: evaluate plans from CI and query the evidence log."""

from __future__ import annotations

import os
from functools import lru_cache

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from evidence import service
from evidence.bundle import Store
from evidence.plan import Plan

app = FastAPI(title="compliance-evidence-pipeline")


@lru_cache(maxsize=1)
def policies() -> service.Policies:
    return service.Policies.load()


def store() -> Store:
    return Store(os.environ.get("EVIDENCE_STORE", "evidence-store"))


class EvaluateRequest(BaseModel):
    plan: dict
    frameworks: list[str] | None = None
    record: bool = False
    environment: str | None = None


@app.post("/evaluate")
def evaluate(req: EvaluateRequest):
    try:
        plan = Plan.load(req.plan)
        ev = service.run(plan, policies(), req.frameworks)
    except ValueError as e:
        raise HTTPException(422, str(e)) from None
    body = {"gate": "pass" if ev.result.gate() else "fail", "result": ev.result.to_dict(), "coverage": ev.coverage, "drift": ev.drift}
    if req.record:
        body["bundle"] = store().write(
            ev.result.to_dict(), ev.coverage, service.evidence_inputs(ev, policies()), service.evidence_context(ev, req.environment)
        )
    return body


@app.get("/frameworks")
def frameworks():
    cat = policies().catalog
    return {k: {"name": v["name"], "controls": len(v["controls"])} for k, v in cat.frameworks.items()}


@app.get("/bundles")
def bundles():
    return store().entries()


@app.get("/bundles/verify")
def verify():
    problems = store().verify()
    return {"intact": not problems, "problems": problems}


@app.get("/bundles/{bid}")
def bundle(bid: str):
    if bid not in {e["id"] for e in store().entries()}:
        raise HTTPException(404, "no such bundle")
    return store().read(bid)
