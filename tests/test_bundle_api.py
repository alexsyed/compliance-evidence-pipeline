import datetime as dt
import json

from conftest import FIX, TODAY

from evidence import cli, service
from evidence.bundle import Store


def _write(store, plan, policies, when):
    ev = service.run(plan, policies, today=TODAY)
    return store.write(ev.result.to_dict(), ev.coverage, service.evidence_inputs(ev, policies), service.evidence_context(ev, "prod"), when)


def test_chain_verifies_and_detects_tampering(tmp_path, prod, bad, policies):
    s = Store(tmp_path)
    a = _write(s, prod, policies, dt.datetime(2026, 12, 1, tzinfo=dt.UTC))
    b = _write(s, bad, policies, dt.datetime(2026, 12, 2, tzinfo=dt.UTC))
    assert s.verify() == []
    assert s.read(b)["manifest"]["previous"] == a
    assert s.read(a)["manifest"]["inputs"]["plan"] == prod.raw_sha256

    f = tmp_path / a / "findings.json"
    doc = json.loads(f.read_text())
    doc["counts"]["fail"] = 0
    f.write_text(json.dumps(doc))
    assert any("findings.json altered" in p for p in s.verify())


def test_removing_a_bundle_breaks_the_chain(tmp_path, prod, policies):
    s = Store(tmp_path)
    for day in (1, 2, 3):
        _write(s, prod, policies, dt.datetime(2026, 12, day, tzinfo=dt.UTC))
    lines = (tmp_path / "index.jsonl").read_text().splitlines()
    (tmp_path / "index.jsonl").write_text("\n".join([lines[0], lines[2]]) + "\n")
    assert any("chain broken" in p for p in s.verify())


def test_plan_contents_are_not_stored(tmp_path, prod, policies):
    s = Store(tmp_path)
    bid = _write(s, prod, policies, dt.datetime(2026, 12, 1, tzinfo=dt.UTC))
    stored = "".join(p.read_text() for p in (tmp_path / bid).iterdir())
    assert "payments-prod-audit-trail-111122223333" not in stored


def test_cli_exit_codes(tmp_path):
    pol = str(FIX.parents[1] / "policies")
    assert cli.main(["--policies", pol, "evaluate", str(FIX / "plan_prod.json"), "--today", "2026-12-01", "--record", str(tmp_path)]) == 0
    assert cli.main(["--policies", pol, "evaluate", str(FIX / "plan_noncompliant.json"), "--format", "json"]) == 1
    assert cli.main(["--policies", pol, "drift", str(FIX / "plan_drift.json")]) == 1
    assert cli.main(["verify", str(tmp_path)]) == 0


def test_api(tmp_path, monkeypatch, prod_doc):
    from fastapi.testclient import TestClient

    from evidence import api

    monkeypatch.setenv("EVIDENCE_POLICIES", str(FIX.parents[1] / "policies"))
    monkeypatch.setenv("EVIDENCE_STORE", str(tmp_path))
    api.policies.cache_clear()
    c = TestClient(api.app)
    r = c.post("/evaluate", json={"plan": prod_doc, "record": True, "environment": "prod"})
    assert r.status_code == 200 and r.json()["gate"] == "pass"
    bid = r.json()["bundle"]
    assert c.get("/bundles").json()[0]["id"] == bid
    assert c.get("/bundles/verify").json()["intact"] is True
    assert c.get(f"/bundles/{bid}").json()["manifest"]["context"]["environment"] == "prod"
    assert c.post("/evaluate", json={"plan": {"values": {}}}).status_code == 422
    assert c.get("/bundles/nope").status_code == 404
    assert c.get("/frameworks").json()["pci"]["controls"] == 9
