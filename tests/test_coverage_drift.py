import pytest
import yaml
from conftest import TODAY

from evidence import service
from evidence.coverage import Catalog


def states(ev, fw):
    return {c["control"]: c["state"] for c in ev.coverage[fw]["controls"]}


def test_scope_follows_data_classification(prod, policies):
    ev = service.run(prod, policies, today=TODAY)
    assert ev.frameworks == ["pci", "nist", "soc2", "iso"]


def test_controls_roll_up_failures_and_manual_evidence(bad, policies):
    ev = service.run(bad, policies, ["pci"], TODAY)
    s = states(ev, "pci")
    assert s["10.5.1"] == "failing" and s["4.2.1"] == "failing"
    assert s["10.2.1"] == "satisfied"
    assert s["12.10.1"] == "manual"


def test_catalog_catches_typos_and_gaps(tmp_path, policies, prod):
    doc = yaml.safe_load((policies.root / "controls.yaml").read_text())
    doc["frameworks"]["pci"]["controls"]["8.4.2"] = {"title": "MFA for all access into the CDE"}
    del doc["frameworks"]["nist"]["controls"]["SC-28"]
    p = tmp_path / "controls.yaml"
    p.write_text(yaml.safe_dump(doc))
    cat = Catalog.load(p)
    assert any(x.endswith("nist:SC-28") for x in cat.validate(policies.rules))
    from evidence.coverage import coverage
    from evidence.evaluate import evaluate

    cov = coverage(evaluate(prod, policies.rules, policies.params, today=TODAY), policies.rules, cat, ["pci"])
    assert {c["control"]: c["state"] for c in cov["pci"]["controls"]}["8.4.2"] == "not_covered"


def test_unknown_framework_is_an_error(prod, policies):
    with pytest.raises(ValueError, match="unknown frameworks"):
        service.run(prod, policies, ["fedramp"], TODAY)


def test_drift_is_rated_by_what_it_touches(drifted, policies):
    d = service.run(drifted, policies, today=TODAY).drift
    by = {r["address"]: r for r in d["resources"]}
    db = by["module.data.aws_db_instance.main"]
    assert db["broken_rules"] == ["DB-03"] and db["security_relevant"]
    assert by["module.network.aws_vpc.main"]["security_relevant"] is False
    assert d["cosmetic_only"] == ["module.network.aws_vpc.main"]
    sg = by["module.network.aws_vpc_security_group_ingress_rule.alb_https"]
    assert sg["changed"] == ["description"] and not sg["security_relevant"]
    assert d["broken_rules"] == ["DB-03"]
