import json

from conftest import TODAY, change

from evidence import service
from evidence.checks import iam_no_admin_wildcard
from evidence.evaluate import evaluate
from evidence.plan import Plan, Resource
from evidence.waivers import parse

EXPECTED_FAILURES = {
    ("DB-02", "module.data.aws_db_instance.main"),
    ("DB-03", "module.data.aws_db_instance.main"),
    ("DB-04", "module.data.aws_db_instance.main"),
    ("EKS-01", "module.eks.aws_eks_cluster.main"),
    ("IAM-01", "module.eks.aws_iam_policy.ci_admin"),
    ("KMS-01", 'module.kms.aws_kms_key.this["data"]'),
    ("LOG-02", "module.audit.aws_cloudtrail.main"),
    ("LOG-03", "module.audit.aws_s3_bucket.trail"),
    ("NET-03", "module.network.aws_vpc_security_group_ingress_rule.bastion_ssh"),
    ("S3-01", "module.audit.aws_s3_bucket.trail"),
    ("S3-02", "module.audit.aws_s3_bucket.trail"),
}


def test_reference_environment_passes_the_gate(prod, policies):
    res = evaluate(prod, policies.rules, policies.params, today=TODAY)
    assert res.gate(strict_unknown=True), [f for f in res.findings if f.status != "pass"]
    assert res.not_applicable == []


def test_every_injected_violation_is_found_and_nothing_else(bad, policies):
    res = evaluate(bad, policies.rules, policies.params, today=TODAY)
    assert {(f.rule, f.address) for f in res.failing()} == EXPECTED_FAILURES
    assert not res.gate()


def test_active_waiver_downgrades_a_failure(bad, policies):
    w = parse(
        [
            {
                "id": "W1",
                "rule": "NET-03",
                "resource": "module.network.*.bastion_*",
                "reason": "vendor access",
                "approver": "ciso",
                "ticket": "SEC-1",
                "expires": "2027-01-31",
            }
        ]
    )
    res = evaluate(bad, policies.rules, policies.params, w, today=TODAY)
    f = next(f for f in res.findings if f.rule == "NET-03" and "bastion" in f.address)
    assert f.status == "waived" and f.waiver == "W1"
    assert not res.problems


def test_expired_waiver_fails_the_gate_on_its_own(prod_doc, policies):
    prod_doc["resource_changes"].append(
        {
            "address": "module.network.aws_vpc_security_group_ingress_rule.vendor_sftp",
            "module_address": "module.network",
            "mode": "managed",
            "type": "aws_vpc_security_group_ingress_rule",
            "name": "vendor_sftp",
            "change": {"actions": ["create"], "after": {"cidr_ipv4": "0.0.0.0/0", "from_port": 22, "to_port": 22}, "after_unknown": {}},
        }
    )
    w = parse([{"id": "W2", "rule": "NET-03", "resource": "*vendor_sftp", "reason": "r", "approver": "a", "ticket": "T", "expires": "2026-11-30"}])
    res = evaluate(Plan.load(prod_doc), policies.rules, policies.params, w, today=TODAY)
    assert res.failing() and any("expired" in p for p in res.problems) and not res.gate()


def test_stale_and_expiring_waivers_are_reported(prod, policies):
    w = parse([{"id": "W3", "rule": "DB-02", "resource": "*", "reason": "r", "approver": "a", "ticket": "T", "expires": "2026-12-10"}])
    res = evaluate(prod, policies.rules, policies.params, w, today=TODAY)
    assert any("W3" in x and "matches no failing" in x for x in res.warnings)


def test_unknown_values_are_pending_not_passing(prod_doc, policies):
    c = change(prod_doc, "module.data.aws_db_instance.main")
    del c["after"]["backup_retention_period"]
    c["after_unknown"]["backup_retention_period"] = True
    res = evaluate(Plan.load(prod_doc), policies.rules, policies.params, today=TODAY)
    assert [f.rule for f in res.findings if f.status == "unknown"] == ["DB-03"]
    assert res.gate() and not res.gate(strict_unknown=True)
    ev = service.run(Plan.load(prod_doc), policies, ["nist"], TODAY)
    assert next(c for c in ev.coverage["nist"]["controls"] if c["control"] == "CP-9")["state"] == "pending"


def test_iam_notaction_and_unknown_policy():
    def r(policy, unknown=None):
        return Resource("aws_iam_policy.p", "aws_iam_policy", "p", values={"policy": policy} if policy else {}, unknown=unknown or {})

    na = json.dumps({"Statement": [{"Effect": "Allow", "NotAction": ["iam:*"], "Resource": "*"}]})
    deny = json.dumps({"Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*"}]})
    scoped = json.dumps({"Statement": {"Effect": "Allow", "Action": "*", "Resource": "arn:aws:s3:::b/*"}})
    assert iam_no_admin_wildcard(r(na))[0] is False
    assert iam_no_admin_wildcard(r(deny))[0] is True
    assert iam_no_admin_wildcard(r(scoped))[0] is True
    assert iam_no_admin_wildcard(r(None, {"policy": True}))[0] is None
