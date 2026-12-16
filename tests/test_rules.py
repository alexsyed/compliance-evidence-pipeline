import pytest
import yaml

from evidence.rules import REDACTED, Assertion, check, load_rules


def a(**kw):
    return Assertion.parse(kw)


def test_basic_ops():
    v = {"n": 35, "s": "aws:kms", "l": ["api", "audit"], "b": False}
    assert check(a(path="n", gte=14), v, {}, {}, {})[0] is True
    assert check(a(path="n", lte=7), v, {}, {}, {})[0] is False
    assert check(a(path="s", **{"in": ["aws:kms", "aws:kms:dsse"]}), v, {}, {}, {})[0] is True
    assert check(a(path="l", contains="audit"), v, {}, {}, {})[0] is True
    assert check(a(path="l", not_contains="scheduler"), v, {}, {}, {})[0] is True
    assert check(a(path="b", eq=False), v, {}, {}, {})[0] is True
    assert check(a(path="b", gte=0), v, {}, {}, {})[0] is False, "booleans are not numbers"


def test_missing_attribute_fails_positive_checks():
    assert check(a(path="nope", eq=True), {}, {}, {}, {})[0] is False
    assert check(a(path="nope", ne=True), {}, {}, {}, {})[0] is True
    assert check(a(path="nope", exists=False), {}, {}, {}, {})[0] is True


def test_wildcards_all_and_any():
    v = {"p": [{"name": "a", "value": "1"}, {"name": "rds.force_ssl", "value": "1"}]}
    assert check(a(path="p.*", contains={"name": "rds.force_ssl", "value": "1"}, any=True), v, {}, {}, {})[0] is True
    assert check(a(path="p.*", contains={"name": "rds.force_ssl", "value": "1"}), v, {}, {}, {})[0] is False
    assert check(a(path="p.*.value", eq="1"), v, {}, {}, {})[0] is True


def test_absent_block_does_not_pass_vacuously():
    status, detail = check(a(path="vpc_config.*.endpoint_public_access", eq=False), {"vpc_config": []}, {}, {}, {})
    assert status is False and "no such block" in detail


def test_values_known_after_apply():
    unknown = {"kms_key_id": True, "rule": [{"days": True}]}
    v = {"rule": [{}]}
    assert check(a(path="kms_key_id", exists=True), v, unknown, {}, {})[0] is True
    assert check(a(path="kms_key_id", eq="arn:x"), v, unknown, {}, {})[0] is None
    assert check(a(path="rule.*.days", gte=365), v, unknown, {}, {})[0] is None


def test_sensitive_values_never_appear_in_detail():
    status, detail = check(a(path="password", eq="x"), {"password": "hunter2"}, {}, {"password": True}, {})
    assert status is False and "hunter2" not in detail and REDACTED in detail


def test_params():
    assert check(a(path="d", gte={"param": "min"}), {"d": 30}, {}, {}, {"min": 14})[0] is True
    with pytest.raises(KeyError):
        check(a(path="d", gte={"param": "nope"}), {"d": 30}, {}, {}, {})


@pytest.mark.parametrize(
    "rule, message",
    [
        ({"id": "X", "title": "t", "resource": "aws_x"}, "nothing to check"),
        ({"id": "X", "title": "t", "resource": "aws_x", "assert": [{"path": "a", "eq": 1, "gte": 2}]}, "exactly one"),
        ({"id": "X", "title": "t", "resource": "aws_x", "assert": [{"path": "a", "equals": 1}]}, "exactly one"),
        ({"id": "X", "title": "t", "resource": "aws_x", "related": {"type": "aws_y", "via": "a", "ref": "b"}}, "exactly one of via/ref"),
    ],
)
def test_malformed_rules_are_rejected(tmp_path, rule, message):
    p = tmp_path / "rules.yaml"
    p.write_text(yaml.safe_dump({"rules": [rule]}))
    with pytest.raises(ValueError, match=message):
        load_rules(p)
