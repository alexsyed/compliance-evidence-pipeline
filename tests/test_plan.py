import pytest

from evidence.plan import Plan, parse_address


def test_addresses_with_modules_and_indexes():
    assert parse_address('module.kms.aws_kms_key.this["logs"]') == ("module.kms", "aws_kms_key", "this", '"logs"')
    assert parse_address("module.a[0].module.b.aws_vpc.main") == ("module.a[0].module.b", "aws_vpc", "main", None)
    assert parse_address("aws_s3_bucket.x") == ("", "aws_s3_bucket", "x", None)


def test_relationship_resolved_from_configuration_when_ids_are_unknown(prod):
    bucket = prod.by_type("aws_s3_bucket")[0]
    assert "bucket" not in prod.by_type("aws_s3_bucket_versioning")[0].values, "fixture: bucket id is known after apply"
    linked = prod.related(bucket, "aws_s3_bucket_versioning", via="bucket")
    assert [r.address for r in linked] == ["module.audit.aws_s3_bucket_versioning.trail"]


def test_forward_reference_and_known_value_fallback(prod_doc):
    plan = Plan.load(prod_doc)
    db = plan.by_type("aws_db_instance")[0]
    assert [r.address for r in plan.related(db, "aws_db_parameter_group", ref="parameter_group_name")] == ["module.data.aws_db_parameter_group.main"]
    prod_doc["configuration"] = {}
    plan = Plan.load(prod_doc)
    db = plan.by_type("aws_db_instance")[0]
    # Without configuration the parameter group is still matched on its known name.
    assert len(plan.related(db, "aws_db_parameter_group", ref="parameter_group_name")) == 1


def test_resources_in_other_modules_are_not_linked(prod):
    vpc = prod.by_type("aws_vpc")[0]
    assert prod.related(vpc, "aws_s3_bucket_versioning", via="bucket") == []


def test_deletes_and_data_sources_are_ignored(prod_doc):
    prod_doc["resource_changes"][0]["change"]["actions"] = ["delete"]
    prod_doc["resource_changes"].append(
        {
            "address": "data.aws_caller_identity.current",
            "mode": "data",
            "type": "aws_caller_identity",
            "name": "current",
            "change": {"actions": ["read"], "after": {}},
        }
    )
    plan = Plan.load(prod_doc)
    assert len(plan.resources) == len(prod_doc["resource_changes"]) - 2


def test_data_classification_from_default_tags(prod):
    assert prod.data_classification() == "pci-cde"


def test_rejects_state_files():
    with pytest.raises(ValueError, match="not a plan"):
        Plan.load({"format_version": "1.0", "values": {}})
