# 1. Controls are checked on the Terraform plan, and every rule names the requirements it evidences

## Status
Accepted

## Context
Static scanners such as Checkov and tfsec read HCL. They are fast, but they evaluate source, not the change that is about to happen. Values come from variables, modules and `for_each`, and a scanner sees `var.retention_days`, not `90`. Separately, audits are run against frameworks (PCI DSS, HIPAA, SOC 2, NIST 800-53, ISO 27001), while scanners report check ids. Someone ends up maintaining a spreadsheet from one to the other by hand, every audit cycle.

## Decision
- **Rules run on `terraform show -json` plans,** after variables, modules and loops are resolved. The plan is what will be applied, so it is what we gate.
- **Relationships come from the configuration's references.** The split S3 resources (versioning, encryption and public access block are separate in AWS provider v4+) point at `aws_s3_bucket.trail.id`, which is unknown at plan time. When a resource already exists, the matcher falls back to known values.
- **Values known only after apply are a separate state, "unknown".** `exists` checks pass on them, because a KMS ARN computed at apply time will be set. Any other check is undecided and reported as pending. Pending values do not block a merge unless `--strict-unknown` is set.
- **Absent blocks fail.** A missing `vpc_config` must not satisfy "endpoint_public_access is false" vacuously.
- **Every rule lists framework requirements.** `controls.yaml` is the catalog: titles, which frameworks a data classification brings into scope, and a `manual` evidence item for requirements no plan can prove (incident response plans, access reviews). Loading fails if a rule references a control the catalog does not define.
- **Checkov still runs in CI** on the HCL, with two custom policies that mirror our rules. It catches problems in modules before any plan exists. The plan-time rules are the gate of record.

## Consequences
- Rule authors write YAML assertions with a small set of operators. Anything else becomes a named built-in in `checks.py` (IAM wildcard detection parses policy JSON, including `NotAction`).
- Cross-module relationships are not resolved, because references to module outputs are opaque in the plan's configuration. Modules keep a resource and its companion resources together; that convention is what makes the S3 rules work.
- Control states are an engineering view (`failing`, `pending`, `satisfied_with_exceptions`, `satisfied`, `not_applicable`, `manual`, `not_covered`), not an audit opinion. `not_covered` exists so that gaps in the programme are visible rather than silently missing from the report.
