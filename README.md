# compliance-evidence-pipeline

This repository is a Terraform landing zone for regulated workloads (cardholder data or PHI) on AWS. It comes with the pipeline that proves, on every change, which compliance controls the infrastructure satisfies.

- **Terraform modules** cover:
  - KMS keys with rotation;
  - an Object Lock audit trail;
  - a VPC with flow logs and an empty default security group;
  - TLS-only, encrypted, Multi-AZ Postgres;
  - a private, envelope-encrypted EKS cluster.
- **Plan-time rules.** 19 rules run against `terraform show -json` output, after variables, modules and `for_each` are resolved. Each rule maps to PCI DSS v4.0, HIPAA, SOC 2, NIST 800-53 and ISO 27001 requirements: 42 controls in all.
- **Control coverage** per framework, scoped by the environment's data classification. Requirements no plan can prove carry the manual evidence item auditors expect.
- **Waivers** with an approver, ticket and expiry. An expired waiver fails the gate by itself.
- **Drift rating.** A refresh-only plan is diffed attribute by attribute, and the report names the control rules each out-of-band change broke.
- **A tamper-evident evidence log.** Hash-chained bundles of findings and coverage record input hashes only (plans can contain secrets). The log is verified before every append and stored in the Object Lock bucket.

## Layout

```
terraform/
  modules/kms              customer-managed keys, rotation, service-scoped key policies
  modules/audit-logging    CloudTrail (multi-region, validated, KMS) to an Object Lock COMPLIANCE bucket
  modules/network          VPC, private/public subnets, flow logs, locked default SG, HTTPS-only ingress
  modules/data-store       Postgres 16: encrypted, Multi-AZ, rds.force_ssl, IAM auth, managed master secret
  modules/eks              private API endpoint, secrets encryption, all control-plane logs, API auth mode
  envs/prod                wiring, S3 backend with native locking, default tags incl. data_classification
policies/
  rules.yaml               assertions, relationship checks and built-ins, each mapped to controls
  controls.yaml            framework catalog, manual evidence items, classification -> framework scope
  waivers.yaml             time-boxed exceptions
  checkov/                 custom Checkov policies mirroring two rules for HCL scanning in CI
src/evidence/
  plan.py                  plan parsing: unknown/sensitive values, indexed addresses, configuration references
  rules.py / checks.py     assertion engine; IAM wildcard/NotAction detection
  evaluate.py              findings, waivers, gate
  coverage.py              control states per framework
  drift.py                 attribute-level drift diff, rules broken by drift
  bundle.py                hash-chained evidence store and verification
  api.py / cli.py          FastAPI service and CLI
tests/fixtures/            plan JSON for the prod environment, a non-compliant variant and a refresh-only drift plan
```

## Quickstart

```bash
pip install -e ".[dev]"
pytest -q                                                       # 35 tests

evidence evaluate tests/fixtures/plan_prod.json                 # markdown report, exit 0
evidence evaluate tests/fixtures/plan_noncompliant.json --framework pci   # exit 1
evidence drift tests/fixtures/plan_drift.json                   # exit 1: drift broke DB-03
evidence evaluate tests/fixtures/plan_prod.json --record evidence-store
evidence verify evidence-store
evidence serve                                                  # POST /evaluate, GET /bundles, /bundles/verify on :8793
```

Against a real environment:

```bash
cd terraform/envs/prod
terraform init -backend-config=prod.s3.tfbackend
terraform plan -out=tfplan && terraform show -json tfplan > plan.json
evidence --policies ../../../policies evaluate plan.json --record ../../../evidence-store --environment prod
```

## What the fixtures show

The fixtures are plan JSON in the `terraform show -json` format for `envs/prod`: 30 resources, with ids, ARNs and module-passed KMS keys known only after apply, as in a real first plan.

| plan | result |
|---|---|
| `plan_prod.json` | 26 checks pass, 0 pending; every automated control in PCI, NIST, SOC 2 and ISO is satisfied; one manual item per framework |
| `plan_noncompliant.json` | the 11 injected violations, and nothing else, fail; 7 of 9 PCI DSS controls go to failing, including 4.2.1 (parameter group lost `rds.force_ssl`), 10.5.1 (Object Lock GOVERNANCE, 90 days) and 7.2.1 (`Action: *` on `Resource: *`) |
| `plan_drift.json` | 3 drifted resources: deletion protection turned off and backups cut to 7 days (breaks DB-03); a cost-center tag (cosmetic); a security-group rule description (not a control attribute) |

Findings say exactly what was observed, for example: `module.audit.aws_s3_bucket_object_lock_configuration.trail: rule.*.default_retention.*.mode = 'GOVERNANCE' (expected eq 'COMPLIANCE')`. Values marked sensitive in the plan are printed as `(sensitive)`.

## Writing a rule

```yaml
- id: DB-04
  title: Database connections must use TLS
  resource: aws_db_instance
  related:
    type: aws_db_parameter_group
    ref: parameter_group_name           # this instance points at the group
    assert:
      - {path: "parameter.*", contains: {name: rds.force_ssl, value: "1"}, any: true}
  controls: [pci:4.2.1, hipaa:164.312(e)(1), nist:SC-8, soc2:CC6.7, iso:8.24]
```

The operators are `eq`, `ne`, `in`, `not_in`, `gte`, `lte`, `exists`, `contains` and `not_contains`. `*` fans out over lists, `when` limits a rule's scope, `{param: name}` pulls thresholds from `params`, and `check:` calls a Python built-in. Loading rejects malformed rules, and it rejects rules that reference controls missing from the catalog.

## CI

`.github/workflows/ci.yml` has three jobs:

- **evaluator:** ruff and pytest.
- **terraform-static:** `fmt -check`, `validate` per module, tflint, and Checkov with `policies/checkov`.
- **plan-evidence:** runs on main when `AWS_PLAN_ROLE_ARN` is configured. It assumes a read-only OIDC role, plans prod plus a refresh-only plan, verifies the evidence log, gates on the rules, records a bundle, syncs the log to the audit bucket and posts the report to the job summary.

## Design decisions

- [ADR 0001](docs/adr/0001-plan-time-rules-mapped-to-controls.md): plan-time rules, relationship resolution, unknown values, control catalog
- [ADR 0002](docs/adr/0002-waivers-and-drift.md): time-boxed waivers, drift rating
- [ADR 0003](docs/adr/0003-tamper-evident-evidence-log.md): hash-chained evidence log

Control mappings are an engineering starting point for evidence collection, not an audit opinion. Review them with your compliance owner.
