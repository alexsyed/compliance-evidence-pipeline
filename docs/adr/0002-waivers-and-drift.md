# 2. Exceptions are time-boxed waivers, and drift is rated by the controls it touches

## Status
Accepted

## Context
A gate that cannot be bypassed gets disabled. A gate with a "skip" annotation in the code collects permanent exceptions nobody remembers approving. Auditors ask for the list of exceptions, who approved each one, and whether they were closed.

Separately, `terraform plan -refresh-only` lists every out-of-band change. Most of them are tag edits by cost tooling. The one that matters, someone turning off deletion protection in the console during an incident, gets lost in the noise.

## Decision
- **Waivers live in `policies/waivers.yaml`, outside the Terraform code.** Each one needs an id, a rule, a resource (globs allowed), a reason, an approver, a ticket and an expiry date. Loading fails if any field is missing or the rule does not exist.
- **A matched waiver turns `fail` into `waived`.** The finding keeps the waiver id and reason, and the control shows as `satisfied_with_exceptions`, not `satisfied`.
- **An expired waiver no longer applies, and it is a gate failure in its own right.** Without that, an expiry is just a date in a file.
- **Waivers expiring within 14 days, and waivers matching nothing, are warnings.** The second kind should be deleted.
- **Drift entries are diffed attribute by attribute.** A drift is security-relevant when a changed attribute is one the resource's rules read. Those rules are re-run on the recorded state and on the refreshed state, and the drift report names each rule that went from pass to fail. `evidence drift` exits non-zero only for that last case.

## Consequences
- Waiver changes go through code review like any other change, and the evidence bundle hashes `waivers.yaml`, so the exception list at any past point is provable.
- Drift rating is limited to rules with their own assertions. Relationship rules (for example "the bucket has a public access block") need the whole plan and are re-checked by the next full plan instead.
