# 3. Evidence is an append-only, hash-chained log

## Status
Accepted

## Context
Auditors sample: "show the configuration of the audit trail on a date in March". Screenshots and CI logs answer that weakly. CI logs expire, and nothing shows a report was not regenerated later. At the same time, storing plans as evidence is risky, because plans can contain secrets and internal identifiers.

## Decision
- **Each recorded evaluation writes a bundle:** findings, control coverage and a manifest.
- **The manifest holds the SHA-256 of each input,** not the input itself: the plan, `rules.yaml`, `controls.yaml` and `waivers.yaml`. It also holds the SHA-256 of each output file, the git commit, the terraform and evaluator versions, and the id of the previous bundle.
- **A bundle's id is the hash of its canonical manifest.** `index.jsonl` lists the bundles in order.
- **`verify` re-derives everything.** It re-hashes every manifest and output and checks each `previous` link. Editing a finding, deleting a bundle or reordering the index is detected.
- **CI checks and stores the log.** The `plan-evidence` job verifies the log before appending to it, and syncs the store to the audit bucket. That bucket uses Object Lock in COMPLIANCE mode (`modules/audit-logging`), so even an administrator cannot rewrite history inside the retention window.

## Consequences
- Hash chaining detects tampering; preventing it is the job of the locked bucket. A chain kept only on a laptop proves nothing against its owner.
- A bundle shows that a plan with a given hash was evaluated against a given policy version. It does not show the plan's contents. To answer "what exactly was planned", keep plans in a separate restricted store keyed by that hash.
