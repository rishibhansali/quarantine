# Implement strict policy parsing and pure deterministic decisions

Read docs/tasks/WORKER_RULES.md first; its isolation, testing and Git rules apply.
Own only src/quarantine_ifc/policy/, tests/unit/test_policy.py,
docs/tasks/policy-report.md. Read docs/POLICY_SPEC.md completely.

Implement Policy.from_yaml(text, *, registry) and Policy.evaluate(context).
Keep this module independent of provenance/capability modules. Define immutable
OperationSchema and ToolRegistry in policy/models.py. OperationSchema specifies
tool, operation, control_fields, payload_fields and schema_digest. Registry
rejects duplicates/overlapping fields and resolves exact (tool, operation).
All field collections deeply immutable; never mutable dict inside frozen model.

Define immutable PolicyContext of gateway-owned facts: tool, operation, resource,
recipient (optional), schema_digest, fields (tuple of FieldFact), request_hash,
capability_valid, budget_available, approval_valid. FieldFact is name, integrity
(trusted/untrusted), readers (None=public or frozenset exact principals).
Include destinations as immutable set of principals that receive the request;
every field must authorize each actual destination. Recipient if present MUST
be in destinations. Duplicate/missing/unknown fields and schema mismatch deny.
Gateway later constructs these facts from real stores; client booleans are not
external authorization. State that trusted internal boundary in docstrings.

Decision contains outcome, sorted stable reason_codes, sorted matched_rule_ids,
policy_digest, request_hash. Implement exact matching, deny precedence, matching
allow intersection, unconditional registered-control trustedness, permitted
untrusted payload fields, confidentiality, capability, budget, approval logic
specified in POLICY_SPEC. No I/O/clock/model calls in evaluate. Invalid context
cannot authorize. Default no approval; requiring approval only yields
require_approval if all other checks pass. Labels may never be coerced to bool.

Parser must reject duplicate keys, aliases/anchors, custom and explicit tags,
multiple documents, coercion, unknown/missing fields, unsupported versions,
unregistered operations/fields, malformed IDs and all specified size/depth/list
limits BEFORE unsafe recursion/construction. Parse plain scalars as strings and
validate intended schema types explicitly; do not permit YAML's implicit bool/
date coercion. Empty rules [] is valid. policy digest stable under mapping/rule
reordering; rule order cannot change decisions. Do not use eval/exec.

Use table-driven actual evaluation and malicious YAML tests covering every policy
contract. Include allow-with-public-untrusted-body and private-reader-deny cases.
No capability store, gateway, approval state or environment changes in this task.

Placement: this machine (local), the user named it.
