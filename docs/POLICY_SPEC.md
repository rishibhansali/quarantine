# Policy language v0.1 — proposed specification

The parser and pure evaluator are implemented with strict immutable Pydantic
models. YAML is configuration, not executable code. The process-local gateway
supplies resolved facts and mediates capability consumption. Durable reservations,
approval lifecycle and recovery remain future work. A schema-valid request is
not necessarily authorized.

## Example

```yaml
version: "0.1"
default: deny
rules:
  - id: read-demo-document
    effect: allow
    tool: documents
    operation: read
    resources: ["doc-17"]
    controls:
      require_trusted: ["resource_id"]
    payload: {}
    approval: none
  - id: send-selected-summary
    effect: allow
    tool: email
    operation: send
    resources: ["demo-outbox"]
    controls:
      require_trusted: ["recipient", "resource_id"]
      recipients: ["rishi@example.test"]
    payload:
      allow_untrusted: ["body"]
    approval: required
```

This permits an untrusted body only if its reader set authorizes the recipient.
It does not issue a capability or approve an execution. Additional fixed fields
(such as a subject) must be trusted; omitted untrusted-field permission denies.

## Grammar and parsing

- Exactly `version`, `default`, and `rules` at the root. Only version `0.1` and
  default `deny` are accepted. Unknown fields are errors at every level.
- Each rule has a unique ASCII ID (1–64 characters, letters/digits/hyphen),
  `effect` (`allow` or `deny`), exact registered `tool` and `operation`, a nonempty
  list of exact canonical `resources`, `controls`, `payload`, and `approval`
  (`none` or `required`). No wildcard, regex, glob, expression, URL fetch or code.
- `controls` accepts only `require_trusted` (field-name list) and `recipients`
  (optional exact audience list). Adapter schema declares all control fields;
  their trustedness requirement cannot be weakened by a rule that omits them.
- `payload` accepts only `allow_untrusted` (optional field-name list). Fields must
  exist in the reviewed operation schema. The empty mapping permits no untrusted
  payload fields. Unknown operation schemas fail at policy load.
- Missing required fields, duplicate keys/IDs, aliases, anchors, custom tags,
  multiple documents, implicit scalar coercion, and non-string identifiers fail
  parsing. Maximum UTF-8 document size 64 KiB, depth 8, 100 rules, 100 entries per
  list. These are proposed initial hard bounds, covered by tests.
- Empty rules are valid and deny all. Rule ordering never changes a result.
  No environment interpolation or mutable runtime policy edits.

## Evaluation algorithm

1. Validate request schema and resolve runtime-owned references in the current
   run. Freeze canonical values. Reject unknown/expired/missing metadata.
2. Validate registered schema digest and trustedness of ALL control fields.
3. Resolve tool/operation/resource/destination to canonical adapter identifiers.
   Capabilities must cover subject, run, operation, resource, destination, expiry,
   remaining uses, and current revocation state. Match is exact, not substring.
4. Match rules by exact tool, operation and resource. Any matching deny rule
   denies regardless of other fields. At least one allow rule must match.
5. For ALL matching allow rules, require control constraints, recipient lists,
   and untrusted payload permissions to pass. This conservative intersection
   prevents a broad rule from silently widening a narrow rule. Any required
   approval applies. Unsatisfied constraints deny; do not fall through to allow.
6. Check confidentiality for all disclosed arguments, including metadata, against
   actual destination principals. Provider calls and telemetry have explicit
   sinks too. No approval may override this check.
7. Check runtime limits and budget availability. Return `require_approval` if all
   mandatory checks pass but a required valid approval is absent. Otherwise allow.
8. Before effects, atomically reserve budget/use count, consume any approval and
   persist the decision; execute the exact frozen request. Rechecking after a
   pause is mandatory. Any error denies; audit failure prevents execution.

Pure policy evaluation has no clocks, network or database reads; its input is an
immutable `PolicyContext` assembled by the gateway, including a trusted timestamp
and authorization snapshot. Atomic execution revalidates that snapshot. The
gateway, not the pure evaluator, manages races and side effects.

Implementation note: the current pure context contains resolved authorization
booleans rather than a timestamp; the gateway owns the trusted clock and performs
fresh capability validation/consumption. It always supplies `approval_valid=False`
until the exact-request approval lifecycle exists. The local call cap is the only
implemented budget; token, monetary and durable reservations remain M3 work.

## Decisions and capability/approval contracts

`Decision` has `allow | deny | require_approval`, stable reason codes, matched rule
IDs, policy digest, request hash, and sanitized evidence. Initial reason codes:
`SCHEMA_INVALID`, `PROVENANCE_MISSING`, `CONTROL_UNTRUSTED`, `CAPABILITY_INVALID`,
`NO_ALLOW_RULE`, `EXPLICIT_DENY`, `CONSTRAINT_FAILED`, `FLOW_FORBIDDEN`,
`BUDGET_EXCEEDED`, `APPROVAL_REQUIRED`, `APPROVAL_INVALID`, `AUDIT_UNAVAILABLE`,
`AUTHORIZED`. Return every applicable static reason in deterministic order;
internal exceptions map to fail-closed errors without raw sensitive details.

Capabilities are opaque random handles (at least 256 bits), issued only by a
trusted host function and stored hashed. They are never embedded in model prompts.
The runtime associates a handle with each permitted plan operation. No delegation
or model-issued capability is supported in v0.1.

Approval binds actor, run, canonical request hash (including resolved payload),
policy digest, capability ID, resource version, expiry, and nonce. Pending approval
expires after 10 minutes by default and is consumed once. Mutations invalidate it.
Approval replays and resource changes deny. The UI must display destination,
operation, resource, and exact payload securely; it cannot mark content trusted.

## Required policy tests

Golden allow/deny/approval fixtures; order invariance; no-match deny; overlapping
rule intersection; explicit-deny precedence; schema drift; duplicate YAML keys;
custom tags; bounds; recipient normalization; path traversal; forged provenance;
unknown labels; private data to public sink; typed untrusted output; expired scope;
approval mutation/replay; and concurrent capability-use consumption.
