# Policy worker report

Status: implemented and verified in the assigned isolated worker tree. The
coordinator still must integrate and run the full suite/build from MAIN.

Implementation commit: `a1e04fbfb37281f4ba39ba9378d3d28c51b92a79`.
Author and committer verified as Rishi Bhansali with the required repository-local
email; no assistant trailers. This report is a subsequent documentation commit.

## Files changed

- `src/quarantine_ifc/policy/__init__.py`
- `src/quarantine_ifc/policy/models.py`
- `src/quarantine_ifc/policy/parser.py`
- `tests/unit/test_policy.py`
- `docs/tasks/policy-report.md`

## Public API

All public classes are exported from `quarantine_ifc.policy`. Models use strict,
frozen Pydantic validation, tuples and frozensets; no model field contains a dict.

- `OperationSchema(tool, operation, control_fields, payload_fields, schema_digest)`:
  keyword arguments, field collections are frozensets; overlapping fields reject.
- `ToolRegistry(operations=(...))`: immutable operation tuple, duplicate operation
  keys reject. `resolve(tool, operation)` uses exact matching and raises ValueError
  for an unregistered pair.
- `FieldFact(name=..., integrity="trusted" | "untrusted", readers=None | frozenset(...))`:
  `None` is public; empty reader set permits no destination.
- `PolicyContext`: keyword fields `tool`, `operation`, `resource`, optional
  `recipient=None`, `destinations` frozenset, `schema_digest`, `fields` tuple,
  `request_hash`, strict booleans `capability_valid`, `budget_available`, and
  `approval_valid=False`. Recipient, when present, must be among actual destinations
  or evaluation denies. Facts are an INTERNAL gateway snapshot, not a public
  authorization endpoint. Gateway must resolve stores, scope, expiry and all sinks.
- `Policy.from_yaml(text, *, registry)` raises `PolicyParseError` (ValueError)
  for invalid input without echoing contents. Event parsing checks byte size,
  depth, lists, documents, anchors, aliases and tags before recursive construction
  could occur. Mapping keys are unique. Plain scalars remain strings, so numeric,
  bool-like and date-like exact identifiers do not undergo YAML coercion; enum
  positions reject values outside their specified strings.
- `policy.evaluate(context)` returns immutable `Decision(outcome, reason_codes,
  matched_rule_ids, policy_digest, request_hash)`. Reasons and matched IDs sort
  deterministically. All matching allow rules intersect; deny rules take precedence.
  Registered controls always require trust. Every field's readers must authorize
  every actual destination. Invalid contexts deny, including validation bypasses.
- `policy.policy_digest`: SHA-256 of canonical policy plus reviewed registry;
  mapping, rule, list-set and registry order do not change it.

## Verification evidence

Initial `.venv/bin/python -m pytest tests/unit/test_policy.py` failed at collection
with ModuleNotFoundError before implementation. The initial 17 behavioral/parser
tests then passed. Expanded tests first reported two fixture failures: safe_dump
generated forbidden anchors for shared dictionaries. Removing fixture aliasing
preserved strict anchor rejection and yielded 69 passes. Final expansion yielded
80 policy tests, plus the existing scaffold test.

Final commands observed:

```text
.venv/bin/python -m pytest
81 passed in 0.39s

.venv/bin/python -m build --no-isolation
Successfully built quarantine_ifc-0.0.0.tar.gz and quarantine_ifc-0.0.0-py3-none-any.whl

git diff --check
(no output; success)
```

Tests cover public untrusted payload allowance, private-reader denial, trusted
metadata confidentiality, extra telemetry destinations, mandatory control trust,
allow-rule intersection, explicit deny, approval gating, exact resource/recipient
matching without normalization, schema drift, missing/unknown/duplicate fields,
strict booleans and labels, mutation resistance, malformed contexts, digest and
decision order stability, duplicate keys/IDs, all required rule fields, unknown
fields, tags, aliases/anchors, multiple documents, directives, empty rules, exact
byte/depth/list boundaries, and excessive nesting. These are policy contract tests,
not evidence of system-level or formal security.

## Concerns and remaining integration

The specified boolean approval snapshot cannot distinguish absent approval from
an invalid submitted approval. False means no valid approval; if approval is
required and all mandatory checks pass, the result is require_approval. Gateway
must reject replay/mutation/expiry and provide any richer APPROVAL_INVALID result.
Likewise capability expiry/scope, provenance lookup, budget reservation, audit,
concurrent use consumption and execution races remain gateway/store duties.
No clock, I/O, capability store, approval state or external service was added.
The pure evaluator cannot establish whether a client fabricated gateway facts.

Global policy/spec/architecture documentation is outside this worker's ownership;
coordinator should update it at integration. No request timestamp is needed in
this boolean snapshot interface; the gateway owns time-sensitive validation.

## Setup

No new setup, dependencies, API keys, environment variables or services. This
worktree recreated the already documented local `.venv`, installed
`requirements-dev.txt`, and installed the project editable using the exact worker
commands. No global installation or live workspace data was used.

## Review follow-up: isolated explicit-deny precedence regression

Added `test_explicit_deny_overrides_otherwise_authorized_request` in
`tests/unit/test_policy.py`. It first verifies the request is allowed, then adds
a matching deny rule and asserts outcome `deny`, reasons exactly
`("EXPLICIT_DENY",)`, and both matched IDs. The existing multi-reason test remains.
Only the test file and this report changed; public APIs and setup are unchanged.

The focused command `.venv/bin/python -m pytest tests/unit/test_policy.py -k
explicit_deny_overrides` passed (1 passed, 80 deselected). A temporary mutation
replaced the explicit-deny reason insertion with `pass`; the same focused test
failed at the outcome assertion (`allow` versus `deny`). The original production
file was restored in a finally block and has no Git diff.

After restoration, `.venv/bin/python -m pytest` passed all 82 tests in 0.31s,
`.venv/bin/python -m build --no-isolation` built the sdist and wheel, and
`git diff --check` passed. This follow-up is committed with subject
`Test explicit deny precedence on an otherwise authorized request`; its SHA is
reported in the worker completion message. Integration, MAIN verification and
focused independent re-review remain coordinator responsibilities.
