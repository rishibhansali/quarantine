# Implement scoped capabilities with atomic use consumption

Read docs/tasks/WORKER_RULES.md first; its isolation, testing and Git rules apply.
Own only src/quarantine_ifc/capabilities.py, tests/unit/test_capabilities.py,
docs/tasks/capabilities-report.md. Read docs/POLICY_SPEC.md capability contract.

Implement a trusted-host CapabilityStore independent of other modules. issue
accepts subject, run_id, exact tool, operation, resource, destination (optional),
expires_at (timezone-aware datetime), max_uses (strict positive int). It returns
an opaque secrets.token_urlsafe(32) handle; store only its SHA-256 hash. Handle
must not appear in repr or exception text. Store immutable scope records and
mutable use/revocation bookkeeping only internally under threading.RLock.

Define immutable CapabilityScope for subject/run/tool/operation/resource/
destination. validate(handle, *, scope, now) returns a safe immutable snapshot or
raises CapabilityError; consume(handle, *, scope, now) validates AND increments
atomically under one lock, returning a snapshot. revoke(handle) immediately
blocks validation/consumption. Inject explicit aware now to make checks testable;
expire at now >= expires_at. Validate inputs; reject bool max_uses and naive dates,
empty identifiers, nonexact matches, unknown handles, exhaustion and revoked grants.
No wildcard matching or implicit delegation. Denied consumption cannot burn uses.

Issue uses an explicit trusted now for expiry sanity (future expiry required).
Document method signatures and return fields in report so gateway can call them.
Snapshots never expose handle/raw secret; may expose hash/id, scope, expires_at,
remaining_uses and revoked flag. Do not claim atomic external side effects or
durable crash recovery; those come later. A crash after consumption may conservatively
burn a use, never silently regrant. No refund API until transaction semantics exist.

Tests: matching allow; each wrong scope component; destination None vs explicit;
expiry boundary; revocation; last-use exhaustion; malformed strict inputs; denied
consume leaves count; concurrent many-thread last-use race permits exactly one;
snapshot immutability; no token in repr/errors. No YAML/provenance/gateway changes.

Placement: this machine (local), the user named it.
