# Implement reader-authorized single-use disclosure serialization

Read docs/tasks/WORKER_RULES.md; its worktree, Git, test-first, no-subagent and
report rules apply. Own ONLY src/quarantine_ifc/disclosure.py,
tests/security/test_disclosure.py and docs/tasks/disclosure-report.md. Read
ARCHITECTURE.md disclosure mediation and the existing store/label APIs. Do not
edit gateway, policy, dependencies or another owner's files.

Implement a trusted-host DisclosureMediator(provenance: ProvenanceStore) with
authorize(refs: tuple[ValueRef, ...], *, destination: str, run_id: str)
-> DisclosurePermit and serialize(permit, *, refs, destination, run_id) -> bytes.
This explicit run_id signature avoids a needless dependency on gateway credential
context; record it as the current internal interface. DisclosureError is a
sanitized ValueError subtype. No provider, network or UI integration yet.

authorize resolves every ref in the run and checks destination is an allowed
reader of every value (None=public; empty=no reader). Integrity does not grant
confidentiality access. Unknown/malformed/cross-run refs, bad destination and
empty refs reject. Accept 1..128 refs. Destination/run exact identifiers obey
existing provenance identifier rules. No caller-supplied labels or boolean grants.

Freeze a canonical compact JSON array of resolved payloads, preserving ref and
array order, sorted object keys, max aggregate UTF-8 size 256 KiB. No custom
serializers, arbitrary objects, code or relabeling. Values are already bounded
by the store; retain size and nonfinite checks at this boundary. Permit is an
opaque 256-bit random token in a strict frozen type with repr-hidden token. The
mediator stores only a token hash plus run/destination, exact ordered ref IDs and
canonical payload digest/bytes. Never include payloads or tokens in repr/errors.

serialize verifies permit belongs to THIS mediator and has not been consumed;
re-resolves supplied refs, verifies current exact run/destination/ref order and
canonical digest/readers against the authorized snapshot; then consumes atomically
under an RLock before returning bytes. Two competing serializations yield exactly
one success. Failed wrong-target/ref attempts do not produce bytes or consume a
permit for its intended target. A successful permit is one-shot; unknown/replayed
tokens and permits from other stores/mediators deny. A lookalike permit containing
a valid token is equivalent to possessing that internal credential (not forged
authority); models/untrusted clients never receive it. No TTL required yet; no
claim of persisted revocation or containment against arbitrary host Python.

Document callers must use this checked serializer before provider input, final
user output, approval preview and telemetry. Direct use of store.resolve by
trusted application code is outside this mediator contract; do not imply this
standalone component already mediates all future integration paths. Gateway will
be integrated separately after review. Returning bytes is the authorization
boundary; transport delivery is caller responsibility and not replayable via the
same permit. No trace logs or automatic public redaction.

Tests: public allowed; private allowed/denied; deny-all; mixed inputs; trusted but
private still denied; untrusted public allowed; unknown/cross-run ref; wrong target/
run/ref order and digest binding; mutation of resolved snapshots cannot change
serialized bytes; all field contents preserved exactly; 128/129 refs; aggregate
byte boundary; concurrent consume exactly once; replay; malformed/foreign token;
same store separate mediator; no secret leaks in repr/errors; simulated provider
ledger receives zero bytes when denied. Use real stores and concurrency, not mocks
that replace authorization. No API keys, services or new dependencies.

Run focused tests, full suite and build; report API/evidence/limitations, commit
with Rishi identity and worker_done. Do not push, merge or spawn agents.

Placement: this machine (local), the user named it.
