# Persistent exact-request approvals

Implement the approval portion of m3-contract-proposal.md. That document is a
reviewed proposal; this brief selects its approval contract for implementation.
Read WORKER_RULES.md, transaction-invalidation.md, POLICY_SPEC.md and actual
gateway/disclosure/provenance/capability interfaces before coding.

Own src/quarantine_ifc/approvals.py, tests/integration/test_approval.py,
tests/security/test_approval_integrity.py, docs/tasks/approvals-report.md only.
Other files, including persistence/gateway/disclosure and shared docs, are
do-not-touch. No dependency or service additions.

Implement exact ApprovalBinding, ApprovalRecord, ApprovalPreview and ApprovalStore
signatures from the proposal. Methods require caller-owned StateTransaction and
never commit/open nested transactions. All failures invalidate before raising
sanitized ApprovalError; preserve storage errors and BaseException signals,
without masking the original with a secondary invalidation error. Revalidate
typed objects and immutable nested records. Returned results are tentative until
successful commit. No external I/O or await inside a transaction.

Binding must include destination, capability identity (not bearer handle),
resource version and every exact named argument ref plus gateway hash inputs.
Recompute the current gateway request hash exactly; retain the stronger full
binding independently so changing destination/capability/version invalidates
consumption even where the current gateway hash is unchanged. No gateway
approval_valid change or claim that this standalone store enables execution.

Preview reconstruction must authorize AND serialize all arguments through the
same-store DisclosureMediator to the host-authenticated actor. Preserve names
and value order and never truncate. Build named preview bytes from these checked
bytes, not an unchecked second read. Schema/policy metadata and host binding
remain trusted input; all content is displayed as data. A failed or unauthorized
preview returns no bytes, creates no pending row and rolls back prior writes.
No approved decision from a client boolean alone: decide binds stored nonce,
authenticated actor, exact request hash and exact preview digest. The host UI
must authenticate the actor and deliver the preview; no UI is implemented here.

Clock rules: exact aware datetime normalized UTC, integer epoch microseconds,
no floats; monotonic last_checked_at on successful timed operations; TTL >0
and <=600 seconds, default 600; now >= expiry rejects. Full strict state/timestamp
consistency on decode. Pending -> approved/rejected once, approved -> consumed
once; no reset, extension, implicit replay, or deletion. Capability expiry,
policy/schema freshness and resource preconditions are later gateway checks.

Record and preview bounds follow the proposal (1 MiB/512 KiB respectively),
canonical argument bytes retain gateway's 256 KiB cap. Bound raw bytes and JSON
depth before recursive decoding; reject duplicate/unknown keys, malformed types,
invalid UTF-8/nonfinite numbers and contradictory states. Verify storage key
matches record ID and use enclosing CAS version only. Retain terminal rows under
the shared 4096-record store cap; no compaction in this slice.

Test first: real SQLite restart with restored provenance; all binding mutations
including same gateway hash/different destination, actor mismatch, payload/name
mapping and Unicode canonicalization; reader-denied control as well as payload;
expiry equality, backward/naive time; forged dataclasses/IDs/digests; double
decision and consumption replay; independent-connection last-consumption race;
malformed authenticated records and capacity rollback; caught domain failure
rolls back prior writes; errors/repr contain no private canaries. Golden-check
hashes against a real current Gateway receipt, not only copied expected logic.

Run focused tests, full ordinary suite/build and real-file restart smoke.
Document exact API, failing/passing evidence, setup and limitations in report.
Requires retained private state key, restored provenance, trusted clock and
authenticated host actor/capability/resource metadata; no live credentials or
new application setup for synthetic tests. Approval storage alone cannot restore
capabilities, execute effects or provide exactly-once recovery.
