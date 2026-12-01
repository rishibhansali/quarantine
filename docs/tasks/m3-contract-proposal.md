# M3 approvals/budgets contract review — task_c53316222e34

Read-only review completed against this worker checkout; no tracked files changed, commits, pushes, merges, or helper workers. This proposal is not an implemented API.

## Findings and concrete reproductions

- **High, integration prerequisite — src/quarantine_ifc/persistence.py:204 and :294.** Commit rejects only the private tx._failed flag; get/put poison their own failures, but no public domain-abort interface exists. Reproduction: open a real temporary SQLiteState, put a budget reservation, raise and catch ValueError representing approval validation, exit normally, then read the reservation in a fresh transaction. Observed: reservation exists; hasattr(tx, "invalidate") is False. This is a missing composition contract, not a claim that current byte storage violates its documented get/put behavior.
- **High if reused as sole approval binding — src/quarantine_ifc/gateway.py:234.** The current request hash binds run, subject, node, tool, operation, schema digest, policy digest and resolved arguments, but excludes registered adapter destination, capability ID and resource version. Reproduction used tests/integration/test_gateway.py World(approval="required"), executed once, replaced binding.destination with "different-adapter", made a fresh gateway and executed again: both require_approval receipts had identical hashes. Current gateway accepts no approval, so this is prospective integration risk, not an existing approval bypass. docs/POLICY_SPEC.md:111 requires the missing capability/resource bindings.
- **Medium, preview composition constraint — src/quarantine_ifc/disclosure.py:101 and :114.** Authorize alone is insufficient: only serialize rechecks readers and consumes the permit. It returns ordered value-array JSON, not named request JSON; previews must preserve field-name mapping, include controls as well as payloads, and reconstruct/check the exact canonical request. Its UTF-8 ensure_ascii=False format differs from gateway hashing's ensure_ascii=True. Do not equate those byte digests.
- **Medium, atomicity limit — src/quarantine_ifc/gateway.py:263 and capabilities.py:145.** Capability consumption remains process-local and outside SQLite, as does gateway call accounting. Composing persistent approval/budget updates alone cannot make effect execution, capability spending, audit or runtime resume durable. Keep gateway approval_valid=False until a later integrated change.

## Recommended shape and alternatives

Use two small domain stores operating exclusively on caller-supplied SQLiteState transactions, with versioned JSON records in separate namespaces. Keep SQLite's schema/HMAC/catalog unchanged and reuse its CAS and BEGIN IMMEDIATE serialization.

A store that opens/commits its own transaction cannot atomically combine approval consumption, budget reservation and later ledger writes; reject that alternative. Adding dedicated SQL tables would require changing the exact-schema verifier, migrations and integrity coverage; unnecessary for the bounded initial ledger. Public transaction invalidation plus domain codecs is the smallest compatible approach.

The only existing persistence API additions are a public importable StateTransaction name for the yielded transaction and StateTransaction.invalidate() -> None. Keep get/put signatures unchanged; callers never construct transactions themselves. No gateway, policy, capability or disclosure behavior change is needed in this slice. A later gateway integration should share the exact request canonicalizer; until then explicitly test approval's canonicalization against current gateway golden outputs.

## Common transactional/codec rules

Every method below receives tx: StateTransaction first and neither commits nor opens another transaction. Values returned before context exit are tentative; no transport, await, adapter invocation or use of authorization is allowed until commit succeeds. No global caches decide authorization or balances.

invalidate() irreversibly poisons an active transaction, is idempotent on its owner even if already poisoned, and performs no early rollback or lock release. All subsequent get/put reject; normal owner exit rolls back and raises sanitized PersistenceError. Foreign-thread invalidation poisons and raises while preserving owner cleanup; ended transactions reject without affecting a new transaction.

Every domain operation catches failures across validation, lookup, decode, state checks, disclosure and writes, calls invalidate(), then raises sanitized ApprovalError/BudgetError; preserve PersistenceError/ConflictError for storage faults and re-raise cancellation/system exceptions after invalidation. No raw payload/path/token/exception in errors. Expected denials also poison, so callers must retry independent work in a fresh transaction. Invalid records constructed by the caller before invoking a domain method cannot be intercepted by that method; if caught inside a transaction after prior writes, the host must explicitly invalidate it.

Records are frozen slots dataclasses, strict exact primitive types, no mutable nested objects; entry points revalidate even apparently typed instances. Persist an explicit format=1, reject missing/extra/duplicate JSON keys, nonfinite numbers, excessive nesting and inconsistent fields. Authenticate via SQLite first, then fully validate domain payloads, including equality of stored run/IDs with requested record keys. Reject unsupported versions; never reset corrupt/missing budgets or approval state automatically. Serialize canonical bounded JSON, never pickle.

Use aware datetime inputs normalized to UTC; encode exact integer epoch microseconds without float conversion. Reject naive times, invalid ranges and clock regressions relative to stored last_checked_at. A trusted host clock remains required; neither this high-water mark nor SQLite HMAC detects restoration of an entire old authenticated DB or hostile host clock control.

## Exact proposed approval records

All fields below are required unless shown with a default. Existing NamedArgument is reused, in lexicographic name order.

- ApprovalBinding(run_id: str, subject: str, node_id: str, tool: str, operation: str, schema_digest: str, policy_digest: str, request_hash: str, capability_id: str, resource_version: str, destination: str, arguments: tuple[NamedArgument, ...]).
- ApprovalRecord(format: Literal[1], approval_id: str, binding: ApprovalBinding, actor: str, created_at: datetime, expires_at: datetime, last_checked_at: datetime, state: Literal["pending", "approved", "rejected", "consumed"], preview_digest: str, decided_at: datetime | None, consumed_at: datetime | None, version: int).
- ApprovalPreview(approval_id: str, request_hash: str, preview_digest: str, expires_at: datetime, payload: bytes). payload and binding-bearing records must not expose content/credentials through repr.

approval_id is generated from 32 random bytes, hex encoded, and serves as the pending nonce. It is not an authentication credential. capability_id is CapabilitySnapshot.capability_id, never its handle. resource_version is a mandatory trusted host precondition token; this slice uses synthetic values and does not invent a provider version resolver. Absent/unknown version is rejected. destination is the reviewed adapter destination; recipient/resource remain exact values inside canonical arguments.

Suggested methods:

    ApprovalStore(provenance: ProvenanceStore)
    create(tx: StateTransaction, *, binding: ApprovalBinding, actor: str,
           now: datetime, expires_at: datetime | None = None) -> ApprovalPreview
    preview(tx: StateTransaction, approval_id: str, *, actor: str,
            now: datetime) -> ApprovalPreview
    decide(tx: StateTransaction, approval_id: str, *, actor: str,
           request_hash: str, preview_digest: str, approve: bool,
           now: datetime) -> ApprovalRecord
    consume(tx: StateTransaction, approval_id: str, *, actor: str,
            binding: ApprovalBinding, now: datetime) -> ApprovalRecord

Use one namespace approvals-v1, key approval_id. version is the enclosing StoredRecord version, not a separately trusted JSON version. Insert-only creation, CAS updates; duplicate ID must not overwrite. Constructor creates a DisclosureMediator for that exact provenance store, preventing mismatched stores for hashing and preview; all operations are synchronous.

create validates binding, resolves ALL named refs in its run and recomputes gateway's exact current canonical request hash, rejecting mismatches. It calls disclosure.authorize then disclosure.serialize for all refs to actor; reader mismatch creates no pending record and returns no bytes. Build preview JSON from those checked bytes, not from an independent unchecked payload. Include operation, tool, destination, resource, recipient, all exact named arguments, relevant schema/policy/version metadata, actor, approval ID and expiry; render as data, never HTML. Use a versioned deterministic preview envelope and SHA-256 its exact bytes. Bound the complete envelope; never truncate payloads.

preview loads and actor-checks first, then repeats the full reconstruction/disclosure and exact hash checks using persisted refs; restored provenance must exist. It returns fresh checked bytes only if the digest still equals the stored preview_digest. decide repeats these checks, verifies the authenticated actor plus both supplied digests, and accepts exactly one pending -> approved/rejected transition. Creation/preview proves authorization to release bytes, not that a person viewed them; actual delivery/authentication is the future trusted UI's responsibility. A forged dataclass, request hash or client boolean is never approval authority.

consume requires an approved, unexpired row and byte-for-byte/equality match of the full stored binding and actor against a freshly host-reconstructed binding. It rechecks current provenance/hash and reader access, then CAS-transitions to consumed. It is only one prerequisite: the later gateway must additionally revalidate schema, current policy, capability scope/expiry/revocation, recipient flow and live resource version immediately before execution. Approval never overrides a denial.

TTL defaults to 600 seconds, permit shorter explicit TTLs with 0 < expiry-created <= 600 seconds; now >= expiry rejects both decision and consumption. No expiry extension, reopening or implicit consumption replay. Terminal rows remain as tombstones; expired rows can remain physically pending/approved but are unusable. Missing/expired/rejected/consumed/mismatched rows all raise sanitized ApprovalError and poison tx. A lost response is resolved by trusted inspection/future control API, not retrying consumption.

Actor/run/ref/destination use existing canonical 256-character identifier grammar; gateway identifiers such as schema names retain their current bounded 4096-character validation for compatibility. request_hash, policy_digest and capability_id are exact lowercase 64-hex hashes; schema_digest/resource_version are bounded opaque tokens, not assumed SHA-256. One to 128 uniquely named args; whole preview <= 512 KiB and record <= 1 MiB, with current 256 KiB canonical-arguments limit also enforced. An additional bound may reject an otherwise valid gateway request; document this and fail closed. No payload logging.

## Exact proposed budget records

Use integer quantities only, rejecting bool, negatives, floats, None/unknown and arithmetic overflow. Limits need no inferred exchange rates/provider pricing.

- BudgetAmount(steps: int, input_tokens: int, output_tokens: int, cost_micro_usd: int).
- BudgetLimits(max_steps: int, max_wall_seconds: int, max_input_tokens: int, max_output_tokens: int, max_cost_micro_usd: int).
- BudgetRecord(format: Literal[1], run_id: str, limits: BudgetLimits, created_at: datetime, deadline: datetime, last_checked_at: datetime, spent: BudgetAmount, reserved: BudgetAmount, version: int).
- ReservationRecord(format: Literal[1], reservation_id: str, run_id: str, request_hash: str, amount: BudgetAmount, state: Literal["reserved", "in_flight", "settled", "released"], created_at: datetime, started_at: datetime | None, finished_at: datetime | None, accounted: BudgetAmount | None, version: int).

Suggested methods:

    BudgetStore()
    create(tx: StateTransaction, *, run_id: str, limits: BudgetLimits,
           now: datetime) -> BudgetRecord
    get(tx: StateTransaction, *, run_id: str) -> BudgetRecord
    reserve(tx: StateTransaction, *, run_id: str, reservation_id: str,
            request_hash: str, amount: BudgetAmount,
            now: datetime) -> ReservationRecord
    start(tx: StateTransaction, *, run_id: str, reservation_id: str,
          request_hash: str, now: datetime) -> ReservationRecord
    release(tx: StateTransaction, *, run_id: str, reservation_id: str,
            request_hash: str, now: datetime) -> ReservationRecord
    settle(tx: StateTransaction, *, run_id: str, reservation_id: str,
           request_hash: str, accounted: BudgetAmount,
           now: datetime) -> ReservationRecord

Namespaces budgets-v1 (key run_id) and reservations-v1 (key SHA-256 of canonical [run_id,reservation_id]); validate key/payload match. Persisted versions come from StoredRecord. create is insert-only and cannot reset balances/deadline. Deadline = created_at + max_wall_seconds, checked for overflow; waiting for approval counts toward wall budget. Suggested defaults remain SDK's proposed 32 steps, 300 seconds, 20k input, 4k output, 1m micro-USD.

reserve atomically checks spent + reserved + amount <= limits componentwise, then updates run aggregate and inserts reservation. Require steps >= 1 per reservation so zero-value requests cannot create unmetered attempts; reserve each retry separately. Amount is a trusted declared worst-case ceiling; unknown cost/token bounds deny strict-budget admission. Duplicate reservation IDs always conflict, even after release/settlement; a new attempt requires a new ID. No silent idempotent retry returns authorization.

State machine: reserved -> in_flight -> settled; reserved -> released. start is a bookkeeping transition committed before later I/O, not evidence an effect occurred. release requires reserved and subtracts only its held amount; in_flight can never release. settle requires in_flight and 0 <= accounted <= amount componentwise, subtracts held amount and adds accounted to spent atomically. Consumed steps remain amount.steps on settlement; release is only for a known unstarted operation. Settlement of a trusted known amount releases unused token/cost headroom. Record accounted units as host-accounted usage, not a promise of exact provider billing.

Unknown/cancelled/timeout/crash after start leaves in_flight and its full ceiling held across restart; never automatically refund, retry, or infer no effect. A later trusted reconciliation may settle known usage or conservatively charge the full ceiling. Over-ceiling settlement raises/poisons and preserves the full hold; later integration must halt further activity for that metering breach rather than pretend a strict upper bound held. No reconciliation/provider adapter is introduced here.

Reserve/start reject at or after deadline; release/settle remain permitted after deadline so accounting can finish. No deadline reset on restart. Enforce each numeric field <= 2**63-1 and checked sums, persisted domain rows <= 16 KiB. State cap remains the existing 4096 records across ALL namespaces: retain terminal rows, fail closed at capacity, and document that retention/compaction is later work. Per-domain caps do not create extra database capacity.

## Adversarial acceptance tests and ownership seams

1. Persistence owner: expose StateTransaction/invalidate and tests for explicit poison after a successful write, caught domain failure, repeated invalidation, ended/foreign-thread misuse and owner rollback/reuse. Earlier namespace writes must disappear when later approval/budget checks fail, even if caller catches the domain exception.
2. Approvals owner: approvals.py plus dedicated tests only; real-file restart, all field mutations (payload, refs, name mapping, run/node/actor, policy/schema, capability ID, resource version, adapter destination), expiry equality, naive/backward clocks, duplicate decisions, consume race across independent SQLiteState connections, reject/consume replay, guessed IDs, constructor bypass, malformed/oversized authenticated domain JSON and canaries absent from error/repr. Reader-denied actor must receive zero preview bytes and no pending row. Test controls as well as payload and Unicode canonicalization.
3. Budgets owner: budgets.py plus dedicated tests only; restart preserves spent/held/deadline, two independent connections race for final allowance with one winner, aggregate and reservation CAS rollback, duplicate IDs across run boundaries, each state edge/illegal edge, release after start denied, unknown usage remains held, terminal replay denied, cost None/NaN/bool/negative/overflow denied, exact limit/deadline boundaries, partial usage/unused headroom, over-ceiling settlement, and full shared catalog capacity.
4. Coordinator/integration owner: cross-domain tests and docs only after persistence API settles; consume approval then fail reserve -> neither commits, and reserve then fail consume -> neither commits. Test a caught domain error, not only propagated exceptions. Recovery after process exit during combined writes yields all-or-none state.

Approval and budget workers can proceed against the frozen public transaction contract, with one owner for persistence changes. Do not assign shared docs or gateway.py to both. Gateway/effect-ledger/audit/capability integration remains a subsequent slice.

## Verification, setup, and limitations

Before/after git status --porcelain both produced no output. Commands run successfully: python3 -m venv .venv; .venv/bin/python -m pip install -r requirements-dev.txt; .venv/bin/python -m pip install --no-build-isolation -e .; targeted pytest command below returned **8 passed in 2.43s**:

    .venv/bin/python -m pytest tests/integration/test_persistence.py::test_conflict_poisons_even_when_caught tests/security/test_disclosure.py::test_wrong_bindings_do_not_consume tests/integration/test_gateway.py::test_approval_and_budget_do_not_spend -q

Two standalone .venv/bin/python -c probes (described above) printed public invalidate: False; caught domain error committed: True; destination change same request_hash: True; statuses: require_approval require_approval. They used disposable real SQLite state and the existing synthetic test World, without network effects.

Files changed: none tracked; ignored .venv was created solely for checks; this report is outside the repository. No deviations from read-only scope. Full suite, Docker suite and distribution build were intentionally not duplicated because the coordinator owns them; editable install did build its local editable wheel. No tests prove the proposed modules, which do not exist yet.

Implementation adds no dependencies/service/API keys. Required setup remains project-local environment; an existing owner-private 0700 directory, 0600 database and protected retained 32-byte state key; restored provenance for approval preview; trusted authenticated actor, current clock, capability ID and resource version supplied by host. DB payloads remain plaintext, entire valid snapshot replay remains undetected without an external anchor, and budgets/approvals alone provide no durable effect execution guarantee.
