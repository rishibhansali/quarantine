# T1 provenance worker report

Status: implemented and verified in this isolated worker checkout. Integration
and the required main-tree verification remain the coordinator's responsibility.

Implementation commit: `eb3fbb9eface9822d6830eeb538c114d436744b1`.
Author and committer verified as Rishi Bhansali with the repository identity.

## Files changed

- `src/quarantine_ifc/labels.py`
- `src/quarantine_ifc/provenance.py`
- `tests/unit/test_provenance.py`
- `docs/tasks/provenance-report.md`

## Public interfaces

`Label(*, integrity, readers=None, source_ids=frozenset(),
data_dependencies=frozenset(), control_dependencies=frozenset())` is a frozen,
slotted internal dataclass. It accepts sets/frozensets, defensively freezes them,
rejects invalid metadata and supports `label.join(other)`. Integrity must be
exactly `trusted` or `untrusted`; readers `None` means public and an empty set
means no permitted readers. Joins intersect readers and union all lineage.

`ValueRef(*, value_id)` contains only an opaque ID. Issuance uses 32 cryptographic
random bytes plus a fixed identifier prefix. A new handle wrapping a known ID
works; unknown IDs, other stores' IDs and cross-run use fail closed.

`ProducerIdentity` is the enum `USER`, `ADAPTER`, `TRANSFORM`, `MODEL` (values
`user`, `adapter`, `transform`, `model`). Producer strings are not accepted.

`ProvenanceStore.ingest(value, *, run_id, source_id, integrity, readers)` is the
trusted-host ingestion function. All metadata arguments are explicit. It must
not be exposed as a model tool or untrusted client endpoint.

`ProvenanceStore.derive(value, *, inputs: tuple[ValueRef, ...],
controls: tuple[ValueRef, ...], run_id, producer)` requires at least one ancestor,
joins every data/control label, adds immediate refs to their respective sets,
preserves transitive ancestry and always taints model output.

`ProvenanceStore.resolve(ref, *, run_id)` returns `LabeledValue` with `value_id`,
`run_id`, `label`, and a fresh `value` payload. Snapshot metadata is frozen; its
payload can be edited without affecting stored bytes or later resolutions.
Payloads are excluded from record/snapshot reprs.

`ProvenanceError` subclasses `ValueError` for store reference, derivation and
payload failures. Invalid identifiers/labels raise sanitized `ValueError`;
unknown constructor fields raise `TypeError`. Identifiers are ASCII, 1–256
characters, start alphanumeric, and otherwise permit alphanumerics and
`_.:@/+-`. No exception interpolates payload values.

JSON is encoded iteratively before storage, with at most 16 containers of nesting
(scalars are depth zero) and 262144 bytes of compact, non-ASCII-escaped UTF-8 JSON.
Only exact built-in JSON types are accepted. Nonfinite floats, lone surrogates,
non-string keys, cycles, unsupported types and excessive size/depth are rejected.
Decoding only occurs after bounded encoding; no recursive copy or pickle is used.

## Verification evidence

Initial focused run failed during collection with `ModuleNotFoundError` for the
not-yet-created labels module. After implementation, 31 initial cases passed.
Additional issuance/round-trip tests then failed because random URL-safe tokens
could start with `_` or `-`, which the identifier grammar disallows. A fixed
`v_` prefix corrected that defect without reducing randomness.

Final commands and observed results:

- `.venv/bin/python -m pytest tests/unit/test_provenance.py`: 33 passed.
- `.venv/bin/python -m pytest`: 34 passed (includes the existing scaffold test).
- `.venv/bin/python -m build --no-isolation`: sdist and wheel built successfully.
- `git diff --check`: passed before committing implementation.

Tests cover integrity joins, reader intersection/public/deny-all, Hypothesis join
associativity/commutativity/idempotence, model and control taint, full lineage,
control-only derivation, ingestion/derivation/resolution mutation safety,
unknown/cross-run refs, metadata rejection, sanitized JSON failures, 16/17/10000
nesting, cycles, exact byte boundaries, Unicode/escaped byte accounting, unique
issued handles and Hypothesis JSON round trips. These are component invariant
tests, not proof of overall system security or containment.

## Deviations and limits

- These internal Python value types use validated frozen dataclasses instead of
  the proposed SDK's Pydantic wire messages. They have no wire schema/version or
  model deserialization interface. Extra constructor arguments are rejected.
- Python's configured integer decimal conversion limit is also enforced by its
  JSON codec; exceptionally large integers can be rejected below the byte cap.
  No process-global integer conversion setting is changed.
- Trusted runtime code must provide the complete input/control set and choose
  producer identity. This cannot contain arbitrary malicious Python in the host.
- No persistence, gateway, adapter, disclosure authorization, concurrency policy
  or whole-run storage quota is introduced in T1.
- Full tests/build must still pass in main after coordinator integration.

## Setup

No new setup requirements, keys, services or environment variables. This worker
recreated its local environment with the prescribed `python3 -m venv .venv`,
`.venv/bin/python -m pip install -r requirements-dev.txt`, and
`.venv/bin/python -m pip install --no-build-isolation -e .` commands. Python 3.14
and initial package-index access remain the inherited requirements.
