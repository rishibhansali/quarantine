# Authenticated provenance checkpoint worker report

Status: implementation and worker verification complete. Coordinator integration
and the required MAIN-tree full suite/build remain outstanding. This work does
not establish a finished security product or a formal security guarantee.

## Files and commits

- `src/quarantine_ifc/checkpoints.py`
- `tests/integration/test_checkpoints.py`
- `tests/security/test_checkpoint_integrity.py`
- `docs/tasks/checkpoints-report.md`

Implementation: `67c817beaff1814f3a94c1e883801d8233b85b0b`.
Token preflight hardening: `0a265f1f2d54e36fc152980589c074a90fb1aa4f`.
This report is committed separately. Both implementation commits have verified
author and committer Rishi Bhansali, email
`169895547+rishibhansali@users.noreply.github.com`, with no coauthor trailers.
No push, merge, helper workers, main-checkout access or unassigned edits occurred.

## Public API and integration

```python
from quarantine_ifc.checkpoints import CheckpointCodec, CheckpointError

codec = CheckpointCodec(key=host_key)  # exact bytes, exactly 32 bytes
wire = codec.dump(store, run_id=run_id, checkpoint_id=checkpoint_id, sequence=sequence)
restored = codec.load(wire, run_id=run_id, checkpoint_id=checkpoint_id, sequence=sequence)
```

IDs use the existing identifier validator. Sequence is an exact integer in
`1..2**63-1` (booleans and floats rejected). Failures raise sanitized
`CheckpointError`, a `ValueError` subclass. Expected metadata MUST come from
trusted durable state; do not extract it from checkpoint bytes and feed it back.
The independent state API may store these bytes without any SQLite coupling here.

`dump` snapshots only the selected run. The host must quiesce store mutations
during export. `load` creates a new store only after full validation; existing
ValueRefs resolve with their original IDs under that run. Future derives retain
all data/control ancestry, intersect readers, and taint MODEL outputs. No existing
store is modified by loading, including failures.

Wire framing is fixed magic `QIFC-CHECKPOINT\0\0\1`, a 32-byte HMAC-SHA256,
then UTF-8 JSON. MAC input is `quarantine-ifc/checkpoint/v0.1\0`, magic, and body.
Size/framing and constant-time MAC verification precede parsing. The body includes
strict version `0.1`, run/checkpoint/sequence, and records. Dumps sort object keys,
record IDs and metadata sets while retaining array order and JSON scalar types.
Loads accept authenticated insignificant JSON whitespace and key ordering, but
reject duplicate keys and all extra schema fields; canonical encoding is a dump
guarantee, not an extra authorization mechanism.

## Validation and bounds

- Wire maximum 16 MiB including framing; at most 1024 records per run.
- Payload maximum 256 KiB and depth 16, using existing provenance validation.
- Each metadata set has at most 1024 unique valid identifiers. Public `None`
  readers and empty deny-all readers remain distinct.
- Incremental export bounds records before collecting them, metadata before
  sorting, payload bytes before decoding, and wire chunks before appending.
- Authenticated input undergoes lexical Unicode, finite-number and depth checks
  before recursive JSON tree construction. The entire body is already bounded;
  set/list counts are checked before copying them into labels/records.
- Duplicate IDs, missing ancestors, self edges, cycles, malformed labels and
  missing transitive lineage fail closed. Iterative Kahn traversal checks the
  graph; subset checks implement exactly `descendant.join(parent) == descendant`
  without reconstructing labels for every edge. Label construction still uses
  the existing validator.

This adapter deliberately accesses `ProvenanceStore._records`, `_Record`, and
`_json_bytes`; changes to those private representations require adapter review.
The original provenance module was not modified. Source data and trusted labels
remain host-owned; there is no unauthenticated restore API.

## Observed tests and execution

Initial integration tests were written before the module and failed collection
with the expected missing `quarantine_ifc.checkpoints` import. The first implemented
run exposed a 33-byte synthetic test key, corrected to exactly 32 bytes. Later
regression tests demonstrated three failures because invalid Unicode, NaN and
overflowing numbers reached recursive parsing before rejection; lexical preflight
fixed all three. No unresolved test failures remain.

Final commands from this isolated project root:

```sh
.venv/bin/python -m pytest tests/integration/test_checkpoints.py tests/security/test_checkpoint_integrity.py
# 71 passed in 4.89s
.venv/bin/python -m pytest
# 532 passed, 7 skipped in 6.23s
.venv/bin/python -m build --no-isolation
# Built quarantine_ifc-0.0.0.tar.gz and quarantine_ifc-0.0.0-py3-none-any.whl
git diff --check
# clean
```

The seven skips are the existing optional real Docker tests in
`tests/security/test_worker_container.py`; Docker was not needed for this codec.
Security tests include every-byte tampering, wrong key/domain/metadata/sequence,
re-signed malformed graphs and schemas, nested duplicate payload keys, malformed
Unicode/numbers, exact payload/metadata limits, depth 16 acceptance, oversized
wire rejection before parsing, maximum 1024-record ancestry chain, and a 16 MiB
wire boundary including framing. The integration tests cover mixed labels,
multiple runs, old references, mutation-safe resolved values, transitive
data/control derivation, and restored model taint.

The real restart smoke is
`test_real_file_fresh_process_restart`: writes a synthetic key and checkpoint to
temporary files, starts a fresh Python interpreter, reloads from those files,
and asserts payload, untrusted integrity, private readers and source retention.
No mock persistence, external service, live credential or live data is involved.
A successful path is a private untrusted record surviving that restart; a failure
path is one flipped authenticated byte producing sanitized `CheckpointError`.

## Setup and limitations

No new dependency, service, environment variable, API key or database is required.
The worktree environment was recreated using the prescribed commands:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements-dev.txt
.venv/bin/python -m pip install --no-build-isolation -e .
```

Python 3.14 and package-index access for initial installation remain prerequisites.
For deployment, the trusted host must generate/protect/persist a 32-byte key,
load the same key after restart, protect durable expected metadata, store the wire
bytes, and quiesce mutations during dump. This codec does not provision those
host facilities or persist a live key. Authentication is NOT encryption; protect
checkpoint confidentiality at rest. Rolling back trusted expected sequence and
checkpoint together permits replay, so external anchoring is required for an
anti-rollback guarantee. No gateway, approval, capability or runtime state is
claimed restored. These checks do not defend against a compromised trusted host.
