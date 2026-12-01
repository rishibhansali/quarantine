# Authenticated provenance checkpoints

Read docs/tasks/WORKER_RULES.md and ARCHITECTURE.md information-flow/persistence.
You are in an isolated git worktree. Your current working directory IS the project
root. Never cd to, read as authoritative, or edit files under the main checkout.
Own ONLY src/quarantine_ifc/checkpoints.py, tests/integration/test_checkpoints.py,
tests/security/test_checkpoint_integrity.py and docs/tasks/checkpoints-report.md.
All other files do-not-touch, including provenance.py. No subagents/push/merge.
Dependency directories are absent — recreate locally; never install globally or
system-wide. Commands:
```
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements-dev.txt
.venv/bin/python -m pip install --no-build-isolation -e .
.venv/bin/python -m pytest
.venv/bin/python -m build --no-isolation
```

## Contract

CheckpointCodec(*, key: bytes), exactly32-byte host-owned secret, never in repr,
error or wire. dump(store: ProvenanceStore, *, run_id: str, checkpoint_id: str,
sequence: int) -> bytes. load(payload: bytes, *, run_id: str, checkpoint_id: str,
sequence: int) -> ProvenanceStore. All IDs strict existing identifier rules;
sequence exact int1..2**63-1. Caller must supply expected run/checkpoint/sequence
from trusted durable state, not take them from untrusted checkpoint metadata.
No SQLite dependency: coordinator stores bytes through independent state API.
No plaintext decode/restore API that accepts client-provided trusted labels.

Snapshot every record for exactly run_id, preserving exact ValueRef IDs, payload,
integrity, None-vs-empty readers, source IDs and both dependency sets. Other runs
must not appear. Return a NEW store; never partially modify an existing store.
Restored references resolve under the same run, new derives join all ancestors
and mark MODEL outputs untrusted. No gateway/capability/approval/runtime state
is claimed restored by this codec. Existing store has no export/import API:
isolated private access to _records/_Record is permitted within this adapter,
explicitly document coupling; do not edit the original module or bypass label
validation. Host must quiesce store mutations during dump; not a concurrency API.

Wire maximum16MiB total, maximum1024 records per run, payloads obey existing
256KiB/depth16 limits, bounded metadata sets (<=1024 entries each), and strict
version0.1. Enforce bounds incrementally before large copies/serialization. Use
an explicit fixed magic/version +32byte HMAC-SHA256 +bounded UTF8 canonical JSON
body, or equivalent unambiguous framing. HMAC domain separates checkpoint format
from state store MACs. Verify byte size/framing and constant-time HMAC BEFORE
parsing. Then strict schema/field/type validation, duplicate-key rejection,
nonfinite/Unicode/depth checks before recursive construction. Make wire
deterministic for identical state/metadata/key; sorted metadata sets and record
IDs, preserve array order and exact JSON semantics. No pickle/eval/imports.

Even correctly authenticated malformed input fails closed: extra keys, duplicate
value IDs, wrong run/version/sequence, missing ancestor, self/cyclic ancestry,
invalid labels, oversize payload/metadata. Validate graph closure and monotone
labels: each descendant's integrity/readers/source IDs/dependency sets must
conservatively include those of all declared ancestors, using existing join
semantics. No guessed/omitted lineage. Validate dependency DAG iteratively,
bounded by record count; no unbounded recursive graph traversal. Empty snapshot
may be valid for an empty run but wrong expected metadata must still reject.

Authentication is NOT encryption. HMAC cannot prevent replay if caller also
rolls back its trusted expected sequence; no anti-rollback or formal guarantee
without external anchor. Key loading/persistence belongs to trusted host setup;
do not hardcode keys or persist any live secret. Errors sanitized, no raw payload,
key, checkpoint bytes or refs in exception/repr. Tests use synthetic keys/data.

## Test-first steps and acceptance

1. Add failing dump/load tests spanning trusted/private/untrusted/public/deny-all,
   mixed data/control/transitive ancestry and multiple runs; restored IDs must
   match originals and old references work only for expected run.
2. Implement bounded deterministic export and authenticated strict import.
3. Add byte tamper/wrong key/metadata/stale-sequence tests and re-signed malformed
   fixtures testing structural/monotone graph checks independently of the MAC.
4. Test dump/load byte/record/metadata/depth limits, mutation-safe resolved values,
   restored model taint, future derive joins, no unintended trusted upgrade,
   and truncated/oversized input rejected before parsing.
5. Real file/restart smoke in fresh Python process with synthetic temporary key
   and checkpoint demonstrates label retention. No services or new dependencies.
6. Run focused/full tests and build; report exact APIs, setup, observed failures,
   results/limits, files and commits with Rishi identity/no coauthors.

Placement: this machine (local), the user named it.
