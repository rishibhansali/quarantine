# Disclosure worker report

Status: implemented and verified in this isolated worker tree. Main-tree
integration and its required test/build verification remain coordinator work.
Implementation commit: `4fc8785f9f08b501df96d47a6831345431c6d639`.
Author and committer verified as Rishi Bhansali
<169895547+rishibhansali@users.noreply.github.com>; no co-author trailers.

## Files

- `src/quarantine_ifc/disclosure.py`
- `tests/security/test_disclosure.py`
- `docs/tasks/disclosure-report.md`

## Current internal API

```python
DisclosureMediator(provenance: ProvenanceStore)
mediator.authorize(refs: tuple[ValueRef, ...], *, destination: str,
                   run_id: str) -> DisclosurePermit
mediator.serialize(permit: DisclosurePermit, *, refs: tuple[ValueRef, ...],
                   destination: str, run_id: str) -> bytes
```

`DisclosureError` is a sanitized `ValueError`. The frozen, strict permit holds
32 cryptographically random bytes, hidden from repr. Possessing/copying its token
is possessing the internal credential; it is never a model/client API. Only the
token hash is retained by the mediator. Each grant binds exact run, destination,
ordered ref IDs, reader sets, canonical digest and frozen bytes. Public readers
are `None`; empty readers deny everyone. Integrity does not authorize disclosure.
Identifiers follow provenance rules. No caller-provided label/grant is accepted.

Serialization re-resolves every reference, rechecks readers and exact snapshot,
and consumes under an RLock before returning bytes. Wrong bindings do not consume.
JSON preserves every field and array/ref order, sorts object keys, uses compact
UTF-8, forbids nonfinite/custom objects, and limits the whole array to 256 KiB and
1..128 refs. It reuses the store's internal `_json_bytes` validator before canonical
encoding, retaining depth/type/size checks without changing the store API.

## Evidence

Initial focused run before implementation: 34 expected setup failures explicitly
reporting the absent disclosure module. An earlier command found the security test
directory absent; it was created within the assigned test path before that run.
After implementation: all initial 34 tests passed. Three additional hardening
checks (foreign-store refs, malformed permit instances/subclasses, maximum store
depth) passed without production changes.

Final commands observed, Python 3.14.0:

- `.venv/bin/python -m pytest tests/security/test_disclosure.py -q`: 37 passed.
- `.venv/bin/python -m pytest`: 281 passed, including existing integration/unit
  tests and the scaffold test.
- `.venv/bin/python -m build --no-isolation`: built sdist and wheel successfully.
- `git diff --check`: no whitespace issues.

These are component security behavior tests, not measured system security or
containment claims. Real stores and an eight-thread barrier race demonstrate
exactly one successful consume. Tests cover mixed/public/private/deny-all inputs,
integrity independence, malformed/foreign/cross-run refs and permits, wrong
destination/run/ref order, digest and reader snapshot changes, mutation isolation,
field preservation, exact ref and aggregate UTF-8 boundaries, replay and sanitized
repr/errors. A synthetic provider ledger receives zero bytes on authorization
denial. Record changes are deliberate fault injection into the real store, not
mocked authorization; normal store records are immutable.

## Integration contract and limitations

Callers must use this checked serializer before provider input (the entire prompt
and reused context), final user output, approval preview and telemetry. This
component alone does not mediate those future integrations; gateway integration
is deliberately separate and no gateway/policy/dependency files were changed.
Direct trusted application calls to `store.resolve` are outside this contract.
Returning bytes is the boundary: transport delivery is caller responsibility,
and a failed delivery cannot reuse the consumed permit. There is no TTL,
persistent revocation, transport exactly-once guarantee, automatic redaction,
trace logging or containment against arbitrary host Python. Unconsumed grants
retain their bounded payload until mediator disposal or consumption; there is no
aggregate grant-count/quota feature in this task. The lock coordinates mediator
calls, not malicious direct mutation of private store internals.

## Setup and handoff

No new dependencies, keys, services or environment variables. The worker recreated
its local environment using the required commands:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements-dev.txt
.venv/bin/python -m pip install --no-build-isolation -e .
```

The initial install requires package-index access. No push, merge or subagents.
Coordinator should integrate and run the full suite/build from main, then review
gateway integration against the explicit `run_id` signature above.
