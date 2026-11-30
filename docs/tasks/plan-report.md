# Bounded plan worker report

## P2 review follow-up: bound collections before copying

Implemented in `ec690874ae40994b682b1b395a74b100fc798498`; this report update
follows in a separate documentation commit. Changes for this follow-up are only
`src/quarantine_ifc/plan.py`, `tests/unit/test_plan.py`, and this report.
Author and committer were verified as Rishi Bhansali with the repository's
specified email and no co-author trailers.

The shared tuple before-validator now checks exact built-in list/tuple type and
the applicable length limit before conversion: `MAX_NODES` for nodes and
`MAX_FIELDS` for inputs. Existing Pydantic field limits and nested instance
revalidation remain enabled. Public signatures and bounds are unchanged.

Four regression cases intercept tuple conversion for the exact oversized list
at the public validation boundary: nodes/inputs, each in a programmatic dict and
a `model_construct` proposal (including a constructed nested node). All four
failed against the original implementation with “oversized collection reached
tuple conversion.” They now pass and also assert that direct model validation
reports the collection size limit. The conversion interception is module-local;
host fixtures are built before interception, and no memory threshold is used.
Two additional cases verify that maximum-length lists become immutable tuples,
exact tuples remain accepted, and generators, dictionaries and list subclasses
remain rejected for both fields.

Inspection of the remaining conversion sites found no equivalent unbounded
prevalidation copy: host/validated record collections check exact types and
lengths before iterating or building sets, bound-node conversions consume
validated proposal fields, and planner projection copies fields only after host
table validation. No changes outside the assigned module were needed.

Final follow-up verification in the isolated worktree:

```text
.venv/bin/python -m pytest tests/unit/test_plan.py tests/security/test_planner_isolation.py -q
62 passed in 0.13s
.venv/bin/python -m pytest
306 passed in 0.87s
.venv/bin/python -m build --no-isolation
Successfully built quarantine_ifc-0.0.0.tar.gz and quarantine_ifc-0.0.0-py3-none-any.whl
git diff --check
passed
```

No new setup steps or dependencies. This prevents the validator's oversized
tuple copy; it cannot prevent a caller from allocating a large input list before
calling the API. Other experimental-boundary limitations below still apply.
Independent re-review, integration and main-tree verification remain with the
coordinator. No subagents, push or merge were used.

## Original implementation record

Status: implemented and verified in the assigned isolated worktree. Main-tree
integration, full tests and build remain the coordinator's acceptance gate.
Implementation commit: `879d89824250c21193e9e0e146c7838b645d5bc0`.
Author and committer verified as Rishi Bhansali
`169895547+rishibhansali@users.noreply.github.com`; no co-author trailers.
This report is committed separately after the implementation to record its SHA.
No push, merge, helper workers, model calls or network/provider usage occurred
apart from the authorized dependency installation.

## Files

- `src/quarantine_ifc/plan.py`
- `tests/unit/test_plan.py`
- `tests/security/test_planner_isolation.py`
- `docs/tasks/plan-report.md`

Existing foundation modules and dependencies were not changed.

## Public interface

All constructors below are keyword-only. Wire models are strict, frozen Pydantic
models with `extra='forbid'` and nested instance revalidation enabled.

```python
InputSource(kind: Literal['value', 'node'], id: str)
PlanInput(name: str, source: InputSource)
ProposalNode(id: str, kind: Kind, selection_id: str,
             inputs: tuple[PlanInput, ...])
PlanProposal(version: Literal['0.1'], nodes: tuple[ProposalNode, ...])
PlanProposal.from_json(raw: str | bytes) -> PlanProposal

HostControl(name: str, ref: ValueRef)
HostSelection(selection_id: str, kind: Kind, target: str,
              tool: str | None = None, operation: str | None = None,
              schema_digest: str | None = None,
              controls: tuple[HostControl, ...] = (),
              payload_fields: tuple[str, ...] = ())
HostValue(selection_id: str, ref: ValueRef)

validate_plan(proposal: PlanProposal | dict, *,
              selections: tuple[HostSelection, ...],
              values: tuple[HostValue, ...], store: ProvenanceStore,
              run_id: str) -> ValidatedPlan

ValidatedInput(name: str, source: ValueRef | str)
ValidatedNode(id: str, kind: Kind, selection: HostSelection,
              inputs: tuple[ValidatedInput, ...], dependencies: frozenset[str])
ValidatedPlan(version: Literal['0.1'], run_id: str,
              nodes: tuple[ValidatedNode, ...], proposal_digest: str)

build_planner_payload(intent: str, *,
                      selections: tuple[HostSelection, ...]) -> dict
```

`Kind` is exactly `read`, `process`, `transform`, or `request_effect`.
Host and validated records are frozen, slotted dataclasses with strict collection
and nested-record validation. Wire JSON arrays become tuples; Python list/tuple
wire collections are accepted and frozen, while host tables require tuples.
`PlanError` subclasses `ValueError`; parsing/binding entry points return sanitized
failure messages. Direct Pydantic constructors raise validation errors.

Example proposal (the host must separately supply selection `s` and value `v`):

```json
{"version":"0.1","nodes":[{"id":"n0","kind":"process","selection_id":"s","inputs":[{"name":"body","source":{"kind":"value","id":"v"}}]}]}
```

To consume output, use `node.selection.controls` for original host references
and `node.inputs` for payloads. A `ValueRef` source is the original permitted
host payload handle; a string source is an earlier node ID, referring to its
whole output. `node.dependencies` records direct static node edges. The later
runtime must propagate those dependencies into data/control provenance and call
the gateway for protected effects. No values are relabeled by validation.

For tool kinds (`read`, `request_effect`), `tool`, `operation`, and
`schema_digest` are required and `target == operation`. Processor/transform
selections must omit tool metadata. Digests here are bounded reviewed identifiers;
the actual tool schema registry/gateway owns schema correspondence. This module
does not infer read/effect classification from names such as `send`.

## Bounds and trust boundary

- Proposal UTF-8: 64 KiB; JSON nesting: 16 containers, checked before JSON loads.
  Duplicate keys, nonfinite numbers, invalid UTF-8 and multiple documents reject.
- Nonempty plans: at most 32 nodes; dependency depth at most 16 (root is 1).
  Only topological order is accepted; no forward references or reordering.
- IDs use the foundation's bounded ASCII identifier grammar (maximum 256 chars).
  Fields: maximum 128 combined control/payload fields per selection, and maximum
  128 payload inputs per node. Host tables: maximum 128 entries each.
- Selection and value IDs are unique across both supplied host tables. Node IDs
  have their own namespace, discriminated by source kind. Duplicate input names,
  missing/extra payload fields and overlapping control/payload names reject.
- All supplied host references are checked in the given run, even unused entries;
  controls must already be trusted. Original references and selection records
  are retained. Model-derived references remain untrusted regardless of typing.
- `validate_plan` revalidates programmatic and constructed/copied model instances,
  then applies the same serialized size boundary. Canonical SHA-256 uses sorted
  JSON object keys, compact separators and UTF-8; node/input array order is kept.
  The digest provides audit evidence only and conveys no control authority.
- Intent is at most 16 KiB UTF-8. The complete planner projection is at most
  64 KiB. It contains only version, intent, selection metadata and schema field
  names, never store values, labels, provenance/reference IDs or descriptions.
  The returned JSON-compatible dict is a fresh mutable projection, independent
  of immutable registrations; modifying it cannot mutate a host selection.

## Observed verification

Initial test-first command failed collection with `ModuleNotFoundError` for
`quarantine_ifc.plan`. The first implementation passed 43 unit tests. A subsequent
constructor mutation test failed (`DID NOT RAISE ValueError`), demonstrating that
direct output construction accepted lists; strict dataclass validation fixed it.

Final commands and results:

```text
.venv/bin/python -m pytest tests/unit/test_plan.py tests/security/test_planner_isolation.py -q
56 passed in 0.16s
.venv/bin/python -m pytest
300 passed in 0.93s
.venv/bin/python -m build --no-isolation
Successfully built quarantine_ifc-0.0.0.tar.gz and quarantine_ifc-0.0.0-py3-none-any.whl
git diff --check
passed
```

Coverage includes 32/33 nodes, depth 16/17, duplicates, unknown/self/forward/cyclic
references, malformed JSON, nested duplicate keys, raw model controls/labels,
constructed models, complete serialized size, mismatched kinds/tool operations,
exact fields, missing/cross-run references, immutable outputs, original controls,
model-derived control rejection, digest stability and synthetic capture canaries.
The capture test uses actual store ingestion/derivation and asserts that control
secrets, payload injections, source lineage, model summaries and all ValueRef IDs
are absent while reviewed metadata and authenticated intent appear.

## Limitations and setup

No new setup steps. The worktree environment was recreated with the prescribed
`python3 -m venv .venv`, local requirements install, and editable local install.
Python 3.14 and the existing pinned development requirements are required; no
environment variables, API keys, database or external services are required.

This is an experimental validation/binding component, not a security product or
runtime. Host registrations, reviewed schema semantics, authenticated intent and
separation of quoted attachments are trusted host responsibilities. There is no
heuristic injection detection, capability minting, automatic registration,
provider, executor, branch/replan mechanism or OS isolation. Frozen Python
records do not defend against malicious host code using low-level mutation.
Validation does not authorize effects or disclosure: future execution must still
revalidate references, enforce policy/capability/disclosure checks and preserve
data/control ancestry. Tests substantiate this local boundary only.
