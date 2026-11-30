# Implement immutable labels and runtime-owned provenance

Read docs/tasks/WORKER_RULES.md first; its isolation, testing and Git rules apply.
Own only src/quarantine_ifc/labels.py, src/quarantine_ifc/provenance.py,
tests/unit/test_provenance.py, docs/tasks/provenance-report.md.
Read ARCHITECTURE.md information-flow semantics and ROADMAP.md T1.

Implement Label, ValueRef, LabeledValue, ProducerIdentity and ProvenanceStore.
Label is deeply immutable: integrity trusted/untrusted, readers None means public
(universal set), frozenset means exact permitted principals including empty deny-all;
source_ids/data_dependencies/control_dependencies are immutable sets of IDs.
Join integrity chooses untrusted; join readers takes intersection with None as
identity; lineage unions. Reject unknown labels and invalid identifiers.

ValueRef contains only an opaque unpredictable ID. Store binds it to run_id,
immutable labels and a defensively copied bounded JSON payload. Resolve must
reject unknown/forged/cross-run refs and return copies so callers cannot mutate
stored data. It is okay for trusted Python code to construct a ValueRef from a
known opaque ID; the store's record, never fields on that object, is authority.

Trusted-host ingestion takes explicit run_id, payload, source_id, integrity and
readers. This internal function is not exposed to models. Derive signature:
derive(value, *, inputs: tuple[ValueRef, ...], controls: tuple[ValueRef, ...],
run_id: str, producer: ProducerIdentity) -> ValueRef. Join all data/control labels
and ancestry; add immediate ref IDs to proper dependency sets. Model producer
always untrusted. Require nonempty ancestry for derivation; constants enter via
host ingestion. Pure transforms cannot strengthen trust or expand readers.

Bound JSON: maximum nesting 16 and serialized UTF-8 size 256 KiB; reject nonfinite
floats, non-string dictionary keys and non-JSON objects. Runtime enforces limits
before recursive work; avoid recursion crashes on adversarial depth. No pickle.

Tests include joins/reader intersection, Hypothesis algebra laws, model taint,
control taint and confidentiality, full lineage, mutation safety at ingestion
and resolution, forged/cross-run refs, unknown metadata and JSON bounds. Keep
errors sanitized (no secret value interpolation). No gateway/persistence here.

Placement: this machine (local), the user named it.
