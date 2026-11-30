# First code walkthrough: from data to a permitted effect

Run `.venv/bin/python examples/core_boundary.py` after the installation commands
in [AGENTS.md](../AGENTS.md). Python 3.14 and initial package-index access are the
only prerequisites. No keys, environment variables, database or services are used.

## Follow the files in this order

1. [labels.py](../src/quarantine_ifc/labels.py): `Label` separates integrity
   (`trusted`/`untrusted`) from readers (`None` for public, a set for exact readers).
   Joining data chooses the less trusted integrity and the intersection of readers.
   This means adding more inputs cannot make a summary more trusted or more public.
2. [provenance.py](../src/quarantine_ifc/provenance.py): the store issues opaque
   `ValueRef` handles and owns their labels. A caller cannot pass `trusted=True`
   alongside arbitrary content to the gateway. `derive` preserves data/control
   ancestry and always labels model output untrusted. Defensive copies prevent a
   caller from modifying a stored payload after it was checked.
3. [capabilities.py](../src/quarantine_ifc/capabilities.py): a trusted host grants
   exact subject/run/tool/operation/resource/destination permission with expiry
   and a use count. `validate` only inspects; `consume` checks and spends one use
   under a lock. An expired or exhausted grant cannot authorize another call.
4. [policy](../src/quarantine_ifc/policy/__init__.py): strict YAML becomes immutable
   rules. `evaluate` is pure: the same facts give the same decision. A matching
   deny beats allow; overlapping allow rules intersect their restrictions. It
   trusts its internal host-created context, so clients must use the gateway.
5. [gateway.py](../src/quarantine_ifc/gateway.py): resolve references, freeze
   arguments, derive facts, evaluate policy, audit, consume capability and invoke
   the adapter. Both the adapter and recipient are disclosure destinations.
6. [core_boundary.py](../examples/core_boundary.py): the complete synthetic setup
   and assertions. Its independent effect ledger shows what actually executed.

## Why the two requests differ

The authorized request combines a host-selected recipient with an untrusted body.
The policy explicitly allows an untrusted body, both readers are authorized, and
the host's capability covers the exact operation. The adapter runs once.

The injected request tries to use document-controlled text as a recipient. That
reference is untrusted, the destination is outside the policy recipient list,
and it differs from the capability's destination. The decision includes
`CONTROL_UNTRUSTED`, `CONSTRAINT_FAILED`, and `CAPABILITY_INVALID`. The adapter
never runs for that request. Valid text or JSON does not establish permission.

## Why errors after a call are different

If audit persistence fails before execution, the gateway denies and makes no
effect. If an adapter acts and then fails, or completion auditing fails, the
gateway returns `unknown_effect`. It burns the local call/use reservation and
blocks an identical uncertain request on that gateway instance. Pretending the
operation never happened and retrying could send an email twice.

This is process-local conservative behavior. Restart loses this bookkeeping;
durable idempotency, reconciliation and checkpoints belong to M3. The host owns
audit durability. The current example keeps its audit list in memory.

## Try one small change

Make the body readable only by the selected recipient, excluding the adapter's
principal. Predict the result, then run the example: the confidentiality check
should yield `FLOW_FORBIDDEN` because the adapter also receives the body. Restore
the example afterwards so its original successful-path assertion passes.

Useful commands:

```sh
.venv/bin/python -m pytest tests/unit/test_provenance.py
.venv/bin/python -m pytest tests/unit/test_capabilities.py
.venv/bin/python -m pytest tests/unit/test_policy.py
.venv/bin/python -m pytest tests/integration/test_gateway.py
```

These tests establish tested component behavior with synthetic inputs. They do
not measure model attack success or establish formal security. The next milestone
adds planner/worker separation; arbitrary malicious Python in the trusted host
process is outside this library boundary.
