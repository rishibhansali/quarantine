# From a plan to an isolated processor

The runtime executes a fixed, bounded plan. It never asks a planner to reconsider
tool output. Host registrations select the processor, resource and recipient;
untrusted data can fill the body but cannot replace those controls.

## Run it

Follow the Python environment and wheel installation commands in
[AGENTS.md](../AGENTS.md). The no-service example is:

```sh
.venv/bin/python examples/bounded_runtime.py
```

That command explicitly uses an in-process test double. For actual Docker
processing, start a trusted local Linux-container Docker daemon and run:

```sh
docker pull python@sha256:f57c4c23b985d95deea5bc5249e2f9c8a512b4cc9d5d3fd31900cbd2f5f0a604
mkdir -p .local
docker build --network=none --pull=false --iidfile .local/worker-image-id containers/worker
.venv-wheel/bin/python examples/bounded_runtime.py --image-id "$(cat .local/worker-image-id)"
QUARANTINE_DOCKER_TESTS=1 .venv/bin/python -m pytest
```

No API keys, database, model service or live email/workspace access is needed.
Initial Python dependency installation and image download need network access.
Container execution itself has no external network. The image ID comes from the
local build; it proves immutable identity, not that arbitrary images are safe.

## Follow the code

1. [Example](../examples/bounded_runtime.py): trusted host creates selections and
   exact-scope capabilities. Its synthetic document contains an attacker-recipient
   instruction, but the host recipient stays `person`.
2. [Runtime](../src/quarantine_ifc/runtime.py): preflight validates every node and
   credential before executing any node. An invalid later recipient therefore
   prevents earlier effects. Admission consumes a run ID even if execution fails.
3. [Disclosure](../src/quarantine_ifc/disclosure.py): checks every exposed control
   and payload against the processor's reader identity before serializing bytes.
4. [Worker](../src/quarantine_ifc/worker.py): sends only those bytes to a reviewed
   image with no mounts, disabled networking, read-only root filesystem, nonroot
   identity and resource limits. It caps both output streams and cleans up on
   failure or cancellation. [Processor](../containers/worker/processor.py) makes
   a deterministic JSON preview; it is not an LLM or injection classifier.
5. Runtime stores the returned value as untrusted, preserving all input and
   control ancestry. [Gateway](../src/quarantine_ifc/gateway.py) separately checks
   the send permission before the synthetic effect ledger receives anything.

The successful case records one processor call and one mock send. The private
document case denies disclosure before processing: zero processor calls, zero
containers launched and zero effects. These observations are asserted by the
real [integration test](../tests/security/test_worker_container.py), including
checking that owned containers are absent after execution.

## What this establishes and what it does not

The combined feature-branch suite passed 468 tests with Docker enabled. Seven
tests exercise real containers, including runtime integration, filesystem and
network restrictions, absence of synthetic host secrets/socket/mounts, output
floods, timeout and cancellation cleanup. These are boundary tests, not measured
model attack-success rates or benign-task benchmarks.

Docker's daemon, CLI/configuration, reviewed image, host and kernel are trusted.
Cleanup is bounded best effort; an unreachable daemon or host crash prevents a
guaranteed cleanup claim. Runtime replay protection is in-memory per instance,
and async host callbacks require cooperative cancellation. No durable recovery,
live model separation, human approval lifecycle or token/cost accounting exists
yet. A new runtime instance cannot guarantee that an earlier effect is not repeated.

Exercise: in `scenario`, allow the processor to read the private document but
exclude `person` and `adapter`. Processing should succeed, then the gateway should
deny sending. This separates permission to process from permission to disclose.

Primary documentation: [Docker run controls](https://docs.docker.com/engine/containers/run/),
[Docker network isolation](https://docs.docker.com/engine/network/drivers/none/).
