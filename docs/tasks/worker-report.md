# Offline container worker report

## P2 follow-up: pending cancellation on entry

Latest fix commit: `b5c877b5a6e04bcf2d1c29a60c0d81a9c4f31a9c` (2026-11-30).
Only `src/quarantine_ifc/worker.py`, `tests/unit/test_worker.py`, and this report
changed. The earlier evidence below is historical; latest results follow here.

Before changing implementation, the deterministic reviewer reproducer was added
as `test_pending_entry_cancellation_propagates_without_launching`.
`.venv/bin/python -m pytest tests/unit/test_worker.py -q` reported **1 failed,
56 passed**: an owner calling `cancel()` immediately before awaiting `process()`
received `WorkerError` instead of `CancelledError`.

`process()` now first performs `await asyncio.sleep(0)`, a public asyncio
cancellation-delivery checkpoint. This delivers any pending cancellation before
input validation, name generation, cancellation-count snapshot, or command task
creation. It requires no private task state. Previously delivered and caught
cancellations do not re-fire at this checkpoint, so the historical-count and
child-only distinctions remain intact. The new regression asserts propagated
message/status, zero Docker commands (including no unnecessary cleanup), and no
leftover tasks. Existing timeout-first/reap-completion, ordinary timeout,
historical-count, child-only, repeated-cancellation and cleanup checks all pass.

Exact final verification:

```sh
.venv/bin/python -m pytest tests/unit/test_worker.py -q
# 57 passed in 0.38s
QUARANTINE_DOCKER_TESTS=1 .venv/bin/python -m pytest tests/security/test_worker_container.py -q -s
# 6 passed in 4.55s
.venv/bin/python -m pytest
# 400 passed, 6 explicit Docker opt-in skips in 1.29s
.venv/bin/python -m build --no-isolation
# sdist and wheel built successfully
git diff --check
git diff --cached --check
# both passed
```

Real Docker image IDs (all removed by fixture), in execution order:

| Image | Immutable ID |
| --- | --- |
| Production processor | `sha256:3dbb856594587b06d7944b529f361d530e9fb507cbaa74526b3b9da3b383cb0f` |
| Isolation probe | `sha256:61355438ab1f134fadcee3d264dea71b5fb2838e7208a929aed34252f546da69` |
| Timeout probe | `sha256:490c3b2d272dc0913bdc8cf518bb77141fa615c1e67068a8e720a25daa03df26` |
| Cancellation probe | `sha256:d8adcbbee53d2db3aa51f8667a2f17dc4997ecaee89beecc52e2250585718712` |
| Stdout flood probe | `sha256:6f2cf031af8dfb53b6d0c931bc1c31aa3a10de207e574f9c4c0c3fece031e185` |
| Stderr flood probe | `sha256:ce49f3eb9dfb4d4f41a3a06c2760d08364e8e59c8132bd249dbc5cccdab06363` |

API/setup/dependencies and bounded best-effort cleanup limitations are unchanged.
The initial checkpoint deliberately allows cancellation before payload errors
are raised. No owned resources exist at that point, so cleanup is unnecessary.
Independent re-review, integration, and MAIN verification remain with coordinator.

## P2 review follow-up: timeout/reaping cancellation race

Fix commit: `586f14935b4cf4ca474c7963ca8412b0fa4316e5` (2026-11-30).
Only `src/quarantine_ifc/worker.py`, `tests/unit/test_worker.py`, and this report
changed for the follow-up. Public API and setup requirements are unchanged.
The original implementation evidence below is historical; these are the latest
verification results.

The review reproducer was confirmed before editing production code:
`.venv/bin/python -m pytest tests/unit/test_worker.py -q` reported **2 failed,
52 passed**. `test_timeout_then_cancellation_at_reap_completion[True]` raised
`WorkerError` despite a new owner cancellation issued by the command's finalizer.
The related `test_child_cancellation_without_owner_request_is_worker_failure`
also failed because a cancelled child incorrectly marked its owner cancelled.

The fix records the owning task's cancellation count before entering the timeout
and compares new owner requests when catching `CancelledError`, independently of
the child task's completion status. Exiting `asyncio.timeout` removes that
timeout's own request; it therefore remains a worker failure when no external
cancellation arrived. Prior handled cancellation counts do not become new
cancellation requests. Shielding, single child cancellation, joined pipe/CLI
reaping and bounded daemon cleanup are retained.

The regression now checks four combinations: with/without a new external request
at reap completion, and with/without a previously caught cancellation on the
owner. It asserts owner cancellation status/count, joined `rm`/`ps` cleanup, and
no leftover tasks. The existing repeated-cancellation, cleanup failure-note,
cleanup deadline and real subprocess reaping cases still pass. The child-only
cancellation regression asserts a sanitized worker failure and no owner request.

Exact final commands and results:

```sh
.venv/bin/python -m pytest tests/unit/test_worker.py -q
# 56 passed in 0.41s
QUARANTINE_DOCKER_TESTS=1 .venv/bin/python -m pytest tests/security/test_worker_container.py -q -s
# 6 passed in 4.79s
.venv/bin/python -m pytest
# 399 passed, 6 explicit Docker opt-in skips in 1.44s
.venv/bin/python -m build --no-isolation
# sdist and wheel built successfully
git diff --check
git diff --cached --check
# both passed
```

Real Docker image IDs from this follow-up, in order (all removed by fixture):

| Image | Immutable ID |
| --- | --- |
| Production processor | `sha256:0f113a37f272f1a2911ed17832b938d3b76db8406546c6207b5c646f8f6ade4e` |
| Isolation probe | `sha256:804444b86abd1ebd9be8cc879e615fb087d1488c6eb412aa53398b9b5fb655ed` |
| Timeout probe | `sha256:7088dc68b52ebd26006ffaee72ab8882b57c4fd41f16bdde2881463c8915de6e` |
| Cancellation probe | `sha256:9bb11befeb1ec9e073715bb0e23135a30b19a19f2c694023bde628cae9609bd7` |
| Stdout flood probe | `sha256:b74f213bb540b16dcfae326b7dadd5b2ba895a65474b2d7b51f9eed9cded3ed9` |
| Stderr flood probe | `sha256:580763a8bae71f9cb3baa3079cd1824cc05e706ff3d7d999db766063a2eb9a50` |

Limitations below remain applicable: cleanup is bounded best effort under a
trusted daemon/host, and this race regression uses deterministic scheduling with
a substitute command rather than relying on probabilistic Docker timing. Actual
Docker timeout/cancellation/overflow cleanup checks were rerun successfully.
No new dependencies or environment setup were required. Independent re-review,
integration and MAIN verification remain with the coordinator.

## Original implementation report

Status: implementation and assigned worktree verification passed on 2026-11-30.
Main-tree verification remains the coordinator's responsibility; this report does
not claim project-level completion. No push, merge, subagents, global installs,
main-checkout reads/edits, or unassigned file changes were performed.

Implementation commit: `98492d143a8055eb809f321c50b4906e68ea1e85`.
This report is committed separately after the implementation so it can name the
actual implementation SHA. Both commits use Rishi's required local Git identity,
with no coauthor trailers.

## Files and API

- `src/quarantine_ifc/worker.py`: `DockerWorker(image: str, *, timeout_seconds:
  float = 10.0)` and `async process(payload: bytes) -> JsonValue`; `WorkerError`
  contains fixed sanitized messages. `worker.process` is the runtime's callable.
- `containers/worker/Dockerfile`: pinned Python base, only processor COPY,
  nonroot user, isolated Python entry point, no dependencies.
- `containers/worker/processor.py`: independent strict input validation and a
  deterministic first-4096-character compact JSON preview. No tools, dynamic
  execution, network calls, classifier, provider, or production probe operation.
- `tests/unit/test_worker.py`: 51 protocol, argv, cancellation, bounds and cleanup
  tests, including real host subprocess stream floods and CLI reaping.
- `tests/security/test_worker_container.py`: six opt-in real Docker tests.
- `docs/tasks/worker-report.md`: this evidence and integration handoff.

Input must be strict UTF-8 JSON, an array of 1..128 store-compatible values,
with at most 256 KiB total and 17 container levels including the array envelope.
Size and nesting are checked before recursive parsing. Duplicate keys,
nonfinite numbers, lone surrogates and trailing content fail closed. Output is
exactly a version 0.1/value object, without extra fields, at most 256 KiB including
the envelope; the host revalidates the returned value using the store encoder.

Only a local `sha256:<64 lowercase hex>` image ID is accepted. All Docker flags
are fixed, including the assigned network, user, capability, resource, logging,
filesystem and pull restrictions. The name is 128 bits of host randomness.
Proxy variables in upper/lower case are explicitly empty to override Docker
config automatic proxy forwarding. No host environment variables are requested
for the container; Docker CLI configuration/authentication stay host-side.

Stdout is capped at 256 KiB, stderr at 64 KiB, incrementally in 8 KiB reads;
stderr is discarded. StreamReader flow-control limits and stdin write chunks are
also bounded. No shell or `communicate()` is used. On failure/cancellation the
CLI is killed and reaped, stream tasks are joined, and the exact random container
name is force-removed and checked with a successful empty filtered `docker ps`.
The same removal/absence check runs after normal completion. Repeated caller
cancellation cannot interrupt CLI reaping or daemon cleanup. Cancellation is
propagated; unconfirmed cleanup adds only a sanitized exception note.

## Setup and exact verification commands

Run from this worktree root (Python 3.14.0, Docker Engine 29.6.2 observed):

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements-dev.txt
.venv/bin/python -m pip install --no-build-isolation -e .
docker info --format '{{.ServerVersion}}'
.venv/bin/python -m pytest tests/unit/test_worker.py -q
QUARANTINE_DOCKER_TESTS=1 .venv/bin/python -m pytest tests/security/test_worker_container.py -q -s
.venv/bin/python -m pytest
.venv/bin/python -m build --no-isolation
git diff --check
git diff --cached --check
```

Final focused unit result: **51 passed**. Final Docker result: **6 passed in
4.68s**. Final regular full suite: **394 passed, 6 skipped in 1.24s**, where all
six skips explicitly request Docker opt-in. Build produced both
`quarantine_ifc-0.0.0.tar.gz` and `quarantine_ifc-0.0.0-py3-none-any.whl`.
Both diff checks passed. Docker opt-in missing-daemon/build errors fail; the
fixture never converts those errors into skips.

Dependencies require package-index access on first install. Docker tests require
a running trusted local Linux-container daemon and the pinned base image in its
cache (or registry access on its first build). The base was already present here:

```sh
docker pull python@sha256:f57c4c23b985d95deea5bc5249e2f9c8a512b4cc9d5d3fd31900cbd2f5f0a604
docker build --network=none --pull=false --iidfile /tmp/quarantine-worker-image-id containers/worker
```

The test fixture runs that same build argv with a fresh temporary iidfile; probes
get fresh temporary contexts containing only a test Dockerfile and probe script.
Use the iidfile's exact image ID to construct `DockerWorker`; tags are rejected.
No API keys, databases, provider configuration, or live workspaces are needed.
The only test opt-in variable is `QUARANTINE_DOCKER_TESTS=1`. Tests set a synthetic
host secret variable internally and prove it is absent in the container. All
images built by the tests are removed during fixture teardown.

Final Docker run image IDs (in execution order):

| Image | Immutable ID |
| --- | --- |
| Production processor | `sha256:5d32fd825f720165c72219e035ef95786d2a7ae4093585e1e26ad22d306c1e9a` |
| Isolation probe | `sha256:b6d42b931ec225ab79f671b3497589e4b9171a02d0cf9bf214c42d6cf25de16b` |
| Timeout probe | `sha256:8497d807090b50b64d1add87197941263a243e5e3bcb0f081ad17831ba4b929e` |
| Cancellation probe | `sha256:a15be156986b756aea12079539e19b43a858dd7f261fb5434fa2b53815f61ed3` |
| Stdout flood probe | `sha256:612723d29f681b0e21df045acd0f7f04501b95d7e6041ed792e50b37d376ff13` |
| Stderr flood probe | `sha256:35c37bce0f641a10de885a43f5ed50ff105e64ff9084a816ddbbadeebc466cc7` |

The real probes established UID/GID 65534, denied root-filesystem writes, no IPv4
route, no eth0, absence of the host secret variable, host file and Docker socket,
and empty proxy variables. Every invoked container name was absent after return,
including real timeout, cancellation, stdout flood and stderr flood cases. No
external service was contacted. A long synthetic Unicode input returned exactly
the expected 4096-character preview.

## Failures observed before fixes

1. `.venv/bin/python -m pytest tests/unit/test_worker.py -q` initially failed
   collection because `quarantine_ifc.worker` did not exist. The initial 31 cases
   then passed after adding the transport.
2. The same command subsequently reported seven processor-test failures because
   `containers/worker/processor.py` did not exist; all passed after implementation.
3. The real Docker suite initially reported **1 failed, 5 passed**. Its isolation
   probe incorrectly assumed the network namespace exposed only an interface
   named `lo`. Both sysfs and socket interface enumeration showed default tunnel
   devices on this daemon while all eight other isolation values matched (zero
   routes included). The corrected check requires loopback, no eth0, and zero
   routes, without assuming a kernel-specific inventory of tunnel devices.
4. A new `test_repeated_cancellation_does_not_interrupt_cli_reaping` regression
   failed (**1 failed, 38 passed**) because a second cancellation interrupted the
   command's finalizer. Shielding and joining the owned command after one cancel
   fixed it. Both real Docker and full-suite checks passed after this change.

## Limitations and integration notes

- This is an experimental offline transport demonstration, not a security product,
  LLM, classifier, provider adapter, durable recovery system or absolute sandbox.
- The Docker daemon, local Docker CLI/config, reviewed image, host and kernel are
  trusted. Review images for baked-in secrets, VOLUME declarations or unintended
  entry points; the image ID syntax proves immutability, not image safety.
- The default seccomp profile remains active; no custom seccomp profile is supplied.
- Docker daemon removal/checking has its own 3-second deadline; killing/reaping an
  individual CLI has a further bounded 1-second wait. Deadline failure returns
  `worker cleanup unconfirmed` (or a cancellation note), never silent success.
  Host crashes, inaccessible daemons, and delayed daemon-side creation after a
  disconnected CLI cannot be made into guaranteed cleanup by this process.
  Container absence is observed at cleanup time, not a durable guarantee.
- Pipe closure after killing uses CPython 3.14 StreamReader's private transport
  handle to avoid waiting forever on paused pipes. Portability beyond the current
  documented Python environment needs revalidation.
- The transport does not know ValueRefs, policies, capabilities, tools or
  credentials. The runtime must bind this callable to its reviewed target and
  destination and mediate disclosure before passing bytes. Input instructions
  remain inert data; worker output must remain untrusted with complete lineage.
- No main architecture/environment/config files were edited under this ownership
  contract. Coordinator should incorporate the setup/limitations into main docs
  and run full tests/build from MAIN after integration.

Primary references consulted:
[Docker run](https://docs.docker.com/engine/containers/run/) and
[Docker none network driver](https://docs.docker.com/engine/network/drivers/none/).
