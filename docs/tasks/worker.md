# Bounded offline container transport

Read docs/tasks/WORKER_RULES.md and ARCHITECTURE.md isolation section. You are in
an isolated git worktree. Your current working directory IS the project root.
Never cd to, read as authoritative, or edit files under the main checkout.
Own ONLY src/quarantine_ifc/worker.py, containers/worker/Dockerfile,
containers/worker/processor.py, tests/unit/test_worker.py,
tests/security/test_worker_container.py and docs/tasks/worker-report.md.
All other files are do-not-touch. No subagents, push or merge.

Dependency directories are not present in your worktree — recreate locally;
never install globally or system-wide. Commands:
```
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements-dev.txt
.venv/bin/python -m pip install --no-build-isolation -e .
.venv/bin/python -m pytest
.venv/bin/python -m build --no-isolation
```

## Contract

Implement DockerWorker(image: str, *, timeout_seconds: float = 10.0), with
async process(payload: bytes) -> JsonValue. Image is a trusted-host immutable
local image ID sha256:<64 lowercase hex> only, not a model-selected tag or command.
Runtime binds this callable to reviewed target/destination; transport knows no
ValueRefs, capabilities, tools, policies or credentials. WorkerError is sanitized.
Use subprocess argv with no shell. Never execute submitted code or instructions.

Input is the DisclosureMediator canonical JSON array: 1..128 values, total at
most 256 KiB, bounded depth (allow store depth16 plus array envelope), strict JSON,
no duplicates/nonfinite/surrogates. Reject oversized bytes before decoding and
depth before recursive parsing. Return value must satisfy existing store JSON
limits; validate again on host. Protocol stdout is exactly one strict object
{"version":"0.1","value":<JSON>} with no extras, at most 256 KiB including
envelope. Malformed/truncated/oversized output, nonzero exit and timeout fail
closed. No raw payload, stderr, image output or input appears in errors/repr/logs.

Docker run must use --pull=never, --network=none, --read-only, --user=65534:65534,
--cap-drop=ALL, --security-opt=no-new-privileges, --pids-limit=32,
--memory=128m, --memory-swap=128m, --cpus=1, --log-driver=none, --rm, -i,
and a random host-generated container name. No mounts, published ports, devices,
privileged mode, host namespaces or caller-controlled flags. No secrets forwarded
as environment variables; Docker CLI credentials/config stay host-side. Disable
Docker CLI automatic proxy environment forwarding (e.g. explicit proxy clearing)
and document the trusted Docker daemon/config assumption. Keep default seccomp.
Bound both stdout AND stderr incrementally while the process runs; communicate()
without output caps is insufficient. On overflow, timeout or external cancellation,
kill/remove the exact owned container, terminate/reap the CLI, and avoid orphaned
reader tasks. Cancellation must propagate. Cleanup has its own bounded deadline;
if daemon cleanup cannot be confirmed, return sanitized failure and report this
limitation, never claim guaranteed cleanup. No unbounded subprocess buffers.

Build fixed standard-library-only processor from base
python@sha256:f57c4c23b985d95deea5bc5249e2f9c8a512b4cc9d5d3fd31900cbd2f5f0a604.
Dockerfile COPY only processor.py, run Python isolated mode (-I), no dependencies
or network calls. Processor deterministically returns {"preview": <first 4096
characters of compact JSON encoding of input array>}. This is an offline test
processor, not an LLM or injection classifier. Validate protocol independently
inside the container too. No production probe/test backdoor operation.

## Steps and acceptance

1. Add failing unit tests for input/response bounds, malformed JSON, fixed argv,
   immutable image requirement, capped output and cancellation/timeout cleanup.
2. Implement bounded protocol and transport, then fixed processor/Dockerfile.
3. Add opt-in real Docker tests in the assigned security test file, enabled by
   QUARANTINE_DOCKER_TESTS=1. Without opt-in skip clearly; once enabled missing
   Docker/build failures MUST fail rather than skip. Build assigned context and
   use returned immutable image ID. Create test-only probe images in temporary
   directories using same pinned base and same transport restrictions, never add
   probe operations to production. Probe nonroot uid, write denial, no network
   route, absence of a synthetic host secret env var and Docker socket, no host
   file mount. Exercise real timeout/cancellation and stdout/stderr flood, verify
   owned container absent after cleanup. Do not contact real external services.
4. Run opt-in real Docker suite, regular full suite, build and diff checks.
5. Report exact build/test/setup commands and evidence, image IDs, limitations,
   commands observed failing before fix, files and commits. Commit with Rishi
   identity/no coauthors. No main docs/config edits: coordinator integrates them.

Runtime is implemented independently against the async bytes -> JsonValue
callable interface; do not depend on runtime.py. Docker daemon/host/kernel are
trusted. No provider integration, durable recovery, benchmark or absolute sandbox
claim. Official references: https://docs.docker.com/engine/containers/run/ and
https://docs.docker.com/engine/network/drivers/none/.

Placement: this machine (local), the user named it.
