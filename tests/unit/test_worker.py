import asyncio
import json
import sys
import subprocess

import pytest

from quarantine_ifc import worker

IMAGE = "sha256:" + "a" * 64


def run(payload=b'["hello"]', **kwargs):
    return asyncio.run(worker.DockerWorker(IMAGE, **kwargs).process(payload))


@pytest.mark.parametrize("image", ["python:latest", "sha256:" + "A" * 64, "sha256:a", "--privileged", None])
def test_image_must_be_immutable(image):
    with pytest.raises(worker.WorkerError):
        worker.DockerWorker(image)


@pytest.mark.parametrize("payload", [b'[]', b'{}', b'[NaN]', b'[1e999]', b'[{"x":1,"x":2}]', b'["\\ud800"]', b'[' * 18 + b'0' + b']' * 18, b'[0] trailing', b'\xff', b' ' * (262144 + 1), json.dumps([0] * 129).encode()])
def test_invalid_input_never_launches(monkeypatch, payload):
    async def forbidden(*args, **kwargs):
        pytest.fail("invalid input launched a subprocess")
    monkeypatch.setattr(asyncio, "create_subprocess_exec", forbidden)
    with pytest.raises(worker.WorkerError):
        run(payload)


@pytest.mark.parametrize("response", [b'{}', b'{"version":"0.2","value":0}', b'{"version":"0.1","value":0,"extra":0}', b'{"version":"0.1","value":NaN}', b'{"version":"0.1","value":1,"value":2}', b'{"version":"0.1","value":"\\ud800"}', b'{"version":"0.1","value":', b'{}{}', b'x' * 262145])
def test_bad_response_fails_closed(monkeypatch, response):
    async def command(argv, payload=None):
        if argv[1] == "run":
            return 0, response
        return 0, b''
    monkeypatch.setattr(worker, "_command", command)
    with pytest.raises(worker.WorkerError):
        run()


def test_fixed_restrictions_and_maximum_depth(monkeypatch):
    calls = []
    async def command(argv, payload=None):
        calls.append(argv)
        return (0, b'{"version":"0.1","value":{"ok":true}}') if argv[1] == "run" else (0, b'')
    monkeypatch.setattr(worker, "_command", command)
    assert run(b'[' * 17 + b'0' + b']' * 17) == {"ok": True}
    argv = calls[0]
    for flag in ['--pull=never', '--network=none', '--read-only', '--user=65534:65534', '--cap-drop=ALL', '--security-opt=no-new-privileges', '--pids-limit=32', '--memory=128m', '--memory-swap=128m', '--cpus=1', '--log-driver=none', '--rm', '-i']:
        assert flag in argv
    assert argv[-1] == IMAGE
    assert '--env=HTTP_PROXY=' in argv and '--env=http_proxy=' in argv
    name = argv[argv.index('--name') + 1]
    assert name.startswith('quarantine-worker-')
    assert calls[1] == ['docker', 'rm', '--force', name]
    assert calls[2][-1] == 'name=^/' + name + '$'


@pytest.mark.parametrize('stream', ['stdout', 'stderr'])
def test_command_caps_live_output(stream):
    async def scenario():
        with pytest.raises(worker.WorkerError):
            await asyncio.wait_for(worker._command([sys.executable, '-c', f'import sys; sys.{stream}.write("x" * 1000000); sys.{stream}.flush(); import time; time.sleep(30)']), 3)
    asyncio.run(scenario())


@pytest.mark.parametrize('cancel', [False, True])
def test_timeout_and_cancellation_remove_owned_container(monkeypatch, cancel):
    calls = []
    started = asyncio.Event()
    async def command(argv, payload=None):
        calls.append(argv)
        if argv[1] == 'run':
            started.set()
            await asyncio.sleep(30)
        return 0, b''
    monkeypatch.setattr(worker, '_command', command)
    async def scenario():
        task = asyncio.create_task(worker.DockerWorker(IMAGE, timeout_seconds=.02).process(b'[0]'))
        await started.wait()
        if cancel:
            task.cancel()
        with pytest.raises(asyncio.CancelledError if cancel else worker.WorkerError):
            await task
        assert [c[1] for c in calls] == ['run', 'rm', 'ps']
    asyncio.run(scenario())


def test_cleanup_uncertainty_is_failure(monkeypatch):
    async def command(argv, payload=None):
        if argv[1] == 'run':
            return 0, b'{"version":"0.1","value":0}'
        return 1, b'synthetic secret daemon error'
    monkeypatch.setattr(worker, '_command', command)
    with pytest.raises(worker.WorkerError, match='cleanup unconfirmed') as exc:
        run()
    assert 'secret' not in repr(exc.value)


@pytest.mark.parametrize('payload,success', [(b'["hello"]', True), (b'[]', False), (b'[NaN]', False), (b'[{"x":1,"x":2}]', False), (b'["\\ud800"]', False), (b'[' * 18 + b'0' + b']' * 18, False), (b'x' * 262145, False)])
def test_processor_independently_validates(payload, success):
    result = subprocess.run([sys.executable, '-I', 'containers/worker/processor.py'], input=payload, capture_output=True)
    assert (result.returncode == 0) is success
    if success:
        assert json.loads(result.stdout) == {'version': '0.1', 'value': {'preview': '["hello"]'}}
    else:
        assert result.stdout == b''
        assert result.stderr == b''


def test_repeated_cancellation_does_not_interrupt_cli_reaping(monkeypatch):
    async def scenario():
        started, reaping, reaped = asyncio.Event(), asyncio.Event(), asyncio.Event()
        async def command(argv, payload=None):
            if argv[1] == 'run':
                try:
                    started.set()
                    await asyncio.sleep(30)
                finally:
                    reaping.set()
                    await asyncio.sleep(.02)
                    reaped.set()
            return 0, b''
        monkeypatch.setattr(worker, '_command', command)
        task = asyncio.create_task(worker.DockerWorker(IMAGE).process(b'[0]'))
        await started.wait()
        task.cancel()
        await reaping.wait()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert reaped.is_set()
    asyncio.run(scenario())


@pytest.mark.parametrize('timeout', [0, -1, True, float('nan'), float('inf'), '10'])
def test_invalid_timeout(timeout):
    with pytest.raises(worker.WorkerError):
        worker.DockerWorker(IMAGE, timeout_seconds=timeout)


def test_nonzero_exit_sanitized(monkeypatch):
    async def command(argv, payload=None):
        if argv[1] == 'run':
            return 1, b'synthetic-secret-output'
        return 0, b''
    monkeypatch.setattr(worker, '_command', command)
    with pytest.raises(worker.WorkerError) as exc:
        run(b'["synthetic-secret-input"]')
    assert str(exc.value) == 'worker execution failed'
    assert exc.value.__context__ is None
    assert 'sha256' not in repr(worker.DockerWorker(IMAGE))


def test_size_and_depth_rejected_before_decoder(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail('recursive decoder reached')
    monkeypatch.setattr(worker.json, 'loads', forbidden)
    for payload in [b'x' * 262145, b'[' * 10000]:
        with pytest.raises(worker.WorkerError):
            run(payload)


def test_response_store_depth_and_size_boundaries():
    worker._output(b'{"version":"0.1","value":' + b'[' * 16 + b'0' + b']' * 16 + b'}')
    with pytest.raises(worker.WorkerError):
        worker._output(b'{"version":"0.1","value":' + b'[' * 17 + b'0' + b']' * 17 + b'}')
    prefix, suffix = b'{"version":"0.1","value":"', b'"}'
    maximum = prefix + b'x' * (262144 - len(prefix) - len(suffix)) + suffix
    assert len(worker._output(maximum)) == 262144 - len(prefix) - len(suffix)
    with pytest.raises(worker.WorkerError):
        worker._output(maximum + b' ')


def test_cancellation_cleanup_failure_note(monkeypatch):
    async def scenario():
        started = asyncio.Event()
        async def command(argv, payload=None):
            if argv[1] == 'run':
                started.set()
                await asyncio.sleep(30)
            return 1, b'synthetic-daemon-secret'
        monkeypatch.setattr(worker, '_command', command)
        task = asyncio.create_task(worker.DockerWorker(IMAGE).process(b'[0]'))
        await started.wait()
        task.cancel()
        with pytest.raises(asyncio.CancelledError) as exc:
            await task
        assert exc.value.__notes__ == ['worker cleanup unconfirmed']
    asyncio.run(scenario())


def test_cleanup_deadline_is_bounded(monkeypatch):
    async def command(argv, payload=None):
        if argv[1] == 'run':
            return 0, b'{"version":"0.1","value":0}'
        await asyncio.sleep(30)
    monkeypatch.setattr(worker, '_command', command)
    monkeypatch.setattr(worker, 'CLEANUP_SECONDS', .02)
    async def scenario():
        with pytest.raises(worker.WorkerError, match='cleanup unconfirmed'):
            await asyncio.wait_for(worker.DockerWorker(IMAGE).process(b'[0]'), 1)
        assert not (asyncio.all_tasks() - {asyncio.current_task()})
    asyncio.run(scenario())


def test_real_cli_cancellation_reaps_process_and_readers(monkeypatch):
    processes = []
    original = asyncio.create_subprocess_exec
    async def record(*args, **kwargs):
        proc = await original(*args, **kwargs)
        processes.append(proc)
        return proc
    monkeypatch.setattr(asyncio, 'create_subprocess_exec', record)
    async def scenario():
        task = asyncio.create_task(worker._command([sys.executable, '-c', 'import time; time.sleep(30)']))
        while not processes:
            await asyncio.sleep(.001)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(task, 2)
        assert processes[0].returncode is not None
        assert not (asyncio.all_tasks() - {asyncio.current_task()})
    asyncio.run(scenario())


@pytest.mark.parametrize('external_cancel', [True, False])
@pytest.mark.parametrize('prior_cancel', [True, False])
def test_timeout_then_cancellation_at_reap_completion(monkeypatch, external_cancel, prior_cancel):
    async def scenario():
        calls = []
        async def command(argv, payload=None):
            calls.append(argv[1])
            if argv[1] == 'run':
                try:
                    await asyncio.sleep(30)
                finally:
                    if external_cancel:
                        owner.cancel('external cancel during reap completion')
            # Yield in cleanup to prove it is joined before cancellation returns.
            await asyncio.sleep(0)
            return 0, b''
        monkeypatch.setattr(worker, '_command', command)
        async def invoke():
            if prior_cancel:
                # A caller may have caught an earlier cancellation without
                # clearing its count; do not resurrect that historical request.
                asyncio.current_task().cancel('previously handled cancellation')
                try:
                    await asyncio.sleep(0)
                except asyncio.CancelledError:
                    pass
            return await worker.DockerWorker(IMAGE, timeout_seconds=.01).process(b'[0]')
        owner = asyncio.create_task(invoke())
        with pytest.raises(asyncio.CancelledError if external_cancel else worker.WorkerError):
            await owner
        assert owner.cancelled() is external_cancel
        assert owner.cancelling() == int(external_cancel) + int(prior_cancel)
        assert calls == ['run', 'rm', 'ps']
        assert not (asyncio.all_tasks() - {asyncio.current_task()})
    asyncio.run(scenario())


def test_child_cancellation_without_owner_request_is_worker_failure(monkeypatch):
    async def scenario():
        calls = []
        async def command(argv, payload=None):
            calls.append(argv[1])
            if argv[1] == 'run':
                raise asyncio.CancelledError
            return 0, b''
        monkeypatch.setattr(worker, '_command', command)
        owner = asyncio.create_task(worker.DockerWorker(IMAGE).process(b'[0]'))
        with pytest.raises(worker.WorkerError):
            await owner
        assert not owner.cancelled()
        assert owner.cancelling() == 0
        assert calls == ['run', 'rm', 'ps']
    asyncio.run(scenario())


def test_pending_entry_cancellation_propagates_without_launching(monkeypatch):
    async def scenario():
        calls = []
        async def command(argv, payload=None):
            calls.append(argv[1])
            if argv[1] == 'run':
                await asyncio.sleep(30)
            return 0, b''
        monkeypatch.setattr(worker, '_command', command)
        async def invoke():
            asyncio.current_task().cancel('pending caller cancellation')
            return await worker.DockerWorker(IMAGE).process(b'[0]')
        owner = asyncio.create_task(invoke())
        with pytest.raises(asyncio.CancelledError, match='pending caller cancellation'):
            await owner
        assert owner.cancelled()
        assert owner.cancelling() == 1
        assert calls == []
        assert not (asyncio.all_tasks() - {asyncio.current_task()})
    asyncio.run(scenario())
