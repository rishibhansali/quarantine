"""Bounded offline Docker IPC; the host selects and reviews the immutable image.

Docker daemon, CLI/config, host and kernel are trusted. No disclosure decisions
are made here. Cleanup is best effort with a separate deadline; unconfirmed
cleanup fails closed and cancellation carries a sanitized exception note.
"""

import asyncio
import json
import math
import re
import secrets

from .provenance import JsonValue, MAX_JSON_BYTES, MAX_JSON_DEPTH, _json_bytes

STDERR_LIMIT = 64 * 1024
CLEANUP_SECONDS = 3.0
PROXIES = ('HTTP_PROXY', 'HTTPS_PROXY', 'FTP_PROXY', 'NO_PROXY', 'ALL_PROXY',
           'http_proxy', 'https_proxy', 'ftp_proxy', 'no_proxy', 'all_proxy')


class WorkerError(ValueError):
    """Sanitized transport/protocol failure, never containing worker content."""


def _strict_json(payload: bytes) -> JsonValue:
    if type(payload) is not bytes or len(payload) > MAX_JSON_BYTES:
        raise WorkerError('invalid worker protocol')
    # Check container nesting before invoking the recursive JSON decoder.
    depth = 0
    quoted = escaped = False
    for char in payload:
        if quoted:
            if escaped:
                escaped = False
            elif char == 92:
                escaped = True
            elif char == 34:
                quoted = False
        elif char == 34:
            quoted = True
        elif char in (91, 123):
            depth += 1
            if depth > MAX_JSON_DEPTH + 1:
                raise WorkerError('invalid worker protocol')
        elif char in (93, 125):
            depth -= 1

    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError
            result[key] = value
        return result

    def constant(_):
        raise ValueError

    try:
        return json.loads(payload.decode('utf-8'), object_pairs_hook=pairs,
                          parse_constant=constant)
    except (ValueError, UnicodeError, RecursionError):
        raise WorkerError('invalid worker protocol') from None


def _input(payload: bytes) -> None:
    value = _strict_json(payload)
    if type(value) is not list or not 1 <= len(value) <= 128:
        raise WorkerError('invalid worker protocol')
    try:
        for item in value:
            _json_bytes(item)
    except ValueError:
        raise WorkerError('invalid worker protocol') from None


def _output(payload: bytes) -> JsonValue:
    envelope = _strict_json(payload)
    if (type(envelope) is not dict or set(envelope) != {'version', 'value'}
            or envelope['version'] != '0.1'):
        raise WorkerError('invalid worker protocol')
    try:
        _json_bytes(envelope['value'])
    except ValueError:
        raise WorkerError('invalid worker protocol') from None
    return envelope['value']


async def _command(argv: list[str], payload: bytes | None = None) -> tuple[int, bytes]:
    """Drain capped pipes concurrently; reap the CLI and all tasks on every exit."""
    proc = await asyncio.create_subprocess_exec(
        *argv, stdin=asyncio.subprocess.PIPE if payload is not None else asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE, limit=8192)

    async def read(stream, limit, retain):
        output = bytearray()
        size = 0
        while chunk := await stream.read(8192):
            size += len(chunk)
            if size > limit:
                raise WorkerError('worker output limit exceeded')
            if retain:
                output.extend(chunk)
        return bytes(output)

    async def write():
        if payload is not None:
            try:
                for offset in range(0, len(payload), 8192):
                    proc.stdin.write(payload[offset:offset + 8192])
                    await proc.stdin.drain()
            except (BrokenPipeError, ConnectionResetError):
                pass
            finally:
                proc.stdin.close()

    tasks = [asyncio.create_task(read(proc.stdout, MAX_JSON_BYTES, True)),
             asyncio.create_task(read(proc.stderr, STDERR_LIMIT, False)),
             asyncio.create_task(write()), asyncio.create_task(proc.wait())]
    try:
        result = await asyncio.gather(*tasks)
        return proc.returncode, result[0]
    finally:
        if proc.returncode is None:
            try:
                proc.kill()
            except ProcessLookupError:
                pass
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        # Close pipes after killing so Process.wait cannot deadlock on a paused
        # StreamReader transport with its finite buffer full (CPython 3.14).
        for stream in (proc.stdout, proc.stderr):
            stream._transport.close()
        await asyncio.wait_for(proc.wait(), 1.0)


async def _cleanup(name: str) -> bool:
    try:
        async with asyncio.timeout(CLEANUP_SECONDS):
            await _command(['docker', 'rm', '--force', name])
            code, output = await _command(['docker', 'ps', '--all', '--quiet', '--no-trunc',
                                            '--filter', 'name=^/' + name + '$'])
            return code == 0 and not output.strip()
    except Exception:
        return False


class DockerWorker:
    """Async bytes -> JSON callable for a trusted-host-selected local image ID.

    Image/config are host authority; payloads cannot choose flags or commands.
    Explicit empty proxy variables override Docker config's automatic forwarding.
    Default seccomp remains enabled. This is an experimental offline processor.
    """

    def __init__(self, image: str, *, timeout_seconds: float = 10.0):
        if type(image) is not str or re.fullmatch(r'sha256:[0-9a-f]{64}', image) is None:
            raise WorkerError('invalid worker image')
        if (type(timeout_seconds) not in (int, float) or not math.isfinite(timeout_seconds)
                or timeout_seconds <= 0):
            raise WorkerError('invalid worker timeout')
        self._image = image
        self._timeout = timeout_seconds

    async def process(self, payload: bytes) -> JsonValue:
        """Validate before release; cancellation propagates after bounded cleanup."""
        # Deliver pending caller cancellation before counting historical requests
        # or creating owned resources. A caught earlier request does not re-fire.
        await asyncio.sleep(0)
        _input(payload)
        name = 'quarantine-worker-' + secrets.token_hex(16)
        argv = ['docker', 'run', '--pull=never', '--network=none', '--read-only',
                '--user=65534:65534', '--cap-drop=ALL', '--security-opt=no-new-privileges',
                '--pids-limit=32', '--memory=128m', '--memory-swap=128m', '--cpus=1',
                '--log-driver=none', '--rm', '-i', '--name', name,
                *['--env=' + key + '=' for key in PROXIES], self._image]
        cancelled = None
        failed = False
        owner = asyncio.current_task()
        cancellation_requests = owner.cancelling()
        command = asyncio.create_task(_command(argv, payload))
        try:
            async with asyncio.timeout(self._timeout):
                code, response = await asyncio.shield(command)
                if code != 0:
                    raise WorkerError('worker execution failed')
                value = _output(response)
        except asyncio.CancelledError as exc:
            if owner.cancelling() > cancellation_requests:
                cancelled = exc
            else:
                failed = True  # The child cancelled without an owner request.
        except Exception:
            failed = True
        # Cancel once, then shield CLI reaping from repeated caller cancellation.
        # The command owns and joins its reader/writer tasks before it settles.
        if not command.done():
            command.cancel()
        while not command.done():
            try:
                await asyncio.shield(command)
            except asyncio.CancelledError as exc:
                # Child completion does not tell us whether the owner was also
                # cancelled. asyncio.timeout has already removed its own request;
                # only new owner requests must propagate beyond this operation.
                if owner.cancelling() > cancellation_requests:
                    cancelled = exc
            except Exception:
                failed = True
        if not command.cancelled():
            command.exception()  # Retrieve any failure after caller cancellation.
        # Shield and join cleanup even if the caller cancels repeatedly.
        cleanup = asyncio.create_task(_cleanup(name))
        while not cleanup.done():
            try:
                await asyncio.shield(cleanup)
            except asyncio.CancelledError as exc:
                cancelled = exc
        confirmed = cleanup.result()
        if cancelled is not None:
            if not confirmed:
                cancelled.add_note('worker cleanup unconfirmed')
            raise cancelled from None
        if not confirmed:
            raise WorkerError('worker cleanup unconfirmed') from None
        if failed:
            raise WorkerError('worker execution failed') from None
        return value
