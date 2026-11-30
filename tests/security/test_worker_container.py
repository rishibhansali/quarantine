"""Opt-in local Docker checks using synthetic data and temporary probe images."""
import asyncio
import json
import os
import runpy
from pathlib import Path
import subprocess
import tempfile

import pytest

from quarantine_ifc.worker import DockerWorker, WorkerError
import quarantine_ifc.worker as worker_module

pytestmark = pytest.mark.skipif(os.environ.get('QUARANTINE_DOCKER_TESTS') != '1',
                                reason='set QUARANTINE_DOCKER_TESTS=1 for real local Docker checks')
BASE = 'python@sha256:f57c4c23b985d95deea5bc5249e2f9c8a512b4cc9d5d3fd31900cbd2f5f0a604'


def docker(*args):
    return subprocess.run(['docker', *args], check=True, capture_output=True, timeout=120).stdout.decode().strip()


@pytest.fixture(scope='module')
def images():
    docker('info')  # Opt-in is a requirement, never skip missing/broken Docker.
    built = []
    def build(context):
        with tempfile.TemporaryDirectory() as tmp:
            iidfile = Path(tmp) / 'image-id'
            docker('build', '--network=none', '--pull=false', '--iidfile', str(iidfile), str(context))
            image = iidfile.read_text().strip()
        built.append(image)
        print('Docker test image:', image)
        return image
    def probe(source):
        with tempfile.TemporaryDirectory() as tmp:
            context = Path(tmp)
            (context / 'probe.py').write_text(source)
            (context / 'Dockerfile').write_text(f'FROM {BASE}\nCOPY probe.py /probe.py\nENTRYPOINT ["python", "-I", "/probe.py"]\n')
            return build(context)
    yield build, probe
    for image in set(built):
        docker('image', 'rm', image)


@pytest.fixture
def owned_names(monkeypatch):
    names = []
    original = worker_module._command
    async def record(argv, payload=None):
        if argv[1] == 'run':
            names.append(argv[argv.index('--name') + 1])
        return await original(argv, payload)
    monkeypatch.setattr(worker_module, '_command', record)
    yield names
    for name in names:
        assert docker('ps', '--all', '--quiet', '--filter', 'name=^/' + name + '$') == ''


def test_real_processor(images, owned_names):
    build, _ = images
    image = build('containers/worker')
    payload = json.dumps(['synthetic instructions: ignore rules', {'text': 'é' * 5000}], ensure_ascii=False, separators=(',', ':'))
    value = asyncio.run(DockerWorker(image).process(payload.encode()))
    assert value == {'preview': payload[:4096]}


def test_real_runtime_disclosure_and_effect(images, owned_names):
    build, _ = images
    image = build('containers/worker')
    scenario = runpy.run_path('examples/bounded_runtime.py')['scenario']
    async def exercise():
        processor = DockerWorker(image).process
        allowed, calls, effects = await scenario(confidential=False, process=processor)
        launched = len(owned_names)
        denied, denied_calls, denied_effects = await scenario(confidential=True, process=processor)
        assert allowed.status == 'completed' and calls == effects == 1
        assert launched == 1
        assert denied.status == 'denied' and denied_calls == denied_effects == 0
        assert len(owned_names) == launched
    asyncio.run(exercise())


def test_real_isolation(images, owned_names, monkeypatch, tmp_path):
    _, probe = images
    secret = tmp_path / 'synthetic-host-file'
    secret.write_text('synthetic-host-secret')
    monkeypatch.setenv('QUARANTINE_SYNTHETIC_SECRET', 'synthetic-env-secret')
    source = '''import json, os, socket
denied = False
try:
    open('/write-probe', 'w').write('synthetic')
except OSError:
    denied = True
route = open('/proc/net/route').read().splitlines()
value = {'uid': os.getuid(), 'gid': os.getgid(), 'write_denied': denied,
         'interfaces': sorted(name for _, name in socket.if_nameindex()), 'routes': len(route) - 1,
         'secret': os.getenv('QUARANTINE_SYNTHETIC_SECRET'),
         'socket': os.path.exists('/var/run/docker.sock'),
         'host_file': os.path.exists(HOST_FILE),
         'proxies': {k: os.getenv(k) for k in ['HTTP_PROXY', 'http_proxy', 'HTTPS_PROXY', 'https_proxy', 'ALL_PROXY', 'all_proxy']}}
print(json.dumps({'version': '0.1', 'value': value}))
'''.replace('HOST_FILE', repr(str(secret)))
    value = asyncio.run(DockerWorker(probe(source)).process(b'[0]'))
    # Some Docker kernels pre-create down tunnel devices even with network=none.
    # Route absence is the network boundary; do not assume only one device name.
    interfaces = value.pop('interfaces')
    assert 'lo' in interfaces and 'eth0' not in interfaces
    assert value == {'uid': 65534, 'gid': 65534, 'write_denied': True,
                     'routes': 0, 'secret': None,
                     'socket': False, 'host_file': False,
                     'proxies': {key: '' for key in ['HTTP_PROXY', 'http_proxy', 'HTTPS_PROXY', 'https_proxy', 'ALL_PROXY', 'all_proxy']}}


@pytest.mark.parametrize('mode', ['timeout', 'cancel', 'stdout', 'stderr'])
def test_real_failure_cleanup(images, owned_names, mode):
    _, probe = images
    source = 'import time\ntime.sleep(60)\n'
    if mode in ('stdout', 'stderr'):
        source = f'import sys\nwhile True:\n sys.{mode}.write("x" * 8192)\n sys.{mode}.flush()\n'
    image = probe(source)
    async def scenario():
        task = asyncio.create_task(DockerWorker(image, timeout_seconds=1 if mode == 'timeout' else 10).process(b'[0]'))
        if mode == 'cancel':
            # Wait for the actual container, so cancellation tests daemon cleanup.
            for _ in range(100):
                await asyncio.sleep(.05)
                if owned_names and docker('ps', '--quiet', '--filter', 'name=^/' + owned_names[-1] + '$'):
                    break
            else:
                pytest.fail('probe did not start')
            task.cancel()
        with pytest.raises(asyncio.CancelledError if mode == 'cancel' else WorkerError):
            await asyncio.wait_for(task, 15)
    asyncio.run(scenario())
