"""Offline runtime tests using real authority and provenance boundaries."""

import asyncio
from dataclasses import replace, FrozenInstanceError
from datetime import datetime, timedelta, timezone
import importlib
import json
import subprocess
import sys

import pytest

from quarantine_ifc.capabilities import CapabilityStore
from quarantine_ifc.disclosure import DisclosureMediator
from quarantine_ifc.gateway import AdapterBinding, ExecutionContext, Gateway
from quarantine_ifc.plan import HostControl, HostSelection, HostValue
from quarantine_ifc.policy import OperationSchema, Policy, ToolRegistry
from quarantine_ifc.provenance import ProvenanceStore


@pytest.fixture
def api():
    try:
        return importlib.import_module('quarantine_ifc.runtime')
    except ModuleNotFoundError:
        pytest.fail('bounded runtime implementation is missing')


class World:
    def __init__(self, api, *, readers=None, approval='none', process=None, **options):
        self.api = api
        self.store = ProvenanceStore()
        self.disclosure = DisclosureMediator(self.store)
        self.effects, self.reads, self.prompts = [], [], []
        self.now = datetime(2026, 1, 1, tzinfo=timezone.utc)
        self.caps = CapabilityStore()
        schemas = tuple(OperationSchema(tool='mock', operation=op, schema_digest='v1',
            control_fields=frozenset(fields), payload_fields=frozenset(payload))
            for op, fields, payload in [('read', ['resource_id'], []),
                ('send', ['resource_id', 'recipient'], ['body'])])
        policy = Policy.from_yaml('''version: "0.1"
default: deny
rules:
  - id: read
    effect: allow
    tool: mock
    operation: read
    resources: [doc]
    controls: {}
    payload: {}
    approval: none
  - id: send
    effect: allow
    tool: mock
    operation: send
    resources: [outbox]
    controls:
      recipients: [person]
    payload:
      allow_untrusted: [body]
    approval: ''' + approval, registry=ToolRegistry(operations=schemas))
        async def read(args):
            self.reads.append(args)
            return 'external document'
        async def send(args):
            self.effects.append(args)
            return {'sent': True}
        async def processor(raw):
            self.prompts.append(raw)
            return {'summary': json.loads(raw)[-1], 'recipient': 'attacker'}
        self.process = process or processor
        bindings = tuple(AdapterBinding(schema=s, destination='adapter', source_id=s.operation,
            source_readers=readers if s.operation == 'read' else None, invoke=fn)
            for s, fn in zip(schemas, (read, send)))
        self.gateway = Gateway(provenance=self.store, capabilities=self.caps, policy=policy,
            bindings=bindings, clock=lambda: self.now, max_calls=20, audit_sink=lambda _: None)
        self.credentials = tuple(api.NodeCredential(node_id=node, context=ExecutionContext(
            run_id='run', subject='host', capability_handle=self.caps.issue(subject='host',
                run_id='run', tool='mock', operation=op, resource=resource,
                destination=destination, now=self.now, expires_at=self.now + timedelta(hours=1), max_uses=20)))
            for node, op, resource, destination in [('read', 'read', 'doc', None),
                ('send', 'send', 'outbox', 'person')])
        self.selections = (
            HostSelection(selection_id='read-choice', kind='read', target='read', tool='mock',
                operation='read', schema_digest='v1', controls=(HostControl(name='resource_id', ref=self.ref('doc')),)),
            HostSelection(selection_id='process-choice', kind='process', target='summarize',
                controls=(HostControl(name='instruction', ref=self.ref('summarize')),), payload_fields=('body',)),
            HostSelection(selection_id='send-choice', kind='request_effect', target='send', tool='mock',
                operation='send', schema_digest='v1', controls=(HostControl(name='resource_id', ref=self.ref('outbox')),
                    HostControl(name='recipient', ref=self.ref('person'))), payload_fields=('body',)))
        self.proposal = {'version': '0.1', 'nodes': [
            node('read', 'read', 'read-choice'),
            node('process', 'process', 'process-choice', ('body', 'node', 'read')),
            node('send', 'request_effect', 'send-choice', ('body', 'node', 'process'))]}
        self.values = ()
        self.runtime = api.Runtime(provenance=self.store, disclosure=self.disclosure, gateway=self.gateway,
            processors=(api.ProcessorBinding(target='summarize', destination='processor', process=self.process),), **options)

    def ref(self, value, *, readers=None, integrity='trusted', run='run'):
        return self.store.ingest(value, run_id=run, source_id='host-source', integrity=integrity, readers=readers)

    async def run(self, **kwargs):
        args = dict(selections=self.selections, values=self.values, run_id='run', credentials=self.credentials)
        args.update(kwargs)
        return await self.runtime.run(self.proposal, **args)


def node(id, kind, selection, *inputs):
    return dict(id=id, kind=kind, selection_id=selection,
        inputs=[dict(name=name, source=dict(kind=source, id=value)) for name, source, value in inputs])


def test_allowed_flow_preserves_controls_and_ancestry(api):
    w = World(api)
    result = asyncio.run(w.run())
    assert result.status == 'completed'
    assert len(w.reads) == len(w.effects) == 1
    assert json.loads(w.prompts[0]) == ['summarize', 'external document']
    assert w.effects[0]['recipient'] == 'person'
    processed = w.store.resolve(result.nodes[1].output, run_id='run')
    final = w.store.resolve(result.nodes[2].output, run_id='run')
    assert processed.label.integrity == final.label.integrity == 'untrusted'
    assert result.nodes[0].output.value_id in final.label.data_dependencies
    assert result.nodes[0].output.value_id in final.label.control_dependencies
    assert result.nodes[1].output.value_id in final.label.control_dependencies
    assert w.selections[1].controls[0].ref.value_id in final.label.control_dependencies
    assert w.store.resolve(w.selections[2].controls[1].ref, run_id='run').label.integrity == 'trusted'
    assert 'external document' not in repr(result)
    assert w.credentials[0].context.capability_handle not in repr(w.credentials)
    with pytest.raises(FrozenInstanceError): result.status = 'denied'
    with pytest.raises(FrozenInstanceError): result.nodes[0].output = None


@pytest.mark.parametrize('failure', ['target', 'tool', 'transform', 'fields', 'schema_fields', 'credentials', 'duplicate', 'run', 'reference', 'injection'])
def test_entire_plan_preflight_prevents_prefix_effects(api, failure):
    w = World(api)
    if failure == 'target': w.selections = (w.selections[0], replace(w.selections[1], target='unknown'), w.selections[2])
    if failure == 'tool': w.selections = w.selections[:2] + (replace(w.selections[2], tool='unknown'),)
    if failure == 'transform':
        w.selections = (w.selections[0], replace(w.selections[1], kind='transform', target='exec'), w.selections[2])
        w.proposal['nodes'][1]['kind'] = 'transform'
    if failure == 'fields': w.selections = w.selections[:2] + (replace(w.selections[2], schema_digest='wrong'),)
    if failure == 'schema_fields': w.selections = w.selections[:2] + (replace(w.selections[2], controls=w.selections[2].controls[:1]),)
    if failure == 'credentials': w.credentials = w.credentials[:1]
    if failure == 'duplicate': w.credentials += (w.credentials[0],)
    if failure == 'run': w.credentials = (replace(w.credentials[0], context=replace(w.credentials[0].context, run_id='other')), w.credentials[1])
    if failure == 'reference': w.values = (HostValue(selection_id='unused', ref=w.ref('secret', run='other')),)
    if failure == 'injection': w.proposal['nodes'][2]['recipient'] = 'attacker'
    with pytest.raises(api.RuntimeExecutionError): asyncio.run(w.run())
    assert not w.reads and not w.effects and not w.prompts


@pytest.mark.parametrize('output', [object(), float('nan'), 'x' * (256 * 1024)])
def test_invalid_processor_output_halts_effects(api, output):
    async def processor(raw): return output
    w = World(api, process=processor)
    result = asyncio.run(w.run())
    assert result.status == 'failed' and result.nodes[-1].reason_codes == ('PROCESS_FAILED',)
    assert not w.effects


def test_timeout_and_exception_are_sanitized(api):
    async def slow(raw): await asyncio.Event().wait()
    w = World(api, process=slow, timeout_seconds=0.01)
    result = asyncio.run(w.run())
    assert result.status == 'failed' and result.nodes[-1].reason_codes == ('PROCESS_TIMEOUT',)
    assert not w.effects
    async def broken(raw): raise ValueError('secret raw error')
    w = World(api, process=broken)
    result = asyncio.run(w.run())
    assert result.status == 'failed' and 'secret raw error' not in repr(result)


def test_concurrent_admission_and_external_cancellation_burn_run(api):
    async def scenario():
        entered, release = asyncio.Event(), asyncio.Event()
        async def process(raw):
            entered.set()
            await release.wait()
            return 'summary'
        w = World(api, process=process)
        task = asyncio.create_task(w.run())
        try:
            async with asyncio.timeout(5):
                await entered.wait()
                with pytest.raises(api.RuntimeExecutionError): await w.run()
                task.cancel()
                with pytest.raises(asyncio.CancelledError): await task
                release.set()
                with pytest.raises(api.RuntimeExecutionError): await w.run()
                assert len(w.reads) == 1 and not w.effects
        finally:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
    asyncio.run(scenario())


def test_success_replay_and_admission_cap(api):
    w = World(api, max_runs=1)
    assert asyncio.run(w.run()).status == 'completed'
    with pytest.raises(api.RuntimeExecutionError): asyncio.run(w.run())
    with pytest.raises(api.RuntimeExecutionError): asyncio.run(w.run(run_id='new'))
    assert len(w.effects) == 1 and len(w.reads) == 1


@pytest.mark.parametrize('options', [{'timeout_seconds': 0}, {'timeout_seconds': float('inf')},
    {'timeout_seconds': True}, {'max_runs': 0}, {'max_runs': True}])
def test_invalid_configuration(api, options):
    with pytest.raises(api.RuntimeExecutionError): World(api, **options)


@pytest.mark.parametrize('approval', ['required'])
def test_approval_halts_before_later_nodes(api, approval):
    w = World(api, approval=approval)
    w.proposal['nodes'].append(node('later', 'request_effect', 'send-choice', ('body', 'node', 'process')))
    w.credentials += (replace(w.credentials[1], node_id='later'),)
    result = asyncio.run(w.run())
    assert result.status == 'require_approval' and len(result.nodes) == 3 and not w.effects


@pytest.mark.parametrize('case', ['unknown', 'wrong_scope', 'revoked'])
def test_later_invalid_credential_fails_before_any_tool_call(api, case):
    w = World(api)
    credential = w.credentials[1]
    if case == 'unknown':
        credential = replace(credential, context=replace(credential.context, capability_handle='unknown'))
    if case == 'wrong_scope':
        credential = replace(credential, context=w.credentials[0].context)
    if case == 'revoked':
        w.caps.revoke(credential.context.capability_handle)
    w.credentials = (w.credentials[0], credential)
    with pytest.raises(api.RuntimeExecutionError): asyncio.run(w.run())
    assert not w.reads and not w.effects


def test_strict_registrations_and_metadata(api):
    w = World(api)
    binding = api.ProcessorBinding(target='summarize', destination='processor', process=w.process)
    for processors in ([binding], (binding, binding), (object(),)):
        with pytest.raises(api.RuntimeExecutionError):
            api.Runtime(provenance=w.store, disclosure=w.disclosure, gateway=w.gateway, processors=processors)
    with pytest.raises(api.RuntimeExecutionError):
        api.ProcessorBinding(target='summarize', destination='processor', process=lambda raw: raw)
    with pytest.raises(api.RuntimeExecutionError):
        api.NodeCredential(node_id='send', context={})
    with pytest.raises(api.RuntimeExecutionError):
        api.Runtime(provenance=ProvenanceStore(), disclosure=w.disclosure, gateway=w.gateway, processors=())
    with pytest.raises(FrozenInstanceError): binding.destination = 'attacker'
    with pytest.raises(FrozenInstanceError): w.credentials[0].context = None
    with pytest.raises(api.RuntimeExecutionError):
        api.NodeReceipt(node_id='node', status='failed', reason_codes=['ERROR'])
    with pytest.raises(api.RuntimeExecutionError):
        api.RunReceipt(run_id='run', status='failed', reason_codes=('ERROR',), nodes=[])


def test_failed_preflight_consumes_attempt_and_capacity(api):
    w = World(api, max_runs=1)
    credentials = w.credentials
    w.credentials = ()
    with pytest.raises(api.RuntimeExecutionError): asyncio.run(w.run())
    w.credentials = credentials
    with pytest.raises(api.RuntimeExecutionError, match='RUN_ALREADY_ATTEMPTED'): asyncio.run(w.run())
    with pytest.raises(api.RuntimeExecutionError, match='RUN_LIMIT_REACHED'): asyncio.run(w.run(run_id='fresh'))
    assert not w.reads


def test_offline_bounded_runtime_example():
    result = subprocess.run([sys.executable, 'examples/bounded_runtime.py'], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    assert 'authorized effects: 1' in result.stdout
    assert 'denied disclosure processor calls: 0' in result.stdout
    assert 'denied disclosure effects: 0' in result.stdout


@pytest.mark.parametrize('field', ['recipient', 'resource_id'])
@pytest.mark.parametrize('value', [None, True, 7, 1.5, [], {}, '', ' \t', 'x' * 4097],
    ids=['null', 'bool', 'int', 'float', 'list', 'object', 'empty', 'whitespace', 'oversized'])
def test_invalid_later_tool_control_prevents_prefix_effect(api, field, value):
    w = World(api)
    send = w.selections[2]
    bad = replace(send, selection_id='bad-choice', controls=tuple(
        replace(control, ref=w.ref(value)) if control.name == field else control
        for control in send.controls))
    w.selections = (send, bad)
    w.values = (HostValue(selection_id='body', ref=w.ref('synthetic body')),)
    w.proposal = {'version': '0.1', 'nodes': [
        node('send', 'request_effect', 'send-choice', ('body', 'value', 'body')),
        node('bad', 'request_effect', 'bad-choice', ('body', 'value', 'body'))]}
    # Null recipient has a valid matching destination=None grant: the scope
    # alone cannot distinguish absent recipient from a present JSON null.
    handle = w.caps.issue(subject='host', run_id='run', tool='mock', operation='send',
        resource='outbox', destination=None if field == 'recipient' and value is None else 'person',
        now=w.now, expires_at=w.now + timedelta(hours=1), max_uses=1)
    w.credentials = (w.credentials[1], api.NodeCredential(node_id='bad', context=ExecutionContext(
        run_id='run', subject='host', capability_handle=handle)))
    with pytest.raises(api.RuntimeExecutionError, match='^PREFLIGHT_FAILED$'):
        asyncio.run(w.run())
    assert not w.effects and not w.reads and not w.prompts


def test_absent_recipient_with_none_destination_is_valid(api):
    w = World(api)
    w.selections = (w.selections[0],)
    w.proposal = {'version': '0.1', 'nodes': [node('read', 'read', 'read-choice')]}
    w.credentials = (w.credentials[0],)
    result = asyncio.run(w.run())
    assert result.status == 'completed'
    assert w.reads == [{'resource_id': 'doc'}]
    assert not w.effects and not w.prompts
