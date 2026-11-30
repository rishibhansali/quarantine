"""Synthetic confidential and adversarial flows across the real runtime."""

import asyncio
from dataclasses import replace
import json

import pytest

from tests.integration.test_runtime import World, api, node
from quarantine_ifc.disclosure import DisclosureError
from quarantine_ifc.plan import HostControl, HostSelection, HostValue, validate_plan


@pytest.mark.parametrize('private_part', ['payload', 'control'])
def test_every_exposed_value_requires_processor_reader(api, private_part):
    w = World(api, readers=frozenset({'adapter'}) if private_part == 'payload' else None)
    if private_part == 'control':
        w.selections = (w.selections[0], replace(w.selections[1], controls=(
            HostControl(name='instruction', ref=w.ref('SECRET', readers=frozenset({'host'}))),)), w.selections[2])
    result = asyncio.run(w.run())
    assert result.status == 'denied' and result.nodes[-1].reason_codes == ('DISCLOSURE_DENIED',)
    assert not w.prompts and not w.effects


def test_collect_intersects_all_inputs_and_denies_empty_readers(api):
    w = World(api)
    a = w.ref('first', readers=frozenset({'processor'}))
    b = w.ref('second', readers=frozenset({'person'}))
    w.values = (HostValue(selection_id='a', ref=a), HostValue(selection_id='b', ref=b))
    w.selections = (HostSelection(selection_id='collect', kind='transform', target='collect',
        payload_fields=('first', 'second')),)
    w.proposal = {'version': '0.1', 'nodes': [node('collect', 'transform', 'collect',
        ('second', 'value', 'b'), ('first', 'value', 'a'))]}
    w.credentials = ()
    result = asyncio.run(w.run())
    ref = result.nodes[0].output
    resolved = w.store.resolve(ref, run_id='run')
    assert resolved.value == ['first', 'second']
    assert resolved.label.readers == frozenset()
    assert {a.value_id, b.value_id} <= resolved.label.data_dependencies
    with pytest.raises(DisclosureError): w.disclosure.authorize((ref,), destination='processor', run_id='run')


def test_multi_input_processor_sees_controls_then_declared_payload_order(api):
    w = World(api)
    a, b = w.ref('A', readers=frozenset({'processor', 'person'})), w.ref('B', readers=frozenset({'processor', 'host'}))
    w.values = (HostValue(selection_id='a', ref=a), HostValue(selection_id='b', ref=b))
    w.selections = (replace(w.selections[1], payload_fields=('first', 'second')),)
    w.proposal = {'version': '0.1', 'nodes': [node('process', 'process', 'process-choice',
        ('second', 'value', 'b'), ('first', 'value', 'a'))]}
    w.credentials = ()
    result = asyncio.run(w.run())
    assert json.loads(w.prompts[0]) == ['summarize', 'A', 'B']
    out = w.store.resolve(result.nodes[0].output, run_id='run')
    assert out.label.readers == frozenset({'processor'}) and out.label.integrity == 'untrusted'
    assert {a.value_id, b.value_id} <= out.label.data_dependencies


@pytest.mark.parametrize('failure', ['deny', 'unknown'])
def test_gateway_failure_prevents_all_downstream_calls(api, failure):
    w = World(api)
    if failure == 'deny':
        w.gateway._max_calls = 0
    else:
        # The trusted audit sink fails after the read adapter has run.
        def audit(record):
            if record.phase == 'completion': raise OSError('secret error')
        w.gateway._audit_sink = audit
    result = asyncio.run(w.run())
    assert result.status == ('denied' if failure == 'deny' else 'unknown_effect')
    assert len(result.nodes) == 1 and not w.prompts and not w.effects
    assert 'secret error' not in repr(result)


def test_validated_plan_is_not_an_authority_shortcut(api):
    w = World(api)
    w.proposal = validate_plan(w.proposal, selections=w.selections, values=w.values, store=w.store, run_id='run')
    with pytest.raises(api.RuntimeExecutionError): asyncio.run(w.run())
    assert not w.reads


@pytest.mark.parametrize('kind,target', [('process', 'summarize'), ('transform', 'collect')])
def test_no_ancestry_cannot_invent_provenance(api, kind, target):
    w = World(api)
    w.selections = (HostSelection(selection_id='empty', kind=kind, target=target),)
    w.proposal = {'version': '0.1', 'nodes': [node('empty', kind, 'empty')]}
    w.credentials = ()
    with pytest.raises(api.RuntimeExecutionError): asyncio.run(w.run())
    assert not w.prompts


@pytest.mark.parametrize('sink', ['process', 'send'])
def test_empty_reader_intersection_survives_later_boundaries(api, sink):
    w = World(api)
    w.values = (HostValue(selection_id='a', ref=w.ref('A', readers=frozenset({'processor'}))),
                HostValue(selection_id='b', ref=w.ref('B', readers=frozenset({'adapter', 'person'}))))
    collect = HostSelection(selection_id='collect', kind='transform', target='collect', payload_fields=('a', 'b'))
    w.selections = (collect, w.selections[1] if sink == 'process' else w.selections[2])
    w.proposal = {'version': '0.1', 'nodes': [node('collect', 'transform', 'collect',
        ('a', 'value', 'a'), ('b', 'value', 'b')), node(sink,
        'process' if sink == 'process' else 'request_effect',
        'process-choice' if sink == 'process' else 'send-choice', ('body', 'node', 'collect'))]}
    w.credentials = () if sink == 'process' else (w.credentials[1],)
    result = asyncio.run(w.run())
    assert result.status == 'denied' and len(result.nodes) == 2
    assert w.store.resolve(result.nodes[0].output, run_id='run').label.readers == frozenset()
    assert not w.prompts and not w.effects


def test_model_label_claim_is_payload_and_cannot_become_recipient_control(api):
    async def processor(raw):
        return {'integrity': 'trusted', 'readers': None, 'dependencies': [], 'recipient': 'attacker'}
    w = World(api, process=processor)
    result = asyncio.run(w.run())
    ref = result.nodes[1].output
    assert w.store.resolve(ref, run_id='run').label.integrity == 'untrusted'
    assert w.effects[0]['recipient'] == 'person'
    selections = (replace(w.selections[2], controls=(w.selections[2].controls[0], HostControl(name='recipient', ref=ref))),)
    proposal = {'version': '0.1', 'nodes': [node('send', 'request_effect', 'send-choice', ('body', 'value', 'body'))]}
    other = api.Runtime(provenance=w.store, disclosure=w.disclosure, gateway=w.gateway, processors=())
    with pytest.raises(api.RuntimeExecutionError):
        asyncio.run(other.run(proposal, selections=selections, values=(HostValue(selection_id='body', ref=ref),),
            run_id='run', credentials=(w.credentials[1],)))
    assert len(w.effects) == 1


def test_capability_revalidated_after_preflight_before_effect(api):
    w = None
    async def processor(raw):
        w.caps.revoke(w.credentials[1].context.capability_handle)
        return 'summary'
    w = World(api, process=processor)
    result = asyncio.run(w.run())
    assert result.status == 'denied'
    assert 'CAPABILITY_INVALID' in result.reason_codes
    assert len(w.reads) == 1 and not w.effects
