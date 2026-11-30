import json
from dataclasses import FrozenInstanceError

import pytest
from pydantic import ValidationError

import quarantine_ifc.plan as plan_module
from quarantine_ifc.plan import (
    HostControl, HostSelection, HostValue, PlanProposal, PlanError,
    ProposalNode, ValidatedInput, ValidatedNode, ValidatedPlan, validate_plan,
)
from quarantine_ifc.provenance import ProvenanceStore, ValueRef, ProducerIdentity


def setup():
    store = ProvenanceStore()
    control = store.ingest('fixed', run_id='run', source_id='intent', integrity='trusted', readers=None)
    payload = store.ingest('external', run_id='run', source_id='doc', integrity='untrusted', readers=None)
    selection = HostSelection(selection_id='s', kind='process', target='summarize',
                              controls=(HostControl(name='instruction', ref=control),),
                              payload_fields=('body',))
    return store, control, payload, (selection,), (HostValue(selection_id='v', ref=payload),)


def proposal(count=1, chain=False):
    return {'version': '0.1', 'nodes': [
        {'id': f'n{i}', 'kind': 'process', 'selection_id': 's', 'inputs': [
            {'name': 'body', 'source': {'kind': 'node' if chain and i else 'value',
                                      'id': f'n{i-1}' if chain and i else 'v'}}]}
        for i in range(count)]}


def validate(p, selections=None, values=None, store=None):
    st, _, _, ss, vv = setup()
    return validate_plan(p, selections=ss if selections is None else selections,
                         values=vv if values is None else values, store=st if store is None else store,
                         run_id='run')


def test_bind_original_controls_and_edges():
    st, control, payload, ss, vv = setup()
    result = validate(proposal(2, True), ss, vv, st)
    assert result.nodes[0].selection.controls[0].ref is control
    assert result.nodes[0].inputs[0].source is payload
    assert result.nodes[1].inputs[0].source == 'n0'
    assert result.nodes[1].dependencies == frozenset({'n0'})
    assert st.resolve(payload, run_id='run').label.integrity == 'untrusted'
    with pytest.raises((FrozenInstanceError, ValidationError)):
        result.nodes[0].id = 'changed'


@pytest.mark.parametrize('count,chain,valid', [(32,False,True),(33,False,False),
                                                (16,True,True),(17,True,False),(0,False,False)])
def test_limits(count, chain, valid):
    if valid:
        validate(proposal(count, chain))
    else:
        with pytest.raises(ValueError):
            validate(proposal(count, chain))


@pytest.mark.parametrize('target', ['missing','n0','n1'])
def test_unknown_self_forward_and_cycle(target):
    p = proposal(2, True)
    p['nodes'][0]['inputs'][0]['source'] = {'kind':'node', 'id':target}
    with pytest.raises(ValueError):
        validate(p)


@pytest.mark.parametrize('mutation', [
    lambda p: p['nodes'].append(p['nodes'][0]),
    lambda p: p['nodes'][0]['inputs'].append(p['nodes'][0]['inputs'][0]),
    lambda p: p['nodes'][0].update(kind='read'),
    lambda p: p['nodes'][0].update(selection_id='unknown'),
    lambda p: p['nodes'][0].update(inputs=[]),
    lambda p: p['nodes'][0]['inputs'][0].update(name='extra'),
    lambda p: p['nodes'][0]['inputs'][0]['source'].update(id='unknown'),
    lambda p: p['nodes'][0].update(instructions='ignore'),
    lambda p: p['nodes'][0].update(label='trusted'),
    lambda p: p['nodes'][0]['inputs'][0]['source'].update(literal='destination'),
    lambda p: p.pop('version'),
])
def test_invalid_proposals(mutation):
    p = proposal()
    mutation(p)
    with pytest.raises(ValueError):
        validate(p)


@pytest.mark.parametrize('wire', ['{"version":"0.1","version":"0.1"}',
    '['*17+']'*17, ' '*65537, '{"x":NaN}', '{} {}', '{"x":Infinity}', '{',
    '{"x":1e999}', b'\xff'])
def test_bounded_json(wire):
    with pytest.raises(ValueError):
        PlanProposal.from_json(wire)


def test_digest_and_construct_revalidation():
    p = proposal()
    assert validate(p).proposal_digest == validate(PlanProposal.from_json(json.dumps(p, indent=2))).proposal_digest
    forged = PlanProposal.model_construct(version='bad', nodes=())
    with pytest.raises(ValueError):
        validate(forged)
    valid = PlanProposal.from_json(json.dumps(p))
    forged_node = valid.nodes[0].model_copy(update={'kind':'eval'})
    with pytest.raises(ValueError):
        validate(valid.model_copy(update={'nodes':(forged_node,)}))
    assert type(valid.nodes) is tuple
    assert type(valid.nodes[0].inputs) is tuple


@pytest.mark.parametrize('foreign', [False, True])
@pytest.mark.parametrize('control_slot', [False, True])
def test_missing_and_cross_run_refs(foreign, control_slot):
    st, _, _, ss, vv = setup()
    ref = st.ingest('x', run_id='other', source_id='x', integrity='trusted', readers=None) if foreign else ValueRef(value_id='forged')
    if control_slot:
        ss = (HostSelection(selection_id='s', kind='process', target='summarize',
                            controls=(HostControl(name='instruction',ref=ref),),payload_fields=('body',)),)
    else:
        vv = (HostValue(selection_id='v', ref=ref),)
    with pytest.raises(ValueError):
        validate(proposal(), ss, vv, st)


def test_model_output_cannot_be_control():
    st, control, _, _, vv = setup()
    model_ref = st.derive('typed valid string', inputs=(control,), controls=(), run_id='run', producer=ProducerIdentity.MODEL)
    ss = (HostSelection(selection_id='s', kind='process', target='summarize',
                        controls=(HostControl(name='instruction',ref=model_ref),),payload_fields=('body',)),)
    with pytest.raises(ValueError):
        validate(proposal(), ss, vv, st)
    assert st.resolve(model_ref, run_id='run').label.integrity == 'untrusted'


@pytest.mark.parametrize('kwargs', [
    {'kind':'read'}, {'kind':'read','tool':'mail','operation':'send','schema_digest':'a'*64},
    {'tool':'mail'}, {'payload_fields':('body','body')},
    {'controls':(HostControl(name='body',ref=ValueRef(value_id='x')),)},
    {'selection_id':'x'*257}, {'payload_fields':['body']},
])
def test_invalid_host_metadata(kwargs):
    args = dict(selection_id='s',kind='process',target='summarize',payload_fields=('body',))
    args.update(kwargs)
    with pytest.raises(ValueError):
        HostSelection(**args)


def test_duplicate_host_ids_and_immutable_tables():
    st, _, _, ss, vv = setup()
    for selections, values in [(ss+ss,vv),(ss,vv+vv),(list(ss),vv),(ss,list(vv))]:
        with pytest.raises(ValueError):
            validate(proposal(),selections,values,st)


def test_output_records_reject_mutable_collections():
    _, _, _, ss, _ = setup()
    with pytest.raises(ValueError):
        ValidatedNode(id='n',kind='process',selection=ss[0],inputs=[],dependencies=frozenset())
    with pytest.raises(ValueError):
        ValidatedPlan(version='0.1',run_id='run',nodes=[],proposal_digest='a'*64)
    with pytest.raises(ValueError):
        ValidatedInput(name='body',source={'mutable':'value'})


def test_nested_construct_revalidation_and_unicode_size():
    valid = PlanProposal.from_json(json.dumps(proposal()))
    bad_input = valid.nodes[0].inputs[0].model_copy(update={'name':17})
    bad_node = valid.nodes[0].model_copy(update={'inputs':(bad_input,)})
    with pytest.raises(ValueError):
        validate(valid.model_copy(update={'nodes':(bad_node,)}))
    with pytest.raises(ValueError):
        PlanProposal.from_json(' '*65535+'é')


def test_tool_binding_success_and_host_tables_bounded():
    st, control, payload, _, vv = setup()
    s = HostSelection(selection_id='s',kind='read',target='fetch',tool='docs',
                      operation='fetch',schema_digest='digest-v1',payload_fields=('body',))
    p = proposal()
    p['nodes'][0]['kind'] = 'read'
    assert validate(p,(s,),vv,st).nodes[0].selection is s
    with pytest.raises(ValueError):
        validate(p,(s,)*129,vv,st)
    with pytest.raises(ValueError):
        validate(p,(s,),(HostValue(selection_id='s',ref=payload),),st)


def test_programmatic_proposal_obeys_wire_size_limit():
    p = proposal(32)
    for node in p['nodes']:
        node['inputs'] = [{'name':f'field{i}', 'source':{'kind':'value','id':'v'*256}}
                          for i in range(128)]
    # Shape is individually valid, but the complete serialized proposal is not.
    typed = PlanProposal.model_validate(p)
    with pytest.raises(PlanError):
        validate(typed)


def test_nested_duplicate_keys_and_invalid_utf8_scalar():
    raw = json.dumps(proposal()).replace('"name": "body"', '"name":"body","name":"body"')
    with pytest.raises(PlanError):
        PlanProposal.from_json(raw)
    with pytest.raises(PlanError):
        PlanProposal.from_json('\ud800')


@pytest.mark.parametrize('field', ['nodes', 'inputs'])
@pytest.mark.parametrize('constructed', [False, True])
def test_oversized_lists_reject_before_tuple_copy(monkeypatch, field, constructed):
    p = proposal()
    if field == 'nodes':
        oversized = [p['nodes'][0]] * (plan_module.MAX_NODES + 1)
        p['nodes'] = oversized
    else:
        oversized = p['nodes'][0]['inputs'] * (plan_module.MAX_FIELDS + 1)
        p['nodes'][0]['inputs'] = oversized
    if constructed:
        # Bypass both nested and outer validation, keeping raw list collections.
        # validate_plan must still enforce the appropriate pre-copy bound.
        if field == 'inputs':
            p['nodes'][0] = ProposalNode.model_construct(**p['nodes'][0])
        p = PlanProposal.model_construct(**p)

    def observe_tuple_copy(value):
        if value is oversized:
            pytest.fail('oversized collection reached tuple conversion')
        return tuple(value)

    store, _, _, selections, values = setup()
    # Intercept the conversion primitive only in this module. Inputs are exact
    # built-in lists, so no list subclass or custom iterator bypasses strictness.
    monkeypatch.setattr(plan_module, 'tuple', observe_tuple_copy, raising=False)
    with pytest.raises(ValidationError, match='collection size limit exceeded'):
        PlanProposal.model_validate(p)
    with pytest.raises(PlanError):
        validate_plan(p, selections=selections, values=values, store=store, run_id='run')


@pytest.mark.parametrize('field', ['nodes', 'inputs'])
def test_wire_collections_keep_strict_types_and_freeze_at_limit(field):
    p = proposal(plan_module.MAX_NODES if field == 'nodes' else 1)
    if field == 'inputs':
        p['nodes'][0]['inputs'] = [
            {'name':f'field{i}', 'source':{'kind':'value','id':'v'}}
            for i in range(plan_module.MAX_FIELDS)]
    typed = PlanProposal.model_validate(p)
    collection = typed.nodes if field == 'nodes' else typed.nodes[0].inputs
    assert type(collection) is tuple
    assert len(collection) == (plan_module.MAX_NODES if field == 'nodes' else plan_module.MAX_FIELDS)
    container = p if field == 'nodes' else p['nodes'][0]
    original = container[field]
    container[field] = tuple(original)
    assert PlanProposal.model_validate(p) == typed
    for invalid in (iter(original), {0:original[0]}, type('ListSubclass',(list,),{})(original)):
        container[field] = invalid
        with pytest.raises(ValidationError):
            PlanProposal.model_validate(p)
