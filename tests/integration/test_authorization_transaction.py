"""Approval consumption and budget reservation share one real SQLite commit."""
from dataclasses import replace
import subprocess
import sys

import pytest

from quarantine_ifc.approvals import ApprovalError
from quarantine_ifc.budgets import BudgetAmount, BudgetError, BudgetLimits, BudgetStore
from quarantine_ifc.persistence import PersistenceError
from tests.integration.test_approval import approval_world, create, decide


def prepared(world):
    w, binding, approvals, state = world
    preview = create(state, approvals, binding, w.now)
    decide(state, approvals, preview, w.now)
    budgets = BudgetStore()
    with state.transaction() as tx:
        budgets.create(tx, run_id='run', limits=BudgetLimits(1, 60, 10, 5, 100), now=w.now)
    return preview, budgets


@pytest.mark.parametrize('first', ['approval', 'budget'])
def test_caught_second_domain_denial_rolls_back_first(approval_world, first):
    w, binding, approvals, state = approval_world
    preview, budgets = prepared(approval_world)
    with state.transaction() as tx:
        before = tx.get('approvals-v1', preview.approval_id)
        budget_before = budgets.get(tx, run_id='run')
    with pytest.raises(PersistenceError):
        with state.transaction() as tx:
            if first == 'approval':
                approvals.consume(tx, preview.approval_id, actor='host', binding=binding, now=w.now)
                with pytest.raises(BudgetError):
                    budgets.reserve(tx, run_id='run', reservation_id='attempt',
                        request_hash=binding.request_hash, amount=BudgetAmount(2, 0, 0, 0), now=w.now)
            else:
                budgets.reserve(tx, run_id='run', reservation_id='attempt',
                    request_hash=binding.request_hash, amount=BudgetAmount(1, 10, 5, 100), now=w.now)
                with pytest.raises(ApprovalError):
                    approvals.consume(tx, preview.approval_id, actor='host',
                        binding=replace(binding, destination='wrong-adapter'), now=w.now)
    with state.transaction() as tx:
        assert tx.get('approvals-v1', preview.approval_id) == before
        assert budgets.get(tx, run_id='run') == budget_before
        # Reusing the attempted ID proves its insert rolled back as well.
        reserved = budgets.reserve(tx, run_id='run', reservation_id='attempt',
            request_hash=binding.request_hash, amount=BudgetAmount(1, 10, 5, 100), now=w.now)
        consumed = approvals.consume(tx, preview.approval_id, actor='host', binding=binding, now=w.now)
        assert reserved.state == 'reserved' and consumed.state == 'consumed'
    assert not w.effects


def test_success_commits_both_and_replay_cannot_add_hold(approval_world):
    w, binding, approvals, state = approval_world
    preview, budgets = prepared(approval_world)
    with state.transaction() as tx:
        approvals.consume(tx, preview.approval_id, actor='host', binding=binding, now=w.now)
        budgets.reserve(tx, run_id='run', reservation_id='attempt',
            request_hash=binding.request_hash, amount=BudgetAmount(1, 10, 5, 100), now=w.now)
    with pytest.raises(ApprovalError):
        with state.transaction() as tx:
            approvals.consume(tx, preview.approval_id, actor='host', binding=binding, now=w.now)
    with state.transaction() as tx:
        assert budgets.get(tx, run_id='run').reserved == BudgetAmount(1, 10, 5, 100)
    assert not w.effects


def test_process_crash_rolls_back_both_domain_writes(approval_world, tmp_path):
    from quarantine_ifc.checkpoints import CheckpointCodec
    from quarantine_ifc.persistence import SQLiteState
    from tests.integration.test_approval import KEY
    w, binding, approvals, state = approval_world
    preview, budgets = prepared(approval_world)
    with state.transaction() as tx:
        snapshot = CheckpointCodec(key=KEY).dump(w.store, run_id='run', checkpoint_id='cp', sequence=1)
        tx.put('checkpoints', 'cp', snapshot, expected_version=None)
        before = tx.get('approvals-v1', preview.approval_id)
        budget_before = budgets.get(tx, run_id='run')
    state.close()
    script = '''
import json, os, sys
from pathlib import Path
from datetime import datetime, timezone
from quarantine_ifc.approvals import ApprovalStore, ApprovalBinding
from quarantine_ifc.budgets import BudgetStore, BudgetAmount
from quarantine_ifc.checkpoints import CheckpointCodec
from quarantine_ifc.gateway import NamedArgument
from quarantine_ifc.provenance import ValueRef
from quarantine_ifc.persistence import SQLiteState
with SQLiteState(Path(sys.argv[1]), key=b"k"*32) as state:
    with state.transaction() as tx:
        cp = tx.get('checkpoints', 'cp')
        provenance = CheckpointCodec(key=b"k"*32).load(cp.payload, run_id='run', checkpoint_id='cp', sequence=cp.version)
        # Test fixture reconstructs host binding; production hosts must derive it independently.
        data = json.loads(tx.get('approvals-v1', sys.argv[2]).payload)['binding']
        data['arguments'] = tuple(NamedArgument(name=a['name'], ref=ValueRef(value_id=a['ref'])) for a in data['arguments'])
        binding = ApprovalBinding(**data)
        now = datetime(2026, 1, 1, tzinfo=timezone.utc)
        ApprovalStore(provenance).consume(tx, sys.argv[2], actor='host', binding=binding, now=now)
        BudgetStore().reserve(tx, run_id='run', reservation_id='crash', request_hash=binding.request_hash,
            amount=BudgetAmount(1, 10, 5, 100), now=now)
        os._exit(23)
'''
    result = subprocess.run([sys.executable, '-c', script, str(tmp_path / 'state'), preview.approval_id],
                            capture_output=True, text=True, timeout=15)
    assert result.returncode == 23, result.stderr
    with SQLiteState(tmp_path / 'state', key=KEY) as reopened:
        with reopened.transaction() as tx:
            assert tx.get('approvals-v1', preview.approval_id) == before
            assert budgets.get(tx, run_id='run') == budget_before
            budgets.reserve(tx, run_id='run', reservation_id='crash', request_hash=binding.request_hash,
                amount=BudgetAmount(1, 10, 5, 100), now=w.now)
            approvals.consume(tx, preview.approval_id, actor='host', binding=binding, now=w.now)
    assert not w.effects
