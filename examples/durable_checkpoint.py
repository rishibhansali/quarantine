"""Synthetic state-only restart demo. No tool effects are resumed.

Temporary private key files are a demo host facility, not a production key
manager. HMAC authenticates plaintext; whole-database rollback is not prevented.
"""
import argparse
import json
import os
from pathlib import Path
import secrets
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory

from quarantine_ifc.checkpoints import CheckpointCodec, CheckpointError
from quarantine_ifc.persistence import SQLiteState, PersistenceError
from quarantine_ifc.provenance import ProducerIdentity, ProvenanceStore, ValueRef


def write_key(path):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'wb') as stream:
        stream.write(secrets.token_bytes(32))


def restore(root):
    codec = CheckpointCodec(key=(root / 'checkpoint.key').read_bytes())
    with SQLiteState(root / 'state.db', key=(root / 'state.key').read_bytes()) as state:
        with state.transaction() as tx:
            snapshot = tx.get('checkpoints', 'demo')
            refs_record = tx.get('run-metadata', 'demo')
            if snapshot is None or refs_record is None:
                raise RuntimeError('required durable state missing')
            # Version comes from authenticated state, never the checkpoint body.
            store = codec.load(snapshot.payload, run_id='demo', checkpoint_id='demo',
                               sequence=snapshot.version)
            ids = json.loads(refs_record.payload)
    control, document, output = (ValueRef(value_id=value_id) for value_id in ids)
    value = store.resolve(output, run_id='demo')
    assert value.value == 'synthetic-summary'
    assert value.label.integrity == 'untrusted'
    assert value.label.readers == frozenset({'alice'})
    assert value.label.source_ids == frozenset({'intent', 'document'})
    assert document.value_id in value.label.data_dependencies
    assert control.value_id in value.label.control_dependencies
    future = store.derive('next', inputs=(output,), controls=(control,), run_id='demo',
                          producer=ProducerIdentity.MODEL)
    future_label = store.resolve(future, run_id='demo').label
    assert future_label.integrity == 'untrusted'
    assert future_label.readers == frozenset({'alice'})
    assert document.value_id in future_label.data_dependencies
    assert control.value_id in future_label.control_dependencies


def demonstrate():
    with TemporaryDirectory(prefix='quarantine-state-') as directory:
        root = Path(directory)  # TemporaryDirectory creates an owner-private directory.
        write_key(root / 'state.key')
        write_key(root / 'checkpoint.key')
        store = ProvenanceStore()
        control = store.ingest('summarize', run_id='demo', source_id='intent',
                               integrity='trusted', readers=None)
        document = store.ingest('synthetic-private-document', run_id='demo',
                                source_id='document', integrity='untrusted',
                                readers=frozenset({'alice'}))
        output = store.derive('synthetic-summary', inputs=(document,), controls=(control,),
                              run_id='demo', producer=ProducerIdentity.MODEL)
        codec = CheckpointCodec(key=(root / 'checkpoint.key').read_bytes())
        wire = codec.dump(store, run_id='demo', checkpoint_id='demo', sequence=1)
        key = (root / 'state.key').read_bytes()
        with SQLiteState(root / 'state.db', key=key, create=True) as state:
            with state.transaction() as tx:
                tx.put('checkpoints', 'demo', wire, expected_version=None)
                tx.put('run-metadata', 'demo', json.dumps(
                    [control.value_id, document.value_id, output.value_id]).encode(),
                    expected_version=None)
        child = subprocess.run([sys.executable, str(Path(__file__).resolve()),
                                '--verify', str(root)], capture_output=True, timeout=15)
        if child.returncode != 0:
            raise RuntimeError('fresh-process restore failed')
        print('fresh-process restore: labels and references preserved')

        # Valid storage update, but checkpoint still says sequence1. It must not
        # be accepted at authenticated record version2.
        with SQLiteState(root / 'state.db', key=key) as state:
            with state.transaction() as tx:
                tx.put('checkpoints', 'demo', wire, expected_version=1)
        try:
            restore(root)
        except CheckpointError:
            print('stale checkpoint: rejected')
        else:
            raise AssertionError('stale checkpoint accepted')

        # Deliberate corruption of this disposable synthetic database only.
        with sqlite3.connect(root / 'state.db') as db:
            db.execute("UPDATE records SET payload=? WHERE namespace=? AND record_id=?",
                       (b'modified', 'checkpoints', 'demo'))
        try:
            restore(root)
        except PersistenceError:
            print('modified database: rejected')
        else:
            raise AssertionError('modified database accepted')
    print('State-only recovery; no effect resume, encryption or whole-snapshot rollback guarantee.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--verify', type=Path, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.verify is None:
        demonstrate()
    else:
        restore(args.verify)
