"""Exercise the installed-compatible demo through real SQLite and a new process."""
from pathlib import Path
import subprocess
import sys


def test_durable_checkpoint_restart_and_tamper_rejection():
    example = Path(__file__).parents[2] / 'examples' / 'durable_checkpoint.py'
    result = subprocess.run([sys.executable, str(example)], capture_output=True,
                            text=True, timeout=30)
    assert result.returncode == 0, result.stderr
    assert 'fresh-process restore: labels and references preserved' in result.stdout
    assert 'stale checkpoint: rejected' in result.stdout
    assert 'modified database: rejected' in result.stdout
    assert 'synthetic-private-document' not in result.stdout + result.stderr
