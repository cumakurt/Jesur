import sqlite3
import stat

import pytest

from jesur.utils.checkpoint import CheckpointStore, checkpoint_fingerprint


def test_checkpoint_roundtrip_and_configuration_guard(tmp_path):
    path = tmp_path / "scan.sqlite3"
    fingerprint = checkpoint_fingerprint({"network": "192.0.2.0/24"})
    store = CheckpointStore(str(path), fingerprint, resume=False)
    store.mark_completed(["192.0.2.1", "192.0.2.1", "192.0.2.2"])
    store.close()

    resumed = CheckpointStore(str(path), fingerprint, resume=True)
    assert resumed.completed_hosts() == {"192.0.2.1", "192.0.2.2"}
    resumed.close()
    assert stat.S_IMODE(path.stat().st_mode) == 0o600

    with pytest.raises(ValueError, match="does not match"):
        CheckpointStore(str(path), "different", resume=True)


def test_checkpoint_remove_deletes_completed_state(tmp_path):
    path = tmp_path / "scan.sqlite3"
    store = CheckpointStore(str(path), "fingerprint", resume=False)

    store.remove()

    assert not path.exists()


def test_checkpoint_rejects_symbolic_link(tmp_path):
    target = tmp_path / "target.sqlite3"
    target.touch()
    link = tmp_path / "checkpoint.sqlite3"
    link.symlink_to(target)

    with pytest.raises(ValueError, match="symbolic link"):
        CheckpointStore(str(link), "fingerprint", resume=False)


def test_invalid_existing_checkpoint_is_not_overwritten(tmp_path):
    path = tmp_path / "invalid.sqlite3"
    original = b"not a sqlite database"
    path.write_bytes(original)

    with pytest.raises(sqlite3.DatabaseError):
        CheckpointStore(str(path), "fingerprint", resume=False)

    assert path.read_bytes() == original
