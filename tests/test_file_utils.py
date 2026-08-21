"""Atomic local output behavior."""

import pytest

from jesur.utils.files import atomic_text_writer, resolve_path_within


def test_atomic_text_writer_preserves_previous_file_on_failure(tmp_path):
    target = tmp_path / "report.json"
    target.write_text("old", encoding="utf-8")

    with pytest.raises(RuntimeError, match="render failed"):
        with atomic_text_writer(str(target)) as output:
            output.write("new")
            raise RuntimeError("render failed")

    assert target.read_text(encoding="utf-8") == "old"
    assert not list(tmp_path.glob(".jesur-*"))


def test_resolve_path_within_rejects_traversal_and_symlink_escape(tmp_path):
    root = tmp_path / "root"
    outside = tmp_path / "outside"
    root.mkdir()
    outside.mkdir()
    (root / "link").symlink_to(outside, target_is_directory=True)

    assert resolve_path_within(str(root), "safe/file.txt") == str(root / "safe/file.txt")
    assert resolve_path_within(str(root), "../outside/file.txt") is None
    assert resolve_path_within(str(root), "link/file.txt") is None
