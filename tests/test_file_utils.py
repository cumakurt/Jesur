"""Atomic local output behavior."""

import pytest

from jesur.utils.files import atomic_text_writer


def test_atomic_text_writer_preserves_previous_file_on_failure(tmp_path):
    target = tmp_path / "report.json"
    target.write_text("old", encoding="utf-8")

    with pytest.raises(RuntimeError, match="render failed"):
        with atomic_text_writer(str(target)) as output:
            output.write("new")
            raise RuntimeError("render failed")

    assert target.read_text(encoding="utf-8") == "old"
    assert not list(tmp_path.glob(".jesur-*"))
