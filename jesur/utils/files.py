"""Safe local file output helpers."""

import os
import tempfile
from contextlib import contextmanager
from typing import Iterator, Optional, TextIO


def resolve_path_within(root: str, candidate: str) -> Optional[str]:
    """Resolve an untrusted relative path only when it remains below *root*.

    ``commonpath`` raises on different Windows drives, and plain ``abspath``
    does not detect an escape through a symlinked parent.  Using real paths and
    treating cross-drive inputs as invalid gives callers one consistent check.
    """
    root_path = os.path.realpath(os.path.abspath(root))
    candidate_path = os.path.realpath(
        os.path.abspath(os.path.join(root_path, str(candidate)))
    )
    try:
        if os.path.commonpath((root_path, candidate_path)) != root_path:
            return None
    except ValueError:
        return None
    return candidate_path


@contextmanager
def atomic_text_writer(
    output_path: str, *, newline: Optional[str] = None
) -> Iterator[TextIO]:
    """Yield an owner-only temp file and atomically publish it on success."""
    target = os.path.abspath(output_path)
    fd, temp_path = tempfile.mkstemp(prefix='.jesur-', dir=os.path.dirname(target))
    try:
        with os.fdopen(fd, 'w', encoding='utf-8', newline=newline) as output_file:
            yield output_file
            output_file.flush()
            os.fsync(output_file.fileno())
        os.replace(temp_path, target)
    finally:
        try:
            os.unlink(temp_path)
        except FileNotFoundError:
            pass
