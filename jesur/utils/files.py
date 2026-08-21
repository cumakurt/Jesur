"""Safe local file output helpers."""

import os
import tempfile
from contextlib import contextmanager
from typing import Iterator, Optional, TextIO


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
        os.replace(temp_path, target)
    finally:
        try:
            os.unlink(temp_path)
        except FileNotFoundError:
            pass
