"""Writing output files so that a reader never sees one half-written."""

from __future__ import annotations

import contextlib
import os
import stat
import tempfile
from collections.abc import Iterable
from pathlib import Path


def _target_mode(path: Path) -> int:
    """Preserve existing file permissions, or default to standard 0o644."""
    try:
        return stat.S_IMODE(path.stat().st_mode)
    except OSError:
        return 0o644


def write_chunks_atomic(path: Path, chunks: Iterable[str]) -> None:
    """Stream ``chunks`` to ``path`` through a temporary file in the same directory.

    A reader never sees a half-written report: the file appears complete or not at all.
    An error names ``path``, not the temporary file.
    """
    directory = path.parent if str(path.parent) else Path()
    mode = _target_mode(path)
    try:
        descriptor, temporary = tempfile.mkstemp(
            dir=directory, prefix=f".{path.name}.", suffix=".tmp"
        )
    except OSError as exc:
        raise OSError(exc.errno, f"cannot write {path}: {exc.strerror}") from exc
    temporary_path = Path(temporary)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            for chunk in chunks:
                handle.write(chunk)
            handle.flush()
            os.fsync(handle.fileno())
        with contextlib.suppress(OSError):
            temporary_path.chmod(mode)
        temporary_path.replace(path)
    except OSError as exc:
        temporary_path.unlink(missing_ok=True)
        raise OSError(exc.errno, f"cannot write {path}: {exc.strerror}") from exc
    except BaseException:
        temporary_path.unlink(missing_ok=True)
        raise


def write_text_atomic(path: Path, text: str) -> None:
    """Write ``text`` to ``path`` through a temporary file in the same directory."""
    write_chunks_atomic(path, (text,))
