"""Writing output files so that a reader never sees one half-written."""

from __future__ import annotations

import contextlib
import errno
import os
import secrets
import stat
from collections.abc import Iterable
from pathlib import Path


def _create_umask_temp(directory: Path, name: str) -> tuple[int, Path]:
    """Create an exclusive temp file in ``directory`` respecting the process umask."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    for _ in range(32):
        candidate = directory / f".{name}.{secrets.token_hex(6)}.tmp"
        try:
            descriptor = os.open(candidate, flags, 0o666)
        except FileExistsError:
            continue
        return descriptor, candidate
    raise OSError(errno.EEXIST, "could not create unique temporary file")


def write_chunks_atomic(path: Path, chunks: Iterable[str]) -> None:
    """Stream ``chunks`` to ``path`` through a temporary file in the same directory.

    A reader never sees a half-written report: the file appears complete or not at all.
    Special files (e.g. ``/dev/null``) are streamed directly; new files respect process
    umask while existing regular files keep their permissions. An error names ``path``.
    """
    existing_mode: int | None = None
    try:
        st = path.stat()
    except FileNotFoundError:
        st = None
    except OSError as exc:
        raise OSError(exc.errno, f"cannot write {path}: {exc.strerror}") from exc

    if st is not None:
        if stat.S_ISDIR(st.st_mode):
            raise OSError(errno.EISDIR, f"cannot write {path}: Is a directory")
        if not stat.S_ISREG(st.st_mode):
            try:
                with path.open("w", encoding="utf-8") as handle:
                    for chunk in chunks:
                        handle.write(chunk)
                    handle.flush()
            except OSError as exc:
                raise OSError(exc.errno, f"cannot write {path}: {exc.strerror}") from exc
            return
        existing_mode = stat.S_IMODE(st.st_mode)

    directory = path.parent if str(path.parent) else Path()
    try:
        descriptor, temporary_path = _create_umask_temp(directory, path.name)
    except OSError as exc:
        raise OSError(exc.errno, f"cannot write {path}: {exc.strerror}") from exc
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            for chunk in chunks:
                handle.write(chunk)
            handle.flush()
            os.fsync(handle.fileno())
        if existing_mode is not None:
            with contextlib.suppress(OSError):
                temporary_path.chmod(existing_mode)
        temporary_path.replace(path)
    except OSError as exc:
        with contextlib.suppress(OSError):
            temporary_path.unlink(missing_ok=True)
        raise OSError(exc.errno, f"cannot write {path}: {exc.strerror}") from exc
    except BaseException:
        with contextlib.suppress(OSError):
            temporary_path.unlink(missing_ok=True)
        raise


def write_text_atomic(path: Path, text: str) -> None:
    """Write ``text`` to ``path`` through a temporary file in the same directory."""
    write_chunks_atomic(path, (text,))
