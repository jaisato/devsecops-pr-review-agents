"""Safe repacking of untrusted repository archives for the sandbox volume.

Defends against tar-slip (absolute paths, ``..``), links/devices, archive bombs and
generated tests overwriting repository files. Output layout::

    src/   repository snapshot (owned by the unprivileged sandbox uid)
    out/   reports written by the tools/tests
    .cache/, .home/   package manager caches and HOME
"""

from __future__ import annotations

import io
import posixpath
import tarfile
import time

WORK_DIRS = ("src", "out", ".cache", ".home")


class ArchiveError(ValueError):
    pass


def safe_relpath(path: str) -> str:
    """Normalise a relative POSIX path or raise."""
    if not path or "\x00" in path or path.startswith(("/", "\\")) or ":" in path.split("/", maxsplit=1)[0]:
        raise ArchiveError(f"unsafe path: {path!r}")
    normalized = posixpath.normpath(path)
    if normalized in (".", "") or normalized.startswith("../") or normalized == ".." or "/../" in f"/{normalized}/":
        raise ArchiveError(f"unsafe path: {path!r}")
    return normalized


def _dir(name: str, uid: int) -> tarfile.TarInfo:
    info = tarfile.TarInfo(name=name)
    info.type = tarfile.DIRTYPE
    info.mode = 0o755
    info.uid = info.gid = uid
    info.mtime = int(time.time())
    return info


def _file(name: str, size: int, uid: int, mode: int = 0o644) -> tarfile.TarInfo:
    info = tarfile.TarInfo(name=name)
    info.size = size
    info.mode = mode
    info.uid = info.gid = uid
    info.mtime = int(time.time())
    return info


def repack(
    archive: bytes,
    *,
    uid: int,
    extra_files: dict[str, str] | None = None,
    max_archive_bytes: int,
    max_extracted_bytes: int,
    max_files: int,
    strip_components: int = 1,
) -> bytes:
    if len(archive) > max_archive_bytes:
        raise ArchiveError("archive too large")
    out = io.BytesIO()
    seen: set[str] = set()
    created_dirs: set[str] = set(WORK_DIRS)
    total = 0
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:*") as src, tarfile.open(fileobj=out, mode="w") as dst:
        for name in WORK_DIRS:
            dst.addfile(_dir(name, uid))
        for member in src:
            if not member.isfile():
                continue  # drop symlinks, hardlinks, devices, fifos; directories are recreated
            parts = member.name.split("/")[strip_components:]
            if not parts:
                continue
            rel = safe_relpath("/".join(parts))
            if len(seen) >= max_files:
                raise ArchiveError("too many files in archive")
            total += member.size
            if total > max_extracted_bytes:
                raise ArchiveError("archive expands beyond the size limit")
            handle = src.extractfile(member)
            if handle is None:
                continue
            _ensure_parents(dst, f"src/{rel}", created_dirs, uid)
            mode = 0o755 if member.mode & 0o111 else 0o644
            dst.addfile(_file(f"src/{rel}", member.size, uid, mode), handle)
            seen.add(rel)
        for path, content in (extra_files or {}).items():
            rel = safe_relpath(path)
            if rel in seen:
                raise ArchiveError(f"generated file would overwrite repository file: {rel}")
            data = content.encode("utf-8")
            _ensure_parents(dst, f"src/{rel}", created_dirs, uid)
            dst.addfile(_file(f"src/{rel}", len(data), uid), io.BytesIO(data))
            seen.add(rel)
    return out.getvalue()


def _ensure_parents(dst: tarfile.TarFile, path: str, created: set[str], uid: int) -> None:
    parent = posixpath.dirname(path)
    missing: list[str] = []
    while parent and parent not in created:
        missing.append(parent)
        parent = posixpath.dirname(parent)
    for directory in reversed(missing):
        dst.addfile(_dir(directory, uid))
        created.add(directory)


def read_regular_file(tar_bytes: bytes, name: str, max_bytes: int) -> bytes | None:
    """Extract one regular file from a ``get_archive`` stream; links are ignored."""
    with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:*") as tar:
        for member in tar:
            if posixpath.basename(member.name) != name:
                continue
            if not member.isfile() or member.size > max_bytes:
                return None
            handle = tar.extractfile(member)
            return handle.read() if handle else None
    return None


def make_tar(files: dict[str, bytes], *, uid: int, mode: int = 0o444) -> bytes:
    """A small archive of trusted job inputs (e.g. ``in/static_scan.json``) owned by the sandbox uid."""
    out = io.BytesIO()
    created: set[str] = set()
    with tarfile.open(fileobj=out, mode="w") as dst:
        for path, data in files.items():
            rel = safe_relpath(path)
            _ensure_parents(dst, rel, created, uid)
            dst.addfile(_file(rel, len(data), uid, mode), io.BytesIO(data))
    return out.getvalue()
