"""Filesystem safety: path containment, safe archive extraction, safe names.

All generated or downloaded material must stay inside the SAMARITAN root.
"""

from __future__ import annotations

import re
import tarfile
import zipfile
from pathlib import Path, PurePosixPath, PureWindowsPath

from ..errors import SafetyError, ValidationError

_SAFE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,120}$")
MAX_ARCHIVE_MEMBERS = 20_000
MAX_ARCHIVE_UNCOMPRESSED = 2_000_000_000


def safe_name(value: str, field: str = "name") -> str:
    """Validate a user-supplied identifier used in filenames or slugs."""
    if not _SAFE_NAME.match(value):
        raise ValidationError(
            f"{field} must match letters, digits, dot, dash, underscore: {value!r}"
        )
    if value in {".", ".."}:
        raise ValidationError(f"{field} may not be a relative path segment")
    return value


def resolve_within(base: Path, *parts: str, must_exist: bool = False) -> Path:
    """Resolve *base*/*parts* and guarantee the result stays inside *base*."""
    base_resolved = base.resolve()
    candidate = base_resolved.joinpath(*parts)
    resolved = candidate.resolve()
    if resolved != base_resolved and base_resolved not in resolved.parents:
        raise SafetyError(f"Path escapes the project workspace: {candidate}", base=str(base_resolved))
    if must_exist and not resolved.exists():
        raise ValidationError(f"Path does not exist: {resolved}")
    return resolved


def _is_dangerous_member(name: str) -> bool:
    posix = PurePosixPath(name.replace("\\", "/"))
    windows = PureWindowsPath(name)
    if posix.is_absolute() or windows.drive or windows.root:
        return True
    return ".." in posix.parts


def safe_extract_zip(archive: Path, target: Path) -> list[str]:
    """Extract a zip archive rejecting traversal, symlinks and zip bombs."""
    target = target.resolve()
    target.mkdir(parents=True, exist_ok=True)
    extracted: list[str] = []
    with zipfile.ZipFile(archive) as zf:
        members = zf.infolist()
        if len(members) > MAX_ARCHIVE_MEMBERS:
            raise SafetyError(f"Archive has too many members ({len(members)})")
        total = sum(m.file_size for m in members)
        if total > MAX_ARCHIVE_UNCOMPRESSED:
            raise SafetyError(f"Archive expands to {total} bytes, over the limit")
        for member in members:
            if _is_dangerous_member(member.filename):
                raise SafetyError(f"Unsafe archive member: {member.filename}")
            mode = member.external_attr >> 16
            if mode and (mode & 0o170000) == 0o120000:
                raise SafetyError(f"Archive contains a symlink: {member.filename}")
            destination = resolve_within(target, member.filename)
            if member.is_dir():
                destination.mkdir(parents=True, exist_ok=True)
                continue
            destination.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(member) as src, destination.open("wb") as dst:
                dst.write(src.read())
            extracted.append(member.filename)
    return extracted


def safe_extract_tar(archive: Path, target: Path) -> list[str]:
    """Extract a tar archive rejecting traversal, links and special files."""
    target = target.resolve()
    target.mkdir(parents=True, exist_ok=True)
    extracted: list[str] = []
    with tarfile.open(archive) as tf:
        members = tf.getmembers()
        if len(members) > MAX_ARCHIVE_MEMBERS:
            raise SafetyError(f"Archive has too many members ({len(members)})")
        total = sum(m.size for m in members)
        if total > MAX_ARCHIVE_UNCOMPRESSED:
            raise SafetyError(f"Archive expands to {total} bytes, over the limit")
        for member in members:
            if _is_dangerous_member(member.name):
                raise SafetyError(f"Unsafe archive member: {member.name}")
            if not (member.isfile() or member.isdir()):
                raise SafetyError(f"Archive contains a non-regular entry: {member.name}")
            destination = resolve_within(target, member.name)
            if member.isdir():
                destination.mkdir(parents=True, exist_ok=True)
                continue
            destination.parent.mkdir(parents=True, exist_ok=True)
            source = tf.extractfile(member)
            if source is None:
                raise SafetyError(f"Unable to read archive member: {member.name}")
            with source, destination.open("wb") as dst:
                dst.write(source.read())
            extracted.append(member.name)
    return extracted


def safe_slug(value: str, fallback: str = "item") -> str:
    slug = re.sub(r"[^A-Za-z0-9._-]+", "-", value.strip()).strip("-._")
    slug = slug[:80]
    return slug or fallback
