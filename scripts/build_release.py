"""Build a deterministic, allowlist-only AutoRSI source release archive."""

from __future__ import annotations

import argparse
import hashlib
import os
import stat
import struct
import tempfile
import zipfile
import zlib
from pathlib import Path, PurePosixPath


RELEASE_PREFIX = "AutoRSI-v0.1.0"
FIXED_ZIP_TIMESTAMP = (1980, 1, 1, 0, 0, 0)
PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"

PUBLIC_FILES = (
    ".gitignore",
    "README.md",
    "VISION.md",
    "LICENSE",
    "NOTICE",
    "THIRD_PARTY_NOTICES.md",
    "SECURITY.md",
    "CONTRIBUTING.md",
    "CODE_OF_CONDUCT.md",
    "CHANGELOG.md",
    "RELEASE_NOTES.md",
    "CITATION.cff",
    "MANIFEST.in",
    "pyproject.toml",
)
OPTIONAL_PUBLIC_FILES = ("README.zh-CN.md",)
ALLOWED_PUBLIC_FILES = PUBLIC_FILES + OPTIONAL_PUBLIC_FILES
PUBLIC_DIRECTORIES = (
    ".github",
    "assets",
    "docs",
    "examples",
    "schemas",
    "scripts",
    "src",
    "tests",
    "vendor",
)
FORBIDDEN_PARTS = frozenset(
    {
        ".codex-harness",
        ".git",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".superpowers",
        ".venv",
        ".worktrees",
        "__pycache__",
        "build",
        "dist",
    }
)
FORBIDDEN_FILENAMES = frozenset({".DS_Store"})
FORBIDDEN_SUFFIXES = frozenset(
    {
        ".bz2",
        ".gz",
        ".pyc",
        ".pyo",
        ".swp",
        ".tar",
        ".tgz",
        ".tmp",
        ".whl",
        ".xz",
        ".zip",
    }
)

# Keep only chunks required to decode pixels and indexed transparency. Color
# profiles, physical dimensions, text, timestamps, and private chunks are metadata
# and are deliberately omitted from public assets.
RETAINED_PNG_CHUNKS = frozenset(
    {
        b"IHDR",
        b"PLTE",
        b"IDAT",
        b"IEND",
        b"tRNS",
    }
)


class ReleaseBuildError(ValueError):
    """Raised when release input cannot be packaged safely."""


def _is_forbidden(relative: PurePosixPath) -> bool:
    return (
        any(part in FORBIDDEN_PARTS for part in relative.parts)
        or any(part.lower().endswith(".egg-info") for part in relative.parts)
        or relative.name in FORBIDDEN_FILENAMES
        or relative.suffix.lower() in FORBIDDEN_SUFFIXES
    )


def is_release_path_allowed(relative: PurePosixPath) -> bool:
    """Return whether one normalized file path belongs to the public allowlist."""

    if relative.is_absolute() or any(part in {"", ".", ".."} for part in relative.parts):
        return False
    name = relative.as_posix()
    if name in ALLOWED_PUBLIC_FILES:
        return True
    return bool(
        relative.parts
        and relative.parts[0] in PUBLIC_DIRECTORIES
        and len(relative.parts) > 1
        and not _is_forbidden(relative)
    )


def _validate_regular_file(path: Path, relative: PurePosixPath) -> None:
    if path.is_symlink():
        raise ReleaseBuildError(f"public release input is a symlink: {relative}")
    try:
        mode = path.stat().st_mode
    except FileNotFoundError as error:
        raise ReleaseBuildError(f"public release input disappeared: {relative}") from error
    if not stat.S_ISREG(mode):
        raise ReleaseBuildError(f"public release input is not a regular file: {relative}")


def collect_release_files(root: Path) -> list[tuple[PurePosixPath, Path]]:
    """Return sorted public files selected only from the declared allowlist."""

    root = root.resolve()
    if not root.is_dir():
        raise ReleaseBuildError("release root must be an existing directory")

    missing = [name for name in PUBLIC_FILES if not (root / name).is_file()]
    if missing:
        raise ReleaseBuildError(
            "required public release files are missing: " + ", ".join(missing)
        )

    selected: dict[str, tuple[PurePosixPath, Path]] = {}
    for name in ALLOWED_PUBLIC_FILES:
        path = root / name
        if not path.exists() and not path.is_symlink():
            continue
        relative = PurePosixPath(name)
        _validate_regular_file(path, relative)
        selected[relative.as_posix()] = (relative, path)

    for directory_name in PUBLIC_DIRECTORIES:
        public_root = root / directory_name
        if not public_root.exists() and not public_root.is_symlink():
            continue
        if public_root.is_symlink():
            raise ReleaseBuildError(
                f"public release directory is a symlink: {directory_name}"
            )
        if not public_root.is_dir():
            raise ReleaseBuildError(
                f"public release directory is not a directory: {directory_name}"
            )

        for current, directory_names, filenames in os.walk(public_root, followlinks=False):
            current_path = Path(current)
            retained_directories: list[str] = []
            for child_name in sorted(directory_names):
                child = current_path / child_name
                relative = PurePosixPath(child.relative_to(root).as_posix())
                if _is_forbidden(relative):
                    continue
                if child.is_symlink():
                    raise ReleaseBuildError(
                        f"public release directory is a symlink: {relative}"
                    )
                retained_directories.append(child_name)
            directory_names[:] = retained_directories

            for filename in sorted(filenames):
                path = current_path / filename
                relative = PurePosixPath(path.relative_to(root).as_posix())
                if _is_forbidden(relative):
                    continue
                _validate_regular_file(path, relative)
                selected[relative.as_posix()] = (relative, path)

    return [selected[name] for name in sorted(selected)]


def png_chunk_types(payload: bytes) -> list[bytes]:
    """Return validated PNG chunk types, rejecting malformed or trailing data."""

    if not payload.startswith(PNG_SIGNATURE):
        raise ReleaseBuildError("PNG signature is invalid")
    offset = len(PNG_SIGNATURE)
    chunk_types: list[bytes] = []
    saw_end = False
    while offset < len(payload):
        if len(payload) - offset < 12:
            raise ReleaseBuildError("PNG has a truncated chunk header")
        length = struct.unpack(">I", payload[offset : offset + 4])[0]
        end = offset + 12 + length
        if end > len(payload):
            raise ReleaseBuildError("PNG has a truncated chunk body")
        kind = payload[offset + 4 : offset + 8]
        data = payload[offset + 8 : offset + 8 + length]
        expected_crc = struct.unpack(">I", payload[offset + 8 + length : end])[0]
        actual_crc = zlib.crc32(data, zlib.crc32(kind)) & 0xFFFFFFFF
        if actual_crc != expected_crc:
            raise ReleaseBuildError("PNG chunk checksum is invalid")
        chunk_types.append(kind)
        offset = end
        if kind == b"IEND":
            saw_end = True
            break
    if not saw_end or offset != len(payload):
        raise ReleaseBuildError("PNG is missing IEND or contains trailing data")
    if not chunk_types or chunk_types[0] != b"IHDR":
        raise ReleaseBuildError("PNG must start with IHDR")
    return chunk_types


def sanitize_png_bytes(payload: bytes) -> bytes:
    """Strip non-rendering PNG metadata while preserving pixel data exactly."""

    chunk_types = png_chunk_types(payload)
    offset = len(PNG_SIGNATURE)
    output = bytearray(PNG_SIGNATURE)
    for kind in chunk_types:
        length = struct.unpack(">I", payload[offset : offset + 4])[0]
        end = offset + 12 + length
        if kind in RETAINED_PNG_CHUNKS:
            output.extend(payload[offset:end])
        elif kind[0] & 0x20 == 0:
            raise ReleaseBuildError(
                f"PNG contains unsupported critical chunk: {kind.decode('ascii', 'replace')}"
            )
        offset = end
    return bytes(output)


def sanitize_png(source: Path, destination: Path) -> None:
    """Write a metadata-scrubbed PNG to *destination*."""

    scrubbed = sanitize_png_bytes(source.read_bytes())
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_bytes(scrubbed)


def release_file_bytes(relative: PurePosixPath, path: Path) -> bytes:
    payload = path.read_bytes()
    if relative.parts and relative.parts[0] == "assets" and relative.suffix.lower() == ".png":
        return sanitize_png_bytes(payload)
    return payload


def _zip_info(name: str, mode: int = 0o644) -> zipfile.ZipInfo:
    info = zipfile.ZipInfo(name, date_time=FIXED_ZIP_TIMESTAMP)
    info.create_system = 3
    info.compress_type = zipfile.ZIP_DEFLATED
    info.external_attr = (stat.S_IFREG | mode) << 16
    return info


def build_release(
    root: Path,
    output: Path,
    *,
    prefix: str = RELEASE_PREFIX,
) -> Path:
    """Build one deterministic ZIP from public, allowlisted project inputs."""

    if not prefix or PurePosixPath(prefix).name != prefix or prefix in {".", ".."}:
        raise ReleaseBuildError("release prefix must be one safe path component")

    entries: list[tuple[str, bytes, int]] = []
    manifest_lines: list[str] = []
    for relative, path in collect_release_files(root):
        payload = release_file_bytes(relative, path)
        source_mode = path.stat().st_mode
        mode = 0o755 if source_mode & 0o111 else 0o644
        relative_name = relative.as_posix()
        entries.append((f"{prefix}/{relative_name}", payload, mode))
        digest = hashlib.sha256(payload).hexdigest()
        manifest_lines.append(f"{digest}  {relative_name}\n")

    manifest = "".join(manifest_lines).encode("utf-8")
    entries.append((f"{prefix}/MANIFEST.sha256", manifest, 0o644))
    entries.sort(key=lambda entry: entry[0])

    output = output.resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    temporary: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            prefix=f".{output.name}.", suffix=".tmp", dir=output.parent, delete=False
        ) as handle:
            temporary = Path(handle.name)
        with zipfile.ZipFile(
            temporary, mode="w", compression=zipfile.ZIP_DEFLATED, compresslevel=9
        ) as archive:
            for name, payload, mode in entries:
                archive.writestr(
                    _zip_info(name, mode),
                    payload,
                    compress_type=zipfile.ZIP_DEFLATED,
                    compresslevel=9,
                )
        os.replace(temporary, output)
    except Exception:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
        raise
    return output


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path.cwd())
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--prefix", default=RELEASE_PREFIX)
    args = parser.parse_args(argv)
    archive = build_release(args.root, args.output, prefix=args.prefix)
    print(f"built {archive} sha256={hashlib.sha256(archive.read_bytes()).hexdigest()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
