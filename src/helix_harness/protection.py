from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Sequence


def fingerprint_paths(root: Path | str, patterns: Sequence[str]) -> dict[str, str]:
    root_path = Path(root).resolve()
    manifest: dict[str, str] = {}
    for pattern in patterns:
        paths = set(root_path.glob(pattern))
        if pattern.endswith("/**"):
            base_pattern = pattern[:-3].rstrip("/")
            bases = (root_path,) if not base_pattern else root_path.glob(base_pattern)
            for base in bases:
                if base.is_symlink() or not base.is_dir():
                    continue
                paths.update(base.rglob("*"))
        for path in paths:
            if path.is_symlink() or not path.is_file():
                continue
            relative = path.relative_to(root_path)
            if "__pycache__" in relative.parts or path.suffix in {".pyc", ".pyo"}:
                continue
            resolved = path.resolve()
            if not resolved.is_relative_to(root_path):
                continue
            digest = hashlib.sha256()
            with resolved.open("rb") as stream:
                for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                    digest.update(chunk)
            manifest[relative.as_posix()] = digest.hexdigest()
    return dict(sorted(manifest.items()))


def changed_protected(before: dict[str, str], after: dict[str, str]) -> list[str]:
    keys = set(before) | set(after)
    return sorted(key for key in keys if before.get(key) != after.get(key))
