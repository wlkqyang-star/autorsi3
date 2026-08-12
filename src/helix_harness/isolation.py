"""OS-level filesystem boundary for untrusted candidate subprocesses."""

from __future__ import annotations

import shutil
import sys
import sysconfig
from pathlib import Path
from typing import Iterable, Sequence


class IsolationUnavailable(RuntimeError):
    pass


def sandboxed_argv(
    argv: Sequence[str],
    candidate: Path | str,
    *,
    writable_paths: Iterable[Path | str] | None = None,
    denied_paths: Iterable[Path | str] = (),
) -> tuple[str, ...]:
    """Return argv wrapped in the host sandbox with only explicit paths writable."""
    executable = shutil.which("sandbox-exec") or "/usr/bin/sandbox-exec"
    if not Path(executable).is_file():
        raise IsolationUnavailable("filesystem sandbox is unavailable on this host")
    candidate_path = Path(candidate).resolve()
    permitted = (candidate_path,) if writable_paths is None else tuple(Path(path).resolve() for path in writable_paths)
    denied = tuple(Path(path).resolve() for path in denied_paths)
    if any(not path.is_relative_to(candidate_path) for path in (*permitted, *denied)):
        raise ValueError("sandbox write rules must stay inside the candidate")

    def escaped(path: Path) -> str:
        return str(path).replace("\\", "\\\\").replace('"', '\\"')

    profile = "\n".join(
        [
            "(version 1)",
            "(allow default)",
            "(deny file-write* (subpath \"/\"))",
            *(f"(allow file-write* (subpath \"{escaped(path)}\"))" for path in permitted),
            *(f"(deny file-write* (subpath \"{escaped(path)}\"))" for path in denied),
        ]
    )
    return (executable, "-p", profile, *argv)


def sandboxed_evaluator_argv(
    argv: Sequence[str],
    *,
    evaluator_bundle: Path | str,
    subject: Path | str,
    scratch: Path | str,
) -> tuple[str, ...]:
    """Confine a trusted evaluator to its sealed bundle and read-only subject ABI."""
    executable = shutil.which("sandbox-exec") or "/usr/bin/sandbox-exec"
    if not Path(executable).is_file():
        raise IsolationUnavailable("filesystem sandbox is unavailable on this host")
    if isinstance(argv, (str, bytes)) or not argv:
        raise ValueError("evaluator argv must be a non-empty argument array")

    bundle_path = Path(evaluator_bundle).resolve(strict=True)
    subject_path = Path(subject).resolve(strict=True)
    scratch_path = Path(scratch).resolve(strict=True)
    if not bundle_path.is_dir() or not subject_path.is_dir() or not scratch_path.is_dir():
        raise ValueError("evaluator bundle, subject, and scratch must be directories")
    if bundle_path == subject_path or bundle_path.is_relative_to(subject_path):
        raise ValueError("sealed evaluator bundle must be separate from the subject")

    runtime_roots: set[Path] = set()

    def add_runtime_root(value: object) -> None:
        """Trust one interpreter-owned lexical path and its physical target."""
        if not isinstance(value, str) or not value:
            raise IsolationUnavailable("Python runtime paths must be non-empty strings")
        path = Path(value)
        if not path.is_absolute():
            raise IsolationUnavailable("Python runtime paths must be absolute")
        if not path.exists():
            return
        runtime_roots.add(path)
        runtime_roots.add(path.resolve(strict=True))

    runtime_identifiers: tuple[object, ...] = (
        sys.executable,
        sys.prefix,
        sys.exec_prefix,
        sys.base_prefix,
        sys.base_exec_prefix,
    )
    base_executable = getattr(sys, "_base_executable", None)
    if isinstance(base_executable, str) and base_executable:
        runtime_identifiers = (*runtime_identifiers, base_executable)
    for value in runtime_identifiers:
        add_runtime_root(value)
    for value in sysconfig.get_paths().values():
        add_runtime_root(value)
    for value in (
        "/System/Library",
        "/usr/lib",
        "/usr/share/zoneinfo",
        "/private/" + "var/db/timezone",
        "/dev/null",
        "/dev/urandom",
    ):
        path = Path(value)
        if path.exists():
            runtime_roots.add(path)
            runtime_roots.add(path.resolve(strict=True))
    readable_roots = {bundle_path, subject_path, scratch_path, *runtime_roots}
    traversal_paths = {
        parent
        for path in readable_roots
        for parent in path.parents
    }

    def escaped(path: Path) -> str:
        return str(path).replace("\\", "\\\\").replace('"', '\\"')

    def read_rule(path: Path) -> str:
        selector = "literal" if path.is_file() else "subpath"
        return f'(allow file-read* ({selector} "{escaped(path)}"))'

    profile = "\n".join(
        [
            "(version 1)",
            "(allow default)",
            "(deny network*)",
            "(deny file-read* (subpath \"/\"))",
            *(
                f'(allow {"file-read*" if path == Path("/") else "file-read-metadata"} '
                f'(literal "{escaped(path)}"))'
                for path in sorted(traversal_paths)
            ),
            read_rule(bundle_path),
            read_rule(subject_path),
            read_rule(scratch_path),
            *(read_rule(path) for path in sorted(runtime_roots)),
            "(deny file-write* (subpath \"/\"))",
            '(allow file-write* (literal "/dev/null"))',
            f'(allow file-write* (subpath "{escaped(scratch_path)}"))',
        ]
    )
    return (executable, "-p", profile, *argv)
