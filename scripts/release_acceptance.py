#!/usr/bin/env python3
"""Run and freeze the independent AutoRSI G01-G16 release acceptance."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
import tomllib
import uuid
import zipfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Sequence


if __package__ in (None, ""):
    # ``python scripts/release_acceptance.py`` starts with ``scripts/`` on
    # sys.path, not the checkout root.  Anchor sibling package imports to the
    # exact checkout that owns this entry point instead of relying on cwd or
    # an ambient PYTHONPATH.
    _CHECKOUT_ROOT = str(Path(__file__).resolve().parents[1])
    while _CHECKOUT_ROOT in sys.path:
        sys.path.remove(_CHECKOUT_ROOT)
    sys.path.insert(0, _CHECKOUT_ROOT)


REQUIRED_GATES = tuple(f"G{number:02d}" for number in range(1, 17))
SCHEMA = "autorsi-release-acceptance/3"
SCENARIO_SCHEMA = "autorsi-release-scenario/2"
PROOF_SCHEMA = "autorsi-release-proof/2"
DEPENDENCY = "jsonschema>=4.23,<5"
MODEL_ENVIRONMENT_KEYS = (
    "ANTHROPIC_API_KEY",
    "AZURE_OPENAI_API_KEY",
    "GOOGLE_API_KEY",
    "OPENAI_API_KEY",
)

FOCUSED_MODULES: dict[str, tuple[str, ...]] = {
    "G02": ("tests.test_operators", "tests.test_runner"),
    "G03": (
        "tests.test_contracts",
        "tests.test_policy",
        "tests.test_search",
        "tests.test_selection",
    ),
    "G04": (
        "tests.test_backend",
        "tests.test_evaluator",
        "tests.test_execution",
        "tests.test_execution_isolation",
        "tests.test_protection",
    ),
    "G05": ("tests.test_continual", "tests.test_experience"),
    "G06": (
        "tests.test_open_verify_adapter",
        "tests.test_proof_profile",
        "tests.test_runner",
    ),
    "G09": ("tests.test_monitoring",),
}


def _now() -> str:
    return datetime.now(UTC).isoformat()


def _process_identity(
    pid: int,
    argv: Sequence[str | Path],
    cwd: Path,
    *,
    parent_pid: int,
    started_at: str | None = None,
    process_group: int | None = None,
) -> dict[str, Any]:
    """Return the immutable launch receipt used to bind one real process tree."""

    return {
        "pid": pid,
        "parent_pid": parent_pid,
        "process_group": (
            process_group
            if process_group is not None
            else os.getpgrp() if pid == os.getpid() else pid
        ),
        "started_at": started_at or _now(),
        "argv": [str(value) for value in argv],
        "cwd": str(cwd.resolve()),
    }


def _valid_process_identity(
    value: object,
    *,
    pid: object | None = None,
    parent_pid: object | None = None,
    argv: object | None = None,
    cwd: object | None = None,
    process_group: object | None = None,
) -> bool:
    """Validate a launch receipt without trusting a bare positive PID."""

    if not isinstance(value, dict) or set(value) != {
        "pid",
        "parent_pid",
        "process_group",
        "started_at",
        "argv",
        "cwd",
    }:
        return False
    for field in ("pid", "parent_pid", "process_group"):
        observed = value.get(field)
        if isinstance(observed, bool) or not isinstance(observed, int) or observed <= 0:
            return False
    observed_argv = value.get("argv")
    observed_cwd = value.get("cwd")
    if (
        not isinstance(observed_argv, list)
        or not observed_argv
        or not all(isinstance(item, str) and item for item in observed_argv)
        or not isinstance(observed_cwd, str)
        or not Path(observed_cwd).is_absolute()
        or str(Path(observed_cwd).resolve()) != observed_cwd
    ):
        return False
    started = value.get("started_at")
    try:
        parsed = datetime.fromisoformat(started) if isinstance(started, str) else None
    except ValueError:
        parsed = None
    if parsed is None or parsed.tzinfo is None:
        return False
    expected = {
        "pid": pid,
        "parent_pid": parent_pid,
        "argv": argv,
        "cwd": cwd,
        "process_group": process_group,
    }
    return all(expected_value is None or value[field] == expected_value for field, expected_value in expected.items())


def _canonical_runner_path(name: str, value: object) -> Path | None:
    """Normalize runner paths while preserving the selected venv interpreter alias."""

    if name not in {"python", "evidence", "final_archive"} or not isinstance(
        value, str
    ):
        return None
    path = Path(value)
    if not path.is_absolute():
        return None
    return Path(os.path.abspath(value)) if name == "python" else path.resolve()


def _runner_invocation_valid(
    identity: object,
    python: Path,
    project: Path,
    evidence: Path,
    final_archive: Path,
) -> bool:
    """Bind the outer process argv to the exact release contract it executed."""

    if not isinstance(identity, dict) or not isinstance(identity.get("argv"), list):
        return False
    argv = identity["argv"]
    if not all(isinstance(argument, str) for argument in argv):
        return False
    if len(argv) != 8 or argv[2::2] != ["--project", "--evidence", "--archive"]:
        return False
    try:
        return (
            _canonical_runner_path("python", argv[0]) == python
            and Path(argv[1]).resolve() == project / "scripts" / "release_acceptance.py"
            and Path(argv[3]).resolve() == project
            and Path(argv[5]).resolve() == evidence
            and Path(argv[7]).resolve() == final_archive
        )
    except (OSError, TypeError, ValueError):
        return False


def _timestamp(value: object) -> datetime | None:
    try:
        parsed = datetime.fromisoformat(value) if isinstance(value, str) else None
    except ValueError:
        return None
    return parsed if parsed is not None and parsed.tzinfo is not None else None


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _tree_hash(root: Path) -> str:
    """Hash the complete path/type/mode/content identity of a regular tree."""

    root = Path(root)
    if root.is_symlink() or not root.is_dir():
        raise ValueError("tree hash root must be a regular directory")
    entries: list[dict[str, Any]] = []
    for path in sorted(root.rglob("*"), key=lambda item: item.relative_to(root).as_posix()):
        relative = path.relative_to(root).as_posix()
        if path.is_symlink():
            raise ValueError(f"tree hash rejects symlink: {relative}")
        mode = path.stat(follow_symlinks=False).st_mode & 0o7777
        if path.is_dir():
            entries.append({"path": relative, "type": "directory", "mode": mode})
        elif path.is_file():
            entries.append(
                {
                    "path": relative,
                    "type": "file",
                    "mode": mode,
                    "size": path.stat(follow_symlinks=False).st_size,
                    "sha256": _sha256(path),
                }
            )
        else:
            raise ValueError(f"tree hash rejects special file: {relative}")
    payload = json.dumps(entries, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _environment_record(environment: dict[str, str]) -> dict[str, Any]:
    """Record only policy-relevant environment identity, never secret values."""

    return {
        "pythonpath": environment.get("PYTHONPATH"),
        "python_dont_write_bytecode": environment.get("PYTHONDONTWRITEBYTECODE"),
        "model_credentials_present": sorted(
            key for key in MODEL_ENVIRONMENT_KEYS if key in environment
        ),
        "lifecycle_token": environment.get("AUTORSI_ACCEPTANCE_LIFECYCLE"),
    }


def _process_state(pid: int) -> str:
    """Return alive/dead/unknown; probing denial must never mean dead."""

    if pid <= 0:
        return "dead"
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return "dead"
    except PermissionError:
        return "unknown"
    return "alive"


def _pid_alive(pid: int) -> bool:
    return _process_state(pid) == "alive"


def _validate_autorsi_release_tree(project: Path, revision: str) -> list[str]:
    """Bind a Git revision to the minimal immutable AutoRSI release identity."""

    errors: list[str] = []
    required = {
        "pyproject.toml",
        "scripts/build_release.py",
        "scripts/release_acceptance.py",
        "scripts/release_scenarios.py",
        "scripts/scan_release.py",
        "src/autorsi/__init__.py",
    }
    try:
        metadata = tomllib.loads((project / "pyproject.toml").read_text(encoding="utf-8"))
        identity = metadata["project"]
        live_valid = identity.get("name") == "autorsi" and identity.get("version") == "0.1.0"
    except (OSError, KeyError, TypeError, tomllib.TOMLDecodeError):
        live_valid = False
    try:
        tree = subprocess.run(
            ("git", "-C", str(project), "ls-tree", "-r", "--name-only", revision),
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired):
        tree_names: set[str] = set()
    else:
        tree_names = set(tree.stdout.splitlines()) if tree.returncode == 0 else set()
    if not live_valid or not required.issubset(tree_names):
        errors.append("project is not an AutoRSI release tree")
    return errors


def _expected_command_plan(
    report: dict[str, Any],
    project: Path | None,
    errors: list[str],
) -> list[dict[str, Any]] | None:
    """Derive the only command plan that can authorize a v0.1.0 release."""

    runner = report.get("runner")
    required_runner_fields = {
        "python",
        "evidence",
        "final_archive",
        "lifecycle_token",
        "process_identity",
    }
    if not isinstance(runner, dict) or set(runner) != required_runner_fields:
        errors.append("canonical command plan runner identity is missing")
        return None
    if project is None:
        errors.append("canonical command plan has no project")
        return None
    path_values: dict[str, Path] = {}
    for name in ("python", "evidence", "final_archive"):
        value = runner.get(name)
        if not isinstance(value, str) or not Path(value).is_absolute():
            errors.append(f"canonical command plan runner {name} is invalid")
            return None
        normalized = _canonical_runner_path(name, value)
        if normalized is None:
            errors.append(f"canonical command plan runner {name} is invalid")
            return None
        path_values[name] = normalized
        if str(path_values[name]) != value:
            errors.append(f"canonical command plan runner {name} is not normalized")
            return None
    python = path_values["python"]
    evidence = path_values["evidence"]
    final_archive = path_values["final_archive"]
    token = runner.get("lifecycle_token")
    if (
        not isinstance(token, str)
        or re.fullmatch(r"autorsi-acceptance-[0-9a-f]{32}", token) is None
    ):
        errors.append("canonical command plan lifecycle token is invalid")
        return None
    if not _valid_process_identity(runner.get("process_identity")):
        errors.append("canonical command plan outer process identity is invalid")
        return None
    if not _runner_invocation_valid(
        runner.get("process_identity"), python, project, evidence, final_archive
    ):
        errors.append("canonical command plan outer process invocation is invalid")
        return None
    if not python.is_file() or not os.access(python, os.X_OK):
        errors.append("canonical command plan Python interpreter is unavailable")
        return None
    if evidence == project or evidence.is_relative_to(project):
        errors.append("canonical command plan evidence must be external to the project")
        return None
    revision = report.get("revision")
    if not isinstance(revision, str):
        errors.append("canonical command plan revision is missing")
        return None

    source_pythonpath = str(project / "src")
    plan: list[dict[str, Any]] = []

    def add(
        label: str,
        gate: str,
        argv: Sequence[str | Path],
        *,
        cwd: Path = project,
        pythonpath: str | None = source_pythonpath,
        timeout: float = 600.0,
        semantic: str = "exit-zero",
    ) -> None:
        plan.append(
            {
                "label": label,
                "gate": gate,
                "log": str(evidence / "logs" / f"{len(plan) + 1:03d}-{label}.log"),
                "argv": [str(value) for value in argv],
                "cwd": str(cwd),
                "timeout_seconds": float(timeout),
                "environment": {
                    "pythonpath": pythonpath,
                    "python_dont_write_bytecode": "1",
                    "model_credentials_present": [],
                    "lifecycle_token": token,
                },
                "semantic": semantic,
            }
        )

    identity_program = (
        "import autorsi,pathlib,tomllib;"
        "p=tomllib.loads(pathlib.Path('pyproject.toml').read_text());"
        "assert autorsi.__version__=='0.1.0';"
        "assert p['project']['name']=='autorsi';"
        "assert p['project']['version']=='0.1.0'"
    )
    add("g01-identity", "G01", (python, "-c", identity_program), timeout=60.0)
    add("g01-cli-help", "G01", (python, "-m", "autorsi", "--help"), timeout=60.0, semantic="cli-help")
    for gate, modules in FOCUSED_MODULES.items():
        add(
            f"{gate.lower()}-focused",
            gate,
            (python, "-m", "unittest", *modules),
            timeout=900.0,
            semantic="unittest",
        )

    first_archive = evidence / "release-build-a" / "AutoRSI-v0.1.0-github.zip"
    second_archive = evidence / "release-build-b" / "AutoRSI-v0.1.0-github.zip"
    for suffix, archive in (("a", first_archive), ("b", second_archive)):
        add(
            f"g16-release-build-{suffix}",
            "G16",
            (python, "scripts/build_release.py", "--root", project, "--output", archive),
            timeout=180.0,
            semantic="release-build",
        )
    add(
        "g15-git-public-tree",
        "G15",
        (python, "scripts/scan_release.py", "--git-public-tree", project),
        timeout=120.0,
        semantic="scan",
    )
    for suffix, archive in (("a", first_archive), ("b", second_archive)):
        add(
            f"g15-release-archive-{suffix}",
            "G15",
            (python, "scripts/scan_release.py", "--archive", archive),
            timeout=120.0,
            semantic="scan",
        )

    checkouts: list[Path] = []
    cold_pythons: list[Path] = []
    for index, archive in enumerate((first_archive, second_archive), start=1):
        destination = evidence / "cold-checkouts" / f"cold-{index}"
        checkout = destination / "AutoRSI-v0.1.0"
        cold_python = evidence / "venvs" / f"cold-{index}" / (
            "Scripts/python.exe" if os.name == "nt" else "bin/python"
        )
        checkouts.append(checkout)
        cold_pythons.append(cold_python)
        extract_program = (
            "import pathlib,sys,zipfile;"
            "a=pathlib.Path(sys.argv[1]);d=pathlib.Path(sys.argv[2]);"
            "assert not d.exists();d.mkdir(parents=True);"
            "z=zipfile.ZipFile(a);z.extractall(d);"
            "roots={p.parts[0] for p in map(pathlib.PurePosixPath,z.namelist()) if p.parts};"
            "assert roots=={'AutoRSI-v0.1.0'}"
        )
        add(
            f"g12-extract-cold-{index}",
            "G12",
            (python, "-c", extract_program, archive, destination),
            timeout=120.0,
        )
        for suffix, argv in (
            ("init", ("git", "init", "--quiet")),
            ("config-name", ("git", "config", "user.name", "AutoRSI Acceptance")),
            ("config-email", ("git", "config", "user.email", "acceptance@invalid.example")),
            ("add", ("git", "add", "--all")),
            ("commit", ("git", "commit", "--quiet", "-m", "frozen release input")),
        ):
            add(f"g12-cold-{index}-git-{suffix}", "G12", argv, cwd=checkout, timeout=120.0)
        add(
            f"g12-cold-{index}-create-venv",
            "G12",
            (python, "-m", "venv", evidence / "venvs" / f"cold-{index}"),
            timeout=180.0,
        )
        add(
            f"g12-cold-{index}-dependencies",
            "G12",
            (
                cold_python,
                "-m",
                "pip",
                "install",
                "--disable-pip-version-check",
                "--no-input",
                DEPENDENCY,
            ),
            timeout=300.0,
        )
        add(
            f"g12-install-project-cold-{index}",
            "G12",
            (
                cold_python,
                "-m",
                "pip",
                "install",
                "--disable-pip-version-check",
                "--no-input",
                "--no-deps",
                checkout,
            ),
            cwd=evidence,
            pythonpath=None,
            timeout=600.0,
        )
        add(
            f"g12-full-cold-{index}",
            "G12",
            (
                cold_python,
                "-W",
                "error",
                "-m",
                "unittest",
                "discover",
                "-s",
                "tests",
                "-p",
                "test*.py",
            ),
            cwd=checkout,
            pythonpath=None,
            timeout=1200.0,
            semantic="unittest",
        )
        add(
            f"g12-cold-{index}-git-status",
            "G12",
            ("git", "status", "--porcelain=v1", "--untracked-files=all"),
            cwd=checkout,
            timeout=30.0,
            semantic="clean-status",
        )

    example_root = evidence / "example-runs"
    for label, cold_python, checkout, output, timeout in (
        ("g10-examples-cold-a", cold_pythons[0], checkouts[0], example_root / "cold-a", 300.0),
        ("g10-examples-idempotent", cold_pythons[0], checkouts[0], example_root / "cold-a", 60.0),
        ("g10-examples-cold-b", cold_pythons[1], checkouts[1], example_root / "cold-b", 300.0),
    ):
        add(
            label,
            "G10",
            (cold_python, checkout / "scripts/run_examples.py", "--all", "--output", output),
            cwd=checkout,
            pythonpath=None,
            timeout=timeout,
            semantic="examples",
        )

    for gate in ("G07", "G08", "G11"):
        scenario = evidence / "scenarios" / f"{gate.lower()}.json"
        argv: list[str | Path] = [
            cold_pythons[0],
            checkouts[0] / "scripts/release_scenarios.py",
            "--gate",
            gate,
            "--project",
            checkouts[0],
            "--release-revision",
            revision,
            "--output",
            scenario,
        ]
        if gate == "G07":
            argv.extend(("--examples", example_root / "cold-a"))
        add(
            f"{gate.lower()}-scenario",
            gate,
            argv,
            cwd=checkouts[0],
            pythonpath=None,
            timeout=600.0,
            semantic="scenario",
        )

    build_root = evidence / "venvs" / "build"
    build_python = build_root / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    add("g13-build-create-venv", "G13", (python, "-m", "venv", build_root), timeout=180.0)
    add(
        "g13-build-dependencies",
        "G13",
        (
            build_python,
            "-m",
            "pip",
            "install",
            "--disable-pip-version-check",
            "--no-input",
            DEPENDENCY,
            "build>=1,<2",
        ),
        timeout=300.0,
    )
    distribution_root = evidence / "dist"
    add(
        "g13-build-distributions",
        "G13",
        (build_python, "-m", "build", "--outdir", distribution_root, checkouts[0]),
        cwd=checkouts[0],
        pythonpath=None,
        timeout=600.0,
        semantic="distribution-build",
    )
    add(
        "g13-scan-distributions",
        "G13",
        (build_python, checkouts[0] / "scripts/scan_release.py", "--dist", distribution_root),
        cwd=checkouts[0],
        pythonpath=None,
        timeout=120.0,
        semantic="scan",
    )
    add(
        "g15-built-distributions",
        "G15",
        (build_python, checkouts[0] / "scripts/scan_release.py", "--dist", distribution_root),
        cwd=checkouts[0],
        pythonpath=None,
        timeout=120.0,
        semantic="scan",
    )
    for kind, artifact_name in (
        ("wheel", "autorsi-0.1.0-py3-none-any.whl"),
        ("sdist", "autorsi-0.1.0.tar.gz"),
    ):
        root = evidence / "venvs" / f"install-{kind}"
        install_python = root / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
        artifact = distribution_root / artifact_name
        add(f"g13-install-{kind}-create-venv", "G13", (python, "-m", "venv", root), timeout=180.0)
        add(
            f"g13-install-{kind}-dependencies",
            "G13",
            (
                install_python,
                "-m",
                "pip",
                "install",
                "--disable-pip-version-check",
                "--no-input",
                DEPENDENCY,
            ),
            timeout=300.0,
        )
        add(
            f"g13-install-{kind}",
            "G13",
            (
                install_python,
                "-m",
                "pip",
                "install",
                "--disable-pip-version-check",
                "--no-input",
                artifact,
            ),
            cwd=evidence,
            pythonpath=None,
            timeout=600.0,
        )
        add(
            f"g13-smoke-{kind}",
            "G13",
            (
                install_python,
                "-c",
                "import autorsi,helix_harness,open_verify;assert autorsi.__version__=='0.1.0'",
            ),
            cwd=evidence,
            pythonpath=None,
            timeout=60.0,
        )
        add(
            f"g13-cli-{kind}",
            "G13",
            (install_python, "-m", "autorsi", "--help"),
            cwd=evidence,
            pythonpath=None,
            timeout=60.0,
            semantic="cli-help",
        )
    add(
        "g14-release-contract",
        "G14",
        (
            python,
            "-m",
            "unittest",
            "tests.test_release",
            "tests.test_release_review",
            "tests.test_documentation",
        ),
        timeout=900.0,
        semantic="unittest",
    )
    add(
        "g16-post-copy-git-status",
        "G16",
        ("git", "status", "--porcelain=v1", "--untracked-files=all"),
        timeout=30.0,
        semantic="git-status",
    )
    return plan


def _validate_command_log_semantics(
    command: dict[str, Any],
    log: dict[str, Any],
    contract: dict[str, Any],
) -> list[str]:
    errors: list[str] = []
    identifier = str(command.get("id"))
    stdout = log.get("stdout")
    stderr = log.get("stderr")
    if not isinstance(stdout, str) or not isinstance(stderr, str):
        return [f"{identifier} canonical command log streams are malformed"]
    combined = stdout + "\n" + stderr
    semantic = contract["semantic"]
    if semantic == "unittest" and (
        re.search(r"Ran [1-9][0-9]* tests?", combined) is None or "OK" not in combined
    ):
        errors.append(f"{identifier} canonical command unittest output is invalid")
    elif semantic == "cli-help" and "usage:" not in combined.lower():
        errors.append(f"{identifier} canonical command CLI output is invalid")
    elif semantic == "clean-status" and stdout.strip():
        errors.append(f"{identifier} canonical command checkout is dirty")
    elif semantic == "release-build":
        match = re.search(r"built (.+) sha256=([0-9a-f]{64})", stdout)
        expected_path = contract["argv"][-1]
        if match is None or match.group(1) != expected_path:
            errors.append(f"{identifier} canonical command release build output is invalid")
        elif Path(expected_path).is_file() and _sha256(Path(expected_path)) != match.group(2):
            errors.append(f"{identifier} canonical command release build digest is invalid")
    elif semantic == "scan":
        try:
            payload = json.loads(stdout)
        except (TypeError, json.JSONDecodeError):
            payload = None
        if payload != {"valid": True, "issues": []}:
            errors.append(f"{identifier} canonical command scan output is invalid")
    elif semantic == "examples":
        try:
            payload = json.loads(stdout.splitlines()[-1])
        except (IndexError, TypeError, json.JSONDecodeError):
            payload = None
        if (
            not isinstance(payload, dict)
            or payload.get("schema") != "autorsi-example-suite/1"
            or not isinstance(payload.get("examples"), list)
            or len(payload["examples"]) != 3
        ):
            errors.append(f"{identifier} canonical command example output is invalid")
    elif semantic == "scenario":
        try:
            payload = json.loads(stdout.splitlines()[-1])
        except (IndexError, TypeError, json.JSONDecodeError):
            payload = None
        if not isinstance(payload, dict) or payload.get("decision") != "PASS":
            errors.append(f"{identifier} canonical command scenario output is invalid")
    elif semantic == "distribution-build" and "Successfully built" not in combined:
        errors.append(f"{identifier} canonical command distribution build output is invalid")
    return errors


def _validate_canonical_command_plan(
    commands_value: object,
    plan: list[dict[str, Any]] | None,
) -> list[str]:
    if plan is None:
        return []
    if not isinstance(commands_value, list) or len(commands_value) != len(plan):
        return ["canonical command plan length mismatch"]
    errors: list[str] = []
    for index, (command, contract) in enumerate(zip(commands_value, plan, strict=True), start=1):
        if not isinstance(command, dict):
            errors.append(f"canonical command plan entry {index} is malformed")
            continue
        identifier = f"C{index:03d}"
        for field in ("label", "gate", "argv", "cwd", "log", "timeout_seconds", "environment"):
            if command.get(field) != contract[field]:
                errors.append(f"{identifier} canonical command plan {field} mismatch")
        if command.get("id") != identifier:
            errors.append(f"{identifier} canonical command plan ID mismatch")
        pid = command.get("pid")
        duration = command.get("duration_seconds")
        if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
            errors.append(f"{identifier} canonical command plan PID is invalid")
        if (
            isinstance(duration, bool)
            or not isinstance(duration, (int, float))
            or not math.isfinite(float(duration))
            or float(duration) < 0
            or float(duration) > float(contract["timeout_seconds"]) + 5.0
        ):
            errors.append(f"{identifier} canonical command plan duration is invalid")
        log_value = command.get("log")
        if isinstance(log_value, str):
            try:
                log = json.loads(Path(log_value).read_text(encoding="utf-8"))
            except (OSError, UnicodeDecodeError, json.JSONDecodeError):
                log = None
            if isinstance(log, dict):
                errors.extend(_validate_command_log_semantics(command, log, contract))
    return errors


def validate_report(report: object) -> list[str]:
    """Revalidate revision, per-gate command logs, and frozen artifacts."""

    if not isinstance(report, dict):
        return ["acceptance report root must be an object"]
    errors: list[str] = []
    if report.get("schema") != SCHEMA:
        errors.append(f"schema must be {SCHEMA}")
    project_value = report.get("project")
    revision = report.get("revision")
    project = Path(project_value) if isinstance(project_value, str) else None
    if project is None or not project.is_absolute() or not project.is_dir():
        errors.append("project must be an existing absolute directory")
    if (
        not isinstance(revision, str)
        or re.fullmatch(r"[0-9a-f]{40}", revision) is None
    ):
        errors.append("revision must be a full lowercase Git commit")
    elif project is not None and project.is_dir():
        try:
            result = subprocess.run(
                ("git", "-C", str(project), "rev-parse", "HEAD"),
                capture_output=True,
                text=True,
                check=False,
                timeout=10,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            errors.append(f"revision could not be independently checked: {type(exc).__name__}")
        else:
            if result.returncode != 0 or result.stdout.strip() != revision:
                errors.append("revision does not match the live project HEAD")
            else:
                errors.extend(_validate_autorsi_release_tree(project, revision))

    plan = _expected_command_plan(report, project, errors)
    runner_value = report.get("runner")
    outer_identity = (
        runner_value.get("process_identity") if isinstance(runner_value, dict) else None
    )
    outer_pid = outer_identity.get("pid") if isinstance(outer_identity, dict) else None

    commands_value = report.get("commands")
    commands: dict[str, dict[str, Any]] = {}
    if not isinstance(commands_value, list) or not commands_value:
        errors.append("commands must contain gate-specific command evidence")
    else:
        bound_fields = {
            "id",
            "gate",
            "label",
            "argv",
            "cwd",
            "pid",
            "returncode",
            "timed_out",
            "spawn_error",
            "timeout_seconds",
            "duration_seconds",
            "environment",
            "lifecycle_before_cleanup",
            "lifecycle_after_cleanup",
            "lifecycle_probe_error",
            "stdout_sha256",
            "stderr_sha256",
            "process_identity",
        }
        for index, command in enumerate(commands_value, start=1):
            if not isinstance(command, dict):
                errors.append(f"command {index} must be an object")
                continue
            identifier = command.get("id")
            if (
                not isinstance(identifier, str)
                or re.fullmatch(r"C[0-9]{3,}", identifier) is None
                or identifier in commands
            ):
                errors.append(f"command {index} has an invalid or duplicate ID")
                continue
            commands[identifier] = command
            gate = command.get("gate")
            label = command.get("label")
            argv = command.get("argv")
            if gate not in REQUIRED_GATES:
                errors.append(f"{identifier} has no exclusive required gate")
            if (
                not isinstance(label, str)
                or gate not in REQUIRED_GATES
                or not label.startswith(str(gate).lower() + "-")
            ):
                errors.append(f"{identifier} label is not gate-specific")
            if not isinstance(argv, list) or not argv or not all(
                isinstance(item, str) and item for item in argv
            ):
                errors.append(f"{identifier} argv is invalid")
            if not _valid_process_identity(
                command.get("process_identity"),
                pid=command.get("pid"),
                parent_pid=outer_pid,
                argv=argv,
                cwd=command.get("cwd"),
                process_group=command.get("pid"),
            ):
                errors.append(f"{identifier} command process identity is invalid")
            log_value = command.get("log")
            log_path = Path(log_value) if isinstance(log_value, str) else None
            if log_path is None or log_path.is_symlink() or not log_path.is_file():
                errors.append(f"{identifier} command log is not a regular file")
                continue
            if command.get("log_sha256") != _sha256(log_path):
                errors.append(f"{identifier} command log digest mismatch")
                continue
            log_metadata = log_path.stat(follow_symlinks=False)
            if stat.S_IMODE(log_metadata.st_mode) != 0o444 or log_metadata.st_nlink != 1:
                errors.append(f"{identifier} command log is not a unique read-only snapshot")
            try:
                log = json.loads(log_path.read_text(encoding="utf-8"))
            except (OSError, UnicodeDecodeError, json.JSONDecodeError):
                errors.append(f"{identifier} command log is malformed")
                continue
            if not isinstance(log, dict) or not all(
                log.get(field) == command.get(field) for field in bound_fields
            ):
                errors.append(f"{identifier} command log binding mismatch")
            if not isinstance(log.get("stdout"), str) or not isinstance(log.get("stderr"), str):
                errors.append(f"{identifier} command log streams are malformed")
            elif (
                command.get("stdout_sha256")
                != hashlib.sha256(log["stdout"].encode()).hexdigest()
                or command.get("stderr_sha256")
                != hashlib.sha256(log["stderr"].encode()).hexdigest()
            ):
                errors.append(f"{identifier} command stream digest mismatch")
            lifecycle = command.get("lifecycle_after_cleanup")
            if (
                command.get("returncode") != 0
                or command.get("timed_out") is not False
                or command.get("spawn_error") is not None
                or command.get("lifecycle_before_cleanup") != []
                or lifecycle != []
                or command.get("lifecycle_probe_error") is not None
            ):
                errors.append(f"{identifier} command did not complete cleanly")

    errors.extend(_validate_canonical_command_plan(commands_value, plan))

    scenario_project: Path | None = None
    scenario_python: Path | None = None
    lifecycle_token: str | None = None
    if isinstance(runner_value, dict):
        evidence_value = runner_value.get("evidence")
        if isinstance(evidence_value, str):
            evidence_root = Path(evidence_value)
            scenario_project = evidence_root / "cold-checkouts" / "cold-1" / "AutoRSI-v0.1.0"
            scenario_python = evidence_root / "venvs" / "cold-1" / (
                "Scripts/python.exe" if os.name == "nt" else "bin/python"
            )
        token_value = runner_value.get("lifecycle_token")
        lifecycle_token = token_value if isinstance(token_value, str) else None

    gates = report.get("gates")
    if not isinstance(gates, dict) or set(gates) != set(REQUIRED_GATES):
        errors.append("gate set must be exactly G01 through G16")
        gates = gates if isinstance(gates, dict) else {}
    for gate in REQUIRED_GATES:
        value = gates.get(gate)
        if not isinstance(value, dict) or value.get("decision") != "PASS":
            errors.append(f"{gate} did not PASS")
        elif not isinstance(value.get("evidence"), dict) or not value["evidence"]:
            errors.append(f"{gate} has no structured evidence")
        else:
            command_ids = value["evidence"].get("command_ids")
            if (
                not isinstance(command_ids, list)
                or not command_ids
                or not all(isinstance(identifier, str) for identifier in command_ids)
                or len(command_ids) != len(set(command_ids))
            ):
                errors.append(f"{gate} has no exclusive command evidence")
                continue
            for identifier in command_ids:
                command = commands.get(identifier) if isinstance(identifier, str) else None
                if command is None or command.get("gate") != gate:
                    errors.append(f"{gate} references a missing or foreign command")
            if plan is not None:
                expected_ids = [
                    f"C{index:03d}"
                    for index, contract in enumerate(plan, start=1)
                    if contract["gate"] == gate
                ]
                if command_ids != expected_ids:
                    errors.append(f"{gate} canonical command plan gate binding mismatch")
            if gate in {"G07", "G08", "G11"}:
                errors.extend(
                    _validate_scenario_evidence(
                        gate,
                        value["evidence"].get("scenario"),
                        revision,
                        project=scenario_project,
                        python=scenario_python,
                        lifecycle_token=lifecycle_token,
                        outer_command=(
                            commands.get(command_ids[0])
                            if isinstance(command_ids, list)
                            and len(command_ids) == 1
                            and isinstance(command_ids[0], str)
                            else None
                        ),
                    )
                )

    artifacts = report.get("artifacts")
    artifact_records: dict[str, dict[str, Any]] = {}
    if not isinstance(artifacts, list) or not artifacts:
        errors.append("at least one frozen artifact is required")
    else:
        for record in artifacts:
            if not isinstance(record, dict):
                errors.append("artifact record must be an object")
                continue
            try:
                path = Path(record["path"])
                expected_digest = record["sha256"]
                expected_size = record["size"]
                expected_mode = record["mode"]
            except (KeyError, TypeError):
                errors.append("artifact record is incomplete")
                continue
            if not isinstance(record["path"], str) or record["path"] in artifact_records:
                errors.append("artifact path is invalid or duplicated")
                continue
            artifact_records[record["path"]] = record
            if path.is_symlink() or not path.is_file():
                errors.append("artifact path is not a regular file")
                continue
            if path.stat().st_size != expected_size:
                errors.append("artifact size mismatch")
            if _sha256(path) != expected_digest:
                errors.append("artifact digest mismatch")
            actual_mode = path.stat(follow_symlinks=False).st_mode & 0o7777
            if actual_mode != expected_mode:
                errors.append("artifact mode mismatch")
            if actual_mode & 0o002:
                errors.append("artifact is world-writable")
            if actual_mode != 0o444 or path.stat(follow_symlinks=False).st_nlink != 1:
                errors.append("artifact is not a unique read-only frozen file")
    g16 = gates.get("G16") if isinstance(gates, dict) else None
    g16_evidence = g16.get("evidence") if isinstance(g16, dict) else None
    if isinstance(g16_evidence, dict):
        errors.extend(
            _validate_release_freeze(
                g16_evidence,
                artifact_records,
                revision,
                project,
                report.get("runner"),
            )
        )
    else:
        errors.append("G16 freeze evidence is missing")
    if report.get("decision") == "PASS" and errors:
        errors.append("decision claims PASS but independent validation failed")
    return errors


def _validate_release_freeze(
    evidence: dict[str, Any],
    artifacts: dict[str, dict[str, Any]],
    revision: object,
    project: Path | None,
    runner: object,
) -> list[str]:
    """Independently re-open, scan, rebuild, and cross-bind every release byte."""

    errors: list[str] = []
    proof_value = evidence.get("release_proof")
    sums_value = evidence.get("sha256sums")
    proof_path = Path(proof_value) if isinstance(proof_value, str) else None
    sums_path = Path(sums_value) if isinstance(sums_value, str) else None
    if proof_path is None or proof_value not in artifacts:
        errors.append("release proof is not a frozen artifact")
    if sums_path is None or sums_value not in artifacts:
        errors.append("SHA256SUMS is not a frozen artifact")

    proof: object = None
    if proof_path is not None and proof_path.is_file() and not proof_path.is_symlink():
        try:
            proof = json.loads(proof_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            pass
    if not isinstance(proof, dict):
        errors.append("release proof is malformed")
        proof = {}
    if (
        proof.get("schema") != PROOF_SCHEMA
        or proof.get("decision") != "PASS"
        or proof.get("revision") != revision
    ):
        errors.append("release proof identity or decision mismatch")
    if proof.get("gates") != {gate: "PASS" for gate in REQUIRED_GATES}:
        errors.append("release proof gate decisions are incomplete")

    runner_final: str | None = None
    if isinstance(runner, dict) and isinstance(runner.get("final_archive"), str):
        runner_final = runner["final_archive"]
    release = proof.get("release")
    release_path_value = release.get("path") if isinstance(release, dict) else None
    release_path = Path(release_path_value) if isinstance(release_path_value, str) else None
    if (
        not isinstance(release, dict)
        or not isinstance(release_path_value, str)
        or artifacts.get(release_path_value) != release
        or evidence.get("release_archive") != release_path_value
        or runner_final != release_path_value
    ):
        errors.append("release proof archive record mismatch")

    archive_semantics = False
    if release_path is not None and release_path.is_file() and not release_path.is_symlink():
        try:
            from scripts.scan_release import scan_archive

            archive_semantics = not scan_archive(release_path)
            with zipfile.ZipFile(release_path) as archive:
                archive_semantics = archive_semantics and archive.testzip() is None
        except (OSError, RuntimeError, zipfile.BadZipFile):
            archive_semantics = False
    if not archive_semantics:
        errors.append("release archive semantics are invalid")
    elif project is not None and project.is_dir():
        try:
            from scripts.build_release import build_release

            with tempfile.TemporaryDirectory(prefix="autorsi-release-rebuild-") as temporary:
                rebuilt = Path(temporary) / "AutoRSI-v0.1.0-github.zip"
                build_release(project, rebuilt)
                if _sha256(rebuilt) != _sha256(release_path):
                    errors.append("release archive deterministic rebuild mismatch")
        except (OSError, RuntimeError, ValueError):
            errors.append("release archive deterministic rebuild failed")

    checksum = proof.get("standalone_checksum")
    checksum_value = checksum.get("path") if isinstance(checksum, dict) else None
    checksum_path = Path(checksum_value) if isinstance(checksum_value, str) else None
    checksum_valid = (
        isinstance(checksum, dict)
        and isinstance(checksum_value, str)
        and artifacts.get(checksum_value) == checksum
        and release_path is not None
        and release_path.is_file()
        and not release_path.is_symlink()
        and checksum_path == release_path.with_suffix(release_path.suffix + ".sha256")
        and checksum_path.is_file()
        and not checksum_path.is_symlink()
    )
    if checksum_valid:
        try:
            checksum_valid = checksum_path.read_text(encoding="utf-8") == (
                f"{_sha256(release_path)}  {release_path.name}\n"
            )
        except (OSError, UnicodeDecodeError):
            checksum_valid = False
    if not checksum_valid or evidence.get("standalone_checksum") != checksum_value:
        errors.append("standalone checksum is invalid or unbound")

    distributions = proof.get("distributions")
    distribution_paths: list[Path] = []
    distributions_valid = isinstance(distributions, list) and len(distributions) == 2
    if isinstance(distributions, list):
        for record in distributions:
            path_value = record.get("path") if isinstance(record, dict) else None
            if not isinstance(path_value, str) or artifacts.get(path_value) != record:
                distributions_valid = False
                continue
            distribution_paths.append(Path(path_value))
    expected_names = ["autorsi-0.1.0-py3-none-any.whl", "autorsi-0.1.0.tar.gz"]
    if [path.name for path in distribution_paths] != expected_names:
        distributions_valid = False
    if project is None or distribution_paths != [project / "dist" / name for name in expected_names]:
        distributions_valid = False
    if evidence.get("distributions") != [str(path) for path in distribution_paths]:
        distributions_valid = False
    if distributions_valid:
        try:
            from scripts.scan_release import scan_distributions

            distributions_valid = not scan_distributions(distribution_paths[0].parent)
        except (OSError, RuntimeError, ValueError):
            distributions_valid = False
    if not distributions_valid:
        errors.append("distribution pair is incomplete, malformed, or unbound")

    scenario_records = proof.get("scenario_evidence")
    scenario_valid = isinstance(scenario_records, list) and bool(scenario_records)
    scenario_paths: list[str] = []
    if isinstance(scenario_records, list):
        for record in scenario_records:
            value = record.get("path") if isinstance(record, dict) else None
            if not isinstance(value, str) or artifacts.get(value) != record:
                scenario_valid = False
            else:
                scenario_paths.append(value)
    if evidence.get("scenario_evidence") != scenario_paths:
        scenario_valid = False
    if not scenario_valid:
        errors.append("scenario frozen evidence is incomplete or unbound")

    final_valid = (
        evidence.get("reproducible") is True
        and evidence.get("post_copy_hashes_equal") is True
        and archive_semantics
        and release_path is not None
        and evidence.get("archive_sha256") == _sha256(release_path)
        and evidence.get("unexpected_git_status") == []
    )
    samples = evidence.get("live_samples")
    if not isinstance(samples, list) or len(samples) != 3:
        final_valid = False
    else:
        for sample in samples:
            if sample != {
                "token_pids": [],
                "token_probe_error": None,
                "tracked_non_dead": {},
            }:
                final_valid = False
    if not final_valid:
        errors.append("G16 final evidence is incomplete or unhealthy")

    expected_artifact_paths = {
        value
        for value in (
            release_path_value,
            checksum_value,
            proof_value,
            sums_value,
            *[str(path) for path in distribution_paths],
            *scenario_paths,
        )
        if isinstance(value, str)
    }
    if set(artifacts) != expected_artifact_paths:
        errors.append("frozen artifact set does not exactly match the release proof")

    entries: dict[str, str] = {}
    manifest_valid = True
    if sums_path is not None and sums_path.is_file() and not sums_path.is_symlink():
        try:
            lines = sums_path.read_text(encoding="utf-8").splitlines()
        except (OSError, UnicodeDecodeError):
            lines = []
            manifest_valid = False
        for line in lines:
            match = re.fullmatch(r"([0-9a-f]{64})  ([^/\\]+)", line)
            if match is None or match.group(2) in entries:
                manifest_valid = False
                continue
            entries[match.group(2)] = match.group(1)
    else:
        manifest_valid = False
    expected: dict[str, str] = {}
    for path_value, record in artifacts.items():
        if path_value == sums_value:
            continue
        name = Path(path_value).name
        digest = record.get("sha256")
        if name in expected or not _is_digest(digest):
            manifest_valid = False
            continue
        expected[name] = digest
    if not manifest_valid or entries != expected:
        errors.append("SHA256SUMS does not exactly cover frozen artifacts")
    return errors


_SCENARIO_ACTIONS = {
    "G07": ("model-backend-disabled", "fresh-replay", "verify-replay-proof"),
    "G08": ("prepare", "equal-budget-evaluate", "held-out", "promote", "rollback", "verify-active"),
    "G11": ("init", "interrupt-live-run", "resume", "evaluate", "idempotent-repeat", "residual-probe"),
}

_SCENARIO_ARTIFACTS = {
    "G07": ("replay-proof",),
    "G08": ("preparation", "active-strategy", "strategy-history", "strategy-evaluation"),
    "G11": ("state",),
}


def _is_digest(value: object) -> bool:
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def _example_outputs_valid(
    *,
    summaries_equal: bool,
    semantics: bool,
    tree_hash_before: str | None,
    tree_hash_after: str | None,
    fresh_tree_hash: str | None,
) -> bool:
    """Require exact same-path idempotence plus an independently valid fresh run."""

    return (
        summaries_equal is True
        and semantics is True
        and all(
            _is_digest(value)
            for value in (tree_hash_before, tree_hash_after, fresh_tree_hash)
        )
        and tree_hash_before == tree_hash_after
    )


def _expected_interrupt_returncode(value: object) -> bool:
    """Accept a controlled signal in direct or conventional shell-normalized form."""

    return type(value) is int and value in {
        -signal.SIGTERM,
        -signal.SIGKILL,
        128 + signal.SIGTERM,
        128 + signal.SIGKILL,
    }


def _scenario_argv_valid(
    gate: str,
    action: str,
    argv: object,
    python: Path,
    project: Path,
    authority: dict[str, str],
) -> bool:
    """Match the exact production argv and every data-flow authority parameter."""

    if not isinstance(argv, list) or not all(isinstance(item, str) for item in argv):
        return False
    try:
        from scripts import release_scenarios

        source = getattr(release_scenarios, "__file__", None)
        if not isinstance(source, str) or Path(source).resolve() != Path(__file__).with_name(
            "release_scenarios.py"
        ).resolve():
            return False
        expected = release_scenarios.expected_scenario_argv(
            gate, action, python, project, authority
        )
    except (ImportError, KeyError, OSError, TypeError, ValueError):
        return False
    return argv == expected


def _production_strategy_evaluation(value: object) -> Any:
    """Parse with the StrategyEvaluation implementation shipped by this checkout."""

    source_root = Path(__file__).resolve().parents[1] / "src"
    source_value = str(source_root)
    inserted = source_value not in sys.path
    if inserted:
        sys.path.insert(0, source_value)
    try:
        from helix_harness import strategy as strategy_module

        module_file = getattr(strategy_module, "__file__", None)
        if not isinstance(module_file, str) or not Path(module_file).resolve().is_relative_to(
            source_root
        ):
            raise ValueError("strategy evaluation parser is not from the release checkout")
        return strategy_module.StrategyEvaluation.from_dict(value)
    finally:
        if inserted:
            sys.path.remove(source_value)


def _g08_strategy_binding(by_kind: dict[str, Path]) -> dict[str, str]:
    """Rebuild G08 evaluation authority from production types and frozen history."""

    preparation = json.loads(by_kind["preparation"].read_text(encoding="utf-8"))
    active = json.loads(by_kind["active-strategy"].read_text(encoding="utf-8"))
    evaluation_document = json.loads(
        by_kind["strategy-evaluation"].read_text(encoding="utf-8")
    )
    history_text = by_kind["strategy-history"].read_text(encoding="utf-8")
    history_lines = history_text.splitlines()
    if not history_lines or any(not line for line in history_lines):
        raise ValueError("G08 strategy history framing is invalid")
    history = [json.loads(line) for line in history_lines]
    if not isinstance(preparation, dict) or preparation.get("schema") != (
        "autorsi-strategy-release-preparation/1"
    ):
        raise ValueError("G08 strategy preparation is invalid")
    baseline = preparation.get("baseline_digest")
    proposal = preparation.get("proposal_digest")
    contract = preparation.get("contract_digest")
    if not all(_is_digest(value) for value in (baseline, proposal, contract)):
        raise ValueError("G08 strategy preparation digests are invalid")
    if active != {"schema": "autorsi-active-strategy/1", "digest": baseline}:
        raise ValueError("G08 active strategy does not prove exact rollback")
    evaluation = _production_strategy_evaluation(evaluation_document)
    if (
        evaluation.baseline_digest != baseline
        or evaluation.proposal_digest != proposal
        or evaluation.contract_digest != contract
        or not evaluation.results
        or {result.split for result in evaluation.results} != {"train", "heldout"}
        or len(
            {
                json.dumps(
                    dict(result.budget), sort_keys=True, separators=(",", ":")
                )
                for result in evaluation.results
            }
        )
        != 1
        or any(
            result.required_gate_regression
            or not result.proof_verified
            or not result.clean_replay
            or result.proposal_score < result.baseline_score
            for result in evaluation.results
        )
    ):
        raise ValueError("G08 production strategy evaluation is inconsistent")
    evaluation_digest = evaluation.digest()
    promotions = [
        item
        for item in history
        if isinstance(item, dict) and item.get("action") == "promote"
    ]
    rollbacks = [
        item
        for item in history
        if isinstance(item, dict) and item.get("action") == "rollback"
    ]
    if len(promotions) != 1 or any(
        promotions[0].get(name) != value
        for name, value in (
            ("from", baseline),
            ("to", proposal),
            ("evaluation", evaluation_digest),
        )
    ):
        raise ValueError("G08 promotion history is not bound to the evaluation")
    if len(rollbacks) != 1 or any(
        rollbacks[0].get(name) != value
        for name, value in (("from", proposal), ("to", baseline))
    ):
        raise ValueError("G08 rollback history is not exact")
    return {
        "baseline_digest": str(baseline),
        "proposal_digest": str(proposal),
        "contract_digest": str(contract),
        "evaluation_digest": evaluation_digest,
    }


def _scenario_artifact_semantics(gate: str, by_kind: dict[str, Path]) -> list[str]:
    errors: list[str] = []
    try:
        if gate == "G07":
            proof = json.loads(by_kind["replay-proof"].read_text(encoding="utf-8"))
            valid = (
                isinstance(proof, dict)
                and proof.get("schema") == "autorsi-replay-proof/1"
                and proof.get("verified") is True
                and isinstance(proof.get("candidate_id"), str)
                and bool(proof["candidate_id"])
                and all(_is_digest(proof.get(field)) for field in (
                    "original_proof_sha256", "manifest_sha256", "artifact_sha256", "evaluator_sha256"
                ))
                and all(
                    not isinstance(proof.get(field), bool)
                    and isinstance(proof.get(field), (int, float))
                    and math.isfinite(float(proof[field]))
                    for field in ("value", "reward")
                )
            )
        elif gate == "G11":
            state = json.loads(by_kind["state"].read_text(encoding="utf-8"))
            candidates = state.get("candidates") if isinstance(state, dict) else None
            identifiers = [item.get("id") for item in candidates] if isinstance(candidates, list) and all(isinstance(item, dict) for item in candidates) else []
            valid = (
                isinstance(state, dict)
                and state.get("status") == "completed"
                and all(isinstance(value, str) and value for value in identifiers)
                and len(identifiers) == len(set(identifiers)) == 3
            )
        else:
            valid = bool(_g08_strategy_binding(by_kind))
    except (
        ImportError,
        KeyError,
        OSError,
        UnicodeDecodeError,
        TypeError,
        ValueError,
        json.JSONDecodeError,
    ):
        valid = False
    if not valid:
        errors.append(f"{gate} scenario artifact semantics are invalid")
    return errors


def _scenario_authority(
    gate: str,
    document: dict[str, Any],
    scenario_path: Path,
    project: Path,
) -> tuple[dict[str, str], list[str]]:
    """Recompute canonical scenario inputs from fixed paths and semantic artifacts."""

    errors: list[str] = []
    details = document.get("details")
    if not isinstance(details, dict):
        return {}, [f"{gate} scenario authority details are missing"]
    root = scenario_path.parent
    expected_workspace = root / {
        "G07": "g07-fresh-workspace",
        "G08": "g08-controller-workspace",
        "G11": "g11-interrupt-workspace",
    }[gate]
    authority: dict[str, str] = {"workspace": str(expected_workspace)}
    if details.get("workspace") != authority["workspace"]:
        errors.append(f"{gate} scenario workspace authority mismatch")

    artifacts_value = document.get("artifacts")
    artifacts = (
        {
            item.get("kind"): Path(item["path"])
            for item in artifacts_value
            if isinstance(item, dict)
            and isinstance(item.get("kind"), str)
            and isinstance(item.get("path"), str)
        }
        if isinstance(artifacts_value, list)
        else {}
    )
    try:
        if gate == "G07":
            proof = json.loads(artifacts["replay-proof"].read_text(encoding="utf-8"))
            candidate = proof.get("candidate_id") if isinstance(proof, dict) else None
            replay_proof = details.get("replay_proof")
            if (
                not isinstance(candidate, str)
                or not candidate
                or details.get("candidate_id") != candidate
                or not isinstance(replay_proof, str)
                or not Path(replay_proof).is_relative_to(expected_workspace / "replays" / candidate)
                or Path(replay_proof).name != "replay-proof.json"
            ):
                errors.append("G07 scenario replay authority mismatch")
            else:
                authority.update(candidate_id=candidate, replay_proof=replay_proof)
        elif gate == "G08":
            preparation = json.loads(artifacts["preparation"].read_text(encoding="utf-8"))
            binding = _g08_strategy_binding(artifacts)
            expected_preparation = str(root / "g08-preparation.json")
            if not isinstance(preparation, dict):
                raise TypeError("preparation is not an object")
            authority["preparation_path"] = expected_preparation
            if details.get("preparation_path") != expected_preparation:
                errors.append("G08 scenario preparation authority mismatch")
            for name in (
                "baseline_digest",
                "proposal_digest",
                "contract_digest",
            ):
                value = binding[name]
                if details.get(name) != value:
                    errors.append(f"G08 scenario {name} authority mismatch")
                else:
                    authority[name] = value
            evaluation = binding["evaluation_digest"]
            if details.get("evaluation_digest") != evaluation:
                errors.append("G08 scenario evaluation authority mismatch")
            else:
                authority["evaluation_digest"] = evaluation
            if (
                preparation.get("project") != str(project)
                or preparation.get("workspace") != str(expected_workspace)
            ):
                errors.append("G08 preparation runtime authority mismatch")
            checkout = subprocess.run(
                ("git", "-C", str(project), "rev-parse", "HEAD"),
                capture_output=True,
                text=True,
                check=False,
                timeout=10,
            )
            if checkout.returncode != 0 or preparation.get("revision") != checkout.stdout.strip():
                errors.append("G08 preparation revision authority mismatch")
        else:
            expected = {
                "slow_backend": str(root / "g11-slow-backend.py"),
                "backend": str(project / "examples" / "counter" / "backend.py"),
            }
            for name, value in expected.items():
                if details.get(name) != value:
                    errors.append(f"G11 scenario {name} authority mismatch")
                authority[name] = value
    except (
        ImportError,
        KeyError,
        OSError,
        TypeError,
        ValueError,
        json.JSONDecodeError,
        subprocess.TimeoutExpired,
    ):
        errors.append(f"{gate} scenario authority artifact is malformed")
    return authority, errors


def _validate_scenario_evidence(
    gate: str,
    record: object,
    revision: object,
    *,
    project: Path | None = None,
    python: Path | None = None,
    lifecycle_token: str | None = None,
    outer_command: dict[str, Any] | None = None,
) -> list[str]:
    errors: list[str] = []
    if not isinstance(record, dict):
        return [f"{gate} scenario evidence is missing"]
    path_value = record.get("path")
    path = Path(path_value) if isinstance(path_value, str) else None
    if path is None or path.is_symlink() or not path.is_file():
        return [f"{gate} scenario evidence is not a regular file"]
    if record.get("sha256") != _sha256(path):
        return [f"{gate} scenario evidence digest mismatch"]
    metadata = path.stat(follow_symlinks=False)
    if record.get("size") != metadata.st_size or record.get("mode") != stat.S_IMODE(metadata.st_mode):
        errors.append(f"{gate} scenario evidence metadata mismatch")
    if stat.S_IMODE(metadata.st_mode) != 0o444 or metadata.st_nlink != 1:
        errors.append(f"{gate} scenario evidence is not a unique read-only snapshot")
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return [f"{gate} scenario evidence is malformed"]
    if (
        not isinstance(document, dict)
        or document.get("schema") != SCENARIO_SCHEMA
        or document.get("gate") != gate
        or document.get("decision") != "PASS"
        or document.get("revision") != revision
    ):
        errors.append(f"{gate} scenario identity or decision mismatch")
        errors.append(f"{gate} scenario canonical command identity is invalid")
        errors.append(f"{gate} scenario artifact semantics are invalid")
        if isinstance(document, dict):
            actions = document.get("actions")
            if (
                not isinstance(actions, list)
                or not all(isinstance(action, str) for action in actions)
                or len(actions) != len(set(actions))
                or document.get("schema") != SCENARIO_SCHEMA
            ):
                errors.append(f"{gate} scenario actions are incomplete")
            malformed_commands = document.get("commands")
            for command in malformed_commands if isinstance(malformed_commands, list) else []:
                if not isinstance(command, dict) or not isinstance(command.get("log"), str):
                    continue
                command_log = Path(command["log"])
                if (
                    command_log.is_symlink()
                    or not command_log.is_file()
                    or command.get("log_sha256") != _sha256(command_log)
                ):
                    errors.append(f"{gate} scenario command log digest mismatch")
            malformed_artifacts = document.get("artifacts")
            for artifact in malformed_artifacts if isinstance(malformed_artifacts, list) else []:
                if not isinstance(artifact, dict) or not isinstance(artifact.get("path"), str):
                    continue
                artifact_path = Path(artifact["path"])
                if (
                    artifact_path.is_symlink()
                    or not artifact_path.is_file()
                    or artifact.get("sha256") != _sha256(artifact_path)
                ):
                    errors.append(f"{gate} scenario artifact digest mismatch")
        return errors
    if project is None:
        project_value = document.get("project")
        project = Path(project_value) if isinstance(project_value, str) else None
    if python is None:
        python_value = document.get("python")
        python = Path(python_value) if isinstance(python_value, str) else None
    if (
        project is None
        or python is None
        or document.get("project") != str(project)
        or document.get("python") != str(python)
    ):
        errors.append(f"{gate} scenario canonical command runtime binding mismatch")
    scenario_identity = document.get("process_identity")
    expected_scenario_identity = (
        outer_command.get("process_identity") if isinstance(outer_command, dict) else None
    )
    if scenario_identity != expected_scenario_identity or not _valid_process_identity(
        scenario_identity,
        pid=outer_command.get("pid") if isinstance(outer_command, dict) else None,
        argv=outer_command.get("argv") if isinstance(outer_command, dict) else None,
        cwd=outer_command.get("cwd") if isinstance(outer_command, dict) else None,
    ):
        errors.append(f"{gate} scenario outer process identity mismatch")
    scenario_pid = scenario_identity.get("pid") if isinstance(scenario_identity, dict) else None
    authority, authority_errors = (
        _scenario_authority(gate, document, path, project)
        if project is not None
        else ({}, [f"{gate} scenario authority project is missing"])
    )
    errors.extend(authority_errors)
    actions = document.get("actions")
    required = _SCENARIO_ACTIONS[gate]
    if (
        not isinstance(actions, list)
        or not all(isinstance(action, str) for action in actions)
        or actions != list(required)
    ):
        errors.append(f"{gate} scenario actions are incomplete")
    scenario_commands_value = document.get("commands")
    scenario_commands: dict[str, dict[str, Any]] = {}
    if not isinstance(scenario_commands_value, list) or not scenario_commands_value:
        errors.append(f"{gate} scenario commands are missing")
    else:
        for index, command in enumerate(scenario_commands_value, start=1):
            if not isinstance(command, dict):
                errors.append(f"{gate} scenario command is malformed")
                continue
            identifier = command.get("id")
            action = command.get("action")
            expected_action = required[index - 1] if index <= len(required) else None
            if (
                identifier != f"{gate}-S{index:02d}"
                or identifier in scenario_commands
                or command.get("gate") != gate
                or action != expected_action
            ):
                errors.append(f"{gate} scenario command identity is invalid")
                continue
            scenario_commands[identifier] = command
            expected_environment = {
                "pythonpath": str(project / "src") if project is not None else None,
                "python_dont_write_bytecode": "1",
                "model_backend": "disabled",
                "model_credentials_present": [],
                "lifecycle_token": lifecycle_token,
            }
            observed_environment = command.get("environment")
            token_valid = (
                isinstance(observed_environment, dict)
                and isinstance(observed_environment.get("lifecycle_token"), str)
                and re.fullmatch(r"autorsi-acceptance-[0-9a-f]{32}", observed_environment["lifecycle_token"])
                is not None
            )
            if lifecycle_token is None and isinstance(observed_environment, dict):
                expected_environment["lifecycle_token"] = observed_environment.get("lifecycle_token")
            if (
                project is None
                or python is None
                or command.get("cwd") != str(project)
                or observed_environment != expected_environment
                or not token_valid
                or not _scenario_argv_valid(
                    gate,
                    str(action),
                    command.get("argv"),
                    python,
                    project,
                    authority,
                )
            ):
                errors.append(f"{gate} scenario canonical command {identifier} mismatch")
            log_value = command.get("log")
            log_path = Path(log_value) if isinstance(log_value, str) else None
            if log_path is None or log_path.is_symlink() or not log_path.is_file():
                errors.append(f"{gate} scenario command log is missing")
                continue
            if command.get("log_sha256") != _sha256(log_path):
                errors.append(f"{gate} scenario command log digest mismatch")
                continue
            try:
                log = json.loads(log_path.read_text(encoding="utf-8"))
            except (OSError, UnicodeDecodeError, json.JSONDecodeError):
                errors.append(f"{gate} scenario command log is malformed")
                continue
            metadata = log_path.stat(follow_symlinks=False)
            if (
                command.get("log_size") != metadata.st_size
                or command.get("log_mode") != stat.S_IMODE(metadata.st_mode)
                or stat.S_IMODE(metadata.st_mode) != 0o444
                or metadata.st_nlink != 1
            ):
                errors.append(f"{gate} scenario command log is not a unique read-only snapshot")
            bound_fields = set(command) - {"log", "log_sha256", "log_size", "log_mode"}
            if not isinstance(log, dict) or set(log) != bound_fields | {"stdout", "stderr"} or not all(
                log.get(field) == command.get(field) for field in bound_fields
            ):
                errors.append(f"{gate} scenario command log binding mismatch")
            if not isinstance(log.get("stdout"), str) or not isinstance(log.get("stderr"), str):
                errors.append(f"{gate} scenario command log streams are malformed")
            elif (
                command.get("stdout_sha256") != hashlib.sha256(log["stdout"].encode()).hexdigest()
                or command.get("stderr_sha256") != hashlib.sha256(log["stderr"].encode()).hexdigest()
            ):
                errors.append(f"{gate} scenario command stream digest mismatch")
            pid = command.get("pid")
            duration = command.get("duration_seconds")
            timeout_seconds = command.get("timeout_seconds")
            if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
                errors.append(f"{gate} scenario canonical command PID is invalid")
            if not _valid_process_identity(
                command.get("process_identity"),
                pid=pid,
                parent_pid=scenario_pid,
                argv=command.get("argv"),
                cwd=command.get("cwd"),
                process_group=pid,
            ):
                errors.append(f"{gate} scenario command process identity is invalid")
            if (
                isinstance(duration, bool)
                or not isinstance(duration, (int, float))
                or not math.isfinite(float(duration))
                or float(duration) < 0
                or isinstance(timeout_seconds, bool)
                or not isinstance(timeout_seconds, (int, float))
                or not math.isfinite(float(timeout_seconds))
                or float(timeout_seconds) <= 0
                or float(duration) > float(timeout_seconds) + 5.0
            ):
                errors.append(f"{gate} scenario canonical command duration is invalid")
            interrupted = (
                gate == "G11"
                and action == "interrupt-live-run"
                and command.get("expected_interrupt") is True
                and isinstance(log, dict)
                and log.get("expected_interrupt") is True
                and _expected_interrupt_returncode(command.get("returncode"))
                and isinstance(command.get("observed_backend_pid"), int)
                and command.get("observed_backend_pid") > 0
                and command.get("init_returncode") == 0
            )
            if command.get("spawn_error") is not None or command.get("timed_out") is not False or (
                command.get("returncode") != 0 and not interrupted
            ):
                errors.append(f"{gate} scenario command did not pass")

    steps = document.get("steps")
    if not isinstance(steps, list) or not steps:
        errors.append(f"{gate} scenario command steps are missing")
    else:
        expected_steps = [
            {"action": action, "command_id": f"{gate}-S{index:02d}"}
            for index, action in enumerate(required, start=1)
        ]
        if steps != expected_steps:
            errors.append(f"{gate} scenario command actions are incomplete")
    scenario_artifacts = document.get("artifacts")
    if not isinstance(scenario_artifacts, list) or not scenario_artifacts:
        errors.append(f"{gate} scenario artifacts are missing")
    else:
        artifact_paths: set[str] = set()
        by_kind: dict[str, Path] = {}
        for artifact in scenario_artifacts:
            if not isinstance(artifact, dict):
                errors.append(f"{gate} scenario artifact is malformed")
                continue
            path_value = artifact.get("path")
            path = Path(path_value) if isinstance(path_value, str) else None
            if path is None or path_value in artifact_paths:
                errors.append(f"{gate} scenario artifact path is invalid or duplicated")
                continue
            artifact_paths.add(path_value)
            kind = artifact.get("kind")
            if not isinstance(kind, str) or kind in by_kind:
                errors.append(f"{gate} scenario artifact kind is invalid or duplicated")
                continue
            by_kind[kind] = path
            if path.is_symlink() or not path.is_file():
                errors.append(f"{gate} scenario artifact is not a regular file")
                continue
            if artifact.get("size") != path.stat().st_size:
                errors.append(f"{gate} scenario artifact size mismatch")
            if artifact.get("sha256") != _sha256(path):
                errors.append(f"{gate} scenario artifact digest mismatch")
            metadata = path.stat(follow_symlinks=False)
            if artifact.get("mode") != stat.S_IMODE(metadata.st_mode):
                errors.append(f"{gate} scenario artifact mode mismatch")
            if stat.S_IMODE(metadata.st_mode) != 0o444 or metadata.st_nlink != 1:
                errors.append(f"{gate} scenario artifact is not a unique read-only snapshot")
        if tuple(by_kind) != _SCENARIO_ARTIFACTS[gate]:
            errors.append(f"{gate} scenario artifact semantics set is invalid")
        else:
            errors.extend(_scenario_artifact_semantics(gate, by_kind))
    invariants = document.get("invariants")
    expected_invariants: dict[str, Any] = {
        "G07": {"model_backend_calls": 0, "fresh_replay": True, "proof_verified": True},
        "G08": {"no_regression": True, "rollback_exact": True},
        "G11": {
            "unique_candidate_ids": True,
            "state_unchanged_after_idempotent": True,
            "residual_pids": [],
        },
    }[gate]
    if not isinstance(invariants, dict) or any(
        invariants.get(key) != value for key, value in expected_invariants.items()
    ):
        errors.append(f"{gate} scenario invariants did not pass")
    return errors


class ReleaseAcceptanceRunner:
    def __init__(
        self,
        project: Path,
        evidence: Path,
        final_archive: Path,
        *,
        python: Path | None = None,
    ) -> None:
        self.project = project.resolve()
        self.evidence = evidence.resolve()
        self.final_archive = final_archive.resolve()
        self.python = (python or Path(sys.executable)).absolute()
        self.logs = self.evidence / "logs"
        self.commands: list[dict[str, Any]] = []
        self.tracked_pids: list[int] = []
        self._last_lifecycle_before_cleanup: list[int] = []
        self.lifecycle_token = f"autorsi-acceptance-{uuid.uuid4().hex}"
        self.process_identity = _process_identity(
            os.getpid(),
            (str(self.python), *sys.argv),
            Path.cwd(),
            parent_pid=os.getppid(),
        )
        self.environment = os.environ.copy()
        for key in MODEL_ENVIRONMENT_KEYS:
            self.environment.pop(key, None)
        self.environment["PYTHONDONTWRITEBYTECODE"] = "1"
        self.environment["PYTHONPATH"] = str(self.project / "src")

    def _run(
        self,
        label: str,
        argv: Sequence[str | Path],
        *,
        gate: str | None = None,
        cwd: Path | None = None,
        timeout: float = 600.0,
        environment: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        command = tuple(str(value) for value in argv)
        inferred = re.match(r"^(g[0-9]{2})-", label.lower())
        gate = gate or (inferred.group(1).upper() if inferred else None)
        if gate not in REQUIRED_GATES:
            raise ValueError("every release command must belong to exactly one G01-G16 gate")
        started = time.monotonic()
        started_at = _now()
        effective_cwd = (cwd or self.project).resolve()
        effective_environment = dict(environment or self.environment)
        effective_environment["AUTORSI_ACCEPTANCE_LIFECYCLE"] = self.lifecycle_token
        effective_environment["AUTORSI_ACCEPTANCE_PROCESS_STARTED_AT"] = started_at
        self.logs.mkdir(parents=True, exist_ok=True)
        stdout_handle = tempfile.NamedTemporaryFile(
            prefix=f".{label}-stdout-", suffix=".tmp", dir=self.logs, delete=False
        )
        stderr_handle = tempfile.NamedTemporaryFile(
            prefix=f".{label}-stderr-", suffix=".tmp", dir=self.logs, delete=False
        )
        stdout_path = Path(stdout_handle.name)
        stderr_path = Path(stderr_handle.name)
        process: subprocess.Popen[bytes] | None = None
        spawn_error: str | None = None
        returncode = 126
        timed_out = False
        try:
            try:
                process = subprocess.Popen(
                    command,
                    cwd=effective_cwd,
                    env=effective_environment,
                    stdout=stdout_handle,
                    stderr=stderr_handle,
                    start_new_session=True,
                )
                self.tracked_pids.append(process.pid)
                try:
                    process.wait(timeout=timeout)
                except subprocess.TimeoutExpired:
                    timed_out = True
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    except PermissionError as exc:
                        spawn_error = f"PermissionError: {exc}"
                    try:
                        process.wait(timeout=1.0)
                    except subprocess.TimeoutExpired:
                        spawn_error = spawn_error or "TimeoutExpired: process remained live after kill"
                    returncode = (
                        int(process.returncode)
                        if isinstance(process.returncode, int)
                        else 124
                    )
                else:
                    returncode = int(process.returncode)
            except OSError as exc:
                spawn_error = f"{type(exc).__name__}: {exc}"
        finally:
            stdout_handle.close()
            stderr_handle.close()
        lifecycle_after_cleanup, lifecycle_probe_error = self._cleanup_lifecycle_processes()
        lifecycle_before_cleanup = list(self._last_lifecycle_before_cleanup)
        try:
            stdout = stdout_path.read_text(encoding="utf-8", errors="replace")
            stderr = stderr_path.read_text(encoding="utf-8", errors="replace")
        finally:
            stdout_path.unlink(missing_ok=True)
            stderr_path.unlink(missing_ok=True)
        duration = time.monotonic() - started
        log_path = self.logs / f"{len(self.commands) + 1:03d}-{label}.log"
        identifier = f"C{len(self.commands) + 1:03d}"
        record = {
            "id": identifier,
            "gate": gate,
            "label": label,
            "argv": list(command),
            "cwd": str(effective_cwd),
            "pid": process.pid if process is not None else None,
            "returncode": returncode,
            "timed_out": timed_out,
            "spawn_error": spawn_error,
            "timeout_seconds": float(timeout),
            "duration_seconds": round(duration, 6),
            "environment": _environment_record(effective_environment),
            "lifecycle_before_cleanup": lifecycle_before_cleanup,
            "lifecycle_after_cleanup": lifecycle_after_cleanup,
            "lifecycle_probe_error": lifecycle_probe_error,
            "stdout_sha256": hashlib.sha256(stdout.encode()).hexdigest(),
            "stderr_sha256": hashlib.sha256(stderr.encode()).hexdigest(),
            "process_identity": (
                _process_identity(
                    process.pid,
                    command,
                    effective_cwd,
                    parent_pid=self.process_identity["pid"],
                    started_at=started_at,
                )
                if process is not None
                else None
            ),
        }
        log_path.write_text(
            json.dumps({**record, "stdout": stdout, "stderr": stderr}, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        log_path.chmod(0o444)
        record.update(log=str(log_path), log_sha256=_sha256(log_path))
        self.commands.append(record)
        return record

    def _lifecycle_processes(self) -> tuple[list[int], str | None]:
        """Find every live process carrying this runner's unique environment token."""

        try:
            result = subprocess.run(
                ("ps", "eww", "-axo", "pid=,command="),
                capture_output=True,
                text=True,
                check=False,
                timeout=10,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            return [], f"{type(exc).__name__}: {exc}"
        if result.returncode != 0:
            return [], f"ps exited {result.returncode}: {result.stderr.strip()}"
        marker = f"AUTORSI_ACCEPTANCE_LIFECYCLE={self.lifecycle_token}"
        pids: list[int] = []
        for line in result.stdout.splitlines():
            if marker not in line:
                continue
            fields = line.strip().split(maxsplit=1)
            if fields and fields[0].isdigit():
                pid = int(fields[0])
                if pid != os.getpid() and _process_state(pid) != "dead":
                    pids.append(pid)
        return sorted(set(pids)), None

    def _cleanup_lifecycle_processes(self) -> tuple[list[int], str | None]:
        pids, error = self._lifecycle_processes()
        self._last_lifecycle_before_cleanup = list(pids)
        if error is not None:
            return [], error
        for sig in (signal.SIGTERM, signal.SIGKILL):
            for pid in pids:
                if _process_state(pid) == "dead":
                    continue
                try:
                    os.kill(pid, sig)
                except ProcessLookupError:
                    pass
                except PermissionError:
                    error = f"PermissionError probing or killing PID {pid}"
            deadline = time.monotonic() + 1.0
            while time.monotonic() < deadline:
                live = [pid for pid in pids if _process_state(pid) != "dead"]
                if not live:
                    break
                time.sleep(0.02)
        residual, probe_error = self._lifecycle_processes()
        return residual, error or probe_error

    @staticmethod
    def _passed(*records: dict[str, Any]) -> bool:
        return bool(records) and all(
            record["returncode"] == 0 and record["timed_out"] is False
            and record.get("spawn_error") is None
            and record.get("lifecycle_before_cleanup") == []
            and record.get("lifecycle_after_cleanup") == []
            and record.get("lifecycle_probe_error") is None
            for record in records
        )

    def _unittest(self, label: str, python: Path, modules: Sequence[str]) -> dict[str, Any]:
        return self._run(
            label,
            (python, "-m", "unittest", *modules),
            timeout=900.0,
        )

    def _new_venv(
        self,
        name: str,
        gate: str,
        *,
        build: bool = False,
    ) -> tuple[Path, list[dict[str, Any]]]:
        root = self.evidence / "venvs" / name
        create = self._run(
            f"{gate.lower()}-{name}-create-venv",
            (self.python, "-m", "venv", root),
            gate=gate,
            timeout=180.0,
        )
        python = root / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
        requirements = [DEPENDENCY]
        if build:
            requirements.append("build>=1,<2")
        install = self._run(
            f"{gate.lower()}-{name}-dependencies",
            (
                python,
                "-m",
                "pip",
                "install",
                "--disable-pip-version-check",
                "--no-input",
                *requirements,
            ),
            gate=gate,
            timeout=300.0,
        )
        return python, [create, install]

    def _gate(self, passed: bool, **evidence: Any) -> dict[str, Any]:
        command_records = evidence.pop("commands", [])
        evidence["command_ids"] = [record["id"] for record in command_records]
        return {"decision": "PASS" if passed else "FAIL", "evidence": evidence}

    @staticmethod
    def _log_document(record: dict[str, Any]) -> dict[str, Any]:
        return json.loads(Path(record["log"]).read_text(encoding="utf-8"))

    def _extract_archive(
        self,
        gate: str,
        label: str,
        archive: Path,
        destination: Path,
    ) -> tuple[dict[str, Any], Path]:
        program = (
            "import pathlib,sys,zipfile;"
            "a=pathlib.Path(sys.argv[1]);d=pathlib.Path(sys.argv[2]);"
            "assert not d.exists();d.mkdir(parents=True);"
            "z=zipfile.ZipFile(a);z.extractall(d);"
            "roots={p.parts[0] for p in map(pathlib.PurePosixPath,z.namelist()) if p.parts};"
            "assert roots=={'AutoRSI-v0.1.0'}"
        )
        record = self._run(
            label,
            (self.python, "-c", program, archive, destination),
            gate=gate,
            timeout=120.0,
        )
        return record, destination / "AutoRSI-v0.1.0"

    def _initialize_checkout(self, gate: str, name: str, root: Path) -> list[dict[str, Any]]:
        records: list[dict[str, Any]] = []
        commands = (
            ("init", ("git", "init", "--quiet")),
            ("config-name", ("git", "config", "user.name", "AutoRSI Acceptance")),
            ("config-email", ("git", "config", "user.email", "acceptance@invalid.example")),
            ("add", ("git", "add", "--all")),
            ("commit", ("git", "commit", "--quiet", "-m", "frozen release input")),
        )
        for suffix, argv in commands:
            records.append(
                self._run(
                    f"{gate.lower()}-{name}-git-{suffix}",
                    argv,
                    gate=gate,
                    cwd=root,
                    timeout=120.0,
                )
            )
        return records

    def _scenario(
        self,
        gate: str,
        *,
        examples: Path | None = None,
    ) -> tuple[dict[str, Any], dict[str, Any] | None]:
        scenario = self.evidence / "scenarios" / f"{gate.lower()}.json"
        scenario_project = (
            self.evidence / "cold-checkouts" / "cold-1" / "AutoRSI-v0.1.0"
        )
        scenario_python = self.evidence / "venvs" / "cold-1" / (
            "Scripts/python.exe" if os.name == "nt" else "bin/python"
        )
        scenario_environment = {
            key: value for key, value in self.environment.items() if key != "PYTHONPATH"
        }
        argv: list[str | Path] = [
            scenario_python,
            scenario_project / "scripts/release_scenarios.py",
            "--gate",
            gate,
            "--project",
            scenario_project,
            "--release-revision",
            self._revision(),
            "--output",
            scenario,
        ]
        if examples is not None:
            argv.extend(("--examples", examples))
        record = self._run(
            f"{gate.lower()}-scenario",
            argv,
            gate=gate,
            cwd=scenario_project,
            environment=scenario_environment,
            timeout=600.0,
        )
        scenario_record: dict[str, Any] | None = None
        if scenario.is_file() and not scenario.is_symlink():
            scenario_record = self._artifact_record(scenario)
        return record, scenario_record

    @staticmethod
    def _artifact_record(path: Path) -> dict[str, Any]:
        if path.is_symlink() or not path.is_file():
            raise ValueError(f"frozen artifact is not a regular file: {path}")
        mode = path.stat(follow_symlinks=False).st_mode & 0o7777
        if mode & 0o002:
            raise ValueError(f"frozen artifact is world-writable: {path}")
        return {
            "path": str(path),
            "sha256": _sha256(path),
            "size": path.stat(follow_symlinks=False).st_size,
            "mode": mode,
        }

    def run(self) -> dict[str, Any]:
        """Execute G01-G16 from final-archive bytes and freeze only after post-copy checks."""

        if not self.project.is_dir():
            raise ValueError("project must be an existing directory")
        if self.evidence.exists() and any(self.evidence.iterdir()):
            raise FileExistsError("acceptance evidence directory must be new or empty")
        self.logs.mkdir(parents=True, exist_ok=True)
        started_at = self.process_identity["started_at"]
        revision = self._revision()
        gates: dict[str, dict[str, Any]] = {}
        clean_environment = {
            key: value for key, value in self.environment.items() if key != "PYTHONPATH"
        }

        identity = self._run(
            "g01-identity",
            (
                self.python,
                "-c",
                "import autorsi,pathlib,tomllib;"
                "p=tomllib.loads(pathlib.Path('pyproject.toml').read_text());"
                "assert autorsi.__version__=='0.1.0';"
                "assert p['project']['name']=='autorsi';"
                "assert p['project']['version']=='0.1.0'",
            ),
            timeout=60.0,
        )
        cli_help = self._run(
            "g01-cli-help", (self.python, "-m", "autorsi", "--help"), timeout=60.0
        )
        gates["G01"] = self._gate(
            self._passed(identity, cli_help), commands=[identity, cli_help]
        )
        for gate, modules in FOCUSED_MODULES.items():
            result = self._unittest(f"{gate.lower()}-focused", self.python, modules)
            gates[gate] = self._gate(
                self._passed(result), modules=list(modules), commands=[result]
            )

        first_archive = self.evidence / "release-build-a" / "AutoRSI-v0.1.0-github.zip"
        second_archive = self.evidence / "release-build-b" / "AutoRSI-v0.1.0-github.zip"
        build_a = self._run(
            "g16-release-build-a",
            (self.python, "scripts/build_release.py", "--root", self.project, "--output", first_archive),
            timeout=180.0,
        )
        build_b = self._run(
            "g16-release-build-b",
            (self.python, "scripts/build_release.py", "--root", self.project, "--output", second_archive),
            timeout=180.0,
        )
        reproducible = (
            self._passed(build_a, build_b)
            and first_archive.is_file()
            and second_archive.is_file()
            and _sha256(first_archive) == _sha256(second_archive)
        )
        tree_scan = self._run(
            "g15-git-public-tree",
            (self.python, "scripts/scan_release.py", "--git-public-tree", self.project),
            timeout=120.0,
        )
        archive_scans = [
            self._run(
                f"g15-release-archive-{suffix}",
                (self.python, "scripts/scan_release.py", "--archive", archive),
                timeout=120.0,
            )
            for suffix, archive in (("a", first_archive), ("b", second_archive))
        ]

        checkout_roots: list[Path] = []
        cold_pythons: list[Path] = []
        cold_records: list[dict[str, Any]] = []
        cold_counts: list[int] = []
        cold_status_clean: list[bool] = []
        for index, archive in enumerate((first_archive, second_archive), start=1):
            extracted, checkout = self._extract_archive(
                "G12",
                f"g12-extract-cold-{index}",
                archive,
                self.evidence / "cold-checkouts" / f"cold-{index}",
            )
            checkout_roots.append(checkout)
            initialization = self._initialize_checkout("G12", f"cold-{index}", checkout)
            python, setup = self._new_venv(f"cold-{index}", "G12")
            cold_pythons.append(python)
            installed = self._run(
                f"g12-install-project-cold-{index}",
                (
                    python,
                    "-m",
                    "pip",
                    "install",
                    "--disable-pip-version-check",
                    "--no-input",
                    "--no-deps",
                    checkout,
                ),
                cwd=self.evidence,
                environment=clean_environment,
                timeout=600.0,
            )
            full = self._run(
                f"g12-full-cold-{index}",
                (
                    python,
                    "-W",
                    "error",
                    "-m",
                    "unittest",
                    "discover",
                    "-s",
                    "tests",
                    "-p",
                    "test*.py",
                ),
                cwd=checkout,
                environment=clean_environment,
                timeout=1200.0,
            )
            status = self._run(
                f"g12-cold-{index}-git-status",
                ("git", "status", "--porcelain=v1", "--untracked-files=all"),
                cwd=checkout,
                timeout=30.0,
            )
            cold_records.extend((extracted, *initialization, *setup, installed, full, status))
            streams = self._log_document(full)
            match = re.search(r"Ran (\d+) tests?", streams["stdout"] + streams["stderr"])
            cold_counts.append(int(match.group(1)) if match else 0)
            cold_status_clean.append(not self._log_document(status)["stdout"].strip())
        gates["G12"] = self._gate(
            self._passed(*cold_records)
            and len(set(cold_counts)) == 1
            and cold_counts[0] > 0
            and all(cold_status_clean),
            test_counts=cold_counts,
            warnings_as_errors=True,
            clean_checkouts=cold_status_clean,
            archive_sha256=[_sha256(path) for path in (first_archive, second_archive)]
            if reproducible
            else [],
            commands=cold_records,
        )

        example_root = self.evidence / "example-runs"
        first_output, second_output = example_root / "cold-a", example_root / "cold-b"
        example_records: list[dict[str, Any]] = []
        example_records.append(
            self._run(
                "g10-examples-cold-a",
                (
                    cold_pythons[0],
                    checkout_roots[0] / "scripts/run_examples.py",
                    "--all",
                    "--output",
                    first_output,
                ),
                cwd=checkout_roots[0],
                environment=clean_environment,
                timeout=300.0,
            )
        )
        first_before = _tree_hash(first_output) if first_output.is_dir() else None
        example_records.append(
            self._run(
                "g10-examples-idempotent",
                (
                    cold_pythons[0],
                    checkout_roots[0] / "scripts/run_examples.py",
                    "--all",
                    "--output",
                    first_output,
                ),
                cwd=checkout_roots[0],
                environment=clean_environment,
                timeout=60.0,
            )
        )
        first_after = _tree_hash(first_output) if first_output.is_dir() else None
        example_records.append(
            self._run(
                "g10-examples-cold-b",
                (
                    cold_pythons[1],
                    checkout_roots[1] / "scripts/run_examples.py",
                    "--all",
                    "--output",
                    second_output,
                ),
                cwd=checkout_roots[1],
                environment=clean_environment,
                timeout=300.0,
            )
        )
        second_hash = _tree_hash(second_output) if second_output.is_dir() else None
        summary: dict[str, Any] = {}
        summaries_equal = False
        try:
            first_bytes = (first_output / "summary.json").read_bytes()
            second_bytes = (second_output / "summary.json").read_bytes()
            summaries_equal = first_bytes == second_bytes
            summary = json.loads(first_bytes)
        except (OSError, json.JSONDecodeError):
            pass
        examples = summary.get("examples", []) if isinstance(summary, dict) else []
        semantics = (
            isinstance(examples, list)
            and len(examples) == 3
            and all(isinstance(item, dict) and item.get("status") == "candidate_ready" for item in examples)
            and summary.get("operator_coverage") == ["draft", "debug", "improve", "crossover"]
        )
        gates["G10"] = self._gate(
            self._passed(*example_records)
            and _example_outputs_valid(
                summaries_equal=summaries_equal,
                semantics=semantics,
                tree_hash_before=first_before,
                tree_hash_after=first_after,
                fresh_tree_hash=second_hash,
            ),
            summaries_equal=summaries_equal,
            tree_hash_before=first_before,
            tree_hash_after=first_after,
            fresh_tree_hash=second_hash,
            commands=example_records,
        )

        scenario_frozen_paths: list[Path] = []
        for scenario_gate in ("G07", "G08", "G11"):
            command, scenario = self._scenario(
                scenario_gate, examples=first_output if scenario_gate == "G07" else None
            )
            scenario_errors = (
                _validate_scenario_evidence(
                    scenario_gate,
                    scenario,
                    revision,
                    project=checkout_roots[0],
                    python=cold_pythons[0],
                    lifecycle_token=self.lifecycle_token,
                    outer_command=command,
                )
                if scenario is not None
                else [f"{scenario_gate} scenario evidence is missing"]
            )
            gates[scenario_gate] = self._gate(
                self._passed(command) and not scenario_errors,
                scenario=scenario,
                scenario_validation_errors=scenario_errors,
                commands=[command],
            )
            if scenario is not None:
                scenario_path = Path(scenario["path"])
                scenario_frozen_paths.append(scenario_path)
                try:
                    scenario_document = json.loads(scenario_path.read_text(encoding="utf-8"))
                except (OSError, json.JSONDecodeError):
                    scenario_document = {}
                if isinstance(scenario_document, dict):
                    scenario_frozen_paths.extend(
                        Path(item["log"])
                        for item in scenario_document.get("commands", [])
                        if isinstance(item, dict) and isinstance(item.get("log"), str)
                    )
                    scenario_frozen_paths.extend(
                        Path(item["path"])
                        for item in scenario_document.get("artifacts", [])
                        if isinstance(item, dict) and isinstance(item.get("path"), str)
                    )

        build_python, build_setup = self._new_venv("build", "G13", build=True)
        distribution_root = self.evidence / "dist"
        built_dist = self._run(
            "g13-build-distributions",
            (build_python, "-m", "build", "--outdir", distribution_root, checkout_roots[0]),
            cwd=checkout_roots[0],
            environment=clean_environment,
            timeout=600.0,
        )
        scanned_dist = self._run(
            "g13-scan-distributions",
            (build_python, checkout_roots[0] / "scripts/scan_release.py", "--dist", distribution_root),
            cwd=checkout_roots[0],
            environment=clean_environment,
            timeout=120.0,
        )
        privacy_dist_scan = self._run(
            "g15-built-distributions",
            (build_python, checkout_roots[0] / "scripts/scan_release.py", "--dist", distribution_root),
            cwd=checkout_roots[0],
            environment=clean_environment,
            timeout=120.0,
        )
        wheels = sorted(distribution_root.glob("*.whl"))
        sdists = sorted(distribution_root.glob("*.tar.gz"))
        package_records = [*build_setup, built_dist, scanned_dist]
        for kind, artifact in (
            ("wheel", wheels[0] if len(wheels) == 1 else None),
            ("sdist", sdists[0] if len(sdists) == 1 else None),
        ):
            if artifact is None:
                continue
            install_python, setup = self._new_venv(f"install-{kind}", "G13")
            installed = self._run(
                f"g13-install-{kind}",
                (
                    install_python,
                    "-m",
                    "pip",
                    "install",
                    "--disable-pip-version-check",
                    "--no-input",
                    artifact,
                ),
                cwd=self.evidence,
                environment=clean_environment,
                timeout=600.0,
            )
            smoke = self._run(
                f"g13-smoke-{kind}",
                (
                    install_python,
                    "-c",
                    "import autorsi,helix_harness,open_verify;assert autorsi.__version__=='0.1.0'",
                ),
                cwd=self.evidence,
                environment=clean_environment,
                timeout=60.0,
            )
            cli = self._run(
                f"g13-cli-{kind}",
                (install_python, "-m", "autorsi", "--help"),
                cwd=self.evidence,
                environment=clean_environment,
                timeout=60.0,
            )
            package_records.extend((*setup, installed, smoke, cli))
        gates["G13"] = self._gate(
            len(wheels) == len(sdists) == 1 and self._passed(*package_records),
            wheel=wheels[0].name if len(wheels) == 1 else None,
            sdist=sdists[0].name if len(sdists) == 1 else None,
            built_from_archive_sha256=_sha256(first_archive) if first_archive.is_file() else None,
            commands=package_records,
        )

        release_contract = self._unittest(
            "g14-release-contract",
            self.python,
            ("tests.test_release", "tests.test_release_review", "tests.test_documentation"),
        )
        gates["G14"] = self._gate(
            self._passed(release_contract), commands=[release_contract]
        )
        gates["G15"] = self._gate(
            self._passed(tree_scan, *archive_scans, privacy_dist_scan),
            commands=[tree_scan, *archive_scans, privacy_dist_scan],
        )

        preliminary_pass = set(gates) == set(REQUIRED_GATES) - {"G16"} and all(
            gate["decision"] == "PASS" for gate in gates.values()
        )
        artifacts: list[dict[str, Any]] = []
        freeze_commands = [build_a, build_b]
        freeze_passed = False
        freeze_evidence: dict[str, Any] = {
            "reproducible": reproducible,
            "archive_sha256": _sha256(first_archive) if first_archive.is_file() else None,
            "post_copy_hashes_equal": False,
            "live_samples": [],
            "unexpected_git_status": [],
        }
        if preliminary_pass:
            self.final_archive.parent.mkdir(parents=True, exist_ok=True)
            self._atomic_copy(first_archive, self.final_archive)
            checksum = self.final_archive.with_suffix(self.final_archive.suffix + ".sha256")
            self._atomic_write_text(
                checksum,
                f"{_sha256(self.final_archive)}  {self.final_archive.name}\n",
            )
            package_paths = self._publish_distributions((*wheels, *sdists))
            payload_paths = [self.final_archive, checksum, *package_paths]
            for path in payload_paths:
                path.chmod(0o444)
            proof_path = self.final_archive.parent / "autorsi-release-proof.json"
            proof_document = {
                "schema": PROOF_SCHEMA,
                "decision": "PASS",
                "revision": revision,
                "gates": {
                    **{gate: gates[gate]["decision"] for gate in sorted(gates)},
                    "G16": "PASS",
                },
                "release": self._artifact_record(self.final_archive),
                "standalone_checksum": self._artifact_record(checksum),
                "distributions": [self._artifact_record(path) for path in package_paths],
                "scenario_evidence": [
                    self._artifact_record(path) for path in scenario_frozen_paths
                ],
            }
            self._atomic_write_text(
                proof_path,
                json.dumps(proof_document, indent=2, sort_keys=True) + "\n",
            )
            proof_path.chmod(0o444)
            sums_path = self.evidence / "SHA256SUMS"
            sum_targets = [*payload_paths, *scenario_frozen_paths, proof_path]
            if len({path.name for path in sum_targets}) != len(sum_targets):
                raise ValueError("frozen artifact basenames must be unique")
            self._atomic_write_text(
                sums_path,
                "".join(f"{_sha256(path)}  {path.name}\n" for path in sum_targets),
            )
            sums_path.chmod(0o444)
            frozen = [*sum_targets, sums_path]
            before_records = [self._artifact_record(path) for path in frozen]
            post_status = self._run(
                "g16-post-copy-git-status",
                ("git", "status", "--porcelain=v1", "--untracked-files=all"),
                timeout=30.0,
            )
            freeze_commands.append(post_status)
            status_lines = [
                line for line in self._log_document(post_status)["stdout"].splitlines() if line
            ]
            allowed_status: set[str] = set()
            for path in (*payload_paths, proof_path):
                try:
                    allowed_status.add(path.resolve().relative_to(self.project).as_posix())
                except ValueError:
                    pass
            unexpected_status = [
                line for line in status_lines if len(line) < 4 or line[3:] not in allowed_status
            ]
            samples: list[dict[str, Any]] = []
            residual_clear = True
            for _ in range(3):
                token_pids, token_error = self._lifecycle_processes()
                tracked = {
                    str(pid): state
                    for pid in sorted(set(self.tracked_pids))
                    if (state := _process_state(pid)) != "dead"
                }
                sample = {
                    "token_pids": token_pids,
                    "token_probe_error": token_error,
                    "tracked_non_dead": tracked,
                }
                samples.append(sample)
                if token_error is not None or token_pids or tracked:
                    residual_clear = False
                time.sleep(0.2)
            after_records = [self._artifact_record(path) for path in frozen]
            artifacts = after_records
            hashes_equal = before_records == after_records
            freeze_passed = (
                reproducible
                and self._passed(*freeze_commands)
                and not unexpected_status
                and residual_clear
                and hashes_equal
            )
            if not freeze_passed:
                # A failed post-freeze probe must not leave behind a proof that claims PASS.
                proof_document["decision"] = "FAIL"
                proof_document["gates"]["G16"] = "FAIL"
                self._atomic_write_text(
                    proof_path,
                    json.dumps(proof_document, indent=2, sort_keys=True) + "\n",
                )
                proof_path.chmod(0o444)
                self._atomic_write_text(
                    sums_path,
                    "".join(f"{_sha256(path)}  {path.name}\n" for path in sum_targets),
                )
                sums_path.chmod(0o444)
                artifacts = [self._artifact_record(path) for path in frozen]
            freeze_evidence.update(
                post_copy_hashes_equal=hashes_equal,
                live_samples=samples,
                git_status=status_lines,
                unexpected_git_status=unexpected_status,
                sha256sums=str(sums_path),
                release_proof=str(proof_path),
                release_archive=str(self.final_archive),
                standalone_checksum=str(checksum),
                distributions=[str(path) for path in package_paths],
                scenario_evidence=[str(path) for path in scenario_frozen_paths],
            )
        gates["G16"] = self._gate(
            freeze_passed, **freeze_evidence, commands=freeze_commands
        )
        all_pass = set(gates) == set(REQUIRED_GATES) and all(
            gate["decision"] == "PASS" for gate in gates.values()
        )
        report: dict[str, Any] = {
            "schema": SCHEMA,
            "decision": "PASS" if all_pass else "FAIL",
            "started_at": started_at,
            "finished_at": _now(),
            "project": str(self.project),
            "revision": revision,
            "runner": {
                "python": str(self.python),
                "evidence": str(self.evidence),
                "final_archive": str(self.final_archive),
                "lifecycle_token": self.lifecycle_token,
                "process_identity": self.process_identity,
            },
            "gates": gates,
            "commands": self.commands,
            "artifacts": artifacts,
        }
        report["validation_errors"] = validate_report(report)
        if report["validation_errors"]:
            report["decision"] = "FAIL"
        return report

    @staticmethod
    def _atomic_copy(source: Path, target: Path) -> None:
        temporary = target.with_name(f".{target.name}.{uuid.uuid4().hex}.tmp")
        try:
            shutil.copyfile(source, temporary)
            os.replace(temporary, target)
        finally:
            temporary.unlink(missing_ok=True)

    def _publish_distributions(self, sources: Sequence[Path]) -> list[Path]:
        """Atomically replace public ``dist`` with one exact uploadable pair."""

        values = [Path(path).resolve() for path in sources]
        if [path.name for path in values] != [
            "autorsi-0.1.0-py3-none-any.whl",
            "autorsi-0.1.0.tar.gz",
        ]:
            raise ValueError("distribution publication requires the exact v0.1.0 pair")
        if any(path.is_symlink() or not path.is_file() for path in values):
            raise ValueError("distribution publication source is not a regular file")
        public_dist = self.project / "dist"
        public_dist.parent.mkdir(parents=True, exist_ok=True)
        if public_dist.is_symlink() or (public_dist.exists() and not public_dist.is_dir()):
            raise ValueError("public distribution path must be a regular directory")
        had_old = public_dist.exists()
        nonce = uuid.uuid4().hex
        staging = public_dist.with_name(f".{public_dist.name}.publish-{nonce}")
        backup = public_dist.with_name(f".{public_dist.name}.backup-{nonce}")
        staging.mkdir(mode=0o700)
        moved_old = False
        published = [public_dist / path.name for path in values]
        try:
            for source in values:
                target = staging / source.name
                self._atomic_copy(source, target)
                target.chmod(0o444)
            if sorted(path.name for path in staging.iterdir()) != sorted(
                path.name for path in values
            ):
                raise RuntimeError("distribution staging set is not exact")
            if public_dist.exists():
                os.replace(public_dist, backup)
                moved_old = True
            os.replace(staging, public_dist)
            if sorted(path.name for path in public_dist.iterdir()) != sorted(
                path.name for path in values
            ):
                raise RuntimeError("published distribution set is not exact")
            if moved_old:
                shutil.rmtree(backup)
            return published
        except Exception:
            if moved_old and backup.exists():
                failed = public_dist.with_name(f".{public_dist.name}.failed-{nonce}")
                if public_dist.exists() and not public_dist.is_symlink():
                    os.replace(public_dist, failed)
                os.replace(backup, public_dist)
                if failed.exists() and not failed.is_symlink():
                    shutil.rmtree(failed)
            elif (
                not moved_old
                and not had_old
                and public_dist.exists()
                and not public_dist.is_symlink()
            ):
                shutil.rmtree(public_dist)
            raise
        finally:
            if staging.exists() and not staging.is_symlink():
                shutil.rmtree(staging)

    @staticmethod
    def _atomic_write_text(target: Path, value: str) -> None:
        temporary = target.with_name(f".{target.name}.{uuid.uuid4().hex}.tmp")
        try:
            temporary.write_text(value, encoding="utf-8")
            os.replace(temporary, target)
        finally:
            temporary.unlink(missing_ok=True)

    def _revision(self) -> str:
        result = subprocess.run(
            ("git", "-C", str(self.project), "rev-parse", "HEAD"),
            capture_output=True,
            text=True,
            check=False,
        )
        return result.stdout.strip() if result.returncode == 0 else "N/A"


def _write_markdown(report: dict[str, Any], path: Path) -> None:
    lines = [
        "# AutoRSI v0.1.0 acceptance",
        "",
        f"- Decision: **{report['decision']}**",
        f"- Revision: `{report['revision']}`",
        f"- Started: `{report['started_at']}`",
        f"- Finished: `{report['finished_at']}`",
        "",
        "| Gate | Decision |",
        "|---|---|",
    ]
    lines.extend(f"| {gate} | {report['gates'][gate]['decision']} |" for gate in REQUIRED_GATES)
    lines.extend(("", "## Frozen artifacts", ""))
    lines.extend(
        f"- `{record['path']}` — `{record['sha256']}` ({record['size']} bytes)"
        for record in report.get("artifacts", [])
    )
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(description=__doc__)
    result.add_argument("--project", type=Path, required=True)
    result.add_argument("--evidence", type=Path, required=True)
    result.add_argument("--archive", type=Path, required=True)
    return result


def main(argv: Sequence[str] | None = None) -> int:
    arguments = parser().parse_args(argv)
    runner = ReleaseAcceptanceRunner(
        arguments.project,
        arguments.evidence,
        arguments.archive,
    )
    report = runner.run()
    report_path = runner.evidence / "acceptance.json"
    report_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    _write_markdown(report, runner.evidence / "acceptance.md")
    print(json.dumps({"decision": report["decision"], "report": str(report_path)}, sort_keys=True))
    return 0 if report["decision"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
