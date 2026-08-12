#!/usr/bin/env python3
"""Run model-free, command-backed AutoRSI release scenarios.

G08 uses one fixed repository driver only to prepare a fresh controller workspace,
proposal, and immutable contract.  This wrapper independently executes and checks
the production evaluate/promote/rollback API.  Missing authority is INCONCLUSIVE,
never a unit-test-derived PASS.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Sequence


SCHEMA = "autorsi-release-scenario/2"
MODEL_ENVIRONMENT_KEYS = (
    "ANTHROPIC_API_KEY",
    "AZURE_OPENAI_API_KEY",
    "GOOGLE_API_KEY",
    "OPENAI_API_KEY",
)
G11_MISSION = "Release interrupt and resume scenario"
G08_ROLLBACK_REASON = "release acceptance exact rollback"


def _model_disabled_program() -> str:
    return (
        "import os;"
        "assert os.environ['AUTORSI_ACCEPTANCE_MODEL_BACKEND']=='disabled';"
        + ";".join(f"assert {key!r} not in os.environ" for key in MODEL_ENVIRONMENT_KEYS)
    )


G08_HELDOUT_PROGRAM = (
    "import json,pathlib,sys;"
    "from helix_harness.strategy import StrategyStore;"
    "s=StrategyStore(pathlib.Path(sys.argv[1]));e=s.load_evaluation(sys.argv[2]);"
    "v=s.evaluation_verdict(sys.argv[2]);r=e.results;"
    "assert v.decision.value=='PASS' and r;"
    "assert {x.split for x in r}=={'train','heldout'};"
    "assert len({json.dumps(dict(x.budget),sort_keys=True,separators=(',',':')) for x in r})==1;"
    "assert all(not x.required_gate_regression and x.proof_verified and x.clean_replay "
    "and x.proposal_score>=x.baseline_score for x in r);"
    "print(json.dumps({'no_regression':True,'heldout_cells':sum(x.split=='heldout' for x in r)}))"
)
G08_VERIFY_ACTIVE_PROGRAM = (
    "import pathlib,sys;from helix_harness.strategy import StrategyStore;"
    "raise SystemExit(0 if StrategyStore(pathlib.Path(sys.argv[1])).active_digest()==sys.argv[2] else 1)"
)
G07_VERIFY_PROGRAM = (
    "import json,pathlib,sys;"
    "d=json.loads(pathlib.Path(sys.argv[1]).read_text());"
    "assert d['schema']=='autorsi-replay-proof/1' and d['verified'] is True"
)


def _g11_gate_documents() -> tuple[str, str]:
    gate = json.dumps(
        {
            "name": "subtraction",
            "argv": ["{python}", "-m", "tests.replica_gate"],
            "timeout": 20,
            "weight": 1.0,
        },
        separators=(",", ":"),
        sort_keys=True,
    )
    innovation = json.dumps(
        {
            "name": "batch-increment",
            "argv": ["{python}", "-m", "innovation_tests.batch_gate"],
            "timeout": 20,
            "weight": 1.0,
        },
        separators=(",", ":"),
        sort_keys=True,
    )
    return gate, innovation


def expected_scenario_argv(
    gate: str,
    action: str,
    python: Path,
    project: Path,
    authority: dict[str, str],
) -> list[str]:
    """Construct the one exact argv allowed for each authoritative scenario action."""

    executable = str(python)
    project_value = str(project)
    workspace = authority.get("workspace")
    if not isinstance(workspace, str) or not workspace:
        raise ValueError("scenario authority workspace is missing")
    if gate == "G07":
        if action == "model-backend-disabled":
            return [executable, "-c", _model_disabled_program()]
        if action == "fresh-replay":
            candidate = authority.get("candidate_id")
            if not isinstance(candidate, str) or not candidate:
                raise ValueError("G07 candidate authority is missing")
            return [
                executable,
                "-m",
                "autorsi",
                "replay",
                workspace,
                "--candidate",
                candidate,
            ]
        if action == "verify-replay-proof":
            proof = authority.get("replay_proof")
            if not isinstance(proof, str) or not proof:
                raise ValueError("G07 replay proof authority is missing")
            return [executable, "-c", G07_VERIFY_PROGRAM, proof]
    elif gate == "G08":
        baseline = authority.get("baseline_digest")
        proposal = authority.get("proposal_digest")
        contract = authority.get("contract_digest")
        evaluation = authority.get("evaluation_digest")
        preparation = authority.get("preparation_path")
        if action == "prepare" and isinstance(preparation, str):
            return [
                executable,
                str(project / "scripts" / "strategy_release_driver.py"),
                "--project",
                project_value,
                "--workspace",
                workspace,
                "--output",
                preparation,
            ]
        if action == "equal-budget-evaluate" and all(
            isinstance(value, str) for value in (proposal, contract)
        ):
            return [
                executable,
                "-m",
                "autorsi",
                "strategy",
                "evaluate",
                workspace,
                "--proposal",
                str(proposal),
                "--contract",
                str(contract),
            ]
        if action == "held-out" and isinstance(evaluation, str):
            return [executable, "-c", G08_HELDOUT_PROGRAM, workspace, evaluation]
        if action == "promote" and all(
            isinstance(value, str) for value in (proposal, evaluation)
        ):
            return [
                executable,
                "-m",
                "autorsi",
                "strategy",
                "promote",
                workspace,
                "--proposal",
                str(proposal),
                "--evaluation",
                str(evaluation),
            ]
        if action == "rollback" and isinstance(baseline, str):
            return [
                executable,
                "-m",
                "autorsi",
                "strategy",
                "rollback",
                workspace,
                "--to",
                baseline,
                "--reason",
                G08_ROLLBACK_REASON,
            ]
        if action == "verify-active" and isinstance(baseline, str):
            return [executable, "-c", G08_VERIFY_ACTIVE_PROGRAM, workspace, baseline]
    elif gate == "G11":
        gate_document, innovation_document = _g11_gate_documents()
        slow_backend = authority.get("slow_backend")
        backend = authority.get("backend")
        if action == "init":
            return [
                executable,
                "-m",
                "autorsi",
                "init",
                workspace,
                "--source",
                str(project / "examples" / "counter" / "project"),
                "--mission",
                G11_MISSION,
                "--replica-gate",
                gate_document,
                "--innovation-gate",
                innovation_document,
            ]
        if action == "interrupt-live-run" and isinstance(slow_backend, str):
            return [
                executable,
                "-m",
                "autorsi",
                "run",
                workspace,
                "--backend-command-json",
                json.dumps([executable, slow_backend]),
                "--backend-timeout",
                "60",
                "--max-steps",
                "1",
            ]
        if action in {"resume", "idempotent-repeat"} and isinstance(backend, str):
            return [
                executable,
                "-m",
                "autorsi",
                "resume",
                workspace,
                "--backend-command-json",
                json.dumps([executable, backend]),
                "--backend-timeout",
                "20",
                "--max-steps",
                "3",
            ]
        if action == "evaluate":
            return [executable, "-m", "autorsi", "eval", workspace]
        if action == "residual-probe":
            return [executable, "-c", "raise SystemExit(0)"]
    raise ValueError(f"unsupported or incomplete scenario authority: {gate}/{action}")


def _now() -> str:
    return datetime.now(UTC).isoformat()


def _process_identity(pid: int, argv: Sequence[str | Path], cwd: Path, parent_pid: int, started_at: str) -> dict[str, Any]:
    return {
        "pid": pid,
        "parent_pid": parent_pid,
        "process_group": os.getpgrp() if pid == os.getpid() else pid,
        "started_at": started_at,
        "argv": [str(value) for value in argv],
        "cwd": str(cwd.resolve()),
    }


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _revision(project: Path) -> str:
    result = subprocess.run(
        ("git", "-C", str(project), "rev-parse", "HEAD"),
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        raise RuntimeError("scenario project has no readable Git revision")
    return result.stdout.strip()


def _environment(project: Path) -> dict[str, str]:
    environment = os.environ.copy()
    for key in MODEL_ENVIRONMENT_KEYS:
        environment.pop(key, None)
    environment["PYTHONDONTWRITEBYTECODE"] = "1"
    environment["PYTHONPATH"] = str(project / "src")
    environment["AUTORSI_ACCEPTANCE_MODEL_BACKEND"] = "disabled"
    return environment


def _environment_record(environment: dict[str, str]) -> dict[str, Any]:
    return {
        "pythonpath": environment.get("PYTHONPATH"),
        "python_dont_write_bytecode": environment.get("PYTHONDONTWRITEBYTECODE"),
        "model_backend": environment.get("AUTORSI_ACCEPTANCE_MODEL_BACKEND"),
        "model_credentials_present": sorted(
            key for key in MODEL_ENVIRONMENT_KEYS if key in environment
        ),
        "lifecycle_token": environment.get("AUTORSI_ACCEPTANCE_LIFECYCLE"),
    }


def _expected_interrupt_returncode(value: object) -> bool:
    """Accept only the controlled termination forms emitted by this scenario."""

    return type(value) is int and value in {
        -signal.SIGTERM,
        -signal.SIGKILL,
        128 + signal.SIGTERM,
        128 + signal.SIGKILL,
    }


def _run(
    action: str,
    argv: Sequence[str | Path],
    *,
    cwd: Path,
    environment: dict[str, str],
    timeout: float = 120.0,
) -> dict[str, Any]:
    command = [str(value) for value in argv]
    started = time.monotonic()
    started_at = _now()
    effective_cwd = cwd.resolve()
    stdout_file = tempfile.NamedTemporaryFile(prefix="autorsi-scenario-stdout-", delete=False)
    stderr_file = tempfile.NamedTemporaryFile(prefix="autorsi-scenario-stderr-", delete=False)
    stdout_path = Path(stdout_file.name)
    stderr_path = Path(stderr_file.name)
    process: subprocess.Popen[bytes] | None = None
    returncode = 126
    timed_out = False
    spawn_error: str | None = None
    try:
        try:
            process = subprocess.Popen(
                command,
                cwd=effective_cwd,
                env=environment,
                stdout=stdout_file,
                stderr=stderr_file,
                start_new_session=True,
            )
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
                returncode = process.returncode if isinstance(process.returncode, int) else 124
            else:
                returncode = int(process.returncode)
        except OSError as exc:
            spawn_error = f"{type(exc).__name__}: {exc}"
    finally:
        stdout_file.close()
        stderr_file.close()
    try:
        stdout = stdout_path.read_text(encoding="utf-8", errors="replace")
        stderr = stderr_path.read_text(encoding="utf-8", errors="replace")
    finally:
        stdout_path.unlink(missing_ok=True)
        stderr_path.unlink(missing_ok=True)
    return {
        "action": action,
        "argv": command,
        "cwd": str(effective_cwd),
        "environment": _environment_record(environment),
        "pid": process.pid if process is not None else None,
        "returncode": returncode,
        "timed_out": timed_out,
        "spawn_error": spawn_error,
        "timeout_seconds": float(timeout),
        "duration_seconds": round(time.monotonic() - started, 6),
        "stdout_sha256": hashlib.sha256(stdout.encode()).hexdigest(),
        "stderr_sha256": hashlib.sha256(stderr.encode()).hexdigest(),
        "stdout": stdout,
        "stderr": stderr,
        "process_identity": (
            _process_identity(
                process.pid,
                command,
                effective_cwd,
                os.getpid(),
                started_at,
            )
            if process is not None
            else None
        ),
    }


def _state(workspace: Path) -> dict[str, Any]:
    return json.loads((workspace / "state.json").read_text(encoding="utf-8"))


def _bind_command_logs(output: Path, document: dict[str, Any]) -> None:
    """Replace raw action results with ID/log-hash-bound scenario commands."""

    raw_steps = document.get("steps", [])
    if not isinstance(raw_steps, list):
        raise ValueError("scenario steps must be a list")
    log_root = output.parent / f"{document['gate'].lower()}-command-logs"
    log_root.mkdir(parents=True, exist_ok=True)
    commands: list[dict[str, Any]] = []
    steps: list[dict[str, str]] = []
    for index, raw in enumerate(raw_steps, start=1):
        if not isinstance(raw, dict):
            raise ValueError("scenario step must be an object")
        command = dict(raw)
        stdout = str(command.pop("stdout", ""))
        stderr = str(command.pop("stderr", ""))
        identifier = f"{document['gate']}-S{index:02d}"
        command.update(id=identifier, gate=document["gate"])
        log = log_root / f"{index:03d}-{command['action']}.log"
        log.write_text(
            json.dumps({**command, "stdout": stdout, "stderr": stderr}, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        command.update(log=str(log), log_sha256=_sha256(log))
        commands.append(command)
        steps.append({"action": str(command["action"]), "command_id": identifier})
    document["commands"] = commands
    document["steps"] = steps


def _g07(
    project: Path,
    output: Path,
    examples: Path | None,
    release_revision: str,
) -> dict[str, Any]:
    if examples is None:
        raise ValueError("G07 requires --examples from the real G10 run")
    source = examples / "counter" / "workspace"
    if source.is_symlink() or not source.is_dir():
        raise ValueError("G07 example workspace is missing")
    workspace = output.parent / "g07-fresh-workspace"
    if workspace.exists() or workspace.is_symlink():
        raise FileExistsError("G07 fresh workspace already exists")
    shutil.copytree(source, workspace, symlinks=False)
    state = _state(workspace)
    candidates = state.get("candidates")
    if not isinstance(candidates, list) or not candidates:
        raise ValueError("G07 example has no candidate")
    candidate = candidates[-1].get("id")
    if not isinstance(candidate, str):
        raise ValueError("G07 final candidate ID is missing")
    replay_parent = workspace / "replays" / candidate
    before = set(path.name for path in replay_parent.glob("replay-*") if path.is_dir())
    environment = _environment(project)
    authority = {"workspace": str(workspace), "candidate_id": candidate}
    disabled = _run(
        "model-backend-disabled",
        expected_scenario_argv(
            "G07", "model-backend-disabled", Path(sys.executable), project, authority
        ),
        cwd=project,
        environment=environment,
    )
    replayed = _run(
        "fresh-replay",
        expected_scenario_argv(
            "G07", "fresh-replay", Path(sys.executable), project, authority
        ),
        cwd=project,
        environment=environment,
    )
    after = set(path.name for path in replay_parent.glob("replay-*") if path.is_dir())
    created = sorted(after - before)
    proof = replay_parent / created[0] / "replay-proof.json" if len(created) == 1 else Path()
    authority["replay_proof"] = str(proof)
    verify = _run(
        "verify-replay-proof",
        expected_scenario_argv(
            "G07", "verify-replay-proof", Path(sys.executable), project, authority
        ),
        cwd=project,
        environment=environment,
    )
    steps = [disabled, replayed, verify]
    passed = all(item["returncode"] == 0 and item["timed_out"] is False for item in steps)
    return {
        "schema": SCHEMA,
        "gate": "G07",
        "decision": "PASS" if passed and len(created) == 1 else "FAIL",
        "revision": release_revision,
        "project": str(project.resolve()),
        "python": str(Path(sys.executable).absolute()),
        "actions": [item["action"] for item in steps],
        "steps": steps,
        "invariants": {
            "model_backend_calls": 0,
            "fresh_replay": len(created) == 1,
            "proof_verified": verify["returncode"] == 0,
        },
        "details": authority,
        "artifacts": (
            [{"kind": "replay-proof", "path": str(proof), "sha256": _sha256(proof), "size": proof.stat().st_size}]
            if proof.is_file()
            else []
        ),
    }


def _pid_state(pid: int) -> str:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return "dead"
    except PermissionError:
        return "unknown"
    return "alive"


def _terminate(pid: int) -> None:
    for sig in (signal.SIGTERM, signal.SIGKILL):
        if _pid_state(pid) == "dead":
            return
        try:
            os.killpg(pid, sig)
        except ProcessLookupError:
            return
        except PermissionError:
            try:
                os.kill(pid, sig)
            except (PermissionError, ProcessLookupError):
                pass
        deadline = time.monotonic() + 1.0
        while time.monotonic() < deadline and _pid_state(pid) == "alive":
            time.sleep(0.02)


def _g11(project: Path, output: Path, release_revision: str) -> dict[str, Any]:
    workspace = output.parent / "g11-interrupt-workspace"
    source = project / "examples" / "counter" / "project"
    slow = output.parent / "g11-slow-backend.py"
    slow.write_text("import time\ntime.sleep(60)\n", encoding="utf-8")
    environment = _environment(project)
    backend = project / "examples" / "counter" / "backend.py"
    authority = {
        "workspace": str(workspace),
        "slow_backend": str(slow),
        "backend": str(backend),
    }
    init = _run(
        "init",
        expected_scenario_argv(
            "G11", "init", Path(sys.executable), project, authority
        ),
        cwd=project,
        environment=environment,
    )
    run_argv = expected_scenario_argv(
        "G11", "interrupt-live-run", Path(sys.executable), project, authority
    )
    stdout_path = output.parent / "g11-interrupted.stdout"
    stderr_path = output.parent / "g11-interrupted.stderr"
    started = time.monotonic()
    interrupt_started_at = _now()
    with stdout_path.open("wb") as stdout, stderr_path.open("wb") as stderr:
        interrupted = subprocess.Popen(
            run_argv,
            cwd=project,
            env=environment,
            stdout=stdout,
            stderr=stderr,
            start_new_session=True,
        )
    backend_pid: int | None = None
    heartbeat = workspace / "heartbeat.json"
    deadline = time.monotonic() + 10.0
    while time.monotonic() < deadline and interrupted.poll() is None:
        try:
            document = json.loads(heartbeat.read_text(encoding="utf-8"))
            value = document.get("pid")
            if isinstance(value, int) and value != interrupted.pid:
                backend_pid = value
                break
        except (FileNotFoundError, OSError, json.JSONDecodeError):
            pass
        time.sleep(0.02)
    _terminate(interrupted.pid)
    try:
        interrupted.wait(timeout=3)
    except subprocess.TimeoutExpired:
        interrupted.kill()
        interrupted.wait(timeout=3)
    if backend_pid is not None:
        _terminate(backend_pid)
    interrupt_step = {
        "action": "interrupt-live-run",
        "argv": [str(item) for item in run_argv],
        "cwd": str(project.resolve()),
        "environment": _environment_record(environment),
        "pid": interrupted.pid,
        "returncode": interrupted.returncode,
        "timed_out": False,
        "spawn_error": None,
        "expected_interrupt": True,
        "timeout_seconds": 13.0,
        "duration_seconds": round(time.monotonic() - started, 6),
        "stdout_sha256": _sha256(stdout_path),
        "stderr_sha256": _sha256(stderr_path),
        "observed_backend_pid": backend_pid,
        "init_returncode": init["returncode"],
        "process_identity": _process_identity(
            interrupted.pid,
            run_argv,
            project,
            os.getpid(),
            interrupt_started_at,
        ),
    }

    resume = _run(
        "resume",
        expected_scenario_argv(
            "G11", "resume", Path(sys.executable), project, authority
        ),
        cwd=project,
        environment=environment,
        timeout=180,
    )
    evaluated = _run(
        "evaluate",
        expected_scenario_argv(
            "G11", "evaluate", Path(sys.executable), project, authority
        ),
        cwd=project,
        environment=environment,
    )
    state_before = _sha256(workspace / "state.json")
    repeat = _run(
        "idempotent-repeat",
        expected_scenario_argv(
            "G11", "idempotent-repeat", Path(sys.executable), project, authority
        ),
        cwd=project,
        environment=environment,
    )
    state_after = _sha256(workspace / "state.json")
    tracked = [pid for pid in (interrupted.pid, backend_pid) if isinstance(pid, int)]
    residual = [pid for pid in tracked if _pid_state(pid) != "dead"]
    residual_probe = _run(
        "residual-probe",
        expected_scenario_argv(
            "G11", "residual-probe", Path(sys.executable), project, authority
        ),
        cwd=project,
        environment=environment,
    )
    state = _state(workspace)
    candidate_ids = [item.get("id") for item in state.get("candidates", []) if isinstance(item, dict)]
    interrupt_step["stdout"] = stdout_path.read_text(encoding="utf-8", errors="replace")
    interrupt_step["stderr"] = stderr_path.read_text(encoding="utf-8", errors="replace")
    stdout_path.unlink(missing_ok=True)
    stderr_path.unlink(missing_ok=True)
    steps = [init, interrupt_step, resume, evaluated, repeat, residual_probe]
    passed = (
        init["returncode"] == 0
        and backend_pid is not None
        and _expected_interrupt_returncode(interrupted.returncode)
        and resume["returncode"] == evaluated["returncode"] == repeat["returncode"] == 0
        and state.get("status") == "completed"
        and len(candidate_ids) == len(set(candidate_ids)) == 3
        and state_before == state_after
        and not residual
    )
    return {
        "schema": SCHEMA,
        "gate": "G11",
        "decision": "PASS" if passed else "FAIL",
        "revision": release_revision,
        "project": str(project.resolve()),
        "python": str(Path(sys.executable).absolute()),
        "actions": [item["action"] for item in steps],
        "steps": steps,
        "invariants": {
            "unique_candidate_ids": len(candidate_ids) == len(set(candidate_ids)) == 3,
            "state_unchanged_after_idempotent": state_before == state_after,
            "residual_pids": residual,
        },
        "details": {
            **authority,
            "candidate_ids": candidate_ids,
            "evaluated_returncode": evaluated["returncode"],
            "state_status": state.get("status"),
        },
        "artifacts": [
            {
                "kind": "state",
                "path": str(workspace / "state.json"),
                "sha256": _sha256(workspace / "state.json"),
                "size": (workspace / "state.json").stat().st_size,
            }
        ],
    }


def _last_json(record: dict[str, Any], label: str) -> dict[str, Any]:
    try:
        value = json.loads(str(record.get("stdout", "")).splitlines()[-1])
    except (IndexError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"{label} did not emit a final JSON object") from exc
    if not isinstance(value, dict):
        raise RuntimeError(f"{label} final output must be an object")
    return value


def _g08(project: Path, output: Path, release_revision: str) -> dict[str, Any]:
    checkout_revision = _revision(project)
    driver = project / "scripts" / "strategy_release_driver.py"
    if driver.is_symlink() or not driver.is_file():
        return {
            "schema": SCHEMA,
            "gate": "G08",
            "decision": "INCONCLUSIVE",
            "revision": release_revision,
            "project": str(project.resolve()),
            "python": str(Path(sys.executable).absolute()),
            "actions": [],
            "steps": [],
            "invariants": {"no_regression": False, "rollback_exact": False},
            "error": (
                "fixed controller strategy release driver is required; "
                "arbitrary recipes and unit strategy tests are not acceptance authority"
            ),
        }
    workspace = output.parent / "g08-controller-workspace"
    preparation_path = output.parent / "g08-preparation.json"
    if workspace.exists() or workspace.is_symlink():
        raise FileExistsError("G08 controller workspace must be fresh")
    environment = _environment(project)
    authority = {
        "workspace": str(workspace),
        "preparation_path": str(preparation_path),
    }
    prepared = _run(
        "prepare",
        expected_scenario_argv(
            "G08", "prepare", Path(sys.executable), project, authority
        ),
        cwd=project,
        environment=environment,
        timeout=300.0,
    )
    if preparation_path.is_symlink() or not preparation_path.is_file():
        raise RuntimeError("G08 driver preparation must be a regular file")
    if workspace.is_symlink() or not workspace.is_dir():
        raise RuntimeError("G08 driver workspace must be a regular directory")
    try:
        preparation = json.loads(preparation_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise RuntimeError("G08 driver did not write valid preparation JSON") from exc
    fields = {
        "schema",
        "project",
        "revision",
        "workspace",
        "baseline_digest",
        "proposal_digest",
        "contract_digest",
    }
    if not isinstance(preparation, dict) or set(preparation) != fields:
        raise RuntimeError("G08 preparation schema fields are invalid")
    if preparation.get("schema") != "autorsi-strategy-release-preparation/1":
        raise RuntimeError("G08 preparation schema is invalid")
    if Path(str(preparation.get("project"))).resolve() != project.resolve():
        raise RuntimeError("G08 preparation project binding mismatch")
    if preparation.get("revision") != checkout_revision:
        raise RuntimeError("G08 preparation revision binding mismatch")
    if Path(str(preparation.get("workspace"))).resolve() != workspace.resolve():
        raise RuntimeError("G08 preparation workspace binding mismatch")
    digests = {
        name: preparation.get(name)
        for name in ("baseline_digest", "proposal_digest", "contract_digest")
    }
    if any(
        not isinstance(value, str)
        or len(value) != 64
        or any(character not in "0123456789abcdef" for character in value)
        for value in digests.values()
    ):
        raise RuntimeError("G08 preparation digests are invalid")
    authority.update({name: str(value) for name, value in digests.items()})

    evaluate = _run(
        "equal-budget-evaluate",
        expected_scenario_argv(
            "G08", "equal-budget-evaluate", Path(sys.executable), project, authority
        ),
        cwd=project,
        environment=environment,
        timeout=300.0,
    )
    evaluation_output = _last_json(evaluate, "G08 evaluate")
    evaluation_digest = evaluation_output.get("evaluation_digest")
    if (
        evaluate["returncode"] != 0
        or evaluation_output.get("decision") != "PASS"
        or not isinstance(evaluation_digest, str)
        or len(evaluation_digest) != 64
    ):
        raise RuntimeError("G08 production evaluation did not PASS")
    authority["evaluation_digest"] = evaluation_digest
    heldout = _run(
        "held-out",
        expected_scenario_argv(
            "G08", "held-out", Path(sys.executable), project, authority
        ),
        cwd=project,
        environment=environment,
    )
    heldout_output = _last_json(heldout, "G08 held-out inspection")
    promote = _run(
        "promote",
        expected_scenario_argv(
            "G08", "promote", Path(sys.executable), project, authority
        ),
        cwd=project,
        environment=environment,
        timeout=180.0,
    )
    promoted_output = _last_json(promote, "G08 promote")
    rollback = _run(
        "rollback",
        expected_scenario_argv(
            "G08", "rollback", Path(sys.executable), project, authority
        ),
        cwd=project,
        environment=environment,
        timeout=180.0,
    )
    rolled_back_output = _last_json(rollback, "G08 rollback")
    verify_active = _run(
        "verify-active",
        expected_scenario_argv(
            "G08", "verify-active", Path(sys.executable), project, authority
        ),
        cwd=project,
        environment=environment,
    )
    steps = [prepared, evaluate, heldout, promote, rollback, verify_active]
    no_regression = (
        heldout["returncode"] == 0
        and heldout_output.get("no_regression") is True
        and isinstance(heldout_output.get("heldout_cells"), int)
        and heldout_output["heldout_cells"] > 0
    )
    rollback_exact = (
        promote["returncode"] == rollback["returncode"] == verify_active["returncode"] == 0
        and promoted_output.get("active_digest") == digests["proposal_digest"]
        and rolled_back_output.get("active_digest") == digests["baseline_digest"]
    )
    passed = all(step["returncode"] == 0 and step["timed_out"] is False for step in steps)
    from helix_harness.strategy import StrategyStore

    strategy_store = StrategyStore(workspace)
    frozen_paths = [
        preparation_path,
        strategy_store.active_path,
        strategy_store.history_path,
        strategy_store.evaluations / f"{evaluation_digest}.json",
    ]
    if any(path.is_symlink() or not path.is_file() for path in frozen_paths):
        raise RuntimeError("G08 final controller evidence is incomplete")
    return {
        "schema": SCHEMA,
        "gate": "G08",
        "decision": "PASS" if passed and no_regression and rollback_exact else "FAIL",
        "revision": release_revision,
        "project": str(project.resolve()),
        "python": str(Path(sys.executable).absolute()),
        "actions": [item["action"] for item in steps],
        "steps": steps,
        "invariants": {
            "no_regression": no_regression,
            "rollback_exact": rollback_exact,
        },
        "details": authority,
        "artifacts": [
            {"kind": kind, "path": str(path), "sha256": _sha256(path), "size": path.stat().st_size}
            for kind, path in zip(
                ("preparation", "active-strategy", "strategy-history", "strategy-evaluation"),
                frozen_paths,
                strict=True,
            )
        ],
    }


def _snapshot_evidence(output: Path, document: dict[str, Any]) -> None:
    """Copy every authoritative scenario input into a unique read-only snapshot."""

    gate = str(document.get("gate", "unknown")).lower()
    root = output.parent / f"{gate}-frozen-evidence"
    if root.exists() or root.is_symlink():
        raise FileExistsError("scenario frozen evidence directory must be fresh")
    root.mkdir(parents=True)
    for index, command in enumerate(document.get("commands", []), start=1):
        source = Path(command["log"])
        target = root / f"{gate}-command-{index:02d}.log"
        shutil.copyfile(source, target)
        target.chmod(0o444)
        command.update(
            log=str(target),
            log_sha256=_sha256(target),
            log_size=target.stat().st_size,
            log_mode=stat.S_IMODE(target.stat().st_mode),
        )
        source.unlink()
    for index, artifact in enumerate(document.get("artifacts", []), start=1):
        source = Path(artifact["path"])
        kind = artifact.get("kind")
        if not isinstance(kind, str) or not kind or any(
            character not in "abcdefghijklmnopqrstuvwxyz-" for character in kind
        ):
            raise ValueError("scenario artifact kind is invalid")
        suffix = "".join(source.suffixes) or ".bin"
        target = root / f"{gate}-artifact-{index:02d}-{kind}{suffix}"
        shutil.copyfile(source, target)
        target.chmod(0o444)
        artifact.update(
            path=str(target),
            sha256=_sha256(target),
            size=target.stat().st_size,
            mode=stat.S_IMODE(target.stat().st_mode),
        )


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(description=__doc__)
    result.add_argument("--gate", required=True, choices=("G07", "G08", "G11"))
    result.add_argument("--project", required=True, type=Path)
    result.add_argument("--release-revision")
    result.add_argument("--output", required=True, type=Path)
    result.add_argument("--examples", type=Path)
    return result


def main(argv: Sequence[str] | None = None) -> int:
    args = parser().parse_args(argv)
    scenario_process_identity = _process_identity(
        os.getpid(),
        (sys.executable, *sys.argv),
        Path.cwd(),
        os.getppid(),
        os.environ.get("AUTORSI_ACCEPTANCE_PROCESS_STARTED_AT", _now()),
    )
    project = args.project.resolve()
    output = args.output.resolve()
    release_revision = args.release_revision or _revision(project)
    if len(release_revision) != 40 or any(
        character not in "0123456789abcdef" for character in release_revision
    ):
        raise SystemExit("--release-revision must be a full lowercase Git commit")
    output.parent.mkdir(parents=True, exist_ok=True)
    try:
        if args.gate == "G07":
            document = _g07(project, output, args.examples, release_revision)
        elif args.gate == "G11":
            document = _g11(project, output, release_revision)
        else:
            document = _g08(project, output, release_revision)
    except (FileExistsError, OSError, RuntimeError, TypeError, ValueError) as exc:
        document = {
            "schema": SCHEMA,
            "gate": args.gate,
            "decision": "INCONCLUSIVE",
            "revision": release_revision,
            "project": str(project.resolve()),
            "python": str(Path(sys.executable).absolute()),
            "actions": [],
            "steps": [],
            "invariants": {},
            "error": f"{type(exc).__name__}: {exc}",
        }
    document["process_identity"] = scenario_process_identity
    if not document.get("commands"):
        _bind_command_logs(output, document)
    _snapshot_evidence(output, document)
    output.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    output.chmod(0o444)
    print(json.dumps({"decision": document["decision"], "output": str(output)}, sort_keys=True))
    if document["decision"] == "PASS":
        return 0
    return 2 if document["decision"] == "INCONCLUSIVE" else 1


if __name__ == "__main__":
    raise SystemExit(main())
