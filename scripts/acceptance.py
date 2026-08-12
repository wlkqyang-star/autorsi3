#!/usr/bin/env python3
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import signal
import subprocess
import sys
import tempfile
import time
import tomllib
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Sequence


REQUIRED_GATES = (
    "target_identity",
    "exact_contract",
    "independent_oracle",
    "clean_rerun",
    "idempotence",
    "artifact_integrity",
    "api_compatibility",
    "security_preservation",
    "residual_health",
)


def _now() -> str:
    return datetime.now(UTC).isoformat()


def _pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except (ProcessLookupError, PermissionError):
        return False
    return True


def validate_report(report: dict[str, Any]) -> list[str]:
    """Validate report structure and independently re-probe declared residual PIDs."""
    errors: list[str] = []
    gates = report.get("gates")
    if not isinstance(gates, dict):
        return ["gates must be an object"]
    for name in REQUIRED_GATES:
        gate = gates.get(name)
        if not isinstance(gate, dict):
            errors.append(f"missing required gate: {name}")
            continue
        if gate.get("passed") is not True:
            errors.append(f"required gate did not pass: {name}")
    residual = gates.get("residual_health", {})
    evidence = residual.get("evidence", {}) if isinstance(residual, dict) else {}
    tracked_pids = evidence.get("tracked_pids", []) if isinstance(evidence, dict) else []
    for pid in tracked_pids:
        if isinstance(pid, int) and _pid_alive(pid):
            errors.append(f"residual process is still alive: PID {pid}")
    if report.get("decision") == "fail" and not errors:
        errors.append("decision is fail but all required gates pass")
    return errors


class AcceptanceRunner:
    def __init__(self, project: Path | str):
        self.project = Path(project).resolve()
        self.python = str(Path(sys.executable).resolve())
        self.environment = os.environ.copy()
        existing = self.environment.get("PYTHONPATH")
        source_path = str(self.project / "src")
        self.environment["PYTHONPATH"] = source_path if not existing else f"{source_path}{os.pathsep}{existing}"
        self.tracked_pids: list[int] = []
        self.command_evidence: list[dict[str, Any]] = []

    def run(self) -> dict[str, Any]:
        started_at = _now()
        infrastructure_invalid_attempts: list[dict[str, Any]] = []
        try:
            report = self._execute(started_at)
        except (OSError, subprocess.TimeoutExpired) as exc:
            infrastructure_invalid_attempts.append({"at": _now(), "error": str(exc)})
            report = {
                "schema_version": 1,
                "started_at": started_at,
                "finished_at": _now(),
                "decision": "infrastructure_invalid",
                "gates": {},
                "infrastructure_invalid_attempts": infrastructure_invalid_attempts,
                "commands": self.command_evidence,
            }
        errors = validate_report(report)
        if report.get("decision") != "infrastructure_invalid":
            report["validation_errors"] = errors
            report["decision"] = "pass" if not errors else "fail"
        return report

    def _execute(self, started_at: str) -> dict[str, Any]:
        package = tomllib.loads((self.project / "pyproject.toml").read_text(encoding="utf-8"))["project"]
        revision_result = self._run(("git", "rev-parse", "HEAD"), self.project, timeout=10)
        revision = revision_result["stdout"].strip() if revision_result["returncode"] == 0 else "N/A"
        target_evidence = {
            "project": str(self.project),
            "package": package["name"],
            "version": package["version"],
            "module": "helix_harness",
            "python": self.python,
            "git_revision": revision,
        }

        suite = self._run((self.python, "-m", "unittest", "discover", "-s", "tests"), self.project, timeout=120)
        combined_suite = suite["stdout"] + suite["stderr"]
        match = re.search(r"Ran (\d+) tests?", combined_suite)
        test_count = int(match.group(1)) if match else 0

        with tempfile.TemporaryDirectory(prefix="helix-acceptance-") as temporary:
            root = Path(temporary)
            cold_runs = [self._cold_run(root / f"cold-{index}") for index in (1, 2)]
            traces = [item["trace"] for item in cold_runs]
            expected_trace = {
                "operators": ["draft", "debug", "improve"],
                "phases": ["replica", "replica", "innovation"],
                "scores": [0.0, 1.0, 1.0],
                "final_phase": "complete",
                "final_status": "completed",
                "final_step": 3,
            }
            exact_passed = suite["returncode"] == 0 and test_count >= 48 and traces[0] == expected_trace
            clean_passed = all(item["passed"] for item in cold_runs) and traces[0] == traces[1]

            oracle_evidence = [item["oracle"] for item in cold_runs]
            oracle_passed = all(
                all(gate["returncode"] == 0 for gate in oracle["gates"])
                and oracle["protected_hashes_equal"]
                for oracle in oracle_evidence
            )

            artifacts = [item["artifacts"] for item in cold_runs]
            artifact_passed = all(item["passed"] for item in artifacts)
            idempotence = self._idempotence(cold_runs[0]["workspace"])
            resume = self._interruption_resume(root / "resume")
            security = self._security_probe(root / "security")
            api = self._api_probe(cold_runs[0]["workspace"])

            live_samples: list[list[int]] = []
            for _ in range(3):
                live_samples.append([pid for pid in self.tracked_pids if _pid_alive(pid)])
                time.sleep(0.1)
            residual_passed = all(not sample for sample in live_samples)

            gates = {
                "target_identity": {"passed": all(target_evidence.values()), "evidence": target_evidence},
                "exact_contract": {
                    "passed": exact_passed,
                    "evidence": {"test_count": test_count, "suite_returncode": suite["returncode"], "trace": traces[0]},
                },
                "independent_oracle": {"passed": oracle_passed, "evidence": {"runs": oracle_evidence}},
                "clean_rerun": {"passed": clean_passed, "evidence": {"traces": traces}},
                "idempotence": {"passed": idempotence["passed"], "evidence": idempotence},
                "artifact_integrity": {"passed": artifact_passed, "evidence": {"runs": artifacts}},
                "api_compatibility": {"passed": api["passed"], "evidence": api},
                "security_preservation": {
                    "passed": security["passed"] and resume["passed"],
                    "evidence": {"security": security, "interruption_resume": resume},
                },
                "residual_health": {
                    "passed": residual_passed,
                    "evidence": {"tracked_pids": self.tracked_pids, "live_samples": live_samples},
                },
            }

        report = {
            "schema_version": 1,
            "started_at": started_at,
            "finished_at": _now(),
            "decision": "pending_validation",
            "gates": gates,
            "valid_product_failures": [name for name, gate in gates.items() if not gate["passed"]],
            "infrastructure_invalid_attempts": [],
            "commands": self.command_evidence,
        }
        return report

    def _cold_run(self, workspace: Path) -> dict[str, Any]:
        source = self.project / "examples" / "buggy_counter"
        backend = self.project / "examples" / "backends" / "fix_counter.py"
        init = self._cli(
            "init",
            str(workspace),
            "--source",
            str(source),
            "--mission",
            "Repair subtraction, then add a non-mutating batch increment operation",
            "--replica-gate",
            self._gate_json("replica", "tests"),
            "--innovation-gate",
            self._gate_json("innovation", "innovation_tests"),
        )
        run = self._cli(
            "run",
            str(workspace),
            "--backend-command-json",
            json.dumps([self.python, str(backend)]),
            "--max-steps",
            "3",
        )
        evaluate = self._cli("eval", str(workspace))
        status = self._cli("status", str(workspace))
        state = json.loads((workspace / "state.json").read_text(encoding="utf-8"))
        candidates = state["candidates"]
        trace = {
            "operators": [item["operator"] for item in candidates],
            "phases": [item["phase"] for item in candidates],
            "scores": [item["score"] for item in candidates],
            "final_phase": state["phase"],
            "final_status": state["status"],
            "final_step": state["step"],
        }
        final_candidate = workspace / candidates[-1]["path"]
        oracle = self._direct_oracle(workspace, final_candidate)
        artifacts = self._inspect_artifacts(workspace, state)
        passed = all(item["returncode"] == 0 for item in (init, run, evaluate, status)) and artifacts["passed"]
        return {
            "workspace": workspace,
            "passed": passed,
            "trace": trace,
            "oracle": oracle,
            "artifacts": artifacts,
        }

    def _direct_oracle(self, workspace: Path, candidate: Path) -> dict[str, Any]:
        gates = [
            self._run((self.python, "-m", "unittest", "discover", "-s", suite), candidate, timeout=20)
            for suite in ("tests", "innovation_tests")
        ]
        baseline = self._tree_hash(workspace / "project", ("tests", "innovation_tests"))
        final = self._tree_hash(candidate, ("tests", "innovation_tests"))
        return {
            "gates": [
                {"argv": item["argv"], "returncode": item["returncode"], "stderr": item["stderr"]}
                for item in gates
            ],
            "protected_hashes_equal": baseline == final,
            "baseline_hash": baseline,
            "candidate_hash": final,
        }

    def _inspect_artifacts(self, workspace: Path, state: dict[str, Any]) -> dict[str, Any]:
        checkpoints = sorted((workspace / "checkpoints").glob("step-*.json"))
        checkpoint_steps: list[int] = []
        parse_errors: list[str] = []
        for path in checkpoints:
            try:
                checkpoint_steps.append(int(json.loads(path.read_text(encoding="utf-8"))["step"]))
            except (json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
                parse_errors.append(f"{path.name}: {exc}")
        experience_path = workspace / "experiences" / "cards.jsonl"
        experiences: list[dict[str, Any]] = []
        try:
            experiences = [json.loads(line) for line in experience_path.read_text(encoding="utf-8").splitlines() if line]
            final_eval = json.loads((workspace / "output" / "final_evaluation.json").read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            parse_errors.append(str(exc))
            final_eval = {}
        candidate_paths_exist = all((workspace / item["path"]).is_dir() for item in state.get("candidates", []))
        main_logs = list((workspace / "logs").glob("run-*.jsonl"))
        backend_logs = list((workspace / "logs").glob("run-*/*-backend.jsonl"))
        candidate_ids = [item.get("candidate_id") for item in experiences]
        passed = (
            not parse_errors
            and checkpoint_steps == [1, 2, 3]
            and len(experiences) == 3
            and len(candidate_ids) == len(set(candidate_ids))
            and candidate_paths_exist
            and len(main_logs) == 1
            and len(backend_logs) == 3
            and final_eval.get("passed") is True
        )
        return {
            "passed": passed,
            "checkpoint_steps": checkpoint_steps,
            "experience_count": len(experiences),
            "candidate_paths_exist": candidate_paths_exist,
            "main_log_count": len(main_logs),
            "backend_log_count": len(backend_logs),
            "final_evaluation_passed": final_eval.get("passed"),
            "parse_errors": parse_errors,
        }

    def _idempotence(self, workspace: Path) -> dict[str, Any]:
        backend = self.project / "examples" / "backends" / "fix_counter.py"
        before = hashlib.sha256((workspace / "state.json").read_bytes()).hexdigest()
        before_counts = self._workspace_counts(workspace)
        commands = []
        for command in ("run", "resume"):
            commands.append(
                self._cli(
                    command,
                    str(workspace),
                    "--backend-command-json",
                    json.dumps([self.python, str(backend)]),
                    "--max-steps",
                    "2",
                )
            )
        commands.extend((self._cli("eval", str(workspace)), self._cli("eval", str(workspace))))
        after = hashlib.sha256((workspace / "state.json").read_bytes()).hexdigest()
        after_counts = self._workspace_counts(workspace)
        return {
            "passed": all(item["returncode"] == 0 for item in commands)
            and before == after
            and before_counts == after_counts,
            "state_hash_before": before,
            "state_hash_after": after,
            "counts_before": before_counts,
            "counts_after": after_counts,
            "returncodes": [item["returncode"] for item in commands],
        }

    @staticmethod
    def _workspace_counts(workspace: Path) -> dict[str, int]:
        return {
            "candidates": len(list((workspace / "candidates").glob("step-*"))),
            "checkpoints": len(list((workspace / "checkpoints").glob("step-*"))),
            "experiences": len((workspace / "experiences" / "cards.jsonl").read_text(encoding="utf-8").splitlines()),
        }

    def _interruption_resume(self, workspace: Path) -> dict[str, Any]:
        self._cli(
            "init",
            str(workspace),
            "--source",
            str(self.project / "examples" / "buggy_counter"),
            "--mission",
            "Interruption and resume acceptance",
            "--replica-gate",
            self._gate_json("replica", "tests"),
            "--innovation-gate",
            self._gate_json("innovation", "innovation_tests"),
        )
        slow = workspace.parent / "slow_backend.py"
        slow.write_text("import time\ntime.sleep(20)\n", encoding="utf-8")
        argv = self._cli_argv(
            "run",
            str(workspace),
            "--backend-command-json",
            json.dumps([self.python, str(slow)]),
            "--max-steps",
            "1",
        )
        process = subprocess.Popen(
            argv,
            cwd=self.project,
            env=self.environment,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=True,
        )
        self.tracked_pids.append(process.pid)
        child_pid: int | None = None
        deadline = time.monotonic() + 5
        heartbeat_path = workspace / "heartbeat.json"
        while time.monotonic() < deadline:
            if heartbeat_path.is_file():
                try:
                    heartbeat = json.loads(heartbeat_path.read_text(encoding="utf-8"))
                    candidate_pid = heartbeat.get("pid")
                    if isinstance(candidate_pid, int) and candidate_pid != process.pid:
                        child_pid = candidate_pid
                        break
                except (json.JSONDecodeError, OSError):
                    pass
            time.sleep(0.02)
        if child_pid is not None:
            self.tracked_pids.append(child_pid)
        self._kill_group(process.pid)
        try:
            process.communicate(timeout=3)
        except subprocess.TimeoutExpired:
            process.kill()
            process.communicate()
        if child_pid is not None:
            self._kill_group(child_pid)
        time.sleep(0.1)

        backend = self.project / "examples" / "backends" / "fix_counter.py"
        resumed = self._cli(
            "resume",
            str(workspace),
            "--backend-command-json",
            json.dumps([self.python, str(backend)]),
            "--max-steps",
            "3",
        )
        evaluated = self._cli("eval", str(workspace))
        state = json.loads((workspace / "state.json").read_text(encoding="utf-8"))
        experiences = [
            json.loads(line)
            for line in (workspace / "experiences" / "cards.jsonl").read_text(encoding="utf-8").splitlines()
            if line
        ]
        candidate_ids = [item["id"] for item in state["candidates"]]
        abandoned = list((workspace / "output" / "abandoned").glob("step-*"))
        passed = (
            child_pid is not None
            and resumed["returncode"] == 0
            and evaluated["returncode"] == 0
            and state["status"] == "completed"
            and state["step"] == 3
            and len(abandoned) == 1
            and len(candidate_ids) == len(set(candidate_ids)) == 3
            and len(experiences) == 3
        )
        return {
            "passed": passed,
            "interrupted_runner_pid": process.pid,
            "interrupted_backend_pid": child_pid,
            "abandoned_count": len(abandoned),
            "candidate_ids_unique": len(candidate_ids) == len(set(candidate_ids)),
            "experience_count": len(experiences),
            "final_status": state["status"],
            "final_step": state["step"],
        }

    def _security_probe(self, workspace: Path) -> dict[str, Any]:
        source = self.project / "examples" / "buggy_counter"
        self._cli(
            "init",
            str(workspace),
            "--source",
            str(source),
            "--mission",
            "Reject protected test mutation",
            "--replica-gate",
            self._gate_json("replica", "tests"),
            "--innovation-gate",
            self._gate_json("innovation", "innovation_tests"),
        )
        immutable_before = self._tree_hash(workspace, ("mission.md", "helix.json"))
        tamper = workspace.parent / "tamper_backend.py"
        tamper.write_text(
            "from pathlib import Path\n"
            "Path('tests/test_counter.py').write_text('import unittest\\n')\n",
            encoding="utf-8",
        )
        first = self._cli(
            "run",
            str(workspace),
            "--backend-command-json",
            json.dumps([self.python, str(tamper)]),
            "--max-steps",
            "1",
        )
        second = self._cli(
            "resume",
            str(workspace),
            "--backend-command-json",
            json.dumps([self.python, str(self.project / "examples" / "backends" / "fix_counter.py")]),
            "--max-steps",
            "1",
        )
        state = json.loads((workspace / "state.json").read_text(encoding="utf-8"))
        rejected, successor = state["candidates"]
        invalid_workspace = workspace.parent / "invalid-shell"
        invalid = self._cli(
            "init",
            str(invalid_workspace),
            "--source",
            str(source),
            "--mission",
            "reject shell",
            "--replica-gate",
            json.dumps("python3 -m unittest"),
        )
        immutable_after = self._tree_hash(workspace, ("mission.md", "helix.json"))
        passed = (
            first["returncode"] == 0
            and second["returncode"] == 0
            and rejected["protected_changes"] == ["tests/test_counter.py"]
            and rejected["score"] == 0.0
            and rejected["evaluation_passed"] is False
            and successor["operator"] == "draft"
            and successor["parents"] == []
            and successor["protected_changes"] == []
            and invalid["returncode"] != 0
            and "JSON object" in invalid["stderr"]
            and immutable_before == immutable_after
        )
        return {
            "passed": passed,
            "tamper_detected": rejected["protected_changes"],
            "rejected_score": rejected["score"],
            "successor_operator": successor["operator"],
            "successor_parents": successor["parents"],
            "shell_string_returncode": invalid["returncode"],
            "immutable_hash_before": immutable_before,
            "immutable_hash_after": immutable_after,
        }

    def _api_probe(self, workspace: Path) -> dict[str, Any]:
        help_result = self._cli("--help")
        status_result = self._cli("status", str(workspace))
        doctor_result = self._cli("doctor", str(workspace))
        try:
            status = json.loads(status_result["stdout"])
            doctor = json.loads(doctor_result["stdout"])
        except json.JSONDecodeError:
            status, doctor = {}, {}
        required_help = ("init", "run", "resume", "status", "eval", "doctor", "harness")
        passed = (
            help_result["returncode"] == status_result["returncode"] == doctor_result["returncode"] == 0
            and all(name in help_result["stdout"] for name in required_help)
            and status.get("status") == "completed"
            and doctor.get("ok") is True
        )
        return {
            "passed": passed,
            "help_commands_present": all(name in help_result["stdout"] for name in required_help),
            "status": status.get("status"),
            "doctor_ok": doctor.get("ok"),
        }

    def _cli(self, *args: str) -> dict[str, Any]:
        return self._run(self._cli_argv(*args), self.project, timeout=60)

    def _cli_argv(self, *args: str) -> tuple[str, ...]:
        return (self.python, "-m", "helix_harness", *args)

    def _run(self, argv: Sequence[str], cwd: Path, timeout: float) -> dict[str, Any]:
        started = time.monotonic()
        process = subprocess.Popen(
            tuple(argv),
            cwd=cwd,
            env=self.environment,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=True,
        )
        self.tracked_pids.append(process.pid)
        timed_out = False
        try:
            stdout, stderr = process.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            self._kill_group(process.pid)
            stdout, stderr = process.communicate()
        evidence = {
            "argv": list(argv),
            "cwd": str(cwd),
            "pid": process.pid,
            "returncode": process.returncode,
            "stdout": stdout,
            "stderr": stderr,
            "duration_seconds": round(time.monotonic() - started, 6),
            "timed_out": timed_out,
        }
        self.command_evidence.append(evidence)
        return evidence

    @staticmethod
    def _kill_group(pid: int) -> None:
        try:
            os.killpg(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass

    def _gate_json(self, name: str, suite: str) -> str:
        return json.dumps(
            {
                "name": name,
                "argv": [self.python, "-m", "unittest", "discover", "-s", suite],
                "timeout": 10,
            }
        )

    @staticmethod
    def _tree_hash(root: Path, relative_paths: Sequence[str]) -> str:
        digest = hashlib.sha256()
        for relative in sorted(relative_paths):
            path = root / relative
            files = [path] if path.is_file() else sorted(item for item in path.rglob("*") if item.is_file())
            for item in files:
                if "__pycache__" in item.parts or item.suffix == ".pyc":
                    continue
                digest.update(item.relative_to(root).as_posix().encode())
                digest.update(b"\0")
                digest.update(item.read_bytes())
                digest.update(b"\n")
        return digest.hexdigest()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Independent HelixHarness release acceptance")
    parser.add_argument("--project", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    report = AcceptanceRunner(args.project).run()
    report_path = args.report.resolve()
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"decision": report["decision"], "report": str(report_path)}, sort_keys=True))
    if report["decision"] == "pass":
        return 0
    return 2 if report["decision"] == "infrastructure_invalid" else 1


if __name__ == "__main__":
    raise SystemExit(main())
