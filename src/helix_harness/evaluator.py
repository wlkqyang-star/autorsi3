from __future__ import annotations

import os
import signal
import shutil
import sys
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Mapping, Sequence

from .models import EvaluationResult, GateResult, GateSpec
from .deadline import MonotonicDeadline
from .execution import (
    capture_process_output,
    credential_values,
    scrub_credentials,
    spawn_tracked_process,
)
from .isolation import IsolationUnavailable, sandboxed_argv, sandboxed_evaluator_argv
from .store import copytree_ignore_controller_generated


def _now() -> str:
    return datetime.now(UTC).isoformat()


class CommandEvaluator:
    def __init__(
        self,
        max_output: int = 16_384,
        *,
        evaluator_bundle: Path | str | None = None,
        evaluator_runtime: Mapping[str, str] | None = None,
    ):
        if max_output < 1:
            raise ValueError("max_output must be positive")
        self.max_output = max_output
        self.evaluator_bundle = (
            None
            if evaluator_bundle is None
            else Path(evaluator_bundle).resolve(strict=True)
        )
        if self.evaluator_bundle is not None and not self.evaluator_bundle.is_dir():
            raise ValueError("sealed evaluator bundle must be a directory")
        if evaluator_runtime is None:
            self.evaluator_runtime = None
        else:
            from .strategy import evaluator_runtime_identity

            runtime = dict(evaluator_runtime)
            if runtime != evaluator_runtime_identity():
                raise ValueError("strategy evaluator runtime/interpreter identity mismatch")
            self.evaluator_runtime = runtime

    def evaluate(
        self,
        candidate: Path | str,
        gates: Sequence[GateSpec],
        protected_paths: Sequence[str] = ("tests/**", "innovation_tests/**"),
        *,
        deadline: MonotonicDeadline | None = None,
    ) -> EvaluationResult:
        candidate_path = Path(candidate).resolve()
        results_list: list[GateResult] = []
        for gate in gates:
            if deadline is not None:
                deadline.check(f"gate {gate.name} preparation")
            results_list.append(
                self._run_gate(
                    candidate_path, gate, protected_paths, deadline=deadline,
                )
            )
        results = tuple(results_list)
        valid = all(result.classification == "scoreable_test_result" for result in results)
        required_passed = all(result.passed for result in results if result.required)
        total_weight = sum(result.weight for result in results)
        passed_weight = sum(result.weight for result in results if result.passed)
        score = passed_weight / total_weight if total_weight else 1.0
        return EvaluationResult(
            valid=valid,
            passed=valid and required_passed,
            score=score,
            results=results,
        )

    def _run_gate(
        self,
        candidate: Path,
        gate: GateSpec,
        protected_patterns: Sequence[str],
        *,
        deadline: MonotonicDeadline | None = None,
    ) -> GateResult:
        if self.evaluator_bundle is not None:
            return self._run_sealed_gate(candidate, gate, deadline=deadline)
        started_at = _now()
        started = time.monotonic()
        execution_argv = (
            (sys.executable, *gate.argv[1:])
            if gate.argv[0] == "{python}"
            else gate.argv
        )
        requested_cwd = (candidate / gate.cwd).resolve()
        if not requested_cwd.is_relative_to(candidate):
            return self._invalid(gate, started_at, started, f"gate cwd escapes candidate: {gate.cwd}")
        if not requested_cwd.is_dir():
            return self._invalid(gate, started_at, started, f"gate cwd does not exist: {gate.cwd}")
        if not Path(execution_argv[0]).is_file() and shutil.which(execution_argv[0]) is None:
            return self._invalid(gate, started_at, started, f"No such file or executable: {gate.argv[0]}")

        with tempfile.TemporaryDirectory(prefix="helix-eval-snapshot-") as temporary:
            snapshot = Path(temporary) / "candidate"
            try:
                shutil.copytree(
                    candidate,
                    snapshot,
                    symlinks=True,
                    ignore=copytree_ignore_controller_generated(candidate),
                )
                snapshot.chmod(snapshot.stat(follow_symlinks=False).st_mode | 0o200)
                scratch = snapshot / ".autorsi-eval-scratch"
                scratch.mkdir()
                protected = self._protected_paths(snapshot, protected_patterns)
                self._make_read_only(protected)
                source_environment = os.environ.copy()
                sensitive = credential_values(source_environment)
                environment = scrub_credentials(source_environment)
                for name in ("TMPDIR", "TEMP", "TMP", "XDG_CACHE_HOME", "PYTHONPYCACHEPREFIX", "HOME"):
                    environment[name] = str(scratch)
                timeout = (
                    gate.timeout
                    if deadline is None
                    else deadline.bounded_timeout(gate.timeout, f"gate {gate.name}")
                )
                process, process_tree = spawn_tracked_process(
                    sandboxed_argv(
                        execution_argv,
                        snapshot,
                        writable_paths=(snapshot,),
                        denied_paths=protected,
                    ),
                    cwd=snapshot / gate.cwd,
                    environment=environment,
                )
            except (OSError, IsolationUnavailable, ValueError) as exc:
                return self._invalid(gate, started_at, started, str(exc))

            captured = capture_process_output(
                process,
                timeout=timeout,
                output_bytes=self.max_output,
                sensitive_values=sensitive,
                process_tree=process_tree,
            )
            stdout, stderr = captured.stdout, captured.stderr
            timed_out = captured.timed_out
            if timed_out:
                stderr = f"{stderr}\ngate timed out after {timeout:.3f}s".strip()
            elif process.returncode in {-signal.SIGKILL, 137}:
                stderr = f"{stderr}\ngate ended with an OOM-like SIGKILL exit".strip()
            classification = "scoreable_test_result"
            for private_root in sorted(
                {str(snapshot), str(snapshot.resolve())},
                key=len,
                reverse=True,
            ):
                stdout = stdout.replace(private_root, "<candidate>")
                stderr = stderr.replace(private_root, "<candidate>")
            stdout, stdout_cut = self._bounded(stdout)
            stderr, stderr_cut = self._bounded(stderr)
        if deadline is not None:
            deadline.check(f"gate {gate.name} cleanup")
        return GateResult(
            name=gate.name,
            argv=gate.argv,
            classification=classification,
            exit_code=process.returncode,
            stdout=stdout,
            stderr=stderr,
            started_at=started_at,
            finished_at=_now(),
            duration_seconds=time.monotonic() - started,
            timed_out=timed_out,
            output_truncated=captured.output_truncated or stdout_cut or stderr_cut,
            weight=gate.weight,
            required=gate.required,
        )

    def _run_sealed_gate(
        self,
        subject: Path,
        gate: GateSpec,
        *,
        deadline: MonotonicDeadline | None = None,
    ) -> GateResult:
        """Run one gate from controller-owned evaluator bytes against a read-only subject."""
        started_at = _now()
        started = time.monotonic()
        bundle = self.evaluator_bundle
        if bundle is None:  # pragma: no cover - guarded by the caller
            return self._invalid(gate, started_at, started, "sealed evaluator bundle is missing")
        try:
            subject_path = subject.resolve(strict=True)
            bundle_path = bundle.resolve(strict=True)
            requested_cwd = (bundle_path / gate.cwd).resolve(strict=True)
        except OSError as exc:
            return self._invalid(gate, started_at, started, str(exc))
        if not subject_path.is_dir():
            return self._invalid(gate, started_at, started, "evaluator subject is not a directory")
        if not requested_cwd.is_relative_to(bundle_path) or not requested_cwd.is_dir():
            return self._invalid(gate, started_at, started, f"gate cwd escapes evaluator bundle: {gate.cwd}")
        if not Path(gate.argv[0]).is_file() and shutil.which(gate.argv[0]) is None:
            return self._invalid(gate, started_at, started, f"No such file or executable: {gate.argv[0]}")

        source_environment = os.environ.copy()
        sensitive = credential_values(source_environment)
        environment = {
            name: source_environment[name]
            for name in ("LANG", "LC_ALL", "PATH", "TZ")
            if name in source_environment
        }
        environment.update({
            "HELIX_SUBJECT_ROOT": str(subject_path),
            "PYTHONHASHSEED": "0",
            "PYTHONDONTWRITEBYTECODE": "1",
        })
        with tempfile.TemporaryDirectory(prefix="helix-sealed-eval-") as temporary:
            scratch = Path(temporary).resolve(strict=True)
            for name in ("TMPDIR", "TEMP", "TMP", "XDG_CACHE_HOME", "PYTHONPYCACHEPREFIX", "HOME"):
                environment[name] = str(scratch)
            try:
                timeout = (
                    gate.timeout
                    if deadline is None
                    else deadline.bounded_timeout(gate.timeout, f"gate {gate.name}")
                )
                process, process_tree = spawn_tracked_process(
                    sandboxed_evaluator_argv(
                        gate.argv,
                        evaluator_bundle=bundle_path,
                        subject=subject_path,
                        scratch=scratch,
                    ),
                    cwd=requested_cwd,
                    environment=environment,
                )
            except (OSError, IsolationUnavailable, ValueError) as exc:
                return self._invalid(gate, started_at, started, str(exc))

            captured = capture_process_output(
                process,
                timeout=timeout,
                output_bytes=self.max_output,
                sensitive_values=sensitive,
                process_tree=process_tree,
            )
            stdout, stderr = captured.stdout, captured.stderr
            if captured.timed_out:
                stderr = f"{stderr}\ngate timed out after {timeout:.3f}s".strip()
            elif process.returncode in {-signal.SIGKILL, 137}:
                stderr = f"{stderr}\ngate ended with an OOM-like SIGKILL exit".strip()
            stdout, stdout_cut = self._bounded(stdout)
            stderr, stderr_cut = self._bounded(stderr)
        if deadline is not None:
            deadline.check(f"gate {gate.name} cleanup")
        return GateResult(
            name=gate.name,
            argv=gate.argv,
            classification="scoreable_test_result",
            exit_code=process.returncode,
            stdout=stdout,
            stderr=stderr,
            started_at=started_at,
            finished_at=_now(),
            duration_seconds=time.monotonic() - started,
            timed_out=captured.timed_out,
            output_truncated=captured.output_truncated or stdout_cut or stderr_cut,
            weight=gate.weight,
            required=gate.required,
        )

    @staticmethod
    def _protected_paths(snapshot: Path, patterns: Sequence[str]) -> tuple[Path, ...]:
        root = snapshot.resolve()
        protected: set[Path] = set()
        for pattern in patterns:
            paths = set(root.glob(pattern))
            if pattern.endswith("/**"):
                base_pattern = pattern[:-3].rstrip("/")
                bases = (root,) if not base_pattern else root.glob(base_pattern)
                for base in bases:
                    if not base.is_symlink() and base.is_dir():
                        paths.update(base.rglob("*"))
            for path in paths:
                resolved = path.resolve()
                if resolved.is_relative_to(root):
                    protected.add(resolved)
        return tuple(sorted(protected))

    @staticmethod
    def _make_read_only(paths: Sequence[Path]) -> None:
        for path in sorted(paths, key=lambda item: len(item.parts), reverse=True):
            if not path.is_symlink():
                path.chmod(path.stat().st_mode & ~0o222)

    def _invalid(self, gate: GateSpec, started_at: str, started: float, error: str) -> GateResult:
        bounded, cut = self._bounded(error)
        return GateResult(
            name=gate.name,
            argv=gate.argv,
            classification="infra_invalid_before_tests",
            exit_code=None,
            stdout="",
            stderr=bounded,
            started_at=started_at,
            finished_at=_now(),
            duration_seconds=time.monotonic() - started,
            output_truncated=cut,
            weight=gate.weight,
            required=gate.required,
        )

    def _bounded(self, value: str | None) -> tuple[str, bool]:
        text = value or ""
        if len(text) <= self.max_output:
            return text, False
        return text[: self.max_output], True
