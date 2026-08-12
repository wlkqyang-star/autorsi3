from __future__ import annotations

import json
import os
import signal
import subprocess
import threading
import time
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from pathlib import Path

from .models import BackendResult, OperatorContext
from .deadline import MonotonicDeadline
from .execution import (
    CONTAINER_UNAVAILABLE_MESSAGE,
    OutputObserver,
    ProcessTreeTracker,
    ResourceLimits,
    capture_process_output,
    credential_values,
    redact_sensitive_text,
    scrub_credentials,
    spawn_tracked_process,
)
from .isolation import IsolationUnavailable, sandboxed_argv
from .prompts import build_operator_prompt


StartObserver = Callable[[int, tuple[str, ...]], None]


def _now() -> str:
    return datetime.now(UTC).isoformat()


def _append_event(
    path: Path,
    event: dict[str, object],
    sensitive_values: Sequence[str] = (),
) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    encoded = json.dumps(event, sort_keys=True)
    encoded = redact_sensitive_text(encoded, sensitive_values)
    with path.open("a", encoding="utf-8") as stream:
        stream.write(encoded + "\n")
        stream.flush()
        os.fsync(stream.fileno())


class CommandBackend:
    def __init__(
        self,
        argv: Sequence[str],
        timeout: float = 900.0,
        max_output: int = 16_384,
        *,
        credential_allowlist: Sequence[str] = (),
        executor_mode: str = "trusted-local",
        container_image: str | None = None,
        container_runtime: str | None = None,
        resource_limits: ResourceLimits | None = None,
    ):
        if isinstance(argv, str) or not argv:
            raise ValueError("backend argv must be a non-empty argument array")
        self.argv = tuple(argv)
        self.timeout = timeout
        self.max_output = max_output
        scrub_credentials({}, allowlist=credential_allowlist)
        self.credential_allowlist = tuple(credential_allowlist)
        if executor_mode not in {"trusted-local", "container"}:
            raise ValueError("executor_mode must be trusted-local or container")
        if executor_mode == "trusted-local" and (container_image is not None or container_runtime is not None):
            raise ValueError("container image/runtime require --executor container")
        self.executor_mode = executor_mode
        self.container_image = container_image
        self.container_runtime = container_runtime
        self.resource_limits = resource_limits or ResourceLimits(
            output_bytes=max_output,
            wall_time_seconds=timeout,
        )

    def execute(
        self,
        context: OperatorContext,
        candidate: Path | str,
        log_path: Path | str,
        on_start: StartObserver | None = None,
        on_output: OutputObserver | None = None,
        *,
        deadline: MonotonicDeadline | None = None,
    ) -> BackendResult:
        if deadline is not None:
            deadline.check("backend preparation")
        operator_environment = {
            "HELIX_OPERATOR": context.operator,
            "HELIX_PHASE": context.phase,
            "HELIX_RUN_ID": context.run_id,
            "HELIX_STEP": str(context.step),
            "HELIX_SEED": str(context.seed),
            "HELIX_CONTEXT_JSON": json.dumps(context.to_dict(), sort_keys=True),
        }
        environment = os.environ.copy()
        environment.update(operator_environment)
        sensitive = credential_values(environment)
        environment = scrub_credentials(
            environment,
            allowlist=self.credential_allowlist,
        )
        candidate_path = Path(candidate).resolve()
        destination = Path(log_path).resolve()
        argv = self.argv
        sandbox = True
        if self.executor_mode == "container":
            now = _now()
            result = BackendResult(
                classification="infra_invalid_before_tests",
                exit_code=None,
                pid=0,
                argv=(),
                log_path=str(destination),
                stdout="",
                stderr=CONTAINER_UNAVAILABLE_MESSAGE,
                started_at=now,
                finished_at=now,
                duration_seconds=0.0,
            )
            _append_event(
                destination,
                {"event": "container_executor_unavailable", **result.to_dict()},
                sensitive,
            )
            return result
        return self._execute_argv(
            argv,
            candidate_path,
            destination,
            environment,
            on_start,
            on_output,
            sensitive,
            sandbox=sandbox,
            deadline=deadline,
        )

    def _execute_argv(
        self,
        argv: tuple[str, ...],
        candidate: Path,
        log_path: Path,
        environment: dict[str, str],
        on_start: StartObserver | None,
        on_output: OutputObserver | None = None,
        sensitive_values: Sequence[str] = (),
        *,
        sandbox: bool = True,
        deadline: MonotonicDeadline | None = None,
    ) -> BackendResult:
        started_at = _now()
        started = time.monotonic()
        candidate.mkdir(parents=True, exist_ok=True)
        environment["PYTHONPYCACHEPREFIX"] = str(candidate / ".autorsi-bytecode")
        timed_out = False
        process: subprocess.Popen[bytes] | None = None
        process_tree: ProcessTreeTracker | None = None
        pending_signal: int | None = None
        previous_handlers: dict[int, object] = {}

        def raise_termination(signum: int) -> None:
            if signum == signal.SIGINT:
                raise KeyboardInterrupt
            raise SystemExit(128 + signum)

        def forward_termination(signum: int, frame: object) -> None:
            nonlocal pending_signal
            if process is None:
                pending_signal = signum
                return
            self._terminate_group(process, signal.SIGTERM)
            _append_event(
                log_path,
                {"event": "parent_signal", "pid": process.pid, "signal": signum, "at": _now()},
                sensitive_values,
            )
            raise_termination(signum)

        try:
            if threading.current_thread() is threading.main_thread():
                for signum in (signal.SIGTERM, signal.SIGINT):
                    previous_handlers[signum] = signal.getsignal(signum)
                    signal.signal(signum, forward_termination)
            try:
                wrapped_argv = sandboxed_argv(argv, candidate) if sandbox else argv
                if pending_signal is not None:
                    signum, pending_signal = pending_signal, None
                    raise_termination(signum)
                process, process_tree = spawn_tracked_process(
                    wrapped_argv,
                    cwd=candidate,
                    environment=environment,
                )
            except (OSError, IsolationUnavailable) as exc:
                _append_event(
                    log_path,
                    {"event": "spawn_failed", "argv": list(argv), "error": str(exc)},
                    sensitive_values,
                )
                if pending_signal is not None:
                    signum, pending_signal = pending_signal, None
                    raise_termination(signum)
                return BackendResult(
                    classification="infra_invalid_before_tests",
                    exit_code=None,
                    pid=0,
                    argv=argv,
                    log_path=str(log_path),
                    stdout="",
                    stderr=redact_sensitive_text(str(exc), sensitive_values),
                    started_at=started_at,
                    finished_at=_now(),
                    duration_seconds=time.monotonic() - started,
                )
            if pending_signal is not None:
                signum, pending_signal = pending_signal, None
                forward_termination(signum, None)
            if on_start:
                on_start(process.pid, argv)
            _append_event(
                log_path,
                {"event": "started", "pid": process.pid, "argv": list(argv), "started_at": started_at},
                sensitive_values,
            )
            timeout = (
                self.timeout
                if deadline is None
                else deadline.bounded_timeout(self.timeout, "backend execution")
            )
            captured = capture_process_output(
                process,
                timeout=timeout,
                output_bytes=self.max_output,
                on_output=on_output,
                sensitive_values=sensitive_values,
                process_tree=process_tree,
            )
            stdout, stderr = captured.stdout, captured.stderr
            timed_out = captured.timed_out
            if timed_out:
                stderr = f"{stderr}\nbackend timed out after {timeout:.3f}s".strip()
        except BaseException:
            if process is not None:
                if process_tree is not None:
                    process_tree.terminate()
                elif process.poll() is None:
                    self._terminate_group(process, signal.SIGTERM)
                try:
                    process.wait(timeout=1.0)
                except (OSError, subprocess.TimeoutExpired):
                    pass
                for stream in (process.stdout, process.stderr):
                    if stream is not None and not stream.closed:
                        stream.close()
            raise
        finally:
            for signum, previous in previous_handlers.items():
                signal.signal(signum, previous)

        assert process is not None
        if process_tree is not None:
            process_tree.terminate()
        if deadline is not None:
            deadline.check("backend cleanup")
        if process.returncode == 0 and not timed_out:
            classification = "completed"
        elif not timed_out and process.returncode in {-signal.SIGKILL, 137}:
            classification = "infra_oom_like_exit"
        else:
            classification = "infra_invalid_before_tests"
        stdout = redact_sensitive_text((stdout or "")[: self.max_output], sensitive_values)
        stderr = redact_sensitive_text((stderr or "")[: self.max_output], sensitive_values)
        finished_at = _now()
        result = BackendResult(
            classification=classification,
            exit_code=process.returncode,
            pid=process.pid,
            argv=argv,
            log_path=str(log_path),
            stdout=stdout,
            stderr=stderr,
            started_at=started_at,
            finished_at=finished_at,
            duration_seconds=time.monotonic() - started,
            timed_out=timed_out,
        )
        _append_event(log_path, {"event": "finished", **result.to_dict()}, sensitive_values)
        return result

    @staticmethod
    def _terminate_group(process: subprocess.Popen[bytes], signum: int) -> None:
        try:
            os.killpg(process.pid, signum)
        except ProcessLookupError:
            return
        try:
            process.wait(timeout=1.0)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait(timeout=1.0)


class CodexBackend(CommandBackend):
    def __init__(
        self,
        model: str | None = None,
        timeout: float = 1800.0,
        max_output: int = 16_384,
        *,
        credential_allowlist: Sequence[str] = (),
        executor_mode: str = "trusted-local",
    ):
        if executor_mode != "trusted-local":
            raise ValueError("Codex backend currently requires trusted-local execution")
        super().__init__(
            ("codex",), timeout=timeout, max_output=max_output,
            credential_allowlist=credential_allowlist,
            executor_mode=executor_mode,
        )
        self.model = model

    def build_argv(
        self,
        context: OperatorContext,
        candidate: Path | str,
        log_path: Path | str,
    ) -> tuple[str, ...]:
        candidate_path = Path(candidate).resolve()
        log = Path(log_path).resolve()
        log.parent.mkdir(parents=True, exist_ok=True)
        schema_path = log.with_suffix(".schema.json")
        schema = {
            "type": "object",
            "properties": {
                "status": {"type": "string", "enum": ["changed", "no_change", "blocked"]},
                "summary": {"type": "string"},
            },
            "required": ["status", "summary"],
            "additionalProperties": False,
        }
        schema_path.write_text(json.dumps(schema, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        argv: list[str] = [
            "codex",
            "exec",
            "--ignore-user-config",
            "-C",
            str(candidate_path),
            "--sandbox",
            "workspace-write",
            "--skip-git-repo-check",
            "--json",
            "--output-schema",
            str(schema_path),
            "-o",
            str(log.with_suffix(".last.json")),
        ]
        if self.model:
            argv.extend(("-m", self.model))
        argv.append(build_operator_prompt(context))
        return tuple(argv)

    def execute(
        self,
        context: OperatorContext,
        candidate: Path | str,
        log_path: Path | str,
        on_start: StartObserver | None = None,
        on_output: OutputObserver | None = None,
        *,
        deadline: MonotonicDeadline | None = None,
    ) -> BackendResult:
        argv = self.build_argv(context, candidate, log_path)
        source_environment = os.environ.copy()
        sensitive = credential_values(source_environment)
        environment = scrub_credentials(
            source_environment,
            allowlist=self.credential_allowlist,
        )
        return self._execute_argv(
            argv,
            Path(candidate).resolve(),
            Path(log_path).resolve(),
            environment,
            on_start,
            on_output,
            sensitive,
            deadline=deadline,
        )
