from __future__ import annotations

import json
import hashlib
import os
import re
import subprocess
import tempfile
import threading
import time
from dataclasses import asdict, dataclass, field, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


def workspace_identity(root: Path | str) -> str:
    """Return a stable identity for one exact resolved workspace path."""
    resolved = str(Path(root).resolve()).encode("utf-8")
    return hashlib.sha256(resolved).hexdigest()


@dataclass(frozen=True)
class Heartbeat:
    status: str
    run_id: str
    step: int
    pid: int | None
    argv: tuple[str, ...]
    log_path: str
    operator: str
    workspace_id: str = ""
    total_steps: int | None = None
    active_step: int | None = None
    epoch: str = ""
    updated_at: str = ""
    started_at: str = ""
    monotonic_elapsed_seconds: float = 0.0
    recent_speed: float | None = None
    eta_seconds: float | None = None
    tokens: int | None = None
    cost: float | None = None
    resources: dict[str, object] = field(default_factory=dict)
    last_output: str = ""
    last_output_at: str = ""
    process_role: str = ""
    process_start_token: str = ""
    health: str = "unknown"
    revision: int = 0

    def to_dict(self) -> dict[str, object]:
        data = asdict(self)
        data["argv"] = list(self.argv)
        return data


def write_heartbeat(root: Path | str, heartbeat: Heartbeat) -> None:
    root_path = Path(root)
    data = heartbeat.to_dict()
    data["workspace_id"] = heartbeat.workspace_id or workspace_identity(root_path)
    _atomic_write(
        root_path / "heartbeat.json",
        json.dumps(data, indent=2, sort_keys=True) + "\n",
    )
    pid = heartbeat.pid if heartbeat.pid else "N/A"
    argv = " ".join(heartbeat.argv) if heartbeat.argv else "N/A"
    total = heartbeat.total_steps if heartbeat.total_steps is not None else "N/A"
    speed = f"{heartbeat.recent_speed:.6g} candidates/hour" if heartbeat.recent_speed is not None else "N/A"
    eta = f"{heartbeat.eta_seconds:.3f}s" if heartbeat.eta_seconds is not None else "N/A"
    tokens = heartbeat.tokens if heartbeat.tokens is not None else "N/A"
    cost = f"{heartbeat.cost:.6g}" if heartbeat.cost is not None else "N/A"
    _atomic_write(
        root_path / "heartbeat.md",
        "# Heartbeat\n\n"
        f"Workspace ID: {data['workspace_id']}\n"
        f"Status: {heartbeat.status}\n"
        f"Run ID: {heartbeat.run_id}\n"
        f"Step: {heartbeat.step}/{total}\n"
        f"Active step: {heartbeat.active_step if heartbeat.active_step is not None else 'N/A'}\n"
        f"Operator: {heartbeat.operator or 'N/A'}\n"
        f"Epoch: {heartbeat.epoch or 'N/A'}\n"
        f"PID: {pid}\n"
        f"Command: {argv}\n"
        f"Log: {heartbeat.log_path or 'N/A'}\n"
        f"Updated: {heartbeat.updated_at or 'N/A'}\n"
        f"Started: {heartbeat.started_at or 'N/A'}\n"
        f"Elapsed (monotonic): {heartbeat.monotonic_elapsed_seconds:.3f}s\n"
        f"Recent speed: {speed}\n"
        f"ETA: {eta}\n"
        f"Tokens: {tokens}\n"
        f"Cost: {cost}\n"
        f"Resources: {json.dumps(heartbeat.resources, sort_keys=True)}\n"
        f"Last output: {heartbeat.last_output or 'N/A'}\n"
        f"Last output at: {heartbeat.last_output_at or 'N/A'}\n"
        f"Process role: {heartbeat.process_role or 'N/A'}\n"
        f"Process start token: {heartbeat.process_start_token or 'N/A'}\n"
        f"Health: {heartbeat.health}\n"
        f"Revision: {heartbeat.revision}\n",
    )


def read_heartbeat(root: Path | str) -> Heartbeat:
    path = Path(root) / "heartbeat.json"
    if path.is_symlink() or not path.is_file():
        raise ValueError("heartbeat must be a regular controller-owned file")
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("heartbeat must be a JSON object")
    for name in ("status", "run_id", "log_path", "operator", "workspace_id", "epoch",
                 "updated_at", "started_at", "last_output", "last_output_at", "process_role",
                 "process_start_token", "health"):
        if name in data and not isinstance(data[name], str):
            raise ValueError(f"heartbeat {name} must be text")
    for name in ("step", "revision"):
        value = data.get(name, 0)
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise ValueError(f"heartbeat {name} must be a non-negative integer")
    pid = data.get("pid")
    if pid is not None and (isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0):
        raise ValueError("heartbeat pid must be a positive integer or null")
    argv = data.get("argv", [])
    if not isinstance(argv, list) or not all(isinstance(item, str) and item for item in argv):
        raise ValueError("heartbeat argv must be a string array")
    resources = data.get("resources", {})
    if not isinstance(resources, dict):
        raise ValueError("heartbeat resources must be an object")
    for name in ("monotonic_elapsed_seconds", "recent_speed", "eta_seconds", "cost"):
        value = data.get(name)
        if value is not None and (
            isinstance(value, bool)
            or not isinstance(value, (int, float))
            or not float(value) >= 0.0
            or float(value) == float("inf")
        ):
            raise ValueError(f"heartbeat {name} must be a finite non-negative number or null")
    for name in ("total_steps", "active_step", "tokens"):
        value = data.get(name)
        if value is not None and (isinstance(value, bool) or not isinstance(value, int) or value < 0):
            raise ValueError(f"heartbeat {name} must be a non-negative integer or null")
    return Heartbeat(
        status=data["status"],
        run_id=data["run_id"],
        step=int(data["step"]),
        pid=data.get("pid"),
        argv=tuple(data.get("argv", [])),
        log_path=data.get("log_path", ""),
        operator=data.get("operator", ""),
        workspace_id=data.get("workspace_id", ""),
        total_steps=data.get("total_steps"),
        active_step=data.get("active_step"),
        epoch=data.get("epoch", ""),
        updated_at=data.get("updated_at", ""),
        started_at=data.get("started_at", ""),
        monotonic_elapsed_seconds=float(data.get("monotonic_elapsed_seconds", 0.0)),
        recent_speed=data.get("recent_speed"),
        eta_seconds=data.get("eta_seconds"),
        tokens=data.get("tokens"),
        cost=data.get("cost"),
        resources=dict(data.get("resources", {})),
        last_output=data.get("last_output", ""),
        last_output_at=data.get("last_output_at", ""),
        process_role=data.get("process_role", ""),
        process_start_token=data.get("process_start_token", ""),
        health=data.get("health", "unknown"),
        revision=int(data.get("revision", 0)),
    )


class HeartbeatMonitor:
    """Periodically persist live progress until the owning operation stops it."""

    def __init__(
        self,
        root: Path | str,
        heartbeat: Heartbeat,
        *,
        interval: float = 5.0,
        stall_after: float = 60.0,
    ):
        if interval <= 0:
            raise ValueError("heartbeat interval must be positive")
        if stall_after <= 0:
            raise ValueError("heartbeat stall threshold must be positive")
        self.root = Path(root)
        self.interval = float(interval)
        self.stall_after = float(stall_after)
        self._heartbeat = heartbeat
        self._lock = threading.RLock()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._started_monotonic: float | None = None
        self._last_output_monotonic: float | None = None
        self._speed_step = heartbeat.step
        self._speed_monotonic: float | None = None
        self._recovered_until: float | None = None
        self._error: BaseException | None = None
        self._finalized = False

    @property
    def is_alive(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    @property
    def error(self) -> BaseException | None:
        return self._error

    @property
    def revision(self) -> int:
        with self._lock:
            return self._heartbeat.revision

    def start(self) -> HeartbeatMonitor:
        with self._lock:
            if self.is_alive:
                return self
            if self._thread is not None:
                raise RuntimeError("heartbeat monitor cannot be restarted")
            now = time.monotonic()
            started_at = self._heartbeat.started_at or datetime.now(UTC).isoformat()
            self._started_monotonic = now
            self._last_output_monotonic = now
            self._speed_monotonic = now
            self._heartbeat = replace(
                self._heartbeat,
                started_at=started_at,
                health="normal" if self._heartbeat.health == "unknown" else self._heartbeat.health,
            )
            self._publish_locked(now)
            self._thread = threading.Thread(
                target=self._run,
                name=f"heartbeat-monitor-{self._heartbeat.run_id}",
                daemon=True,
            )
            self._thread.start()
        return self

    def update(self, **changes: Any) -> None:
        allowed = set(Heartbeat.__dataclass_fields__) - {
            "run_id", "workspace_id", "started_at", "monotonic_elapsed_seconds", "revision"
        }
        unknown = set(changes) - allowed
        if unknown:
            raise TypeError(f"unknown or immutable heartbeat fields: {', '.join(sorted(unknown))}")
        with self._lock:
            self._require_started()
            if "argv" in changes:
                changes["argv"] = tuple(changes["argv"])
            if "resources" in changes:
                changes["resources"] = dict(changes["resources"])
            self._heartbeat = replace(self._heartbeat, **changes)
            self._publish_locked(time.monotonic())

    def record_output(self, output: str, **changes: Any) -> None:
        with self._lock:
            self._require_started()
            now = time.monotonic()
            was_stalled = (
                self._last_output_monotonic is not None
                and now - self._last_output_monotonic >= self.stall_after
            ) or self._heartbeat.health == "no_output_stall"
            self._last_output_monotonic = now
            if was_stalled:
                self._recovered_until = now + self.interval * 2
            changes["last_output"] = str(output)
            changes["last_output_at"] = datetime.now(UTC).isoformat()
            changes["health"] = "recovered" if was_stalled else "normal"
            allowed = set(Heartbeat.__dataclass_fields__) - {
                "run_id", "workspace_id", "started_at", "monotonic_elapsed_seconds", "revision"
            }
            unknown = set(changes) - allowed
            if unknown:
                raise TypeError(f"unknown or immutable heartbeat fields: {', '.join(sorted(unknown))}")
            if "argv" in changes:
                changes["argv"] = tuple(changes["argv"])
            if "resources" in changes:
                changes["resources"] = dict(changes["resources"])
            self._heartbeat = replace(self._heartbeat, **changes)
            self._publish_locked(now)

    def stop(self, *, status: str | None = None, health: str | None = None) -> None:
        with self._lock:
            if self._finalized:
                return
        thread = self._thread
        if thread is None:
            return
        self._stop_event.set()
        if thread is not threading.current_thread():
            thread.join()
        with self._lock:
            if self._finalized:
                return
            if status is not None or health is not None:
                changes: dict[str, object] = {}
                if status is not None:
                    changes["status"] = status
                if health is not None:
                    changes["health"] = health
                elif status is not None and status != "running":
                    changes["health"] = "normal"
                if status is not None and status != "running":
                    changes["pid"] = None
                    changes["argv"] = ()
                    changes["process_role"] = ""
                    changes["process_start_token"] = ""
                self._heartbeat = replace(self._heartbeat, **changes)
                if self._error is None:
                    self._publish_locked(time.monotonic())
            self._finalized = True
        if self._error is not None:
            raise RuntimeError("heartbeat monitor failed") from self._error

    def __enter__(self) -> HeartbeatMonitor:
        return self.start()

    def __exit__(self, exc_type: object, exc: object, traceback: object) -> bool:
        try:
            self.stop(status="completed" if exc is None else "failed")
        except RuntimeError:
            if exc is None:
                raise
        return False

    def _require_started(self) -> None:
        if self._thread is None or self._stop_event.is_set():
            raise RuntimeError("heartbeat monitor is not running")

    def _run(self) -> None:
        try:
            while not self._stop_event.wait(self.interval):
                with self._lock:
                    self._publish_locked(time.monotonic())
        except BaseException as exc:
            self._error = exc
            self._stop_event.set()

    def _publish_locked(self, now: float) -> None:
        if self._started_monotonic is None:
            raise RuntimeError("heartbeat monitor is not started")
        elapsed = max(0.0, now - self._started_monotonic)
        health = self._heartbeat.health
        if self._heartbeat.status == "running":
            if self._recovered_until is not None and now < self._recovered_until:
                health = "recovered"
            elif self._last_output_monotonic is not None and now - self._last_output_monotonic >= self.stall_after:
                health = "no_output_stall"
            else:
                health = "normal"
        speed = self._heartbeat.recent_speed
        if self._speed_monotonic is not None and self._heartbeat.step != self._speed_step:
            duration = now - self._speed_monotonic
            if duration > 0:
                speed = (self._heartbeat.step - self._speed_step) * 3600.0 / duration
            self._speed_step = self._heartbeat.step
            self._speed_monotonic = now
        eta: float | None = None
        if (self._heartbeat.total_steps is not None and speed is not None and speed > 0
                and self._heartbeat.step < self._heartbeat.total_steps):
            eta = (self._heartbeat.total_steps - self._heartbeat.step) * 3600.0 / speed
        self._heartbeat = replace(
            self._heartbeat,
            workspace_id=self._heartbeat.workspace_id or workspace_identity(self.root),
            updated_at=datetime.now(UTC).isoformat(),
            monotonic_elapsed_seconds=elapsed,
            recent_speed=speed,
            eta_seconds=eta,
            health=health,
            revision=self._heartbeat.revision + 1,
        )
        write_heartbeat(self.root, self._heartbeat)


def _process_cwd(pid: int) -> Path | None:
    proc = Path("/proc") / str(pid) / "cwd"
    if proc.exists() or proc.is_symlink():
        try:
            return proc.resolve(strict=True)
        except OSError:
            return None
    try:
        output = subprocess.check_output(
            ("lsof", "-a", "-p", str(pid), "-d", "cwd", "-Fn"),
            text=True,
            stderr=subprocess.DEVNULL,
        )
    except (OSError, subprocess.CalledProcessError):
        return None
    for line in output.splitlines():
        if line.startswith("n") and len(line) > 1:
            try:
                return Path(line[1:]).resolve(strict=True)
            except OSError:
                return None
    return None


def process_start_token(pid: int) -> str:
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
        return ""
    try:
        return subprocess.check_output(
            ("ps", "-p", str(pid), "-o", "lstart="),
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip()
    except (OSError, subprocess.CalledProcessError):
        return ""


def _executable_matches(requested: str, command: str) -> bool:
    actual = command.strip().split(maxsplit=1)[0] if command.strip() else ""
    requested_names = {Path(requested).name.casefold()}
    try:
        requested_names.add(Path(requested).resolve(strict=True).name.casefold())
    except OSError:
        pass
    actual_name = Path(actual).name.casefold()
    if actual_name in requested_names:
        return True
    normalize = lambda value: re.sub(r"[0-9.]+$", "", value).rstrip("-_")
    return normalize(actual_name) == "python" and any(
        normalize(value) == "python" for value in requested_names
    )


def _argv_matches(argv: tuple[str, ...], command: str) -> bool:
    position = 0
    for value in argv[1:]:
        if not value:
            return False
        found = command.find(value, position)
        if found < 0:
            return False
        position = found + len(value)
    return True


def pid_matches(
    heartbeat: Heartbeat,
    workspace: Path | str | None = None,
    *,
    require_backend: bool = False,
    expected_run_id: str | None = None,
    expected_step: int | None = None,
) -> bool:
    if heartbeat.status != "running" or not heartbeat.pid or heartbeat.pid <= 0:
        return False
    try:
        os.kill(heartbeat.pid, 0)
    except (ProcessLookupError, PermissionError):
        return False
    if not heartbeat.argv:
        return False
    if workspace is not None:
        root = Path(workspace).resolve()
        if heartbeat.workspace_id != workspace_identity(root):
            return False
        cwd = _process_cwd(heartbeat.pid)
        if cwd is None or not cwd.is_relative_to(root):
            return False
    if expected_run_id is not None and heartbeat.run_id != expected_run_id:
        return False
    if expected_step is not None and heartbeat.step != expected_step:
        return False
    if require_backend:
        if heartbeat.process_role != "backend" or not heartbeat.process_start_token:
            return False
        if process_start_token(heartbeat.pid) != heartbeat.process_start_token:
            return False
        try:
            if os.getpgid(heartbeat.pid) != heartbeat.pid:
                return False
        except (OSError, ProcessLookupError):
            return False
    try:
        command = subprocess.check_output(
            ("ps", "-ww", "-p", str(heartbeat.pid), "-o", "command="),
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip()
    except (OSError, subprocess.CalledProcessError):
        return False
    if not _executable_matches(heartbeat.argv[0], command):
        return False
    return _argv_matches(heartbeat.argv, command)


def _atomic_write(path: Path, text: str) -> None:
    descriptor, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
        raise
