"""Execution contracts with explicit local and reference-only container limits."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import ctypes
import ctypes.util
import errno
import functools
import json
import math
import os
from pathlib import Path
import re
import selectors
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from types import MappingProxyType
from typing import Any, Callable, Mapping, Sequence

from .models import Decision


_CREDENTIAL_NAME = re.compile(
    r"(?:token|secret|key|password|passwd|credential|cookie|authorization)",
    re.IGNORECASE,
)
_PROVIDER_NAMES = {
    "AWS_CONFIG_FILE",
    "AWS_DEFAULT_PROFILE",
    "AWS_PROFILE",
    "AWS_SHARED_CREDENTIALS_FILE",
    "AZURE_CONFIG_DIR",
    "CLOUDSDK_CONFIG",
    "DOCKER_CONFIG",
    "GIT_ASKPASS",
    "GOOGLE_APPLICATION_CREDENTIALS",
    "KUBECONFIG",
    "NETRC",
    "SSH_AUTH_SOCK",
}
_ENVIRONMENT_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\Z")
_IMAGE_REFERENCE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/@:+-]*\Z")
CONTAINER_UNAVAILABLE_CLASSIFICATION = "executor_protocol_unavailable"
CONTAINER_UNAVAILABLE_MESSAGE = (
    "Container execution is unavailable in AutoRSI v0.1; "
    "no runtime command was started."
)
_LOCAL_LIMITATION = (
    "TrustedLocalExecutor is not a security boundary: environment scrubbing does not "
    "provide kernel filesystem, process, or network isolation; CPU, memory, PID, and disk "
    "limits are not enforced by a shipped executor in AutoRSI v0.1."
)
_LIFECYCLE_TOKEN_NAME = "AUTORSI_LIFECYCLE_TOKEN"
_TRACKED_EXEC_SHELL = "/bin/sh"
_TRACKED_EXEC_GATE = (
    'gate_fd=$1; ready_fd=$2; shift 2; '
    'case "$gate_fd:$ready_fd" in *[!0-9:]*) exit 125;; esac; '
    'printf "ready\\n" >&"$ready_fd" || exit 125; '
    'eval "exec ${ready_fd}>&-"; '
    'if IFS= read -r _ <&"$gate_fd"; then '
    'eval "exec ${gate_fd}<&-"; exec "$@"; fi; exit 125'
)
ProcessIdentity = tuple[int, int]


@dataclass(frozen=True)
class _DarwinLifecycleMarker:
    directory: Path
    denied_probe: Path
    allowed_probe: Path


@dataclass(frozen=True)
class CapturedProcessLifecycleCustody:
    """Exact filesystem identity of one kernel-backed process custody marker."""

    marker: _DarwinLifecycleMarker
    directory_identity: tuple[int, int]
    denied_probe_identity: tuple[int, int]
    allowed_probe_identity: tuple[int, int]


@functools.cache
def _darwin_sandbox_library() -> Any:
    library_name = ctypes.util.find_library("sandbox")
    if not library_name:
        raise OSError("Darwin sandbox library is unavailable")
    library = ctypes.CDLL(library_name, use_errno=True)
    library.sandbox_check.argtypes = (
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_int,
    )
    library.sandbox_check.restype = ctypes.c_int
    return library


def _darwin_create_lifecycle_marker() -> _DarwinLifecycleMarker:
    directory = Path(tempfile.mkdtemp(prefix=".autorsi-lifecycle-")).resolve(
        strict=True,
    )
    denied_probe = directory / "denied-probe"
    allowed_probe = directory / "allowed-probe"
    try:
        for path in (denied_probe, allowed_probe):
            descriptor = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            try:
                os.write(descriptor, b"autorsi lifecycle custody\n")
            finally:
                os.close(descriptor)
    except BaseException:
        for path in (denied_probe, allowed_probe):
            path.unlink(missing_ok=True)
        directory.rmdir()
        raise
    return _DarwinLifecycleMarker(directory, denied_probe, allowed_probe)


def _cleanup_darwin_lifecycle_marker(marker: _DarwinLifecycleMarker) -> None:
    for path in (marker.denied_probe, marker.allowed_probe):
        path.unlink(missing_ok=True)
    try:
        marker.directory.rmdir()
    except FileNotFoundError:
        pass


def _sandbox_quote(path: Path) -> str:
    return str(path).replace("\\", "\\\\").replace('"', '\\"')


def _darwin_lifecycle_rules(marker: _DarwinLifecycleMarker) -> str:
    directory = _sandbox_quote(marker.directory)
    denied = _sandbox_quote(marker.denied_probe)
    allowed = _sandbox_quote(marker.allowed_probe)
    return "\n".join((
        f'(allow file-read-data (literal "{allowed}"))',
        f'(deny file-read-data (literal "{denied}"))',
        f'(deny file-write* (literal "{directory}"))',
        f'(deny file-write* (subpath "{directory}"))',
        f'(deny file-write* (literal "{denied}"))',
        f'(deny file-write* (literal "{allowed}"))',
    ))


def _darwin_tracked_shell_rules() -> str:
    """Grant the fixed lifecycle broker only the reads needed to start on Darwin."""
    shell = Path(_TRACKED_EXEC_SHELL)
    paths = {shell, shell.resolve(strict=True)}
    selector = Path("/private/" + "var/select") / shell.name
    if selector.exists() or selector.is_symlink():
        paths.add(selector)
    return "\n".join(
        f'(allow file-read* (literal "{_sandbox_quote(path)}"))'
        for path in sorted(paths)
    )


def _resolved_spawn_executable(
    executable: str, *, cwd: Path, environment: Mapping[str, str],
) -> Path | None:
    if os.path.dirname(executable):
        candidate = Path(executable)
        if not candidate.is_absolute():
            candidate = cwd / candidate
        try:
            return candidate.resolve(strict=True)
        except OSError:
            return None
    found = shutil.which(
        executable,
        path=os.pathsep.join(os.get_exec_path(environment)),
    )
    return None if found is None else Path(found).resolve(strict=True)


def _darwin_tracked_argv(
    argv: tuple[str, ...],
    *,
    marker: _DarwinLifecycleMarker,
    gate_fd: int,
    ready_fd: int,
    cwd: Path,
    environment: Mapping[str, str],
) -> tuple[str, ...]:
    sandbox = Path("/usr/bin/sandbox-exec")
    if not sandbox.is_file():
        raise OSError(errno.ENOSYS, "Darwin sandbox-exec is unavailable")
    executable = _resolved_spawn_executable(
        argv[0], cwd=cwd, environment=environment,
    )
    if executable == sandbox.resolve(strict=True):
        if len(argv) < 4 or argv[1] != "-p" or not argv[2]:
            raise OSError(
                errno.EINVAL,
                "tracked sandbox-exec requires one inline profile and target argv",
            )
        profile = argv[2]
        target = argv[3:]
    else:
        profile = "(version 1)\n(allow default)"
        target = argv
    profile = "\n".join((
        profile,
        _darwin_tracked_shell_rules(),
        _darwin_lifecycle_rules(marker),
    ))
    return (
        str(sandbox), "-p", profile,
        _TRACKED_EXEC_SHELL, "-c", _TRACKED_EXEC_GATE,
        "autorsi-exec-gate", str(gate_fd), str(ready_fd), *target,
    )


def _darwin_process_has_lifecycle_marker(
    pid: int, marker: _DarwinLifecycleMarker,
) -> bool:
    try:
        sandbox_check = _darwin_sandbox_library().sandbox_check
        denied = sandbox_check(
            pid,
            b"file-read-data",
            1,  # SANDBOX_FILTER_PATH
            ctypes.c_char_p(os.fsencode(marker.denied_probe)),
        )
        allowed = sandbox_check(
            pid,
            b"file-read-data",
            1,  # SANDBOX_FILTER_PATH
            ctypes.c_char_p(os.fsencode(marker.allowed_probe)),
        )
    except (OSError, ValueError):
        return False
    return denied > 0 and allowed == 0


@functools.cache
def _darwin_proc_library() -> Any:
    library_name = ctypes.util.find_library("proc")
    if not library_name:
        raise OSError("libproc is unavailable")
    library = ctypes.CDLL(library_name, use_errno=True)
    library.proc_listallpids.argtypes = (ctypes.c_void_p, ctypes.c_int)
    library.proc_listallpids.restype = ctypes.c_int
    library.proc_pidinfo.argtypes = (
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_uint64,
        ctypes.c_void_p,
        ctypes.c_int,
    )
    library.proc_pidinfo.restype = ctypes.c_int
    return library


@functools.cache
def _darwin_libc() -> Any:
    library_name = ctypes.util.find_library("c")
    if not library_name:
        raise OSError("libc is unavailable")
    library = ctypes.CDLL(library_name, use_errno=True)
    library.sysctl.argtypes = (
        ctypes.POINTER(ctypes.c_int),
        ctypes.c_uint,
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_size_t),
        ctypes.c_void_p,
        ctypes.c_size_t,
    )
    library.sysctl.restype = ctypes.c_int
    return library


class _DarwinBSDInfo(ctypes.Structure):
    _fields_ = [
        ("flags", ctypes.c_uint32),
        ("status", ctypes.c_uint32),
        ("xstatus", ctypes.c_uint32),
        ("pid", ctypes.c_uint32),
        ("ppid", ctypes.c_uint32),
        ("uid", ctypes.c_uint32),
        ("gid", ctypes.c_uint32),
        ("ruid", ctypes.c_uint32),
        ("rgid", ctypes.c_uint32),
        ("svuid", ctypes.c_uint32),
        ("svgid", ctypes.c_uint32),
        ("reserved", ctypes.c_uint32),
        ("command", ctypes.c_char * 16),
        ("name", ctypes.c_char * 32),
        ("nfiles", ctypes.c_uint32),
        ("pgid", ctypes.c_uint32),
        ("pjobc", ctypes.c_uint32),
        ("terminal", ctypes.c_uint32),
        ("terminal_pgid", ctypes.c_uint32),
        ("nice", ctypes.c_int32),
        ("started_seconds", ctypes.c_uint64),
        ("started_microseconds", ctypes.c_uint64),
    ]


def _darwin_process_snapshot() -> dict[int, tuple[int, ProcessIdentity]]:
    library = _darwin_proc_library()
    count = max(1, library.proc_listallpids(None, 0)) + 128
    identifiers = (ctypes.c_int * count)()
    observed = library.proc_listallpids(identifiers, ctypes.sizeof(identifiers))
    snapshot: dict[int, tuple[int, ProcessIdentity]] = {}
    for pid in identifiers[: max(0, observed)]:
        if pid <= 0:
            continue
        info = _DarwinBSDInfo()
        size = library.proc_pidinfo(
            pid, 3, 0, ctypes.byref(info), ctypes.sizeof(info),
        )
        if size != ctypes.sizeof(info) or info.pid != pid:
            continue
        snapshot[pid] = (
            int(info.ppid),
            (int(info.started_seconds), int(info.started_microseconds)),
        )
    return snapshot


def _procfs_process_snapshot() -> dict[int, tuple[int, ProcessIdentity]]:
    snapshot: dict[int, tuple[int, ProcessIdentity]] = {}
    for stat_path in Path("/proc").glob("[0-9]*/stat"):
        try:
            payload = stat_path.read_text(encoding="utf-8")
            suffix = payload[payload.rfind(")") + 2 :].split()
            pid = int(stat_path.parent.name)
            ppid = int(suffix[1])
            started = int(suffix[19])
        except (OSError, ValueError, IndexError):
            continue
        snapshot[pid] = (ppid, (started, 0))
    return snapshot


def _process_snapshot() -> dict[int, tuple[int, ProcessIdentity]]:
    if sys.platform == "darwin":
        return _darwin_process_snapshot()
    if Path("/proc").is_dir():
        return _procfs_process_snapshot()
    completed = subprocess.run(
        ("ps", "-axo", "pid=,ppid=,lstart="),
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
    )
    snapshot: dict[int, tuple[int, ProcessIdentity]] = {}
    for line in completed.stdout.splitlines():
        fields = line.split(maxsplit=2)
        if len(fields) != 3:
            continue
        try:
            pid, ppid = int(fields[0]), int(fields[1])
        except ValueError:
            continue
        snapshot[pid] = (ppid, (hash(fields[2]), 0))
    return snapshot


def _captured_marker(
    marker: _DarwinLifecycleMarker,
) -> CapturedProcessLifecycleCustody | None:
    try:
        directory = marker.directory.stat(follow_symlinks=False)
        denied = marker.denied_probe.stat(follow_symlinks=False)
        allowed = marker.allowed_probe.stat(follow_symlinks=False)
    except OSError:
        return None
    if (
        not stat.S_ISDIR(directory.st_mode)
        or not stat.S_ISREG(denied.st_mode)
        or not stat.S_ISREG(allowed.st_mode)
        or denied.st_nlink != 1
        or allowed.st_nlink != 1
    ):
        return None
    return CapturedProcessLifecycleCustody(
        marker=marker,
        directory_identity=(directory.st_dev, directory.st_ino),
        denied_probe_identity=(denied.st_dev, denied.st_ino),
        allowed_probe_identity=(allowed.st_dev, allowed.st_ino),
    )


def capture_process_lifecycle_custody(
    pid: int,
) -> tuple[CapturedProcessLifecycleCustody, ...]:
    """Capture the unforgeable Darwin marker currently inherited by ``pid``."""
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
        raise ValueError("process lifecycle custody requires a positive pid")
    if sys.platform != "darwin":
        return ()
    temporary_root = Path(tempfile.gettempdir()).resolve(strict=True)
    captured: list[CapturedProcessLifecycleCustody] = []
    for unresolved in sorted(temporary_root.glob(".autorsi-lifecycle-*")):
        if unresolved.is_symlink():
            continue
        try:
            directory = unresolved.resolve(strict=True)
        except OSError:
            continue
        if directory.parent != temporary_root:
            continue
        marker = _DarwinLifecycleMarker(
            directory,
            directory / "denied-probe",
            directory / "allowed-probe",
        )
        custody = _captured_marker(marker)
        if custody is None or not _darwin_process_has_lifecycle_marker(pid, marker):
            continue
        captured.append(custody)
    return tuple(captured)


def _captured_marker_is_unchanged(
    custody: CapturedProcessLifecycleCustody,
) -> bool:
    current = _captured_marker(custody.marker)
    return current is not None and (
        current.directory_identity == custody.directory_identity
        and current.denied_probe_identity == custody.denied_probe_identity
        and current.allowed_probe_identity == custody.allowed_probe_identity
    )


def terminate_captured_process_lifecycle_custody(
    custody: Sequence[CapturedProcessLifecycleCustody],
) -> None:
    """Reap every process inheriting captured custody, then remove exact markers."""
    captured = tuple(custody)
    if not captured:
        return
    if sys.platform != "darwin":
        raise RuntimeError("Darwin process lifecycle custody is unavailable")
    if any(not isinstance(item, CapturedProcessLifecycleCustody) for item in captured):
        raise ValueError("captured process lifecycle custody is invalid")

    def members() -> tuple[int, ...]:
        snapshot = _process_snapshot()
        return tuple(sorted(
            pid
            for pid in snapshot
            if pid != os.getpid() and any(
                _darwin_process_has_lifecycle_marker(pid, item.marker)
                for item in captured
            )
        ))

    def signal_members(signum: int) -> tuple[int, ...]:
        observed = members()
        for member in observed:
            try:
                os.kill(member, signum)
            except (PermissionError, ProcessLookupError):
                pass
        return observed

    survivors = signal_members(signal.SIGTERM)
    deadline = time.monotonic() + 0.25
    while survivors and time.monotonic() < deadline:
        time.sleep(0.005)
        survivors = signal_members(signal.SIGTERM)
    survivors = signal_members(signal.SIGKILL)
    deadline = time.monotonic() + 1.0
    while survivors and time.monotonic() < deadline:
        time.sleep(0.005)
        survivors = members()
    if survivors:
        raise RuntimeError(
            "orphaned process lifecycle members survived cleanup: "
            + ",".join(str(pid) for pid in survivors)
        )
    for item in captured:
        if not item.marker.directory.exists():
            continue
        if not _captured_marker_is_unchanged(item):
            raise RuntimeError("captured process lifecycle marker identity changed")
        _cleanup_darwin_lifecycle_marker(item.marker)


def _darwin_process_has_token(pid: int, token: str) -> bool:
    try:
        library = _darwin_libc()
    except OSError:
        return False
    mib = (ctypes.c_int * 3)(1, 49, pid)  # CTL_KERN, KERN_PROCARGS2, pid
    size = ctypes.c_size_t()
    if library.sysctl(mib, 3, None, ctypes.byref(size), None, 0) != 0:
        return False
    buffer = ctypes.create_string_buffer(size.value)
    if library.sysctl(mib, 3, buffer, ctypes.byref(size), None, 0) != 0:
        return False
    expected = f"{_LIFECYCLE_TOKEN_NAME}={token}".encode("utf-8")
    return expected in bytes(buffer.raw[: size.value]).split(b"\0")


def _process_has_lifecycle_token(pid: int, token: str) -> bool:
    if sys.platform == "darwin":
        return _darwin_process_has_token(pid, token)
    environment_path = Path("/proc") / str(pid) / "environ"
    if environment_path.is_file():
        try:
            values = environment_path.read_bytes().split(b"\0")
        except OSError:
            return False
        expected = f"{_LIFECYCLE_TOKEN_NAME}={token}".encode("utf-8")
        return expected in values
    return False


class ProcessTreeTracker:
    """Own exact descendant identities, including rapid reparented processes."""

    def __init__(
        self,
        process: subprocess.Popen[bytes],
        token: str,
        baseline: Mapping[int, tuple[int, ProcessIdentity]],
        *,
        darwin_marker: _DarwinLifecycleMarker | None = None,
    ):
        self.process = process
        self.token = token
        self._darwin_marker = darwin_marker
        self._baseline = dict(baseline)
        self._known: dict[int, ProcessIdentity] = {}
        self._known_lock = threading.Lock()
        self._cleanup_lock = threading.Lock()
        self._stop = threading.Event()
        self._ready = threading.Event()
        self._cleaned = False
        self._thread = threading.Thread(
            target=self._watch,
            name=f"process-tree-{process.pid}",
            daemon=True,
        )

    def start(self) -> None:
        if (
            self._darwin_marker is not None
            and not _darwin_process_has_lifecycle_marker(
                self.process.pid, self._darwin_marker,
            )
        ):
            raise OSError(
                errno.EPERM,
                "Darwin lifecycle sandbox marker was not installed",
            )
        self._observe()
        self._thread.start()
        if not self._ready.wait(1.0):
            raise RuntimeError("process lifecycle tracker did not start")

    def _observe(self) -> tuple[int, ...]:
        try:
            snapshot = _process_snapshot()
        except (OSError, subprocess.SubprocessError):
            return self._known_descendants()
        with self._known_lock:
            parents = {self.process.pid}
            parents.update(
                pid for pid, identity in self._known.items()
                if snapshot.get(pid, (0, None))[1] == identity
            )
            changed = True
            while changed:
                changed = False
                for pid, (ppid, identity) in snapshot.items():
                    if pid == self.process.pid or pid in self._known or ppid not in parents:
                        continue
                    self._known[pid] = identity
                    parents.add(pid)
                    changed = True
            candidates = tuple(
                (pid, identity)
                for pid, (_, identity) in snapshot.items()
                if (
                    pid != self.process.pid
                    and pid not in self._known
                    and self._baseline.get(pid, (0, None))[1] != identity
                )
            )
        for pid, identity in candidates:
            if not (
                _process_has_lifecycle_token(pid, self.token)
                or (
                    self._darwin_marker is not None
                    and _darwin_process_has_lifecycle_marker(
                        pid, self._darwin_marker,
                    )
                )
            ):
                continue
            with self._known_lock:
                if snapshot.get(pid, (0, None))[1] == identity:
                    self._known[pid] = identity
        return self._known_descendants()

    def _watch(self) -> None:
        self._ready.set()
        while not self._stop.wait(0.002):
            if self.process.poll() is not None:
                self._observe()
                self._signal_known(signal.SIGTERM)
                return

    def _known_descendants(self) -> tuple[int, ...]:
        with self._known_lock:
            return tuple(self._known)

    def _alive_descendants(self) -> tuple[int, ...]:
        try:
            snapshot = _process_snapshot()
        except (OSError, subprocess.SubprocessError):
            return tuple(self._known)
        with self._known_lock:
            return tuple(
                pid for pid, identity in self._known.items()
                if snapshot.get(pid, (0, None))[1] == identity
            )

    def _signal_known(self, signum: int) -> tuple[int, ...]:
        try:
            os.killpg(self.process.pid, signum)
        except (PermissionError, ProcessLookupError):
            pass
        descendants = self._known_descendants()
        for pid in descendants:
            try:
                os.kill(pid, signum)
            except (PermissionError, ProcessLookupError):
                pass
        return descendants

    def kill(self) -> None:
        self._observe()
        self._signal_known(signal.SIGKILL)

    def terminate(self) -> None:
        with self._cleanup_lock:
            if self._cleaned:
                return
            self._stop.set()
            if self._thread is not threading.current_thread():
                self._thread.join(timeout=0.25)
            root_running = self.process.poll() is None
            descendants = self._observe()
            if not root_running and not descendants:
                self._cleaned = True
                if self._darwin_marker is not None:
                    _cleanup_darwin_lifecycle_marker(self._darwin_marker)
                return
            descendants = self._signal_known(signal.SIGTERM)
            if descendants or root_running:
                time.sleep(0.005)
            self._observe()
            self._signal_known(signal.SIGKILL)
            deadline = time.monotonic() + 1.0
            survivors = self._alive_descendants()
            while time.monotonic() < deadline and survivors:
                time.sleep(0.005)
                survivors = self._alive_descendants()
            self._cleaned = True
            if survivors:
                raise RuntimeError(
                    "process descendants survived cleanup: "
                    + ",".join(str(pid) for pid in survivors)
                )
            if self._darwin_marker is not None:
                _cleanup_darwin_lifecycle_marker(self._darwin_marker)


def _validate_spawn_executable(
    executable: str, *, cwd: Path, environment: Mapping[str, str],
) -> None:
    """Fail like Popen before launching the lifecycle gate."""
    if not isinstance(executable, str) or not executable or "\0" in executable:
        raise ValueError("tracked process executable must be a NUL-free string")
    if os.path.dirname(executable):
        candidate = Path(executable)
        if not candidate.is_absolute():
            candidate = cwd / candidate
        try:
            resolved = candidate.resolve(strict=True)
        except OSError as exc:
            raise FileNotFoundError(
                errno.ENOENT, os.strerror(errno.ENOENT), executable,
            ) from exc
        if not resolved.is_file() or not os.access(resolved, os.X_OK):
            raise PermissionError(
                errno.EACCES, os.strerror(errno.EACCES), executable,
            )
        return
    search_path = os.pathsep.join(os.get_exec_path(environment))
    if shutil.which(executable, path=search_path) is None:
        raise FileNotFoundError(
            errno.ENOENT, os.strerror(errno.ENOENT), executable,
        )


def spawn_tracked_process(
    argv: Sequence[str],
    *,
    cwd: Path | str,
    environment: Mapping[str, str],
) -> tuple[subprocess.Popen[bytes], ProcessTreeTracker]:
    """Start only after lifecycle custody is ready, preserving the root PID across exec."""
    if isinstance(argv, (str, bytes)) or not argv:
        raise ValueError("tracked process argv must be a non-empty argument array")
    normalized_argv = tuple(argv)
    cwd_path = Path(cwd).resolve(strict=True)
    _validate_spawn_executable(
        normalized_argv[0], cwd=cwd_path, environment=environment,
    )
    marker = (
        _darwin_create_lifecycle_marker()
        if sys.platform == "darwin"
        else None
    )
    baseline = _process_snapshot()
    token = uuid.uuid4().hex
    child_environment = dict(environment)
    child_environment[_LIFECYCLE_TOKEN_NAME] = token
    gate_read_fd, gate_write_fd = os.pipe()
    ready_read_fd, ready_write_fd = os.pipe()
    process: subprocess.Popen[bytes] | None = None
    tracker: ProcessTreeTracker | None = None
    tracker_started = False
    try:
        if marker is None:
            launch_argv = (
                _TRACKED_EXEC_SHELL,
                "-c",
                _TRACKED_EXEC_GATE,
                "autorsi-exec-gate",
                str(gate_read_fd),
                str(ready_write_fd),
                *normalized_argv,
            )
        else:
            launch_argv = _darwin_tracked_argv(
                normalized_argv,
                marker=marker,
                gate_fd=gate_read_fd,
                ready_fd=ready_write_fd,
                cwd=cwd_path,
                environment=environment,
            )
        process = subprocess.Popen(
            launch_argv,
            cwd=cwd_path,
            env=child_environment,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
            pass_fds=(gate_read_fd, ready_write_fd),
        )
        os.close(gate_read_fd)
        gate_read_fd = -1
        os.close(ready_write_fd)
        ready_write_fd = -1
        ready_selector = selectors.DefaultSelector()
        try:
            ready_selector.register(ready_read_fd, selectors.EVENT_READ)
            if not ready_selector.select(1.0):
                raise OSError(
                    errno.ETIMEDOUT,
                    "process lifecycle admission gate did not become ready",
                )
            readiness = os.read(ready_read_fd, 16)
        finally:
            ready_selector.close()
            os.close(ready_read_fd)
            ready_read_fd = -1
        if readiness != b"ready\n":
            raise OSError(
                errno.EIO,
                "process lifecycle admission gate exited before custody",
            )
        tracker = ProcessTreeTracker(
            process, token, baseline, darwin_marker=marker,
        )
        tracker.start()
        tracker_started = True
        os.write(gate_write_fd, b"go\n")
        os.close(gate_write_fd)
        gate_write_fd = -1
        return process, tracker
    except BaseException:
        for descriptor in (
            gate_read_fd, gate_write_fd, ready_read_fd, ready_write_fd,
        ):
            if descriptor >= 0:
                try:
                    os.close(descriptor)
                except OSError:
                    pass
        if process is not None:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except (PermissionError, ProcessLookupError):
                pass
            try:
                process.wait(timeout=1.0)
            except (OSError, subprocess.TimeoutExpired):
                pass
        if tracker_started and tracker is not None:
            try:
                tracker.terminate()
            except RuntimeError:
                pass
        if marker is not None and marker.directory.exists():
            _cleanup_darwin_lifecycle_marker(marker)
        raise


def scrub_credentials(
    environment: Mapping[str, str],
    *,
    allowlist: Sequence[str] = (),
) -> dict[str, str]:
    """Return a copy without credential-like or provider credential configuration names."""
    if not isinstance(environment, Mapping):
        raise ValueError("environment must be a string mapping")
    if isinstance(allowlist, str) or not isinstance(allowlist, Sequence):
        raise ValueError("credential allowlist must be a name array")
    if not all(
        isinstance(name, str) and _ENVIRONMENT_NAME.fullmatch(name) for name in allowlist
    ):
        raise ValueError("credential allowlist must contain non-empty environment names")
    allowed = {name.casefold() for name in allowlist}
    scrubbed: dict[str, str] = {}
    for name, value in environment.items():
        if (
            not isinstance(name, str)
            or _ENVIRONMENT_NAME.fullmatch(name) is None
            or not isinstance(value, str)
            or "\0" in value
        ):
            raise ValueError("environment must contain NUL-free string names and values")
        folded = name.casefold()
        sensitive = bool(_CREDENTIAL_NAME.search(name)) or name.upper() in _PROVIDER_NAMES
        if not sensitive or folded in allowed:
            scrubbed[name] = value
    return scrubbed


def credential_values(environment: Mapping[str, str]) -> tuple[str, ...]:
    """Return non-empty credential values so controller-owned output can redact them."""
    values = {
        value
        for name, value in environment.items()
        if isinstance(name, str)
        and isinstance(value, str)
        and value
        and (bool(_CREDENTIAL_NAME.search(name)) or name.upper() in _PROVIDER_NAMES)
    }
    return tuple(sorted(values, key=lambda value: (-len(value), value)))


def redact_sensitive_text(value: str, sensitive_values: Sequence[str]) -> str:
    redactor = _StreamingRedactor(sensitive_values)
    return redactor.feed(str(value).encode("utf-8"), final=True).decode(
        "utf-8", errors="replace"
    )


class _StreamingRedactor:
    """Union-mask overlapping secrets before any bytes leave the controller."""

    def __init__(self, sensitive_values: Sequence[str]):
        self._secrets = tuple(
            value.encode("utf-8")
            for value in sorted(set(sensitive_values), key=lambda item: (-len(item), item))
            if value
        )
        self._pending = b""
        self._maximum_length = max((len(value) for value in self._secrets), default=0)
        self._last_emitted_was_redacted = False

    def _mask(self, data: bytes) -> bytearray:
        masked = bytearray(len(data))
        for secret in self._secrets:
            start = 0
            while True:
                index = data.find(secret, start)
                if index < 0:
                    break
                masked[index:index + len(secret)] = b"\x01" * len(secret)
                start = index + 1
        return masked

    def feed(self, chunk: bytes, *, final: bool = False) -> bytes:
        data = self._pending + bytes(chunk)
        if not self._secrets:
            self._pending = b""
            return data

        masked = self._mask(data)
        emit_limit = len(data) if final else max(0, len(data) - self._maximum_length + 1)
        while (
            0 < emit_limit < len(data)
            and masked[emit_limit - 1]
            and masked[emit_limit]
        ):
            emit_limit += 1

        rendered = bytearray()
        for index in range(emit_limit):
            if masked[index]:
                if not self._last_emitted_was_redacted:
                    rendered.extend(b"[REDACTED]")
                self._last_emitted_was_redacted = True
            else:
                self._last_emitted_was_redacted = False
                rendered.append(data[index])
        self._pending = data[emit_limit:]
        return bytes(rendered)


OutputObserver = Callable[[str, str], None]


@dataclass(frozen=True)
class CapturedProcessOutput:
    stdout: str
    stderr: str
    timed_out: bool
    output_truncated: bool


def capture_process_output(
    process: subprocess.Popen[bytes],
    *,
    timeout: float,
    output_bytes: int,
    on_output: OutputObserver | None = None,
    sensitive_values: Sequence[str] = (),
    process_tree: ProcessTreeTracker | None = None,
) -> CapturedProcessOutput:
    """Drain both pipes incrementally with bounded memory and process-group timeout cleanup."""
    if process.stdout is None or process.stderr is None:
        raise ValueError("captured process requires stdout and stderr pipes")
    if timeout <= 0 or output_bytes <= 0:
        raise ValueError("capture timeout and output limit must be positive")
    streams = {process.stdout: "stdout", process.stderr: "stderr"}
    buffers = {"stdout": bytearray(), "stderr": bytearray()}
    observed_bytes = {"stdout": 0, "stderr": 0}
    retained_bytes = 0
    redacted_bytes = 0
    redactors = {name: _StreamingRedactor(sensitive_values) for name in buffers}
    selector = selectors.DefaultSelector()
    for stream in streams:
        os.set_blocking(stream.fileno(), False)
        selector.register(stream, selectors.EVENT_READ)
    deadline = time.monotonic() + timeout
    timed_out = False
    try:
        while selector.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0 and not timed_out:
                timed_out = True
                if process_tree is not None:
                    process_tree.kill()
                else:
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                deadline = time.monotonic() + 1.0
                remaining = 1.0
            events = selector.select(max(0.0, min(0.1, remaining)))
            if not events and process.poll() is not None:
                events = [(key, selectors.EVENT_READ) for key in tuple(selector.get_map().values())]
            for key, _ in events:
                stream = key.fileobj
                label = streams[stream]
                try:
                    chunk = os.read(stream.fileno(), 4096)
                except BlockingIOError:
                    continue
                if not chunk:
                    rendered_bytes = redactors[label].feed(b"", final=True)
                    redacted_bytes += len(rendered_bytes)
                    remaining_buffer = max(0, output_bytes - retained_bytes)
                    if remaining_buffer:
                        portion = rendered_bytes[:remaining_buffer]
                        buffers[label].extend(portion)
                        retained_bytes += len(portion)
                    if on_output is not None and rendered_bytes:
                        on_output(label, rendered_bytes.decode("utf-8", errors="replace"))
                    selector.unregister(stream)
                    stream.close()
                    continue
                observed_bytes[label] += len(chunk)
                rendered_bytes = redactors[label].feed(chunk)
                redacted_bytes += len(rendered_bytes)
                remaining_buffer = max(0, output_bytes - retained_bytes)
                if remaining_buffer:
                    portion = rendered_bytes[:remaining_buffer]
                    buffers[label].extend(portion)
                    retained_bytes += len(portion)
                if on_output is not None and rendered_bytes:
                    on_output(label, rendered_bytes.decode("utf-8", errors="replace"))
            if timed_out and time.monotonic() >= deadline:
                for key in tuple(selector.get_map().values()):
                    selector.unregister(key.fileobj)
                    key.fileobj.close()
                break
        try:
            process.wait(timeout=1.0)
        except subprocess.TimeoutExpired:
            timed_out = True
            if process_tree is not None:
                process_tree.kill()
            else:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            process.wait(timeout=1.0)
        if process_tree is not None:
            process_tree.terminate()
    except BaseException:
        if process_tree is not None:
            process_tree.kill()
        else:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        try:
            process.wait(timeout=1.0)
        except (OSError, subprocess.TimeoutExpired):
            pass
        if process_tree is not None:
            process_tree.terminate()
        raise
    finally:
        selector.close()
        for stream in streams:
            if not stream.closed:
                stream.close()
    stdout = buffers["stdout"].decode("utf-8", errors="ignore")
    stderr = buffers["stderr"].decode("utf-8", errors="ignore")
    stdout, stderr, final_cut = _bounded_streams(stdout, stderr, output_bytes)
    truncated = final_cut or redacted_bytes > output_bytes or sum(observed_bytes.values()) > output_bytes
    return CapturedProcessOutput(stdout, stderr, timed_out, truncated)


def _positive_integer(value: object, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ValueError(f"{label} must be a positive integer")
    return value


def _positive_number(value: object, label: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{label} must be a positive finite number")
    result = float(value)
    if not math.isfinite(result) or result <= 0:
        raise ValueError(f"{label} must be a positive finite number")
    return result


@dataclass(frozen=True)
class ResourceLimits:
    pids: int = 64
    cpus: float = 1.0
    memory_bytes: int = 512 * 1024 * 1024
    disk_bytes: int = 1024 * 1024 * 1024
    output_bytes: int = 16_384
    wall_time_seconds: float = 900.0

    def __post_init__(self) -> None:
        object.__setattr__(self, "pids", _positive_integer(self.pids, "pids"))
        object.__setattr__(self, "cpus", _positive_number(self.cpus, "cpus"))
        object.__setattr__(
            self, "memory_bytes", _positive_integer(self.memory_bytes, "memory_bytes")
        )
        object.__setattr__(self, "disk_bytes", _positive_integer(self.disk_bytes, "disk_bytes"))
        object.__setattr__(
            self, "output_bytes", _positive_integer(self.output_bytes, "output_bytes")
        )
        object.__setattr__(
            self,
            "wall_time_seconds",
            _positive_number(self.wall_time_seconds, "wall_time_seconds"),
        )

    def to_dict(self) -> dict[str, int | float]:
        return asdict(self)

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "ResourceLimits":
        expected = {
            "pids",
            "cpus",
            "memory_bytes",
            "disk_bytes",
            "output_bytes",
            "wall_time_seconds",
        }
        if not isinstance(value, Mapping) or set(value) != expected:
            raise ValueError("resource limits contain missing or unknown fields")
        return cls(**dict(value))


def _safe_existing_path(value: Path | str, label: str, *, directory: bool | None) -> Path:
    path = Path(value)
    if path.is_symlink():
        raise ValueError(f"{label} must not be a symlink")
    try:
        resolved = path.resolve(strict=True)
    except OSError as exc:
        raise ValueError(f"{label} does not exist") from exc
    if directory is True and not resolved.is_dir():
        raise ValueError(f"{label} must be a directory")
    if directory is False and not resolved.is_file():
        raise ValueError(f"{label} must be a file")
    if directory is None and not (resolved.is_file() or resolved.is_dir()):
        raise ValueError(f"{label} must be a regular file or directory")
    return resolved


@dataclass(frozen=True)
class ExecutionSpec:
    argv: tuple[str, ...]
    candidate: Path
    contracts: tuple[Path, ...] = ()
    environment: Mapping[str, str] = field(default_factory=dict)
    credential_allowlist: tuple[str, ...] = ()
    limits: ResourceLimits = field(default_factory=ResourceLimits)
    image: str | None = None

    def __post_init__(self) -> None:
        if (
            isinstance(self.argv, str)
            or not isinstance(self.argv, (tuple, list))
            or not self.argv
            or not all(isinstance(item, str) and item and "\0" not in item for item in self.argv)
        ):
            raise ValueError("execution argv must be a non-empty NUL-free string array")
        candidate = _safe_existing_path(self.candidate, "candidate", directory=True)
        if isinstance(self.contracts, (str, bytes)) or not isinstance(self.contracts, (tuple, list)):
            raise ValueError("contracts must be a path array")
        contracts = tuple(
            _safe_existing_path(item, "contract", directory=None) for item in self.contracts
        )
        environment = scrub_credentials(self.environment, allowlist=self.credential_allowlist)
        allowlist = tuple(self.credential_allowlist)
        if not isinstance(self.limits, ResourceLimits):
            raise ValueError("limits must be ResourceLimits")
        if self.image is not None and (
            not isinstance(self.image, str)
            or _IMAGE_REFERENCE.fullmatch(self.image) is None
        ):
            raise ValueError("container image is unsafe")
        object.__setattr__(self, "argv", tuple(self.argv))
        object.__setattr__(self, "candidate", candidate)
        object.__setattr__(self, "contracts", contracts)
        object.__setattr__(self, "environment", MappingProxyType(environment))
        object.__setattr__(self, "credential_allowlist", allowlist)

    def to_dict(self) -> dict[str, Any]:
        return {
            "argv": list(self.argv),
            "candidate": str(self.candidate),
            "contracts": [str(path) for path in self.contracts],
            "environment": dict(self.environment),
            "credential_allowlist": list(self.credential_allowlist),
            "limits": self.limits.to_dict(),
            "image": self.image,
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "ExecutionSpec":
        expected = {
            "argv",
            "candidate",
            "contracts",
            "environment",
            "credential_allowlist",
            "limits",
            "image",
        }
        if not isinstance(value, Mapping) or set(value) != expected:
            raise ValueError("execution spec contains missing or unknown fields")
        data = dict(value)
        data["argv"] = tuple(data["argv"])
        data["candidate"] = Path(data["candidate"])
        data["contracts"] = tuple(Path(item) for item in data["contracts"])
        data["credential_allowlist"] = tuple(data["credential_allowlist"])
        data["limits"] = ResourceLimits.from_dict(data["limits"])
        return cls(**data)


@dataclass(frozen=True)
class ExecutionResult:
    decision: Decision
    classification: str
    exit_code: int | None
    argv: tuple[str, ...]
    stdout: str
    stderr: str
    duration_seconds: float
    timed_out: bool = False
    output_truncated: bool = False
    limitations: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        try:
            decision = self.decision if isinstance(self.decision, Decision) else Decision(self.decision)
        except (TypeError, ValueError) as exc:
            raise ValueError("execution decision is invalid") from exc
        if not isinstance(self.classification, str) or not self.classification:
            raise ValueError("execution classification must be non-empty")
        if self.exit_code is not None and (
            isinstance(self.exit_code, bool) or not isinstance(self.exit_code, int)
        ):
            raise ValueError("execution exit code must be an integer or null")
        if not isinstance(self.argv, (tuple, list)) or not all(
            isinstance(item, str) for item in self.argv
        ):
            raise ValueError("execution result argv must be a string array")
        if not isinstance(self.stdout, str) or not isinstance(self.stderr, str):
            raise ValueError("execution streams must be strings")
        if isinstance(self.duration_seconds, bool) or not isinstance(
            self.duration_seconds, (int, float)
        ):
            raise ValueError("execution duration must be finite and non-negative")
        duration = float(self.duration_seconds)
        if not math.isfinite(duration) or duration < 0:
            raise ValueError("execution duration must be finite and non-negative")
        if not isinstance(self.timed_out, bool) or not isinstance(self.output_truncated, bool):
            raise ValueError("execution flags must be booleans")
        if not isinstance(self.limitations, (tuple, list)) or not all(
            isinstance(item, str) and item for item in self.limitations
        ):
            raise ValueError("execution limitations must contain non-empty strings")
        object.__setattr__(self, "decision", decision)
        object.__setattr__(self, "argv", tuple(self.argv))
        object.__setattr__(self, "duration_seconds", duration)
        object.__setattr__(self, "limitations", tuple(self.limitations))

    def to_dict(self) -> dict[str, Any]:
        return {
            "decision": self.decision.value,
            "classification": self.classification,
            "exit_code": self.exit_code,
            "argv": list(self.argv),
            "stdout": self.stdout,
            "stderr": self.stderr,
            "duration_seconds": self.duration_seconds,
            "timed_out": self.timed_out,
            "output_truncated": self.output_truncated,
            "limitations": list(self.limitations),
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "ExecutionResult":
        expected = {
            "decision",
            "classification",
            "exit_code",
            "argv",
            "stdout",
            "stderr",
            "duration_seconds",
            "timed_out",
            "output_truncated",
            "limitations",
        }
        if not isinstance(value, Mapping) or set(value) != expected:
            raise ValueError("execution result contains missing or unknown fields")
        data = dict(value)
        data["argv"] = tuple(data["argv"])
        data["limitations"] = tuple(data["limitations"])
        return cls(**data)


def _bounded_streams(stdout: str, stderr: str, limit: int) -> tuple[str, str, bool]:
    remaining = limit
    bounded: list[str] = []
    truncated = False
    for value in (stdout, stderr):
        encoded = value.encode("utf-8")
        if len(encoded) > remaining:
            truncated = True
        portion = encoded[:remaining]
        bounded.append(portion.decode("utf-8", errors="ignore"))
        remaining -= len(portion)
    return bounded[0], bounded[1], truncated


def _write_log(path: Path | str | None, result: ExecutionResult) -> None:
    if path is None:
        return
    destination = Path(path)
    if destination.is_symlink():
        raise ValueError("execution log must not be a symlink")
    destination.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(prefix=f".{destination.name}.", dir=destination.parent)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            json.dump(result.to_dict(), stream, indent=2, sort_keys=True, allow_nan=False)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, destination)
    except BaseException:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
        raise


def _execute_process(
    argv: tuple[str, ...],
    *,
    cwd: Path,
    environment: Mapping[str, str],
    limits: ResourceLimits,
    limitations: tuple[str, ...],
    log_path: Path | str | None,
    sensitive_values: Sequence[str] = (),
    on_output: OutputObserver | None = None,
) -> ExecutionResult:
    started = time.monotonic()
    process: subprocess.Popen[bytes] | None = None
    process_tree: ProcessTreeTracker | None = None
    try:
        process, process_tree = spawn_tracked_process(
            argv,
            cwd=cwd,
            environment=environment,
        )
        captured = capture_process_output(
            process,
            timeout=limits.wall_time_seconds,
            output_bytes=limits.output_bytes,
            on_output=on_output,
            sensitive_values=sensitive_values,
            process_tree=process_tree,
        )
        stdout, stderr = captured.stdout, captured.stderr
        timed_out, output_truncated = captured.timed_out, captured.output_truncated
        if timed_out:
            decision, classification = Decision.FAIL, "timeout"
        elif process.returncode in {-signal.SIGKILL, 137}:
            decision, classification = Decision.FAIL, "oom_like_exit"
        elif process.returncode == 0:
            decision, classification = Decision.PASS, "completed"
        else:
            decision, classification = Decision.FAIL, "process_failed"
        result = ExecutionResult(
            decision=decision,
            classification=classification,
            exit_code=process.returncode,
            argv=argv,
            stdout=stdout,
            stderr=stderr,
            duration_seconds=time.monotonic() - started,
            timed_out=timed_out,
            output_truncated=output_truncated,
            limitations=limitations,
        )
    except OSError as exc:
        result = ExecutionResult(
            decision=Decision.INCONCLUSIVE,
            classification="spawn_failed",
            exit_code=None,
            argv=argv,
            stdout="",
            stderr=redact_sensitive_text(str(exc), sensitive_values),
            duration_seconds=time.monotonic() - started,
            limitations=limitations,
        )
    _write_log(log_path, result)
    return result


class TrustedLocalExecutor:
    """Run on the host after scrubbing credentials; this is explicitly not isolation."""

    limitations = (_LOCAL_LIMITATION,)

    def __init__(self, *, inherit_environment: bool = True):
        if not isinstance(inherit_environment, bool):
            raise ValueError("inherit_environment must be a boolean")
        self.inherit_environment = inherit_environment

    def execute(
        self,
        spec: ExecutionSpec,
        *,
        log_path: Path | str | None = None,
        on_output: OutputObserver | None = None,
    ) -> ExecutionResult:
        if not isinstance(spec, ExecutionSpec):
            raise ValueError("execution spec is required")
        environment = os.environ.copy() if self.inherit_environment else {}
        environment.update(spec.environment)
        sensitive = credential_values(environment)
        environment = scrub_credentials(
            environment, allowlist=spec.credential_allowlist
        )
        environment["PYTHONPYCACHEPREFIX"] = str(spec.candidate / ".autorsi-bytecode")
        return _execute_process(
            spec.argv,
            cwd=spec.candidate,
            environment=environment,
            limits=spec.limits,
            limitations=self.limitations,
            log_path=log_path,
            sensitive_values=sensitive,
            on_output=on_output,
        )


class HermeticEvaluatorExecutor:
    """Run a digest-bound evaluator with the live sealed-evaluator sandbox."""

    limitations = (
        "HermeticEvaluatorExecutor: sealed bundle, explicit subject ABI, "
        "minimal environment, denied host network/filesystem authority.",
    )

    def execute(
        self,
        spec: ExecutionSpec,
        *,
        evaluator_bundle: Path | str,
        subject: Path | str,
        scratch: Path | str,
        log_path: Path | str | None = None,
        on_output: OutputObserver | None = None,
    ) -> ExecutionResult:
        if not isinstance(spec, ExecutionSpec):
            raise ValueError("execution spec is required")
        from .isolation import sandboxed_evaluator_argv

        source_environment = os.environ.copy()
        sensitive = credential_values(source_environment)
        environment = scrub_credentials(
            dict(spec.environment), allowlist=spec.credential_allowlist,
        )
        environment["PYTHONPYCACHEPREFIX"] = str(
            Path(scratch).resolve() / ".autorsi-bytecode"
        )
        wrapped_argv = sandboxed_evaluator_argv(
            spec.argv,
            evaluator_bundle=evaluator_bundle,
            subject=subject,
            scratch=scratch,
        )
        return _execute_process(
            wrapped_argv,
            cwd=spec.candidate,
            environment=environment,
            limits=spec.limits,
            limitations=self.limitations,
            log_path=log_path,
            sensitive_values=sensitive,
            on_output=on_output,
        )


class ContainerExecutor:
    """Reference-only container contract; execution is unavailable in v0.1.

    build_reference_argv describes the intended bounded interface for a future
    audited launcher. execute never invokes Docker, Podman, or any
    caller-supplied executable and cannot return PASS or FAIL.
    """

    _LAUNCHER = "/usr/local/bin/autorsi-executor"
    _UNAVAILABLE_MESSAGE = CONTAINER_UNAVAILABLE_MESSAGE
    _UNAVAILABLE_LIMITATION = (
        "The v0.1 container interface is fail-closed and reference-only."
    )

    def __init__(self, runtime: str | None = None):
        if runtime is not None and (
            not isinstance(runtime, str)
            or not runtime
            or runtime.startswith("-")
            or any(character in runtime for character in ("\0", "\n", "\r"))
        ):
            raise ValueError("container runtime is unsafe")
        self.runtime = runtime

    @staticmethod
    def _mount_source(path: Path) -> str:
        value = str(path.resolve())
        if any(character in value for character in (",", "\0", "\n", "\r")):
            raise ValueError("container mount path contains an unsafe delimiter")
        return value

    def build_reference_argv(
        self,
        spec: ExecutionSpec,
        *,
        volume_name: str = "autorsi-quota-volume",
        container_name: str = "autorsi-target",
        cidfile: Path | str = "/tmp/autorsi-target.cid",
        runtime: str | None = None,
    ) -> tuple[str, ...]:
        """Build a non-executable reference argv for design review only.

        AutoRSI v0.1 never dispatches this argv. It is retained to make the
        future isolation contract concrete and testable without claiming that
        the required launcher or lifecycle protocol ships today.
        """
        if not isinstance(spec, ExecutionSpec):
            raise ValueError("execution spec is required")
        if spec.image is None:
            raise ValueError("container image is required")
        runtime = runtime or self.runtime or "docker"
        limits = spec.limits
        argv: list[str] = [
            runtime,
            "run",
            "--rm",
            f"--name={container_name}",
            "--cidfile",
            str(Path(cidfile)),
            "--label=org.openai.autorsi.managed=1",
            "--network=none",
            "--user=65532:65532",
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--log-driver=none",
            f"--pids-limit={limits.pids}",
            f"--cpus={limits.cpus:g}",
            f"--memory={limits.memory_bytes}",
            "--workdir=/candidate",
            "--mount",
            f"type=bind,src={self._mount_source(spec.candidate)},dst=/candidate-source,readonly",
            "--mount",
            f"type=volume,src={volume_name},dst=/candidate,rw",
        ]
        for index, contract in enumerate(spec.contracts):
            argv.extend(
                (
                    "--mount",
                    f"type=bind,src={self._mount_source(contract)},dst=/contracts/{index:03d},readonly",
                )
            )
        for name in sorted(spec.environment):
            argv.append(f"--env={name}")
        contract_paths = ":".join(
            f"/contracts/{index:03d}" for index in range(len(spec.contracts))
        )
        argv.extend(
            (
                f"--env=AUTORSI_CONTRACT_PATHS={contract_paths}",
                f"--env=AUTORSI_DISK_BYTES={limits.disk_bytes}",
                f"--entrypoint={self._LAUNCHER}",
                spec.image,
                "target",
                "--outcome=/candidate/.autorsi-executor-outcome.json",
                "--",
                *spec.argv,
            )
        )
        return tuple(argv)

    def execute(
        self,
        spec: ExecutionSpec,
        *,
        log_path: Path | str | None = None,
        on_output: OutputObserver | None = None,
        on_start: Callable[[int, tuple[str, ...]], None] | None = None,
    ) -> ExecutionResult:
        """Fail closed without resolving or invoking a container runtime.

        With ``log_path=None`` this performs no filesystem writes. An explicit
        log path is a caller-designated control-plane audit artifact and must
        remain outside the candidate root.
        """
        if not isinstance(spec, ExecutionSpec):
            raise ValueError("execution spec is required")
        result = ExecutionResult(
            decision=Decision.INCONCLUSIVE,
            classification=CONTAINER_UNAVAILABLE_CLASSIFICATION,
            exit_code=None,
            argv=(),
            stdout="",
            stderr=self._UNAVAILABLE_MESSAGE,
            duration_seconds=0.0,
            limitations=(self._UNAVAILABLE_LIMITATION,),
        )
        _write_log(log_path, result)
        return result
