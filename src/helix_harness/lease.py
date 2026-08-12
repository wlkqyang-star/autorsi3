from __future__ import annotations

import json
import os
import signal
import sys
import threading
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


class WorkspaceBusyError(ValueError):
    """Raised when another live process owns the workspace mutation lease."""


class WorkspaceLease:
    def __init__(self, workspace: Path | str):
        self.workspace = Path(workspace).resolve()
        self.path = self.workspace / ".helix-run.lock"
        self.token = uuid.uuid4().hex
        self.inode: int | None = None
        self._previous_handlers: dict[int, Any] = {}
        self._acquiring = False
        self._pending_termination: int | None = None

    def __enter__(self) -> "WorkspaceLease":
        self._acquiring = True
        try:
            self._install_signal_handlers()
            for _ in range(8):
                try:
                    descriptor = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                except FileExistsError:
                    owner, inode = self._read_owner()
                    if owner and self._pid_alive(owner.get("pid")):
                        raise WorkspaceBusyError(
                            f"workspace is busy: PID {owner['pid']} owns {self.path}"
                        )
                    if inode is not None:
                        self._remove_if_same(inode)
                    continue
                try:
                    self.inode = os.fstat(descriptor).st_ino
                    owner = {
                        "pid": os.getpid(),
                        "token": self.token,
                        "workspace": str(self.workspace),
                        "argv": list(sys.argv),
                        "created_at": datetime.now(UTC).isoformat(),
                    }
                    with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
                        json.dump(owner, stream, sort_keys=True)
                        stream.write("\n")
                        stream.flush()
                        os.fsync(stream.fileno())
                    self._acquiring = False
                    self._raise_pending_termination()
                    return self
                except BaseException:
                    try:
                        os.close(descriptor)
                    except OSError:
                        pass
                    self._remove_owned()
                    raise
            raise WorkspaceBusyError(f"workspace lease changed repeatedly: {self.path}")
        except BaseException:
            self._acquiring = False
            self._remove_owned()
            self._restore_signal_handlers()
            self._raise_pending_termination()
            raise

    def __exit__(self, exc_type, exc, traceback) -> None:
        try:
            self._remove_owned()
        finally:
            self._restore_signal_handlers()

    def _install_signal_handlers(self) -> None:
        if threading.current_thread() is not threading.main_thread():
            return
        for signum in (signal.SIGTERM, signal.SIGINT):
            self._previous_handlers[signum] = signal.getsignal(signum)
            signal.signal(signum, self._raise_termination)

    def _restore_signal_handlers(self) -> None:
        for signum, previous in self._previous_handlers.items():
            signal.signal(signum, previous)
        self._previous_handlers.clear()

    def _raise_termination(self, signum: int, frame: object) -> None:
        if self._acquiring:
            self._pending_termination = signum
            return
        if signum == signal.SIGINT:
            raise KeyboardInterrupt
        raise SystemExit(128 + signum)

    def _raise_pending_termination(self) -> None:
        signum = self._pending_termination
        self._pending_termination = None
        if signum is not None:
            self._raise_termination(signum, None)

    def _read_owner(self) -> tuple[dict[str, Any] | None, int | None]:
        try:
            stat = self.path.stat()
            data = json.loads(self.path.read_text(encoding="utf-8"))
            return (data if isinstance(data, dict) else None), stat.st_ino
        except (FileNotFoundError, json.JSONDecodeError, OSError):
            try:
                return None, self.path.stat().st_ino
            except OSError:
                return None, None

    def _remove_owned(self) -> None:
        try:
            inode = self.path.stat().st_ino
        except (FileNotFoundError, OSError):
            return
        if self.inode is not None and inode != self.inode:
            return
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            if self.inode is not None:
                self._remove_if_same(inode)
            return
        if data.get("token") == self.token:
            self._remove_if_same(inode)

    def _remove_if_same(self, inode: int) -> None:
        try:
            if self.path.stat().st_ino == inode:
                self.path.unlink()
        except FileNotFoundError:
            pass

    @staticmethod
    def _pid_alive(value: Any) -> bool:
        if not isinstance(value, int) or value <= 0:
            return False
        try:
            os.kill(value, 0)
        except (ProcessLookupError, PermissionError):
            return False
        return True
