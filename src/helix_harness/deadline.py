"""One monotonic wall-clock authority shared across controller phases."""

from __future__ import annotations

from dataclasses import dataclass
import math
import time


class DeadlineExceeded(RuntimeError):
    """Raised only after the shared controller wall-clock authority expires."""


@dataclass(frozen=True, slots=True)
class MonotonicDeadline:
    expires_at: float

    def __post_init__(self) -> None:
        if not math.isfinite(self.expires_at):
            raise ValueError("deadline must be finite")

    @classmethod
    def after(cls, seconds: float) -> "MonotonicDeadline":
        if isinstance(seconds, bool) or not isinstance(seconds, (int, float)):
            raise ValueError("deadline budget must be a finite number")
        budget = float(seconds)
        if not math.isfinite(budget) or budget < 0:
            raise ValueError("deadline budget must be finite and non-negative")
        return cls(time.monotonic() + budget)

    def remaining(self, phase: str) -> float:
        remaining = self.expires_at - time.monotonic()
        if remaining <= 0:
            raise DeadlineExceeded(
                f"strategy evaluation deadline exceeded during {phase}"
            )
        return remaining

    def bounded_timeout(self, configured: float, phase: str) -> float:
        if isinstance(configured, bool) or not isinstance(configured, (int, float)):
            raise ValueError("configured timeout must be a finite number")
        timeout = float(configured)
        if not math.isfinite(timeout) or timeout <= 0:
            raise ValueError("configured timeout must be finite and positive")
        return min(timeout, self.remaining(phase))

    def check(self, phase: str) -> None:
        self.remaining(phase)
