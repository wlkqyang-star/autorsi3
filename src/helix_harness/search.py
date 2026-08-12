"""Deterministic, evidence-preserving evolutionary search primitives."""

from __future__ import annotations

import math
import random
from collections.abc import Mapping, Sequence

from .models import Candidate, ObjectiveVector


DEFAULT_SELECTOR_WEIGHTS = {
    "quality": 0.45,
    "progress": 0.25,
    "novelty": 0.20,
    "cost": 0.10,
}


def _bounded(value: float) -> float:
    return max(0.0, min(1.0, float(value)))


def _weights(value: Mapping[str, float] | None) -> dict[str, float]:
    result = dict(DEFAULT_SELECTOR_WEIGHTS if value is None else value)
    if set(result) != set(DEFAULT_SELECTOR_WEIGHTS):
        raise ValueError("selector weights must contain quality, progress, novelty, and cost")
    if any(
        isinstance(item, bool)
        or not isinstance(item, (int, float))
        or not math.isfinite(float(item))
        or float(item) < 0.0
        for item in result.values()
    ) or not math.isclose(sum(float(item) for item in result.values()), 1.0, rel_tol=0.0, abs_tol=1e-12):
        raise ValueError("selector weights must be finite, non-negative, and sum to 1")
    return {name: float(item) for name, item in result.items()}


def utility(
    candidate: Candidate,
    *,
    cost: float | None = None,
    weights: Mapping[str, float] | None = None,
) -> float:
    """Normalized scalar used only for sampling among Pareto-eligible candidates."""
    active = _weights(weights)
    if cost is None:
        raw_cost = candidate.backend.get("duration_seconds", 0.0)
        cost = 0.0 if isinstance(raw_cost, bool) or not isinstance(raw_cost, (int, float)) else float(raw_cost)
    return (
        active["quality"] * _bounded(candidate.score)
        + active["progress"] * _bounded(max(0.0, candidate.progress))
        + active["novelty"] * _bounded(candidate.novelty)
        - active["cost"] * _bounded(cost)
    )


class ParetoArchive:
    def __init__(self) -> None:
        self._items: list[tuple[Candidate, ObjectiveVector]] = []
        self._epoch: str | None = None

    @property
    def entries(self) -> tuple[Candidate, ...]:
        return tuple(candidate for candidate, _ in sorted(self._items, key=lambda item: item[0].id))

    def add(self, candidate: Candidate, objectives: ObjectiveVector) -> bool:
        if self._epoch is None:
            self._epoch = objectives.epoch
        if objectives.epoch != self._epoch:
            raise ValueError("cannot compare candidates across objective epoch")
        if any(vector.dominates(objectives) for _, vector in self._items):
            return False
        self._items = [item for item in self._items if not objectives.dominates(item[1])]
        self._items.append((candidate, objectives))
        self._items.sort(key=lambda item: item[0].id)
        return True

    def to_dict(self) -> dict[str, object]:
        return {
            "epoch": self._epoch,
            "entries": [
                {"candidate": candidate.to_dict(), "objectives": objectives.to_dict()}
                for candidate, objectives in self._items
            ],
        }


class ParentSelector:
    def __init__(
        self,
        seed: int,
        temperature: float = 0.35,
        *,
        weights: Mapping[str, float] | None = None,
    ):
        if temperature <= 0:
            raise ValueError("temperature must be positive")
        self.seed = seed
        self.temperature = temperature
        self.weights = _weights(weights)

    @staticmethod
    def viable(candidates: Sequence[Candidate]) -> list[Candidate]:
        return [item for item in candidates if item.evaluation_valid and not item.protected_changes]

    def ranked(self, candidates: Sequence[Candidate]) -> list[Candidate]:
        return sorted(
            self.viable(candidates),
            key=lambda item: (-utility(item, weights=self.weights), item.id),
        )

    def sample(self, candidates: Sequence[Candidate]) -> Candidate:
        ranked = self.ranked(candidates)
        if not ranked:
            raise ValueError("no viable parents")
        weights = [math.exp(utility(item, weights=self.weights) / self.temperature) for item in ranked]
        return random.Random(self.seed).choices(ranked, weights=weights, k=1)[0]

    def select_crossover(self, candidates: Sequence[Candidate]) -> tuple[str, ...]:
        ranked = self.ranked(candidates)
        if not ranked:
            return ()
        first = ranked[0]
        second = next(
            (
                item
                for item in ranked[1:]
                if item.content_fingerprint != first.content_fingerprint and item.method_family != first.method_family
            ),
            None,
        )
        if second is None:
            second = next((item for item in ranked[1:] if item.content_fingerprint != first.content_fingerprint), None)
        return (first.id,) if second is None else (first.id, second.id)


class StoppingPolicy:
    def __init__(self, target_score: float, patience: int):
        self.target_score = float(target_score)
        self.patience = int(patience)

    def reason(
        self,
        *,
        passed: bool,
        best_score: float,
        steps: int,
        budget_exhausted: str | None,
        circuit_broken: bool,
        explicit_stop: bool,
    ) -> str | None:
        if explicit_stop:
            return "explicit_stop"
        if circuit_broken:
            return "circuit_breaker"
        if budget_exhausted:
            return budget_exhausted
        if passed and best_score >= self.target_score:
            return "target"
        if steps >= self.patience:
            return "patience"
        return None
