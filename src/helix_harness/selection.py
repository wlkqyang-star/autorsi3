from __future__ import annotations

from collections.abc import Mapping, Sequence

from .models import Candidate
from .search import ParentSelector, utility


def _bounded(value: float) -> float:
    return max(0.0, min(1.0, value))


def _fitness(candidate: Candidate, weights: Mapping[str, float] | None = None) -> float:
    return utility(candidate, weights=weights)


def rank_parents(
    candidates: Sequence[Candidate],
    *,
    weights: Mapping[str, float] | None = None,
) -> list[Candidate]:
    viable = [
        candidate
        for candidate in candidates
        if candidate.evaluation_valid and not candidate.protected_changes
    ]
    return sorted(viable, key=lambda candidate: (-_fitness(candidate, weights), candidate.id))


def select_parents(
    operator: str,
    candidates: Sequence[Candidate],
    *,
    seed: int | None = None,
    weights: Mapping[str, float] | None = None,
) -> tuple[str, ...]:
    ranked = rank_parents(candidates, weights=weights)
    if operator == "crossover":
        return ParentSelector(seed=0, weights=weights).select_crossover(ranked)
    if not ranked:
        return ()
    return (ranked[0].id,) if seed is None else (
        ParentSelector(seed=seed, weights=weights).sample(ranked).id,
    )
