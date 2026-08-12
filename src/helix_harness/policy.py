from __future__ import annotations

from collections.abc import Sequence

from .models import Candidate, HarnessState


def choose_operator(state: HarnessState, candidates: Sequence[Candidate]) -> str:
    valid_candidates = [
        candidate
        for candidate in candidates
        if candidate.evaluation_valid and not candidate.protected_changes
    ]
    if not valid_candidates:
        return "draft"
    distinct = {candidate.content_fingerprint for candidate in valid_candidates}
    if state.plateau_steps >= 2 and len(distinct) >= 2:
        return "crossover"
    latest = valid_candidates[-1]
    if not latest.evaluation_passed:
        return "debug"
    return "improve"
