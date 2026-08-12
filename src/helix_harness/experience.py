"""Verified experience cards for evolutionary search."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Sequence

from .models import Candidate
from .store import WorkspaceStore
from .verification import VerificationReceiptError, verify_verification_receipt


class ExperienceBoard:
    """Append-only, resolvable evidence cards and deterministic aggregate views."""

    REQUIRED = (
        "candidate_id", "parent_id", "gate_ids", "patch_digest", "proof_reference", "replay_reference",
        "verification_receipt", "conditions", "action", "effect", "limitations",
    )

    def __init__(self, workspace: Path | str):
        self.workspace = Path(workspace).resolve()
        self.store = WorkspaceStore(self.workspace)
        self.path = self.workspace / "experiences" / "verified-cards.jsonl"
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.touch(exist_ok=True)

    def promote(self, card: dict[str, Any]) -> dict[str, Any]:
        missing = [key for key in self.REQUIRED if not card.get(key)]
        if missing:
            if "verification_receipt" in missing:
                raise ValueError("INCONCLUSIVE: controller verification receipt is required")
            raise ValueError(f"experience card missing: {', '.join(missing)}")
        candidates = {item.id: item for item in self._candidates()}
        child = candidates.get(card["candidate_id"])
        parent = candidates.get(card["parent_id"])
        if child is None or parent is None or parent.id not in child.parents:
            raise ValueError("candidate and parent lineage must resolve")
        if not child.evaluation_passed or child.progress <= 0 or child.score <= parent.score:
            raise ValueError("promoted experience requires a passing child with positive parent-relative progress")
        if card["patch_digest"] != child.artifact_digest:
            raise ValueError("patch digest does not resolve to child artifact")
        passed_gates = {item.get("name") for item in child.evaluation.get("results", []) if item.get("passed")}
        if not set(card["gate_ids"]).issubset(passed_gates):
            raise ValueError("gate evidence does not resolve to passing child gates")
        try:
            receipt = verify_verification_receipt(
                self.workspace, card["verification_receipt"], candidate_id=child.id,
                artifact_digest=child.artifact_digest, epoch=child.phase,
                gate_ids=list(card["gate_ids"]),
            )
        except VerificationReceiptError as exc:
            raise ValueError(str(exc)) from exc
        if (card["proof_reference"], card["replay_reference"]) != (receipt.proof_reference, receipt.replay_reference):
            raise ValueError("INCONCLUSIVE: card evidence does not match verification receipt")
        for field in ("proof_reference", "replay_reference"):
            reference = Path(card[field])
            target = (self.workspace / reference).resolve()
            if reference.is_absolute() or not target.is_relative_to(self.workspace) or not target.is_file():
                raise ValueError(f"{field} does not resolve")
        saved = {key: card[key] for key in self.REQUIRED}
        with self.path.open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(saved, sort_keys=True) + "\n")
        return saved

    def cards(self) -> list[dict[str, Any]]:
        return [json.loads(line) for line in self.path.read_text(encoding="utf-8").splitlines() if line]

    def summary(self, method_families: Sequence[str]) -> dict[str, Any]:
        candidates = self._candidates()
        families = {
            family: {"attempts": 0, "passing": 0, "failures": 0}
            for family in sorted(set(method_families) | {item.method_family for item in candidates})
        }
        failures: list[str] = []
        lineage_progress: dict[str, float] = {}
        for item in candidates:
            record = families[item.method_family]
            record["attempts"] += 1
            if item.evaluation_passed:
                record["passing"] += 1
            else:
                record["failures"] += 1
                failures.extend(
                    f"{item.id}:{result.get('name', 'gate')}"
                    for result in item.evaluation.get("results", [])
                    if not result.get("passed")
                )
            for parent_id in item.parents:
                lineage_progress[f"{parent_id}->{item.id}"] = item.progress
        return {
            "method_families": families,
            "failures": sorted(failures),
            "underexplored": [family for family, result in families.items() if result["attempts"] == 0],
            "lineage_progress": dict(sorted(lineage_progress.items())),
        }

    def _candidates(self) -> list[Candidate]:
        return [Candidate.from_dict(item) for item in self.store.load_state().candidates]
