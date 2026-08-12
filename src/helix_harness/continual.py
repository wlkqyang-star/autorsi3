from __future__ import annotations

import copy
import json
import os
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Sequence

from .models import Candidate, EvaluationResult


NAMESPACES = ("prompt_notes", "memories", "skills", "operator_guidance")


def _now() -> str:
    return datetime.now(UTC).isoformat()


class HarnessMemory:
    def __init__(self, workspace: Path | str):
        self.workspace = Path(workspace).resolve()
        self.root = self.workspace / "harness"
        self.snapshots = self.root / "snapshots"
        self.current_path = self.root / "supplemental.json"
        self.history_path = self.root / "history.jsonl"
        self.snapshots.mkdir(parents=True, exist_ok=True)
        self.history_path.touch(exist_ok=True)
        if not self.current_path.exists():
            state = {"version": 0, "namespaces": {kind: {} for kind in NAMESPACES}}
            self._write_state(state)

    def list(self, kind: str) -> list[dict[str, Any]]:
        namespace = self._namespace(kind)
        return [copy.deepcopy(namespace[key]) for key in sorted(namespace)]

    def get(self, kind: str, identifier: str) -> dict[str, Any]:
        namespace = self._namespace(kind)
        if identifier not in namespace:
            raise KeyError(identifier)
        return copy.deepcopy(namespace[identifier])

    def create(
        self,
        kind: str,
        identifier: str,
        content: str,
        evidence: Sequence[str],
    ) -> int:
        state = self._load()
        namespace = self._namespace(kind, state)
        if identifier in namespace:
            raise ValueError(f"item already exists: {identifier}")
        self._require_evidence(evidence)
        namespace[identifier] = {
            "id": identifier,
            "content": content,
            "evidence": list(evidence),
            "created_at": _now(),
            "updated_at": _now(),
        }
        return self._commit(state, "create", kind, identifier, evidence)

    def update(
        self,
        kind: str,
        identifier: str,
        content: str,
        evidence: Sequence[str],
    ) -> int:
        state = self._load()
        namespace = self._namespace(kind, state)
        if identifier not in namespace:
            raise KeyError(identifier)
        self._require_evidence(evidence)
        item = namespace[identifier]
        item["content"] = content
        item["evidence"] = list(evidence)
        item["updated_at"] = _now()
        return self._commit(state, "update", kind, identifier, evidence)

    def delete(self, kind: str, identifier: str, evidence: Sequence[str]) -> int:
        state = self._load()
        namespace = self._namespace(kind, state)
        if identifier not in namespace:
            raise KeyError(identifier)
        self._require_evidence(evidence)
        del namespace[identifier]
        return self._commit(state, "delete", kind, identifier, evidence)

    def rollback(self, version: int) -> int:
        snapshot_path = self.snapshots / f"v{version:06d}.json"
        if not snapshot_path.is_file():
            raise ValueError(f"snapshot does not exist: {version}")
        target = json.loads(snapshot_path.read_text(encoding="utf-8"))
        current = self._load()
        target["version"] = int(current["version"]) + 1
        self._write_state(target)
        self._append_history(
            {
                "action": "rollback",
                "from_version": current["version"],
                "target_version": version,
                "version": target["version"],
                "at": _now(),
            }
        )
        return int(target["version"])

    def verified_memories(
        self,
        *,
        max_items: int | None = None,
        max_chars_per_item: int | None = None,
        evaluation_epoch: str | None = None,
    ) -> tuple[str, ...]:
        if max_items is not None and (
            isinstance(max_items, bool) or not isinstance(max_items, int) or max_items < 0
        ):
            raise ValueError("memory max_items must be a non-negative integer or null")
        if max_chars_per_item is not None and (
            isinstance(max_chars_per_item, bool)
            or not isinstance(max_chars_per_item, int)
            or max_chars_per_item < 0
        ):
            raise ValueError("memory max_chars_per_item must be a non-negative integer or null")
        if evaluation_epoch is not None and (
            not isinstance(evaluation_epoch, str) or not evaluation_epoch
        ):
            raise ValueError("memory evaluation_epoch must be a non-empty string or null")
        items = self.list("memories")
        if evaluation_epoch is not None:
            marker = f"epoch:{evaluation_epoch}"
            items = [item for item in items if marker in item.get("evidence", [])]
        if max_items is not None:
            items = items[:max_items]
        memories: list[str] = []
        for item in items:
            content = str(item["content"])
            if max_chars_per_item is not None:
                content = content[:max_chars_per_item]
            evidence = f"[evidence:{','.join(item['evidence'])}]"
            memories.append(f"{content} {evidence}".strip())
        return tuple(memories)

    def _namespace(self, kind: str, state: dict[str, Any] | None = None) -> dict[str, Any]:
        if kind not in NAMESPACES:
            raise ValueError(f"unknown supplemental namespace: {kind}")
        source = state if state is not None else self._load()
        return source["namespaces"][kind]

    def _commit(
        self,
        state: dict[str, Any],
        action: str,
        kind: str,
        identifier: str,
        evidence: Sequence[str],
    ) -> int:
        state["version"] = int(state["version"]) + 1
        self._write_state(state)
        self._append_history(
            {
                "action": action,
                "namespace": kind,
                "id": identifier,
                "evidence": list(evidence),
                "version": state["version"],
                "at": _now(),
            }
        )
        return int(state["version"])

    def _load(self) -> dict[str, Any]:
        return json.loads(self.current_path.read_text(encoding="utf-8"))

    def _write_state(self, state: dict[str, Any]) -> None:
        text = json.dumps(state, indent=2, sort_keys=True) + "\n"
        self._atomic_write(self.current_path, text)
        self._atomic_write(self.snapshots / f"v{int(state['version']):06d}.json", text)

    def _append_history(self, record: dict[str, Any]) -> None:
        with self.history_path.open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(record, sort_keys=True) + "\n")
            stream.flush()
            os.fsync(stream.fileno())

    @staticmethod
    def _require_evidence(evidence: Sequence[str]) -> None:
        if not evidence or not all(isinstance(item, str) and item for item in evidence):
            raise ValueError("supplemental changes require evidence")

    @staticmethod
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


def promote_experience(
    parent: Candidate,
    child: Candidate,
    evaluation: EvaluationResult,
    *,
    workspace: Path | str | None = None,
) -> dict[str, Any] | None:
    """Build a legacy memory item only after re-verifying controller evidence."""
    if (
        not evaluation.valid
        or not evaluation.passed
        or child.progress <= 0
        or child.score <= parent.score
    ):
        return None
    gate_ids = [result.name for result in evaluation.results if result.passed]
    reference = child.evaluation.get("verification_receipt")
    if workspace is None or not isinstance(reference, str) or not reference:
        return None
    try:
        from .verification import VerificationReceiptError, verify_verification_receipt

        receipt = verify_verification_receipt(
            Path(workspace), reference, candidate_id=child.id,
            artifact_digest=child.artifact_digest, epoch=child.phase, gate_ids=gate_ids,
        )
    except (VerificationReceiptError, OSError, TypeError, ValueError):
        return None
    evidence = [parent.id, child.id, child.artifact_digest, receipt.reference, *gate_ids]
    return {
        "id": f"improvement-{child.id}",
        "content": (
            f"conditions: parent {parent.id} in phase {child.phase}\n"
            f"action: {child.operator}\n"
            f"effect: score {parent.score:.3f} -> {child.score:.3f}\n"
            "limitations: replay-verified only for the recorded gates"
        ),
        "evidence": evidence,
    }
