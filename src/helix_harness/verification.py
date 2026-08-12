"""Controller-issued verification receipts bound to a keyless audit chain."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
import hashlib
import json
import math
import os
from pathlib import Path
from typing import TYPE_CHECKING, Any, Mapping, Sequence

from .continual import HarnessMemory
from .models import Decision
from .deadline import MonotonicDeadline
from .proof import ProofError, verify_proof
from .replay import ReplayError, replay_manifest_digest, verify_replay_proof

if TYPE_CHECKING:
    from .proof import OpenVerifyReceipt


class VerificationReceiptError(ValueError):
    decision = Decision.INCONCLUSIVE


class WorkspaceVerificationError(ValueError):
    decision = Decision.INCONCLUSIVE

    def __init__(self, candidate_id: str | None, message: str):
        super().__init__(message)
        self.candidate_id = candidate_id


@dataclass(frozen=True)
class VerificationReceipt:
    candidate_id: str
    artifact_digest: str
    artifact_manifest_digest: str
    epoch: str
    evaluator_digest: str
    gate_outcomes: tuple[dict[str, Any], ...]
    proof_reference: str
    proof_sha256: str
    replay_manifest_reference: str
    replay_manifest_sha256: str
    replay_reference: str
    replay_sha256: str
    open_verify_audit: tuple[dict[str, Any], ...]
    open_verify_audit_head: dict[str, Any]
    reference: str
    decision: Decision = Decision.PASS


@dataclass(frozen=True)
class WorkspaceVerification:
    workspace: Path
    candidate: dict[str, Any]
    receipt: VerificationReceipt
    receipt_document: dict[str, Any]


def _canonical(value: Any) -> bytes:
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                          allow_nan=False).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise VerificationReceiptError(f"INCONCLUSIVE: invalid receipt JSON: {exc}") from exc


def workspace_contract_digest(workspace: Path | str) -> str:
    """Bind the human mission and executable gate contract used by the controller."""
    from .store import WorkspaceStore

    root = Path(workspace).resolve()
    config = WorkspaceStore(root).load_config()
    payload = {
        "mission": (root / "mission.md").read_text(encoding="utf-8"),
        "replica_gates": config.get("replica_gates", []),
        "innovation_gates": config.get("innovation_gates", []),
    }
    return hashlib.sha256(_canonical(payload)).hexdigest()


def _relative(workspace: Path, path: Path) -> str:
    try:
        return path.resolve(strict=True).relative_to(workspace.resolve()).as_posix()
    except (OSError, ValueError) as exc:
        raise VerificationReceiptError("INCONCLUSIVE: receipt artifact escapes workspace") from exc


def _resolve(workspace: Path, reference: object, *, receipt: bool = False, directory: bool = False) -> Path:
    if not isinstance(reference, str) or not reference:
        raise VerificationReceiptError("INCONCLUSIVE: missing verification reference")
    relative = Path(reference)
    if relative.is_absolute() or ".." in relative.parts:
        raise VerificationReceiptError("INCONCLUSIVE: verification reference traversal")
    candidate = workspace.resolve() / relative
    try:
        if candidate.is_symlink():
            raise VerificationReceiptError("INCONCLUSIVE: symlinked verification reference")
        resolved = candidate.resolve(strict=True)
    except OSError as exc:
        raise VerificationReceiptError("INCONCLUSIVE: missing verification reference") from exc
    if not resolved.is_relative_to(workspace.resolve()) or (not resolved.is_dir() if directory else not resolved.is_file()):
        raise VerificationReceiptError("INCONCLUSIVE: invalid verification reference")
    if receipt and not resolved.is_relative_to((workspace / ".autorsi" / "receipts").resolve()):
        raise VerificationReceiptError("INCONCLUSIVE: receipt is not controller-owned")
    return resolved


def _record_hash(record: Mapping[str, Any]) -> str:
    payload = dict(record)
    payload.pop("record_hash", None)
    return hashlib.sha256(_canonical(payload)).hexdigest()


def _audit_paths(workspace: Path) -> tuple[Path, Path]:
    base = workspace / ".autorsi"
    return base / "open-verify-audit.jsonl", base / "open-verify-audit-head.json"


def _read_open_verify_audit(workspace: Path) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Verify the controller-authoritative append-only receipt chain and head."""
    log_path, head_path = _audit_paths(workspace)
    if not log_path.is_file() or log_path.is_symlink() or not head_path.is_file() or head_path.is_symlink():
        raise VerificationReceiptError("INCONCLUSIVE: Open Verify controller audit is missing")
    try:
        lines = log_path.read_text(encoding="utf-8").splitlines()
        records = [json.loads(line, parse_constant=lambda value: (_ for _ in ()).throw(ValueError(value))) for line in lines]
        head = json.loads(head_path.read_text(encoding="utf-8"),
                          parse_constant=lambda value: (_ for _ in ()).throw(ValueError(value)))
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        raise VerificationReceiptError(f"INCONCLUSIVE: malformed Open Verify controller audit: {exc}") from exc
    if not all(isinstance(record, dict) for record in records) or not isinstance(head, dict):
        raise VerificationReceiptError("INCONCLUSIVE: malformed Open Verify controller audit")
    expected_head_fields = {"schema", "count", "record_hash"}
    if (set(head) != expected_head_fields or head.get("schema") != "autorsi-open-verify-audit-head/2"):
        raise VerificationReceiptError("INCONCLUSIVE: Open Verify controller audit head mismatch")
    previous_hash: str | None = None
    for sequence, record in enumerate(records, start=1):
        required = {"schema", "sequence", "timestamp", "previous_hash", "record_hash",
                    "candidate_id", "operation", "command", "command_provenance", "root_reference",
                    "bundle_reference", "bundle_sha256", "returncode", "stdout", "stderr"}
        if (set(record) != required or record.get("schema") != "autorsi-open-verify-receipt/2"
                or record.get("sequence") != sequence or record.get("previous_hash") != previous_hash
                or record.get("record_hash") != _record_hash(record)):
            raise VerificationReceiptError("INCONCLUSIVE: Open Verify controller audit chain mismatch")
        previous_hash = str(record["record_hash"])
    if head.get("count") != len(records) or head.get("record_hash") != previous_hash:
        raise VerificationReceiptError("INCONCLUSIVE: Open Verify controller audit is truncated or reordered")
    return records, head


def _append_open_verify_audit(workspace: Path, record: dict[str, Any]) -> dict[str, Any]:
    """Append one canonical record then advance the controller audit head."""
    log_path, head_path = _audit_paths(workspace)
    log_path.parent.mkdir(parents=True, exist_ok=True)
    if log_path.exists() or head_path.exists():
        records, _ = _read_open_verify_audit(workspace)
    else:
        records = []
    record["sequence"] = len(records) + 1
    record["previous_hash"] = records[-1]["record_hash"] if records else None
    record["record_hash"] = _record_hash(record)
    with log_path.open("a", encoding="utf-8") as stream:
        stream.write(json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n")
        stream.flush()
        os.fsync(stream.fileno())
    head = {"schema": "autorsi-open-verify-audit-head/2", "count": record["sequence"],
            "record_hash": record["record_hash"]}
    temporary = head_path.with_suffix(".tmp")
    temporary.write_text(json.dumps(head, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(temporary, head_path)
    return record


class OpenVerifyAudit:
    """Controller-owned receipt collector; it never becomes proof bundle evidence."""

    def __init__(self, workspace: Path | str, candidate_id: str, operation: str):
        self.workspace = Path(workspace).resolve()
        self.candidate_id = candidate_id
        self.operation = operation
        self._links: list[dict[str, Any]] = []

    def record(self, receipt: "OpenVerifyReceipt", bundle: Path, root: Path, command: str) -> None:
        bundle = Path(bundle).resolve()
        root = Path(root).resolve()
        try:
            bundle_sha256 = hashlib.sha256(bundle.read_bytes()).hexdigest()
            root_reference = _relative(self.workspace, root)
            bundle_reference = _relative(self.workspace, bundle)
        except (OSError, VerificationReceiptError) as exc:
            raise ProofError(f"controller audit cannot bind Open Verify receipt: {exc}") from exc
        def stream(value: str) -> dict[str, Any]:
            content = value.encode("utf-8")
            return {"sha256": hashlib.sha256(content).hexdigest(), "size": len(content)}
        record = _append_open_verify_audit(self.workspace, {
            "schema": "autorsi-open-verify-receipt/2", "timestamp": datetime.now(UTC).isoformat(),
            "candidate_id": self.candidate_id, "operation": self.operation,
            "command": command,
            "command_provenance": {"python": receipt.python, "argv": list(receipt.argv)},
            "root_reference": root_reference, "bundle_reference": bundle_reference,
            "bundle_sha256": bundle_sha256, "returncode": receipt.returncode,
            "stdout": stream(receipt.stdout), "stderr": stream(receipt.stderr),
        })
        self._links.append({"sequence": record["sequence"], "record_hash": record["record_hash"], "command": command})

    def links(self) -> list[dict[str, Any]]:
        return [dict(link) for link in self._links]


def verify_open_verify_audit(workspace: Path, links: object, *, candidate_id: str,
                             proof_path: Path, proof_root: Path, audit_head: object) -> None:
    """Require canonical controller-chain linkage for the proof's seal and validation."""
    records, head = _read_open_verify_audit(Path(workspace).resolve())
    if not isinstance(links, list) or not links or not isinstance(audit_head, dict):
        raise VerificationReceiptError("INCONCLUSIVE: Open Verify audit linkage is missing")
    required_head = {"schema", "count", "record_hash"}
    if set(audit_head) != required_head or audit_head.get("schema") != "autorsi-open-verify-audit-head/2":
        raise VerificationReceiptError("INCONCLUSIVE: malformed Open Verify controller audit head")
    count = audit_head.get("count")
    if (not isinstance(count, int) or count < 1 or count > head["count"]
            or records[count - 1]["record_hash"] != audit_head.get("record_hash")):
        raise VerificationReceiptError("INCONCLUSIVE: Open Verify controller audit head is not a canonical prefix")
    by_hash = {record["record_hash"]: record for record in records}
    expected_bundle = hashlib.sha256(Path(proof_path).read_bytes()).hexdigest()
    expected_root = _relative(Path(workspace).resolve(), Path(proof_root))
    commands: set[str] = set()
    seen: set[str] = set()
    for link in links:
        if not isinstance(link, dict) or set(link) != {"sequence", "record_hash", "command"}:
            raise VerificationReceiptError("INCONCLUSIVE: malformed Open Verify audit linkage")
        record_hash = link.get("record_hash")
        record = by_hash.get(record_hash)
        if (not isinstance(record_hash, str) or record_hash in seen or record is None
                or record["sequence"] != link.get("sequence") or record["command"] != link.get("command")
                or record["candidate_id"] != candidate_id or record["bundle_sha256"] != expected_bundle
                or record["root_reference"] != expected_root or record["returncode"] != 0):
            raise VerificationReceiptError("INCONCLUSIVE: Open Verify audit receipt mismatch")
        stdout, stderr = record["stdout"], record["stderr"]
        if (not isinstance(stdout, dict) or not isinstance(stderr, dict)
                or set(stdout) != {"sha256", "size"} or set(stderr) != {"sha256", "size"}
                or not isinstance(stdout["sha256"], str) or not isinstance(stderr["sha256"], str)):
            raise VerificationReceiptError("INCONCLUSIVE: malformed Open Verify stream digest")
        seen.add(record_hash)
        commands.add(str(record["command"]))
    if max(link["sequence"] for link in links) > count:
        raise VerificationReceiptError("INCONCLUSIVE: Open Verify audit head predates receipt linkage")
    if not {"seal", "validate"}.issubset(commands):
        raise VerificationReceiptError("INCONCLUSIVE: Open Verify seal/validate receipt linkage is incomplete")


def issue_verification_receipt(workspace: Path, *, candidate_id: str, artifact_digest: str,
                               artifact_manifest_digest: str, epoch: str,
                               expected_bindings: Mapping[str, Any], proof_path: Path,
                               proof_root: Path, replay_manifest_path: Path, replay_path: Path,
                               gate_outcomes: Sequence[Mapping[str, Any]], oracle: Mapping[str, Any],
                               open_verify_audit: OpenVerifyAudit,
                               external_proof_validation: bool = True,
                               deadline: MonotonicDeadline | None = None) -> VerificationReceipt:
    if deadline is not None:
        deadline.check("verification receipt preparation")
    workspace = Path(workspace).resolve()
    proof_path = Path(proof_path).resolve()
    replay_manifest_path = Path(replay_manifest_path).resolve()
    replay_path = Path(replay_path).resolve()
    try:
        proof = verify_proof(
            proof_path, proof_root, expected_bindings,
            receipt_recorder=open_verify_audit.record,
            external_validation=external_proof_validation,
            deadline=deadline,
        )
        manifest = json.loads(replay_manifest_path.read_text(encoding="utf-8"))
        manifest_hash = replay_manifest_digest(manifest)
        if manifest_hash != expected_bindings.get("replay_manifest"):
            raise VerificationReceiptError("INCONCLUSIVE: replay manifest binding mismatch")
        gates = [dict(item) for item in gate_outcomes]
        replay_hash = verify_replay_proof(replay_path, candidate_id=candidate_id,
                                          proof_sha256=proof.proof_sha256,
                                          manifest_sha256=manifest_hash, bindings=expected_bindings,
                                          gate_outcomes=gates, oracle=oracle,
                                          deadline=deadline)
    except (OSError, json.JSONDecodeError, ProofError, ReplayError) as exc:
        raise VerificationReceiptError(f"INCONCLUSIVE: evidence verification failed: {exc}") from exc
    audit_links = open_verify_audit.links()
    _, audit_head = _read_open_verify_audit(workspace)
    verify_open_verify_audit(workspace, audit_links, candidate_id=candidate_id,
                             proof_path=proof_path, proof_root=proof_root, audit_head=audit_head)
    if deadline is not None:
        deadline.check("verification receipt commit")
    body = {"schema": "autorsi-verification-receipt/1", "decision": "PASS",
            "candidate_id": candidate_id, "artifact_digest": artifact_digest,
            "artifact_manifest_digest": artifact_manifest_digest, "epoch": epoch,
            "evaluator_digest": expected_bindings.get("evaluator"), "bindings": dict(expected_bindings),
            "gate_outcomes": gates, "oracle": dict(oracle),
            "proof_root": _relative(workspace, Path(proof_root)),
            "proof_reference": _relative(workspace, proof_path), "proof_sha256": proof.proof_sha256,
            "replay_manifest_reference": _relative(workspace, replay_manifest_path),
            "replay_manifest_sha256": manifest_hash,
            "replay_reference": _relative(workspace, replay_path), "replay_sha256": replay_hash,
            "open_verify_audit": audit_links,
            "open_verify_audit_head": audit_head}
    document = body
    destination = workspace / ".autorsi" / "receipts" / f"{candidate_id}.json"
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_suffix(".tmp")
    temporary.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(temporary, destination)
    destination.chmod(0o444)
    if deadline is not None:
        deadline.check("verification receipt commit")
    return verify_verification_receipt(workspace, destination.relative_to(workspace).as_posix(),
                                       candidate_id=candidate_id, artifact_digest=artifact_digest,
                                       epoch=epoch, gate_ids=[str(item.get("id")) for item in gates],
                                       external_proof_validation=external_proof_validation,
                                       deadline=deadline)


def verify_verification_receipt(workspace: Path, reference: str, *, candidate_id: str | None = None,
                                artifact_digest: str | None = None, epoch: str | None = None,
                                gate_ids: Sequence[str] | None = None,
                                external_proof_validation: bool = True,
                                deadline: MonotonicDeadline | None = None) -> VerificationReceipt:
    if deadline is not None:
        deadline.check("verification receipt validation")
    workspace = Path(workspace).resolve()
    path = _resolve(workspace, reference, receipt=True)
    try:
        document = json.loads(path.read_text(encoding="utf-8"),
                              parse_constant=lambda value: (_ for _ in ()).throw(ValueError(value)))
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        raise VerificationReceiptError(f"INCONCLUSIVE: malformed verification receipt: {exc}") from exc
    required = {"schema", "decision", "candidate_id", "artifact_digest", "artifact_manifest_digest", "epoch",
                "evaluator_digest", "bindings", "gate_outcomes", "oracle", "proof_root", "proof_reference",
                "proof_sha256", "replay_manifest_reference", "replay_manifest_sha256", "replay_reference",
                "replay_sha256", "open_verify_audit", "open_verify_audit_head"}
    if set(document) != required or document.get("schema") != "autorsi-verification-receipt/1" or document.get("decision") != "PASS":
        raise VerificationReceiptError("INCONCLUSIVE: malformed verification receipt")
    receipt_candidate = document["candidate_id"]
    if (not isinstance(receipt_candidate, str) or Path(receipt_candidate).name != receipt_candidate
            or path != (workspace / ".autorsi" / "receipts" / f"{receipt_candidate}.json").resolve()):
        raise VerificationReceiptError("INCONCLUSIVE: verification receipt is reused or not controller-addressed")
    comparisons = ((candidate_id, document["candidate_id"], "candidate"),
                   (artifact_digest, document["artifact_digest"], "artifact"),
                   (epoch, document["epoch"], "epoch"))
    for expected, actual, label in comparisons:
        if expected is not None and expected != actual:
            raise VerificationReceiptError(f"INCONCLUSIVE: receipt {label} mismatch")
    actual_gate_ids = [str(item.get("id")) for item in document["gate_outcomes"]]
    if gate_ids is not None and list(gate_ids) != actual_gate_ids:
        raise VerificationReceiptError("INCONCLUSIVE: receipt gates mismatch")
    proof_root = _resolve(workspace, document["proof_root"], directory=True)
    proof_path = _resolve(workspace, document["proof_reference"])
    manifest_path = _resolve(workspace, document["replay_manifest_reference"])
    replay_path = _resolve(workspace, document["replay_reference"])
    if hashlib.sha256(proof_path.read_bytes()).hexdigest() != document["proof_sha256"]:
        raise VerificationReceiptError("INCONCLUSIVE: proof digest mismatch")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if replay_manifest_digest(manifest) != document["replay_manifest_sha256"]:
        raise VerificationReceiptError("INCONCLUSIVE: replay manifest digest mismatch")
    bindings = document["bindings"]
    evaluator = manifest.get("evaluator") if isinstance(manifest, dict) else None
    if (not isinstance(bindings, dict) or bindings.get("artifact") != document["artifact_digest"]
            or bindings.get("evaluator") != document["evaluator_digest"]
            or bindings.get("replay_manifest") != document["replay_manifest_sha256"]
            or manifest.get("candidate_id") != receipt_candidate
            or manifest.get("artifact_digest") != document["artifact_digest"]
            or not isinstance(evaluator, dict) or evaluator.get("sha256") != document["evaluator_digest"]):
        raise VerificationReceiptError("INCONCLUSIVE: receipt proof/replay/candidate/evaluator bindings mismatch")
    from .store import WorkspaceStore
    try:
        artifact_manifest = WorkspaceStore(workspace).validate_frozen_artifact(
            str(document["artifact_digest"])
        )
    except (OSError, ValueError, TypeError, json.JSONDecodeError) as exc:
        raise VerificationReceiptError("INCONCLUSIVE: frozen artifact is missing, malformed, or modified") from exc
    if (artifact_manifest.get("digest") != document["artifact_digest"]
            or hashlib.sha256(_canonical(artifact_manifest)).hexdigest() != document["artifact_manifest_digest"]):
        raise VerificationReceiptError("INCONCLUSIVE: artifact manifest binding mismatch")
    try:
        verify_open_verify_audit(workspace, document["open_verify_audit"],
                                 candidate_id=str(document["candidate_id"]), proof_path=proof_path,
                                 proof_root=proof_root, audit_head=document["open_verify_audit_head"])
        audit = OpenVerifyAudit(workspace, str(document["candidate_id"]), "verify-receipt")
        verified = verify_proof(
            proof_path, proof_root, document["bindings"],
            receipt_recorder=audit.record,
            external_validation=external_proof_validation,
            deadline=deadline,
        )
        replay_hash = verify_replay_proof(replay_path, candidate_id=document["candidate_id"],
                                          proof_sha256=verified.proof_sha256,
                                          manifest_sha256=document["replay_manifest_sha256"],
                                          bindings=document["bindings"], gate_outcomes=document["gate_outcomes"],
                                          oracle=document["oracle"], deadline=deadline)
    except (ProofError, ReplayError, OSError, ValueError, json.JSONDecodeError) as exc:
        raise VerificationReceiptError(f"INCONCLUSIVE: bound evidence is invalid: {exc}") from exc
    if replay_hash != document["replay_sha256"]:
        raise VerificationReceiptError("INCONCLUSIVE: replay proof digest mismatch")
    if deadline is not None:
        deadline.check("verification receipt validation commit")
    return VerificationReceipt(document["candidate_id"], document["artifact_digest"],
                               document["artifact_manifest_digest"], document["epoch"],
                               document["evaluator_digest"], tuple(document["gate_outcomes"]),
                               document["proof_reference"], document["proof_sha256"],
                               document["replay_manifest_reference"], document["replay_manifest_sha256"],
                               document["replay_reference"], document["replay_sha256"],
                               tuple(document["open_verify_audit"]), dict(document["open_verify_audit_head"]), reference)


def _audit(workspace: Path, *, operation: str, decision: Decision,
           candidate_id: str | None, detail: str | None = None) -> None:
    path = workspace / ".autorsi" / "verification-audit.jsonl"
    record = {
        "at": datetime.now(UTC).isoformat(),
        "operation": operation,
        "decision": decision.value,
        "candidate_id": candidate_id,
    }
    if detail:
        record["detail"] = detail
    from .store import WorkspaceStore
    WorkspaceStore(workspace).append_jsonl(path.relative_to(workspace), record)


def mark_workspace_inconclusive(workspace: Path | str, *, candidate_id: str | None,
                                operation: str, detail: str) -> WorkspaceVerificationError:
    """Persist fail-closed controller eligibility and an append-only audit decision."""
    from .store import WorkspaceStore

    store = WorkspaceStore(workspace)
    workspace_path = store.root
    state = store.load_state()
    matched = False
    for candidate in state.candidates:
        if candidate.get("id") != candidate_id:
            continue
        matched = True
        evaluation = candidate.setdefault("evaluation", {})
        evaluation["verification_decision"] = Decision.INCONCLUSIVE.value
        evaluation["eligibility_blocked"] = True
        evaluation["verification_error"] = detail
        candidate["evaluation_passed"] = False
        state.archive = [item for item in state.archive if item != candidate_id]
        break
    state.last_error = f"{operation} {candidate_id or 'candidate'}: {detail}"
    store.save_state(state)

    memory_path = workspace_path / "harness" / "supplemental.json"
    if matched and memory_path.is_file():
        memory = HarnessMemory(workspace_path)
        for item in memory.list("memories"):
            if candidate_id in item.get("evidence", []):
                memory.delete("memories", item["id"], ("verification-inconclusive", str(candidate_id)))
    _audit(workspace_path, operation=operation, decision=Decision.INCONCLUSIVE,
           candidate_id=candidate_id, detail=detail)
    return WorkspaceVerificationError(candidate_id, detail)


def verify_workspace_candidate(workspace: Path | str, candidate_id: str | None = None,
                               *, operation: str = "verify",
                               external_proof_validation: bool = True,
                               deadline: MonotonicDeadline | None = None) -> WorkspaceVerification:
    """Resolve and verify controller-owned evidence for one workspace candidate."""
    from .store import WorkspaceStore

    store = WorkspaceStore(workspace)
    if deadline is not None:
        deadline.check(f"workspace {operation} verification")
    state = store.load_state()
    candidate = None
    if candidate_id is None and state.candidates:
        candidate = state.candidates[-1]
        candidate_id = str(candidate.get("id"))
    else:
        candidate = next((item for item in state.candidates if item.get("id") == candidate_id), None)
    if candidate is None:
        raise mark_workspace_inconclusive(
            store.root, candidate_id=candidate_id, operation=operation,
            detail=f"candidate not found: {candidate_id or 'no candidates'}",
        )
    evaluation = candidate.get("evaluation")
    reference = evaluation.get("verification_receipt") if isinstance(evaluation, dict) else None
    if not isinstance(reference, str) or not reference:
        raise mark_workspace_inconclusive(
            store.root, candidate_id=candidate_id, operation=operation,
            detail="controller verification receipt is missing",
        )
    try:
        gate_ids = [str(item.get("name")) for item in evaluation.get("results", [])]
        receipt = verify_verification_receipt(
            store.root, reference, candidate_id=candidate_id,
            artifact_digest=candidate.get("artifact_digest"), epoch=candidate.get("phase"),
            gate_ids=gate_ids,
            external_proof_validation=external_proof_validation,
            deadline=deadline,
        )
        receipt_path = _resolve(store.root, receipt.reference, receipt=True)
        document = json.loads(receipt_path.read_text(encoding="utf-8"))
        bindings = document.get("bindings", {})
        config = store.load_config()
        strategy_authority = None
        if "strategy_authority" in config:
            from .strategy import _validated_strategy_proof_authority

            strategy_authority = _validated_strategy_proof_authority(
                config["strategy_authority"]
            )
        expected_contract_digest = (
            strategy_authority["contract_digest"]
            if strategy_authority is not None
            else workspace_contract_digest(store.root)
        )
        expected_strategy_authority_digest = (
            hashlib.sha256(_canonical(strategy_authority)).hexdigest()
            if strategy_authority is not None
            else None
        )
        strategy_digest = evaluation.get("strategy_digest")
        if (
            not isinstance(strategy_digest, str)
            or len(strategy_digest) != 64
            or any(character not in "0123456789abcdef" for character in strategy_digest)
        ):
            raise VerificationReceiptError("INCONCLUSIVE: candidate strategy digest is malformed")
        from .strategy import StrategyStore

        StrategyStore(store.root).load_snapshot(strategy_digest)
        expected_evaluation_epoch = hashlib.sha256(
            _canonical({"phase": candidate.get("phase"), "strategy": strategy_digest})
        ).hexdigest()
        parent_ids = candidate.get("parents", [])
        if not isinstance(parent_ids, list) or not all(isinstance(item, str) for item in parent_ids):
            raise VerificationReceiptError("INCONCLUSIVE: candidate parent IDs are malformed")
        by_id = {str(item.get("id")): item for item in state.candidates}
        if parent_ids:
            bound_parents = []
            for parent_id in parent_ids:
                parent = by_id.get(parent_id)
                digest = parent.get("artifact_digest") if isinstance(parent, dict) else None
                if not isinstance(digest, str):
                    raise VerificationReceiptError("INCONCLUSIVE: candidate parent artifact is missing")
                store.validate_frozen_artifact(digest)
                bound_parents.append(digest)
        else:
            baseline = config.get("immutable_policy", {}).get("baseline_artifact_digest")
            if not isinstance(baseline, str):
                raise VerificationReceiptError("INCONCLUSIVE: frozen baseline binding is missing")
            store.validate_frozen_artifact(baseline)
            bound_parents = [baseline]
        results = evaluation.get("results")
        if not isinstance(results, list) or not results:
            raise VerificationReceiptError("INCONCLUSIVE: candidate gate results are malformed")
        for item in results:
            exit_code = item.get("exit_code") if isinstance(item, dict) else None
            if (
                not isinstance(item, dict)
                or not isinstance(item.get("name"), str)
                or not item["name"]
                or not isinstance(item.get("passed"), bool)
                or (
                    exit_code is not None
                    and (isinstance(exit_code, bool) or not isinstance(exit_code, int))
                )
            ):
                raise VerificationReceiptError("INCONCLUSIVE: candidate gate result types are invalid")
        normalized_gates = [
            {
                "id": item["name"],
                "passed": item["passed"],
                "exit_code": item.get("exit_code"),
            }
            for item in results
        ]
        oracle = document.get("oracle", {})
        expected = float(oracle.get("expected"))
        baseline_score = float(oracle.get("baseline"))
        direction = oracle.get("direction")
        delta = expected - baseline_score if direction == "maximize" else baseline_score - expected
        candidate_score = candidate.get("score")
        candidate_progress = candidate.get("progress", 0.0)
        if (
            isinstance(candidate_score, bool)
            or not isinstance(candidate_score, (int, float))
            or not math.isfinite(float(candidate_score))
            or isinstance(candidate_progress, bool)
            or not isinstance(candidate_progress, (int, float))
            or not math.isfinite(float(candidate_progress))
        ):
            raise VerificationReceiptError("INCONCLUSIVE: candidate objective values are invalid")
        if (
            not isinstance(bindings, dict)
            or bindings.get("contract") != expected_contract_digest
            or (
                strategy_authority is not None
                and bindings.get("strategy_authority")
                != expected_strategy_authority_digest
            )
            or (
                strategy_authority is None
                and "strategy_authority" in bindings
            )
            or bindings.get("operator") != candidate.get("operator")
            or bindings.get("evaluation_epoch") != expected_evaluation_epoch
            or bindings.get("parents") != bound_parents
            or normalized_gates != document.get("gate_outcomes")
            or candidate.get("evaluation_valid") is not True
            or candidate.get("evaluation_passed") is not True
            or evaluation.get("verification_decision") != Decision.PASS.value
            or not isinstance(candidate.get("protected_changes", []), list)
            or candidate.get("protected_changes", [])
            or abs(float(candidate_score) - expected) > 1e-12
            or abs(float(candidate_progress) - delta) > 1e-12
        ):
            raise VerificationReceiptError("INCONCLUSIVE: controller candidate state is not receipt-bound")
    except (VerificationReceiptError, OSError, ValueError, TypeError, json.JSONDecodeError) as exc:
        raise mark_workspace_inconclusive(
            store.root, candidate_id=candidate_id, operation=operation, detail=str(exc),
        ) from exc
    _audit(store.root, operation=operation, decision=Decision.PASS, candidate_id=candidate_id)
    if deadline is not None:
        deadline.check(f"workspace {operation} verification commit")
    return WorkspaceVerification(store.root, dict(candidate), receipt, document)


def replay_workspace_candidate(workspace: Path | str, candidate_id: str) -> tuple[WorkspaceVerification, Any]:
    """Perform a new model-free replay using only receipt-bound workspace evidence."""
    from .replay import ReplayError, replay

    verified = verify_workspace_candidate(workspace, candidate_id, operation="replay-preflight")
    document = verified.receipt_document
    try:
        manifest = _resolve(verified.workspace, document["replay_manifest_reference"])
        proof = _resolve(verified.workspace, document["proof_reference"])
        parent = verified.workspace / "replays" / candidate_id
        parent.mkdir(parents=True, exist_ok=True)
        indices = [
            int(path.name.removeprefix("replay-"))
            for path in parent.glob("replay-*")
            if path.is_dir() and path.name.removeprefix("replay-").isdigit()
        ]
        replay_root = parent / f"replay-{max(indices, default=0) + 1:06d}"
        result = replay(
            manifest, proof, replay_root,
            expected_bindings=document["bindings"],
            expected_manifest_digest=document["replay_manifest_sha256"],
        )
    except (KeyError, OSError, TypeError, ValueError, ReplayError) as exc:
        raise mark_workspace_inconclusive(
            verified.workspace, candidate_id=candidate_id, operation="replay", detail=str(exc),
        ) from exc
    _audit(verified.workspace, operation="replay", decision=Decision.PASS, candidate_id=candidate_id)
    return verified, result
