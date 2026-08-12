"""Stable export of verified AutoRSI trajectories."""
from __future__ import annotations
import hashlib, json, re
from pathlib import Path
from typing import Any
from .store import WorkspaceStore
from .verification import (
    WorkspaceVerificationError,
    mark_workspace_inconclusive,
    verify_workspace_candidate,
)

class ExportError(ValueError): pass

FIELDS = ("task", "candidate_id", "epoch", "operator", "parent_manifests", "prompt_context_hash", "candidate_patch",
          "objective_vector", "objective_delta", "gate_outcomes", "cost_resources", "proof_hash", "replay_hash", "accepted")
SECRET = re.compile(
    r"(?i)(?:[a-z0-9_]*(?:api[_-]?key|token|password|passwd|secret|credential|cookie|authorization)[a-z0-9_]*)\s*[:=]\s*\S+|"
    r"authorization\s*:\s*bearer\s+\S+|bearer\s+[a-z0-9._~+/=-]{8,}|"
    r"sk-[a-z0-9_-]{8,}|AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|"
    r"gh(?:p|o|u|s|r)_[a-z0-9]{20,}|github_pat_[a-z0-9_]{20,}|"
    r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----|"
    r"[a-z][a-z0-9+.-]*://[^\s/:@]+:[^\s/@]+@"
)


def _string_fragments(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        fragments: list[str] = []
        for key, item in value.items():
            fragments.extend((str(key), *_string_fragments(item)))
        return fragments
    if isinstance(value, (list, tuple)):
        fragments = []
        for item in value:
            fragments.extend(_string_fragments(item))
        return fragments
    return []


def _reject_secrets(value: Any) -> None:
    serialized = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                            allow_nan=False) if not isinstance(value, str) else value
    fragments = _string_fragments(value)
    if any(SECRET.search(view) for view in (serialized, "\n".join(fragments), "".join(fragments))):
        raise ExportError("redacted-secret leakage detected")

def export_trajectories(source: Path, output: Path, *, format: str = "autorsi-jsonl") -> int:
    if format != "autorsi-jsonl": raise ExportError(f"unknown export format: {format}")
    rows = json.loads(Path(source).read_text(encoding="utf-8"))
    if not isinstance(rows, list): raise ExportError("trajectory source must be an array")
    exported: list[dict[str, Any]] = []
    workspace = Path(source).resolve().parent
    try:
        state = json.loads((workspace / "state.json").read_text(encoding="utf-8"))
        candidates = {item["id"]: item for item in state.get("candidates", [])}
    except (OSError, KeyError, TypeError, json.JSONDecodeError):
        candidates = {}
    for row in rows:
        if not isinstance(row, dict): raise ExportError("trajectory row must be an object")
        _reject_secrets(row)
        if not row.get("verification_receipt"): continue
        if set(row) != {"candidate_id", "verification_receipt"}:
            raise ExportError("verified trajectory input fields must be controller references only")
        candidate_id = row.get("candidate_id")
        candidate = candidates.get(candidate_id)
        if candidate is None:
            raise ExportError("INCONCLUSIVE: trajectory candidate is not controller-owned")
        try:
            verified = verify_workspace_candidate(workspace, candidate_id, operation="export-trajectory")
        except WorkspaceVerificationError as exc:
            raise ExportError(str(exc)) from exc
        if verified.receipt.reference != row["verification_receipt"]:
            raise ExportError("INCONCLUSIVE: trajectory receipt is not the controller candidate receipt")
        value = _controller_trajectory(
            workspace, candidate, verified.receipt_document, candidates,
        )
        _reject_secrets(value)
        exported.append(value)
    payload = "".join(json.dumps(row, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False) + "\n" for row in exported)
    _reject_secrets(payload)
    Path(output).parent.mkdir(parents=True, exist_ok=True)
    WorkspaceStore._atomic_write_path(Path(output), payload)
    return len(exported)


def _digest(value: Any) -> str:
    payload = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                         allow_nan=False).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _artifact_root(workspace: Path, digest: object) -> tuple[Path, dict[str, Any]]:
    if not isinstance(digest, str) or len(digest) != 64:
        raise ExportError("candidate artifact digest is invalid")
    try:
        manifest = WorkspaceStore(workspace).validate_frozen_artifact(digest)
    except (OSError, TypeError, ValueError) as exc:
        raise ExportError("candidate frozen artifact is modified or invalid") from exc
    root = (workspace / ".autorsi" / "artifacts" / digest / "tree").resolve()
    artifacts = (workspace / ".autorsi" / "artifacts").resolve()
    if not root.is_relative_to(artifacts) or not root.is_dir() or root.is_symlink():
        raise ExportError("candidate frozen artifact is missing")
    return root, manifest


def _candidate_root(workspace: Path, candidate: dict[str, Any]) -> tuple[Path, dict[str, Any]]:
    return _artifact_root(workspace, candidate.get("artifact_digest"))


def _bound_parent_roots(
    workspace: Path,
    candidate: dict[str, Any],
    document: dict[str, Any],
    candidates: dict[str, dict[str, Any]],
) -> tuple[list[tuple[Path, dict[str, Any]]], list[dict[str, Any]]]:
    bindings = document.get("bindings", {})
    bound_digests = bindings.get("parents") if isinstance(bindings, dict) else None
    parent_ids = candidate.get("parents", [])
    if not isinstance(bound_digests, list) or not bound_digests:
        raise ExportError("verified transformation has no proof-bound baseline")
    if parent_ids:
        if not isinstance(parent_ids, list) or len(parent_ids) != len(bound_digests):
            raise ExportError("candidate parent lineage does not match proof bindings")
        identifiers = parent_ids
        parent_records = [candidates.get(identifier) for identifier in identifiers]
        if any(not isinstance(item, dict) for item in parent_records):
            raise ExportError("candidate parent is missing")
        if [item.get("artifact_digest") for item in parent_records] != bound_digests:
            raise ExportError("candidate parent artifacts do not match proof bindings")
    else:
        if len(bound_digests) != 1:
            raise ExportError("parentless candidate baseline binding is ambiguous")
        identifiers = ["baseline"]
    roots: list[tuple[Path, dict[str, Any]]] = []
    manifests: list[dict[str, Any]] = []
    for identifier, digest in zip(identifiers, bound_digests, strict=True):
        root, manifest = _artifact_root(workspace, digest)
        roots.append((root, manifest))
        manifests.append({"id": identifier, **manifest})
    return roots, manifests


def _controller_trajectory(
    workspace: Path,
    candidate: dict[str, Any],
    document: dict[str, Any],
    candidates: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    candidate_root, _ = _candidate_root(workspace, candidate)
    parent_roots, parent_manifests = _bound_parent_roots(
        workspace, candidate, document, candidates,
    )
    patch = WorkspaceStore._bounded_tree_diff(parent_roots[0][0], candidate_root, 1_000_000)
    # Recompute after reading to fail closed if any frozen tree changed during export.
    _candidate_root(workspace, candidate)
    for _, manifest in parent_roots:
        _artifact_root(workspace, manifest["digest"])
    bindings = document["bindings"]
    oracle = document["oracle"]
    expected = float(oracle["expected"])
    baseline = float(oracle["baseline"])
    delta = expected - baseline if oracle["direction"] == "maximize" else baseline - expected
    context = {
        "task": (workspace / "mission.md").read_text(encoding="utf-8"),
        "epoch": document["epoch"],
        "operator": bindings["operator"],
        "parent_manifests": parent_manifests,
    }
    return {
        **context,
        "candidate_id": document["candidate_id"],
        "prompt_context_hash": _digest(context),
        "candidate_patch": patch,
        "objective_vector": {
            "quality": expected,
            "progress": delta,
            "novelty": 0.0 if document["artifact_digest"] in bindings["parents"] else 1.0,
        },
        "objective_delta": {"quality": delta},
        "gate_outcomes": document["gate_outcomes"],
        "cost_resources": {"seconds": None, "attested": False},
        "proof_hash": document["proof_sha256"],
        "replay_hash": document["replay_sha256"],
        "accepted": True,
    }


def _openai_sft_row(workspace: Path, candidate: dict[str, Any], document: dict[str, Any],
                    candidates: dict[str, dict[str, Any]]) -> dict[str, Any]:
    trajectory = _controller_trajectory(workspace, candidate, document, candidates)
    user_content = json.dumps(trajectory, sort_keys=True, separators=(",", ":"),
                              ensure_ascii=False, allow_nan=False)
    row = {
        "messages": [
            {"role": "system", "content": "Return only the verified unified patch for this bounded software-improvement task."},
            {"role": "user", "content": user_content},
            {"role": "assistant", "content": trajectory["candidate_patch"]},
        ]
    }
    _reject_secrets(row)
    return row


def export_workspace(workspace: Path | str, output: Path | None = None,
                     *, format: str = "openai-sft") -> tuple[int, Path]:
    """Export controller-owned, currently verified candidates in OpenAI chat SFT JSONL."""
    if format != "openai-sft":
        raise ExportError(f"unknown export format: {format}")
    store = WorkspaceStore(workspace)
    state = store.load_state()
    candidates = {str(item.get("id")): item for item in state.candidates}
    rows: list[dict[str, Any]] = []
    for candidate in state.candidates:
        candidate_id = str(candidate.get("id"))
        evaluation = candidate.get("evaluation", {})
        reference = evaluation.get("verification_receipt") if isinstance(evaluation, dict) else None
        if not reference and not evaluation.get("eligibility_blocked"):
            continue
        try:
            verified = verify_workspace_candidate(store.root, candidate_id, operation="export")
            rows.append(_openai_sft_row(store.root, candidate, verified.receipt_document, candidates))
        except WorkspaceVerificationError:
            raise
        except (ExportError, OSError, TypeError, ValueError) as exc:
            raise mark_workspace_inconclusive(
                store.root, candidate_id=candidate_id, operation="export", detail=str(exc),
            ) from exc
    destination = Path(output).resolve() if output is not None else store.root / "output" / "openai-sft.jsonl"
    payload = "".join(
        json.dumps(row, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                   allow_nan=False) + "\n"
        for row in rows
    )
    _reject_secrets(payload)
    destination.parent.mkdir(parents=True, exist_ok=True)
    WorkspaceStore._atomic_write_path(destination, payload)
    return len(rows), destination
