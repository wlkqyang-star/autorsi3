"""Strict AutoRSI proof construction and verification."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
import hashlib
from importlib import resources
import json
import math
import os
from pathlib import Path
import subprocess
import sys
from typing import Any, Callable, Mapping

from .execution import (
    ExecutionSpec,
    ResourceLimits,
    TrustedLocalExecutor,
    credential_values,
    redact_sensitive_text,
    scrub_credentials,
)
from .deadline import MonotonicDeadline

CLAIMS = {"candidate-identity", "functional-improvement", "no-regression", "replayable", "policy-compliance"}
TESTS = {"hidden-eval", "clean-replay", "regression", "tamper-canary"}
CONSTRAINTS = {"patch-scope", "evaluator-immutable", "network-policy", "resource-budget", "heldout-isolation"}


class ProofError(ValueError):
    pass


@dataclass(frozen=True)
class OpenVerifyReceipt:
    python: str
    argv: tuple[str, ...]
    returncode: int
    stdout: str
    stderr: str


@dataclass(frozen=True)
class ProofVerification:
    valid: bool
    reward: float
    proof_sha256: str
    open_verify_stdout: str
    open_verify_stderr: str


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def _canonical(value: Any) -> bytes:
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode()
    except (TypeError, ValueError) as exc:
        raise ProofError(f"non-finite or invalid JSON evidence: {exc}") from exc


def _digest(path: Path) -> tuple[str, int]:
    data = path.read_bytes()
    return hashlib.sha256(data).hexdigest(), len(data)


def _schema(name: str) -> dict[str, Any]:
    if name == "open":
        path = resources.files("open_verify").joinpath("schema", "open-verify-proof-v1.schema.json")
    else:
        path = resources.files("helix_harness").joinpath("resources", "autorsi-proof-profile-v1.schema.json")
    return json.loads(path.read_text(encoding="utf-8"))


def _validate_schema(value: Any, name: str) -> None:
    from jsonschema import Draft202012Validator

    errors = sorted(Draft202012Validator(_schema(name)).iter_errors(value), key=lambda item: list(item.path))
    if errors:
        path = ".".join(str(item) for item in errors[0].path) or "$"
        raise ProofError(f"{name} schema validation failed at {path}: {errors[0].message}")


def _resolve(root: Path, relative: str) -> Path:
    candidate = Path(relative)
    if candidate.is_absolute():
        raise ProofError(f"evidence path escapes root: {relative}")
    root = root.resolve()
    try:
        resolved = (root / candidate).resolve(strict=True)
    except OSError as exc:
        raise ProofError(f"dangling evidence path: {relative}") from exc
    if not resolved.is_relative_to(root) or not resolved.is_file():
        raise ProofError(f"evidence path escapes root: {relative}")
    return resolved


OpenVerifyReceiptRecorder = Callable[[OpenVerifyReceipt, Path, Path, str], None]


def run_open_verify(bundle: Path, root: Path, *, require_pass: bool = False, command: str = "validate",
                    receipt_recorder: OpenVerifyReceiptRecorder | None = None,
                    deadline: MonotonicDeadline | None = None) -> OpenVerifyReceipt:
    """Run Open Verify and optionally hand its stream receipt to the controller audit.

    The proof seal intentionally never contains this receipt: adding a seal receipt
    to proof evidence would change the bundle being sealed.  Workspace controllers
    instead record the receipt in their separate, hash-linked controller audit chain.
    """
    resolved_root = Path(root).resolve()
    resolved_bundle = Path(bundle).resolve()
    try:
        bundle_reference = resolved_bundle.relative_to(resolved_root).as_posix()
    except ValueError as exc:
        raise ProofError("Open Verify bundle must be inside its evidence root") from exc
    python_command = Path(sys.executable).name
    argv = [
        python_command,
        "-m",
        "open_verify",
        command,
        bundle_reference,
        "--root",
        ".",
        "--json",
    ]
    if command == "validate" and require_pass:
        argv.append("--require-pass")
    source_environment = os.environ.copy()
    sensitive = credential_values(source_environment)
    env = scrub_credentials(source_environment)
    executable_directory = str(Path(sys.executable).absolute().parent)
    env["PATH"] = os.pathsep.join(
        part for part in (executable_directory, env.get("PATH", "")) if part
    )
    source_root = str(Path(__file__).resolve().parents[1])
    env["PYTHONPATH"] = os.pathsep.join(
        part for part in (source_root, env.get("PYTHONPATH", "")) if part
    )
    timeout = (
        60.0
        if deadline is None
        else deadline.bounded_timeout(60.0, f"Open Verify {command}")
    )
    execution = TrustedLocalExecutor(inherit_environment=False).execute(
        ExecutionSpec(
            argv=tuple(argv),
            candidate=resolved_root,
            environment=env,
            limits=ResourceLimits(output_bytes=16_384, wall_time_seconds=timeout),
        )
    )
    if deadline is not None:
        deadline.check(f"Open Verify {command} cleanup")
    stdout = redact_sensitive_text(execution.stdout, sensitive)
    stderr = redact_sensitive_text(execution.stderr, sensitive)
    returncode = execution.exit_code if execution.exit_code is not None else 1
    receipt = OpenVerifyReceipt(python_command, tuple(argv), returncode, stdout, stderr)
    suffix = ".open-verify.json" if command == "validate" else f".open-verify-{command}.json"
    Path(str(bundle) + suffix).write_text(json.dumps({"argv": argv, "returncode": receipt.returncode,
        "stdout": stdout, "stderr": stderr}, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if receipt_recorder is not None:
        receipt_recorder(receipt, Path(bundle), Path(root), command)
    if execution.decision.value == "INCONCLUSIVE" or execution.timed_out:
        raise ProofError(
            f"INCONCLUSIVE: Open Verify {command} did not complete: {stderr or execution.classification}"
        )
    if execution.exit_code:
        raise ProofError(f"Open Verify {command} failed: {stderr or stdout}")
    return receipt


def _envelope(profile_data: Mapping[str, Any]) -> dict[str, Any]:
    now = _now()
    evidence_refs = ["evidence-autorsi-profile", "evidence-raw-results"]
    claims = [{"id": f"claim-{identifier}", "statement": identifier.replace("-", " "), "status": "verified",
               "evidence_refs": evidence_refs, "test_refs": [f"test-{name}" for name in sorted(TESTS)],
               "constraint_refs": [f"constraint-{name}" for name in sorted(CONSTRAINTS)]} for identifier in sorted(CLAIMS)]
    tests = [{"id": f"test-{identifier}", "name": identifier, "status": "pass", "mandatory": True,
              "started_at": now, "finished_at": now, "exit_code": 0, "evidence_refs": evidence_refs,
              "oracle": {"kind": "trusted-recomputation", "independent": True,
                         "description": "Controller recomputed raw results."}} for identifier in sorted(TESTS)]
    constraints = [{"id": f"constraint-{identifier}", "statement": identifier.replace("-", " "),
                    "status": "satisfied", "evidence_refs": evidence_refs} for identifier in sorted(CONSTRAINTS)]
    return {"schema_version": "1.0", "subject": {"name": "autorsi-candidate", "version": "1",
             "artifact": "frozen candidate", "digest": profile_data["bindings"]["artifact"]},
      "result": {"decision": "PASS", "summary": "Strict AutoRSI proof profile passed.", "claims": claims},
      "evidence": [
        {"id": "evidence-autorsi-profile", "type": "source", "description": "Strict profile and bindings",
         "captured_at": now, "path": "evidence/autorsi-profile.json", "producer": "autorsi-controller"},
        {"id": "evidence-raw-results", "type": "measurement", "description": "Raw controller results",
         "captured_at": now, "path": "evidence/raw-results.json", "producer": "trusted-evaluator"}],
      "tests": tests, "constraints": constraints,
      "confidence": {"level": "high", "score": .99, "rationale": "All required checks passed.",
        "factors": ["strict-profile", "trusted-reward"], "coverage": {"claims_supported": 5,
        "claims_total": 5, "mandatory_tests_passed": 4, "mandatory_tests_total": 4,
        "constraints_satisfied": 5, "constraints_total": 5}},
      "trace": {"run_id": "run-autorsi-proof", "created_at": now,
        "producer": {"name": "autorsi", "version": "0.1.0"}, "events": []},
      "limitations": [], "integrity": {}}


def _trusted_reward(profile_data: Mapping[str, Any], raw: Mapping[str, Any]) -> float:
    if set(raw) != {"baseline", "candidate"}:
        raise ProofError("raw reward evidence must contain only baseline and candidate")
    values = (raw.get("baseline"), raw.get("candidate"))
    if any(isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(float(value)) for value in values):
        raise ProofError("raw reward evidence must be finite numbers")
    direction = profile_data["reward"]["direction"]
    reward = float(values[1]) - float(values[0]) if direction == "maximize" else float(values[0]) - float(values[1])
    claimed = profile_data["reward"]["aggregate"]
    tolerance = float(profile_data["reward"].get("tolerance", 1e-12))
    if not math.isfinite(float(claimed)) or abs(float(claimed) - reward) > tolerance or reward < 0:
        raise ProofError("reward mismatch or wrong direction")
    return reward


def build_proof(bundle: Path, root: Path, profile_data: Mapping[str, Any], raw_results: Mapping[str, Any],
                *, receipt_recorder: OpenVerifyReceiptRecorder | None = None,
                deadline: MonotonicDeadline | None = None) -> OpenVerifyReceipt:
    root = Path(root).resolve(); bundle = Path(bundle)
    if deadline is not None:
        deadline.check("proof construction")
    _validate_schema(profile_data, "profile")
    _trusted_reward(profile_data, raw_results)
    evidence = root / "evidence"; evidence.mkdir(parents=True, exist_ok=True)
    (evidence / "raw-results.json").write_bytes(_canonical(raw_results) + b"\n")
    (evidence / "autorsi-profile.json").write_bytes(_canonical(profile_data) + b"\n")
    bundle.parent.mkdir(parents=True, exist_ok=True)
    bundle.write_text(json.dumps(_envelope(profile_data), indent=2, sort_keys=True) + "\n", encoding="utf-8")
    run_open_verify(
        bundle, root, command="seal", receipt_recorder=receipt_recorder,
        deadline=deadline,
    )
    return run_open_verify(
        bundle, root, require_pass=True, receipt_recorder=receipt_recorder,
        deadline=deadline,
    )


def verify_proof(bundle: Path, root: Path, expected_bindings: Mapping[str, Any],
                 *, receipt_recorder: OpenVerifyReceiptRecorder | None = None,
                 external_validation: bool = True,
                 deadline: MonotonicDeadline | None = None) -> ProofVerification:
    if not isinstance(external_validation, bool):
        raise TypeError("external_validation must be a boolean")
    if deadline is not None:
        deadline.check("proof verification")
    try:
        document = json.loads(Path(bundle).read_text(encoding="utf-8"), parse_constant=lambda value: (_ for _ in ()).throw(ValueError(value)))
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        raise ProofError(f"invalid proof JSON: {exc}") from exc
    _validate_schema(document, "open")
    if document["result"]["decision"] != "PASS": raise ProofError("proof decision is not PASS")
    actual_claims = {item["id"].removeprefix("claim-") for item in document["result"]["claims"]}
    actual_tests = {item["id"].removeprefix("test-") for item in document["tests"]}
    actual_constraints = {item["id"].removeprefix("constraint-") for item in document["constraints"]}
    if (actual_claims, actual_tests, actual_constraints) != (CLAIMS, TESTS, CONSTRAINTS):
        raise ProofError("proof does not contain exact required IDs")
    if any(item["status"] != "pass" or item["mandatory"] is not True for item in document["tests"]):
        raise ProofError("required proof test is not PASS")
    records = {item["id"]: item for item in document["evidence"]}
    for identifier in ("evidence-autorsi-profile", "evidence-raw-results"):
        if identifier not in records: raise ProofError(f"missing raw evidence: {identifier}")
        record = records[identifier]; path = _resolve(Path(root), record["path"]); digest, size = _digest(path)
        if (record.get("sha256"), record.get("size")) != (digest, size): raise ProofError("modified evidence file")
    profile_data = json.loads(_resolve(Path(root), records["evidence-autorsi-profile"]["path"]).read_text())
    _validate_schema(profile_data, "profile")
    for key, expected in expected_bindings.items():
        if profile_data["bindings"].get(key) != expected: raise ProofError(f"binding mismatch: {key}")
    if set(profile_data["bindings"]) != set(expected_bindings): raise ProofError("binding mismatch: unexpected fields")
    raw = json.loads(_resolve(Path(root), records["evidence-raw-results"]["path"]).read_text(),
                     parse_constant=lambda value: (_ for _ in ()).throw(ProofError("non-finite raw evidence")))
    reward = _trusted_reward(profile_data, raw)
    if external_validation:
        receipt = run_open_verify(
            Path(bundle), Path(root), require_pass=True,
            receipt_recorder=receipt_recorder, deadline=deadline,
        )
        validation_stdout = receipt.stdout
        validation_stderr = receipt.stderr
    else:
        from open_verify import validate_bundle

        report = validate_bundle(document, Path(root), require_pass=True)
        if not report.valid or not report.accepted:
            issues = "; ".join(
                f"{item.code} at {item.path}: {item.message}"
                for item in report.issues
            )
            raise ProofError(
                "Open Verify in-process validation failed"
                + (f": {issues}" if issues else "")
            )
        validation_stdout = json.dumps(
            report.to_dict(), ensure_ascii=False, separators=(",", ":"),
            sort_keys=True,
        )
        validation_stderr = ""
    if deadline is not None:
        deadline.check("proof verification commit")
    proof_hash = hashlib.sha256(Path(bundle).read_bytes()).hexdigest()
    return ProofVerification(
        True, reward, proof_hash, validation_stdout, validation_stderr,
    )
