"""Model-free replay of a complete, proof-bound frozen artifact."""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import math
import os
from pathlib import Path
import shutil
import sys
from typing import Any, Mapping

from .deadline import MonotonicDeadline
from .evaluator import CommandEvaluator
from .execution import ExecutionSpec, HermeticEvaluatorExecutor, ResourceLimits
from .models import GateSpec

from .proof import ProofError, verify_proof


class ReplayError(ValueError):
    pass


@dataclass(frozen=True)
class ReplayResult:
    verified: bool
    value: float
    original_proof_sha256: str
    proof_path: Path
    environment: dict[str, str]
    stdout: str
    stderr: str
    manifest_sha256: str = ""
    replay_sha256: str = ""


def verify_replay_proof(path: Path, *, candidate_id: str, proof_sha256: str,
                        manifest_sha256: str, bindings: Mapping[str, Any],
                        gate_outcomes: list[dict[str, Any]], oracle: Mapping[str, Any],
                        deadline: MonotonicDeadline | None = None) -> str:
    """Verify an already-emitted replay proof against controller-owned expectations."""
    if deadline is not None:
        deadline.check("replay proof verification")
    try:
        proof_path = Path(path)
        if proof_path.is_symlink() or not proof_path.is_file():
            raise ReplayError("replay proof is not a regular file")
        document = json.loads(proof_path.read_text(encoding="utf-8"),
                              parse_constant=lambda value: (_ for _ in ()).throw(ValueError(value)))
    except (OSError, ValueError, TypeError, json.JSONDecodeError) as exc:
        raise ReplayError(f"invalid replay proof: {exc}") from exc
    expected = {
        "schema": "autorsi-replay-proof/1", "candidate_id": candidate_id,
        "original_proof_sha256": proof_sha256, "manifest_sha256": manifest_sha256,
        "artifact_sha256": bindings.get("artifact"), "evaluator_sha256": bindings.get("evaluator"),
        "evaluation_epoch": bindings.get("evaluation_epoch"), "gate_outcomes": gate_outcomes,
        "oracle": dict(oracle), "verified": True,
    }
    for field, value in expected.items():
        if document.get(field) != value:
            raise ReplayError(f"replay proof mismatch: {field}")
    for field in ("value", "reward"):
        value = document.get(field)
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(float(value)):
            raise ReplayError(f"replay proof has invalid {field}")
    digest = hashlib.sha256(proof_path.read_bytes()).hexdigest()
    if deadline is not None:
        deadline.check("replay proof verification commit")
    return digest


def _canonical(value: Any) -> bytes:
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                          allow_nan=False).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ReplayError(f"invalid replay manifest JSON: {exc}") from exc


def replay_manifest_digest(manifest: Mapping[str, Any]) -> str:
    return hashlib.sha256(_canonical(manifest)).hexdigest()


def _safe(root: Path, relative: object, *, kind: str | None = None) -> Path:
    if not isinstance(relative, str) or not relative:
        raise ReplayError("unsafe replay path")
    value = Path(relative)
    if value.is_absolute() or ".." in value.parts:
        raise ReplayError(f"unsafe replay path: {relative}")
    resolved_root = root.resolve()
    candidate = (resolved_root / value).resolve(strict=True)
    if not candidate.is_relative_to(resolved_root) or candidate.is_symlink():
        raise ReplayError(f"unsafe replay path: {relative}")
    if kind == "file" and not candidate.is_file():
        raise ReplayError(f"replay path is not a file: {relative}")
    if kind == "dir" and not candidate.is_dir():
        raise ReplayError(f"replay path is not a directory: {relative}")
    return candidate


def _hash(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _tree_manifest(root: Path) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    for path in sorted(root.rglob("*")):
        relative = path.relative_to(root).as_posix()
        if path.is_symlink():
            raise ReplayError(f"symlink is not replayable: {relative}")
        if path.is_dir():
            continue
        if path.stat(follow_symlinks=False).st_nlink != 1:
            raise ReplayError(f"hard-linked file is not replayable: {relative}")
        payload = path.read_bytes()
        entries.append({"path": relative, "type": "file", "mode": path.stat().st_mode & 0o555,
                        "sha256": hashlib.sha256(payload).hexdigest(), "size": len(payload)})
    return entries


def _directory_manifest(root: Path) -> list[dict[str, Any]]:
    return [
        {
            "path": path.relative_to(root).as_posix(),
            "type": "directory",
            "mode": path.stat(follow_symlinks=False).st_mode & 0o555,
        }
        for path in sorted(root.rglob("*"))
        if not path.is_symlink() and path.is_dir()
    ]


def _sealed_tree_manifest(root: Path) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    for path in sorted(root.rglob("*")):
        relative = path.relative_to(root).as_posix()
        if path.is_symlink():
            raise ReplayError(f"symlinked evaluator bundle entry: {relative}")
        metadata = path.stat(follow_symlinks=False)
        if path.is_dir():
            entries.append({
                "path": relative,
                "type": "directory",
                "mode": metadata.st_mode & 0o555,
            })
        elif path.is_file() and metadata.st_nlink == 1:
            payload = path.read_bytes()
            entries.append({
                "path": relative,
                "type": "file",
                "mode": metadata.st_mode & 0o555,
                "sha256": hashlib.sha256(payload).hexdigest(),
                "size": len(payload),
            })
        else:
            raise ReplayError(f"non-regular evaluator bundle entry: {relative}")
    return entries


def _artifact_identity(manifest: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "containers": manifest["containers"],
        "directories": manifest["directories"],
        "files": manifest["files"],
    }


def _artifact_matches(manifest: Mapping[str, Any], artifact: Path) -> bool:
    if manifest.get("schema") in {
        "autorsi-replay-manifest/2", "autorsi-replay-manifest/3",
        "autorsi-replay-manifest/4",
    }:
        if any(
            not path.is_symlink()
            and path.stat(follow_symlinks=False).st_mode & 0o222
            for path in (artifact, *artifact.rglob("*"))
        ):
            return False
    if _tree_manifest(artifact) != manifest["files"]:
        return False
    if manifest.get("schema") in {
        "autorsi-replay-manifest/2", "autorsi-replay-manifest/3",
        "autorsi-replay-manifest/4",
    }:
        return (
            _directory_manifest(artifact) == manifest["directories"]
            and (artifact.stat(follow_symlinks=False).st_mode & 0o777)
            == manifest["containers"]["tree"]
        )
    return True


def _validate_manifest(
    manifest: Any, source_root: Path,
) -> tuple[Path, Path, Path | None]:
    required = {"schema", "candidate_id", "artifact", "files", "artifact_digest", "evaluator", "argv",
                "seeds", "environment", "output", "oracle", "evaluation_epoch", "gates"}
    if not isinstance(manifest, dict) or manifest.get("schema") not in {
        "autorsi-replay-manifest/1", "autorsi-replay-manifest/2",
        "autorsi-replay-manifest/3", "autorsi-replay-manifest/4",
    }:
        raise ReplayError("replay manifest is incomplete or contains unknown fields")
    if manifest["schema"] in {
        "autorsi-replay-manifest/2", "autorsi-replay-manifest/3",
        "autorsi-replay-manifest/4",
    }:
        required |= {"containers", "directories"}
    if set(manifest) != required:
        raise ReplayError("replay manifest is incomplete or contains unknown fields")
    files = manifest["files"]
    if not isinstance(files, list) or not files or not all(isinstance(item, dict) for item in files):
        raise ReplayError("complete replay files manifest is required")
    paths = [item.get("path") for item in files]
    if len(set(paths)) != len(paths) or any(not isinstance(path, str) or not path for path in paths):
        raise ReplayError("replay files manifest paths must be unique")
    if any(item.get("type") != "file" or set(item) != {"path", "type", "mode", "sha256", "size"} for item in files):
        raise ReplayError("replay manifest permits only complete regular-file records")
    if manifest["schema"] in {
        "autorsi-replay-manifest/2", "autorsi-replay-manifest/3",
        "autorsi-replay-manifest/4",
    }:
        directories = manifest["directories"]
        directory_paths = [item.get("path") for item in directories] if isinstance(directories, list) else []
        if (
            not isinstance(directories, list)
            or len(set(directory_paths)) != len(directory_paths)
            or any(
                not isinstance(item, dict)
                or set(item) != {"path", "type", "mode"}
                or item.get("type") != "directory"
                or not isinstance(item.get("path"), str)
                or not item["path"]
                or Path(item["path"]).is_absolute()
                or ".." in Path(item["path"]).parts
                or isinstance(item.get("mode"), bool)
                or not isinstance(item.get("mode"), int)
                or item["mode"] < 0
                or item["mode"] > 0o555
                or item["mode"] & 0o222
                for item in directories
            )
        ):
            raise ReplayError("replay directory manifest is invalid")
        containers = manifest["containers"]
        if (
            not isinstance(containers, dict)
            or set(containers) != {"artifact", "manifest.json", "tree"}
            or containers.get("artifact") != 0o555
            or containers.get("manifest.json") != 0o444
            or isinstance(containers.get("tree"), bool)
            or not isinstance(containers.get("tree"), int)
            or containers["tree"] < 0
            or containers["tree"] > 0o555
            or containers["tree"] & 0o222
        ):
            raise ReplayError("replay artifact container modes are invalid")
        digest_input: Any = _artifact_identity(manifest)
    else:
        digest_input = files
    artifact = _safe(source_root, manifest["artifact"], kind="dir")
    if not _artifact_matches(manifest, artifact):
        raise ReplayError("frozen artifact manifest mismatch or unlisted file")
    if replay_manifest_digest(digest_input) != manifest["artifact_digest"]:
        raise ReplayError("aggregate artifact digest mismatch")
    evaluator = manifest["evaluator"]
    if manifest["schema"] == "autorsi-replay-manifest/4":
        evaluator_fields = {
            "path", "sha256", "kind", "bundle", "runtime", "gates", "max_output",
        }
        evaluator_kind = "sealed-gate-plan"
    elif manifest["schema"] == "autorsi-replay-manifest/3":
        evaluator_fields = {"path", "sha256", "kind", "bundle"}
        evaluator_kind = "sealed-local-file"
    else:
        evaluator_fields = {"path", "sha256", "kind"}
        evaluator_kind = "trusted-local-file"
    if (
        not isinstance(evaluator, dict)
        or set(evaluator) != evaluator_fields
        or evaluator.get("kind") != evaluator_kind
    ):
        raise ReplayError("trusted evaluator specification is invalid")
    evaluator_path = _safe(source_root, evaluator["path"], kind="file")
    if _hash(evaluator_path) != evaluator["sha256"]:
        raise ReplayError("evaluator digest mismatch")
    evaluator_bundle: Path | None = None
    if manifest["schema"] in {
        "autorsi-replay-manifest/3", "autorsi-replay-manifest/4",
    }:
        bundle = evaluator["bundle"]
        if not isinstance(bundle, dict) or set(bundle) != {"path", "entries"}:
            raise ReplayError("evaluator bundle specification is invalid")
        evaluator_bundle = _safe(source_root, bundle["path"], kind="dir")
        if bundle["entries"] != _sealed_tree_manifest(evaluator_bundle):
            raise ReplayError("evaluator bundle manifest mismatch")
    if manifest["schema"] == "autorsi-replay-manifest/4":
        gate_documents = evaluator["gates"]
        gate_fields = {"name", "argv", "timeout", "cwd", "weight", "required"}
        if (
            not isinstance(gate_documents, list)
            or not gate_documents
            or any(
                not isinstance(item, dict)
                or set(item) != gate_fields
                or not isinstance(item.get("name"), str)
                or not item["name"]
                or not isinstance(item.get("argv"), list)
                or not item["argv"]
                or not all(isinstance(value, str) and value for value in item["argv"])
                or not isinstance(item.get("cwd"), str)
                or not item["cwd"]
                or isinstance(item.get("timeout"), bool)
                or not isinstance(item.get("timeout"), (int, float))
                or not math.isfinite(float(item["timeout"]))
                or float(item["timeout"]) <= 0
                or isinstance(item.get("weight"), bool)
                or not isinstance(item.get("weight"), (int, float))
                or not math.isfinite(float(item["weight"]))
                or float(item["weight"]) <= 0
                or not isinstance(item.get("required"), bool)
                for item in gate_documents
            )
        ):
            raise ReplayError("sealed evaluator gate plan is invalid")
        try:
            gate_plan = tuple(GateSpec.from_dict(item) for item in gate_documents)
        except (TypeError, ValueError, KeyError) as exc:
            raise ReplayError(f"sealed evaluator gate plan is invalid: {exc}") from exc
        if _canonical([gate.to_dict() for gate in gate_plan]) != _canonical(gate_documents):
            raise ReplayError("sealed evaluator gate plan is not canonical")
        if len({gate.name for gate in gate_plan}) != len(gate_plan):
            raise ReplayError("sealed evaluator gate names must be unique")
        runtime = evaluator["runtime"]
        if not isinstance(runtime, dict):
            raise ReplayError("sealed evaluator runtime is invalid")
        max_output = evaluator["max_output"]
        if isinstance(max_output, bool) or not isinstance(max_output, int) or max_output < 1:
            raise ReplayError("sealed evaluator output limit is invalid")
        try:
            # The digest-bound reference source is independently regenerated from
            # the structured authority that replay executes below.  This keeps the
            # receipt's evaluator digest meaningful without granting that source a
            # second, more powerful execution path.
            from .runner import controller_evaluator_source

            expected_source = controller_evaluator_source(
                gate_plan,
                evaluator_bundle=evaluator_bundle,
                evaluator_runtime=runtime,
            )
            actual_source = evaluator_path.read_text(encoding="utf-8")
        except (OSError, TypeError, ValueError) as exc:
            raise ReplayError(f"sealed evaluator authority is invalid: {exc}") from exc
        if actual_source != expected_source:
            raise ReplayError("sealed evaluator source and gate plan mismatch")
    argv = manifest["argv"]
    if not isinstance(argv, list) or not argv or not all(isinstance(item, str) and item for item in argv):
        raise ReplayError("recorded argv must be a non-empty string array")
    if manifest["schema"] == "autorsi-replay-manifest/4":
        if argv != ["{sealed-gate-plan}"]:
            raise ReplayError("recorded argv does not select the sealed gate plan")
    elif "{evaluator}" not in argv:
        raise ReplayError("recorded argv does not execute the trusted evaluator")
    seeds = manifest["seeds"]
    if not isinstance(seeds, list) or not seeds or not all(isinstance(seed, int) and not isinstance(seed, bool) for seed in seeds):
        raise ReplayError("recorded seeds must be a non-empty integer array")
    expected_environment = (
        {
            "inherit": ["PATH", "LANG", "LC_ALL", "TZ"],
            "fixed": {
                "PYTHONHASHSEED": "0", "PYTHONDONTWRITEBYTECODE": "1",
            },
            "derived": {
                "HELIX_SUBJECT_ROOT": "artifact",
                "scratch": [
                    "HOME", "TMPDIR", "TEMP", "TMP", "XDG_CACHE_HOME",
                    "PYTHONPYCACHEPREFIX",
                ],
            },
            "network": "sandbox-denied",
            "secret_policy": "autorsi-scrubbed-environment/1",
        }
        if manifest["schema"] == "autorsi-replay-manifest/4"
        else {
            "inherit": ["PATH", "LANG", "LC_ALL"],
            "fixed": {
                "PYTHONHASHSEED": "0", "PYTHONDONTWRITEBYTECODE": "1",
                "AUTORSI_NETWORK": "disabled",
            },
            "secret_policy": "autorsi-scrubbed-environment/1",
        }
    )
    if manifest["environment"] != expected_environment:
        raise ReplayError("unsupported replay environment policy")
    output = manifest["output"]
    if manifest["schema"] == "autorsi-replay-manifest/4":
        if output != {
            "schema": "autorsi-replay-score/1",
            "source": "manifest-bound-command-evaluator",
        }:
            raise ReplayError("replay output contract is invalid")
    else:
        if (
            not isinstance(output, dict)
            or set(output) != {"path", "schema"}
            or output.get("schema") != "autorsi-replay-output/1"
        ):
            raise ReplayError("replay output contract is invalid")
        output_relative = output.get("path")
        if (
            not isinstance(output_relative, str)
            or Path(output_relative).is_absolute()
            or ".." in Path(output_relative).parts
        ):
            raise ReplayError("unsafe replay output path")
        if output_relative in paths:
            raise ReplayError("replay output must not pre-exist in the frozen artifact")
    oracle = manifest["oracle"]
    if not isinstance(oracle, dict) or set(oracle) != {"expected", "baseline", "direction", "tolerance", "metric"}:
        raise ReplayError("replay oracle contract is invalid")
    if oracle.get("direction") not in {"maximize", "minimize"} or oracle.get("metric") != "weighted-required-gates/1":
        raise ReplayError("replay oracle definition is invalid")
    try:
        numbers = tuple(float(oracle[key]) for key in ("expected", "baseline", "tolerance"))
    except (TypeError, ValueError) as exc:
        raise ReplayError("replay oracle numbers are invalid") from exc
    if not all(math.isfinite(value) for value in numbers) or numbers[2] < 0:
        raise ReplayError("replay oracle numbers are invalid")
    if not isinstance(manifest["gates"], list) or not manifest["gates"]:
        raise ReplayError("replay gate outcomes are required")
    if manifest["schema"] == "autorsi-replay-manifest/4":
        outcomes = manifest["gates"]
        if any(
            not isinstance(item, dict)
            or set(item) != {"id", "passed", "exit_code"}
            or not isinstance(item.get("id"), str)
            or not item["id"]
            or not isinstance(item.get("passed"), bool)
            or isinstance(item.get("exit_code"), bool)
            or not isinstance(item.get("exit_code"), int)
            for item in outcomes
        ):
            raise ReplayError("replay gate outcomes are invalid")
        if [item["id"] for item in outcomes] != [gate.name for gate in gate_plan]:
            raise ReplayError("replay gate outcomes do not match sealed evaluator plan")
    return artifact, evaluator_path, evaluator_bundle


def _profile(proof: Path, root: Path) -> dict[str, Any]:
    try:
        document = json.loads(proof.read_text(encoding="utf-8"))
        item = next(value for value in document["evidence"] if value.get("id") == "evidence-autorsi-profile")
        return json.loads(_safe(root, item["path"], kind="file").read_text(encoding="utf-8"))
    except (OSError, ValueError, KeyError, StopIteration, json.JSONDecodeError) as exc:
        raise ReplayError(f"proof has no valid AutoRSI profile evidence: {exc}") from exc


def replay(manifest_path: Path, proof_path: Path, replay_root: Path, *, backend: object | None = None,
           expected_bindings: Mapping[str, Any] | None = None,
           expected_manifest_digest: str | None = None,
           external_proof_validation: bool = True,
           deadline: MonotonicDeadline | None = None) -> ReplayResult:
    del backend
    if deadline is not None:
        deadline.check("replay preparation")
    if expected_bindings is None or expected_manifest_digest is None:
        raise ReplayError("controller-owned expected bindings and manifest digest are required")
    manifest_path = Path(manifest_path).resolve()
    proof_path = Path(proof_path).resolve()
    source_root = manifest_path.parent
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"),
                              parse_constant=lambda value: (_ for _ in ()).throw(ValueError(value)))
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        raise ReplayError(f"invalid replay manifest: {exc}") from exc
    actual_manifest_digest = replay_manifest_digest(manifest)
    if actual_manifest_digest != expected_manifest_digest:
        raise ReplayError("replay manifest digest mismatch")
    if expected_bindings.get("replay_manifest") != expected_manifest_digest:
        raise ReplayError("proof replay manifest binding mismatch")
    profile = _profile(proof_path, source_root)
    try:
        verification = verify_proof(
            proof_path, source_root, expected_bindings,
            external_validation=external_proof_validation,
            deadline=deadline,
        )
    except ProofError as exc:
        raise ReplayError(f"original proof invalid: {exc}") from exc
    artifact, evaluator, source_evaluator_bundle = _validate_manifest(
        manifest, source_root,
    )
    for manifest_key, binding_key in (("artifact_digest", "artifact"), ("evaluation_epoch", "evaluation_epoch")):
        if manifest[manifest_key] != expected_bindings.get(binding_key):
            raise ReplayError(f"{binding_key} binding mismatch")
    if manifest["evaluator"]["sha256"] != expected_bindings.get("evaluator"):
        raise ReplayError("evaluator binding mismatch")
    seed_digest = hashlib.sha256(_canonical(manifest["seeds"])).hexdigest()
    if seed_digest != expected_bindings.get("seed"):
        raise ReplayError("seed binding mismatch")
    replay_root = Path(replay_root)
    if replay_root.exists():
        raise ReplayError("fresh replay root already exists")
    work = replay_root / "artifact"
    replay_root.mkdir(parents=True)
    shutil.copytree(artifact, work)
    evaluator_bundle = replay_root / "evaluator-authority"
    evaluator_bundle.mkdir()
    bundled_evaluator = evaluator_bundle / evaluator.name
    shutil.copyfile(evaluator, bundled_evaluator)
    bundled_evaluator.chmod(evaluator.stat().st_mode & 0o555)
    copied_bundle: Path | None = None
    if source_evaluator_bundle is not None:
        copied_bundle = evaluator_bundle / "evaluator-bundle"
        shutil.copytree(source_evaluator_bundle, copied_bundle)
        expected_entries = manifest["evaluator"]["bundle"]["entries"]
        if _sealed_tree_manifest(copied_bundle) != expected_entries:
            raise ReplayError("materialized evaluator bundle manifest mismatch")
    evaluator_bundle.chmod(0o555)
    if deadline is not None:
        deadline.check("replay artifact materialization")
    if not _artifact_matches(manifest, work):
        raise ReplayError("materialized artifact manifest mismatch")
    work.chmod(0o755)
    output = (
        None
        if manifest["schema"] == "autorsi-replay-manifest/4"
        else work / manifest["output"]["path"]
    )
    if output is not None and output.exists():
        raise ReplayError("replay output was not empty before evaluator execution")
    argv = [str(Path(sys.executable).resolve(strict=True)) if value == "{python}" else str(bundled_evaluator.resolve(strict=True)) if value == "{evaluator}" else value
            for value in manifest["argv"]]
    environment = {key: os.environ[key] for key in manifest["environment"]["inherit"] if key in os.environ}
    environment.update(manifest["environment"]["fixed"])
    if manifest["schema"] == "autorsi-replay-manifest/4":
        environment["HELIX_SUBJECT_ROOT"] = str(work.resolve(strict=True))
        for name in manifest["environment"]["derived"]["scratch"]:
            environment[name] = "<isolated-scratch>"
    else:
        environment["AUTORSI_SEEDS"] = ",".join(
            str(value) for value in manifest["seeds"]
        )
    if manifest["schema"] == "autorsi-replay-manifest/4":
        if copied_bundle is None:  # pragma: no cover - validated above
            raise ReplayError("sealed evaluator bundle was not materialized")
        gates = tuple(
            GateSpec.from_dict(item) for item in manifest["evaluator"]["gates"]
        )
        try:
            evaluation = CommandEvaluator(
                max_output=manifest["evaluator"]["max_output"],
                evaluator_bundle=copied_bundle,
                evaluator_runtime=manifest["evaluator"]["runtime"],
            ).evaluate(work, gates, deadline=deadline)
        except (OSError, TypeError, ValueError) as exc:
            raise ReplayError(f"INCONCLUSIVE: sealed evaluator authority failed: {exc}") from exc
        if deadline is not None:
            deadline.check("replay evaluator cleanup")
        if not evaluation.valid:
            detail = "; ".join(
                result.stderr or result.classification for result in evaluation.results
            )
            raise ReplayError(
                f"INCONCLUSIVE: trusted evaluator did not complete: {detail}"
            )
        replay_outcomes = [
            {
                "id": result.name,
                "passed": result.passed,
                "exit_code": result.exit_code,
            }
            for result in evaluation.results
        ]
        if replay_outcomes != manifest["gates"]:
            details = [
                {
                    "id": result.name,
                    "classification": result.classification,
                    "stderr": result.stderr,
                }
                for result in evaluation.results
            ]
            raise ReplayError(
                f"replay gate outcome drift: expected {manifest['gates']!r}, "
                f"observed {replay_outcomes!r}; details {details!r}"
            )
        value = evaluation.score
        stdout = "\n".join(
            result.stdout for result in evaluation.results if result.stdout
        )
        stderr = "\n".join(
            result.stderr for result in evaluation.results if result.stderr
        )
        limitations = [
            "replay executes only the manifest-bound CommandEvaluator gate plan",
        ]
    else:
        if output is None:  # pragma: no cover - selected only by legacy schemas
            raise ReplayError("trusted evaluator output path is missing")
        timeout = (
            60.0
            if deadline is None
            else deadline.bounded_timeout(60.0, "replay evaluator")
        )
        execution = HermeticEvaluatorExecutor().execute(
            ExecutionSpec(
                argv=tuple(argv),
                candidate=work,
                environment=environment,
                limits=ResourceLimits(output_bytes=16_384, wall_time_seconds=timeout),
            ),
            evaluator_bundle=evaluator_bundle,
            subject=work,
            scratch=work,
        )
        if deadline is not None:
            deadline.check("replay evaluator cleanup")
        if execution.decision.value == "INCONCLUSIVE" or execution.timed_out:
            raise ReplayError(
                f"INCONCLUSIVE: trusted evaluator did not complete: "
                f"{execution.stderr or execution.classification}"
            )
        if execution.exit_code:
            raise ReplayError(
                f"trusted evaluator failed: {execution.stderr or execution.stdout}"
            )
        if not output.is_file() or output.is_symlink():
            raise ReplayError("trusted evaluator did not create the replay output")
        try:
            output_value = json.loads(
                output.read_text(encoding="utf-8"),
                parse_constant=lambda value: (_ for _ in ()).throw(ValueError(value)),
            )
            if (
                set(output_value) != {"schema", "value"}
                or output_value["schema"] != manifest["output"]["schema"]
            ):
                raise ReplayError("replay output schema mismatch")
            value = float(output_value["value"])
        except (OSError, ValueError, TypeError, json.JSONDecodeError) as exc:
            raise ReplayError(f"invalid replay output: {exc}") from exc
        output.unlink()
        stdout = execution.stdout
        stderr = execution.stderr
        limitations = list(HermeticEvaluatorExecutor.limitations)
    if not math.isfinite(value):
        raise ReplayError("non-finite replay output")
    oracle = manifest["oracle"]
    expected = float(oracle["expected"])
    baseline = float(oracle["baseline"])
    tolerance = float(oracle["tolerance"])
    if abs(value - expected) > tolerance:
        raise ReplayError("replay output drift")
    reward = value - baseline if oracle["direction"] == "maximize" else baseline - value
    if abs(reward - verification.reward) > tolerance:
        raise ReplayError("replay oracle drift")
    if manifest["schema"] in {
        "autorsi-replay-manifest/2", "autorsi-replay-manifest/3",
        "autorsi-replay-manifest/4",
    }:
        work.chmod(manifest["containers"]["tree"])
    if not _artifact_matches(manifest, work):
        raise ReplayError("artifact changed during replay")
    proof_hash = hashlib.sha256(proof_path.read_bytes()).hexdigest()
    replay_doc = {"schema": "autorsi-replay-proof/1", "candidate_id": manifest["candidate_id"],
                  "original_proof_sha256": proof_hash, "manifest_sha256": actual_manifest_digest,
                  "artifact_sha256": expected_bindings["artifact"], "evaluator_sha256": expected_bindings["evaluator"],
                  "evaluation_epoch": expected_bindings["evaluation_epoch"], "gate_outcomes": manifest["gates"],
                  "oracle": oracle, "value": value, "reward": reward, "verified": True,
                  "argv": list(manifest["argv"]), "seeds": manifest["seeds"], "stdout": stdout,
                  "stderr": stderr, "limitations": limitations}
    destination = replay_root / "replay-proof.json"
    destination.write_text(json.dumps(replay_doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if deadline is not None:
        deadline.check("replay proof commit")
    replay_hash = hashlib.sha256(destination.read_bytes()).hexdigest()
    return ReplayResult(True, value, proof_hash, destination, environment,
                        stdout, stderr,
                        actual_manifest_digest, replay_hash)
