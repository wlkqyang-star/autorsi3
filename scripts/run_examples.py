#!/usr/bin/env python3
"""Run AutoRSI's deterministic proof-carrying example suite."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import sys
import tempfile
from contextlib import contextmanager
from dataclasses import dataclass, replace
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SOURCE_ROOT = ROOT / "src"
if str(SOURCE_ROOT) not in sys.path:
    sys.path.insert(0, str(SOURCE_ROOT))

from helix_harness.backend import CommandBackend
from helix_harness.heartbeat import read_heartbeat, workspace_identity, write_heartbeat
from helix_harness.models import GateSpec
from helix_harness.runner import HarnessRunner
from helix_harness.store import WorkspaceStore
from helix_harness.verification import replay_workspace_candidate, verify_workspace_candidate
from autorsi import __version__


@dataclass(frozen=True)
class ExampleSpec:
    name: str
    mission: str
    replica: tuple[tuple[str, str, float], ...]
    innovation: tuple[tuple[str, str, float], ...] = ()


SPECS = (
    ExampleSpec(
        "counter",
        "Repair subtraction, then add a non-mutating batch increment operation.",
        (("subtraction", "tests/replica_gate.py", 1.0),),
        (("batch-increment", "innovation_tests/batch_gate.py", 1.0),),
    ),
    ExampleSpec(
        "parser-crossover",
        "Combine complementary valid-record and malformed-input parser branches.",
        (
            ("valid-record", "tests/valid_record_gate.py", 1.0),
            ("malformed-record", "tests/malformed_record_gate.py", 1.0),
        ),
    ),
    ExampleSpec(
        "pareto-optimizer",
        "Preserve a cheap feasible solution beside a slower exact solution.",
        (("healthcheck", "tests/replica_gate.py", 1.0),),
        (
            ("feasible", "innovation_tests/feasible_gate.py", 1.0),
            ("optimal", "innovation_tests/optimal_gate.py", 1.0),
        ),
    ),
)


def _canonical(value: object) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def _gate(name: str, path: str, weight: float) -> GateSpec:
    module = path.removesuffix(".py").replace("/", ".")
    return GateSpec(
        name,
        ("{python}", "-m", module),
        timeout=20.0,
        weight=weight,
    )


@contextmanager
def _portable_runtime_environment():
    """Execute the real interpreter through a portable PATH-resolved token."""
    previous_path = os.environ.get("PATH")
    previous_bytecode = os.environ.get("PYTHONDONTWRITEBYTECODE")
    executable_directory = str(Path(sys.executable).absolute().parent)
    os.environ["PATH"] = os.pathsep.join(
        part for part in (executable_directory, previous_path or "") if part
    )
    os.environ["PYTHONDONTWRITEBYTECODE"] = "1"
    try:
        yield
    finally:
        if previous_path is None:
            os.environ.pop("PATH", None)
        else:
            os.environ["PATH"] = previous_path
        if previous_bytecode is None:
            os.environ.pop("PYTHONDONTWRITEBYTECODE", None)
        else:
            os.environ["PYTHONDONTWRITEBYTECODE"] = previous_bytecode


def _tree_digest(root: Path) -> str:
    entries: list[dict[str, object]] = []
    for path in sorted(root.rglob("*")):
        relative = path.relative_to(root).as_posix()
        if relative == "complete.json":
            continue
        mode = path.lstat().st_mode & 0o7777
        if path.is_symlink():
            raise ValueError(f"completed example output contains a symlink: {relative}")
        if path.is_dir():
            entries.append({"path": relative, "type": "directory", "mode": mode})
        else:
            content = path.read_bytes()
            entries.append(
                {
                    "path": relative,
                    "type": "file",
                    "mode": mode,
                    "size": len(content),
                    "sha256": hashlib.sha256(content).hexdigest(),
                }
            )
    return hashlib.sha256(_canonical(entries)).hexdigest()


def _workspace_reference(value: object, source: Path) -> object:
    if not isinstance(value, str):
        return value
    path = Path(value)
    if not path.is_absolute():
        if any(part in {"", ".", ".."} for part in path.parts):
            raise ValueError(f"published workspace pointer is not canonical: {value}")
        return path.as_posix()
    try:
        return path.resolve().relative_to(source.resolve()).as_posix()
    except ValueError as exc:
        raise ValueError(f"published workspace pointer escapes its workspace: {value}") from exc


def _rewrite_state_paths(path: Path, source: Path) -> None:
    document = json.loads(path.read_text(encoding="utf-8"))
    for candidate in document.get("candidates", []):
        backend = candidate.get("backend", {})
        if isinstance(backend, dict):
            backend["log_path"] = _workspace_reference(backend.get("log_path"), source)
    path.write_text(
        json.dumps(document, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )


def _rewrite_backend_log_paths(path: Path, source: Path) -> None:
    records: list[dict[str, object]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        document = json.loads(line)
        if not isinstance(document, dict):
            raise ValueError(f"backend log record is not an object: {path}")
        if "log_path" in document:
            document["log_path"] = _workspace_reference(document["log_path"], source)
        records.append(document)
    path.write_text(
        "".join(json.dumps(item, sort_keys=True) + "\n" for item in records),
        encoding="utf-8",
    )


def _prepare_published_audit_paths(staging: Path, output: Path) -> None:
    """Bind movable staging evidence to the final, atomically published paths."""
    for spec in SPECS:
        source = (staging / spec.name / "workspace").resolve()
        target = (output / spec.name / "workspace").resolve()
        for state_path in (source / "state.json", *(source / "checkpoints").glob("*.json")):
            _rewrite_state_paths(state_path, source)
        for log_path in (source / "logs").glob("*/step-*-backend.jsonl"):
            _rewrite_backend_log_paths(log_path, source)
        heartbeat = read_heartbeat(source)
        write_heartbeat(
            source,
            replace(
                heartbeat,
                log_path=str(_workspace_reference(heartbeat.log_path, source)),
                workspace_id=workspace_identity(target),
            ),
        )


def _existing_summary(output: Path) -> dict[str, object] | None:
    summary_path = output / "summary.json"
    complete_path = output / "complete.json"
    if not summary_path.is_file() or not complete_path.is_file():
        return None
    try:
        raw = summary_path.read_bytes()
        summary = json.loads(raw)
        complete = json.loads(complete_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, UnicodeDecodeError, ValueError):
        return None
    if not isinstance(summary, dict) or not isinstance(complete, dict):
        return None
    examples = summary.get("examples")
    if not isinstance(examples, list) or not all(isinstance(item, dict) for item in examples):
        return None
    names = [item.get("name") for item in examples]
    if (
        summary.get("schema") != "autorsi-example-suite/1"
        or summary.get("version") != __version__
        or summary.get("operator_coverage") != ["draft", "debug", "improve", "crossover"]
        or names != [item.name for item in SPECS]
        or not _published_output_is_current(output, examples)
        or complete
        != {
            "schema": "autorsi-example-suite-complete/1",
            "summary_sha256": hashlib.sha256(raw).hexdigest(),
            "tree_sha256": _tree_digest(output),
        }
    ):
        return None
    return summary


def _published_output_is_current(output: Path, examples: list[dict[str, object]]) -> bool:
    forbidden_text = (
        ".staging-",
        "/" + "Users/",
        "/" + "private/var/",
        "/" + "var/folders/",
        "/" + "tmp/",
        "/" + "opt/homebrew/",
        "helix-eval-snapshot-",
    )
    try:
        for spec, example in zip(SPECS, examples, strict=True):
            if example.get("workspace") != f"{spec.name}/workspace":
                return False
            candidates = example.get("candidates")
            index = example.get("final_candidate_state_index")
            if (
                not isinstance(candidates, list)
                or not candidates
                or isinstance(index, bool)
                or not isinstance(index, int)
                or not 0 <= index < len(candidates)
                or example.get("final_candidate") != f"s{index + 1}"
            ):
                return False
            workspace = output / spec.name / "workspace"
            state = json.loads((workspace / "state.json").read_text(encoding="utf-8"))
            state_candidates = state.get("candidates")
            if not isinstance(state_candidates, list) or len(state_candidates) != len(candidates):
                return False
            if not isinstance(state_candidates[index].get("id"), str):
                return False
            heartbeat = read_heartbeat(workspace)
            references = [heartbeat.log_path]
            references.extend(
                candidate.get("backend", {}).get("log_path")
                for candidate in state_candidates
                if isinstance(candidate, dict) and isinstance(candidate.get("backend"), dict)
            )
            for value in references:
                if not isinstance(value, str):
                    return False
                reference = Path(value)
                if reference.is_absolute() or any(part in {"", ".", ".."} for part in reference.parts):
                    return False
                resolved = (workspace / reference).resolve(strict=True)
                if not resolved.is_relative_to(workspace.resolve()) or not resolved.is_file():
                    return False

        for path in output.rglob("*"):
            if path.is_symlink() or ".autorsi-bytecode" in path.parts or "__pycache__" in path.parts:
                return False
            if not path.is_file():
                continue
            try:
                text = path.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue
            if any(token in text for token in forbidden_text):
                return False
    except (OSError, ValueError, TypeError, json.JSONDecodeError):
        return False
    return True


def _proof_profile(workspace: Path, receipt_document: dict[str, object]) -> str:
    reference = receipt_document.get("proof_reference")
    if not isinstance(reference, str):
        raise RuntimeError("verified receipt omitted its proof reference")
    proof = (workspace / reference).resolve(strict=True)
    if not proof.is_relative_to(workspace.resolve()):
        raise RuntimeError("verified proof escaped the example workspace")
    profile = json.loads((proof.parent / "evidence" / "autorsi-profile.json").read_text(encoding="utf-8"))
    value = profile.get("profile")
    if not isinstance(value, str):
        raise RuntimeError("verified proof omitted its AutoRSI profile")
    return value


def _summarize(spec: ExampleSpec, workspace: Path, state: object, runner: HarnessRunner) -> dict[str, object]:
    candidates = runner.candidates()
    if not candidates:
        raise RuntimeError(f"{spec.name}: no candidates were committed")
    final = candidates[-1]
    verified = verify_workspace_candidate(workspace, final.id)
    _preflight, replayed = replay_workspace_candidate(workspace, final.id)
    labels = {candidate.id: f"s{index}" for index, candidate in enumerate(candidates, start=1)}
    candidate_rows = [
        {
            "label": labels[item.id],
            "phase": item.phase,
            "operator": item.operator,
            "parents": sorted(labels[parent] for parent in item.parents),
            "score": round(item.score, 12),
            "passed": item.evaluation_passed,
            "artifact_digest": item.artifact_digest,
        }
        for item in candidates
    ]
    result: dict[str, object] = {
        "name": spec.name,
        "workspace": f"{spec.name}/workspace",
        "status": state.status,
        "phase": state.phase,
        "steps": state.step,
        "operators": [item.operator for item in candidates],
        "lineage": {
            labels[key]: sorted(labels[parent] for parent in value)
            for key, value in state.lineage.items()
        },
        "candidates": candidate_rows,
        "final_candidate": labels[final.id],
        "final_candidate_state_index": len(candidates) - 1,
        "artifact_digest": final.artifact_digest,
        "experience_card_count": len(
            [
                line
                for line in (workspace / "experiences" / "verified-cards.jsonl")
                .read_text(encoding="utf-8")
                .splitlines()
                if line
            ]
        ),
        "verification_decision": verified.receipt.decision.value,
        "proof_validated": True,
        "proof_profile": _proof_profile(workspace, verified.receipt_document),
        "replay_verified": bool(replayed.verified),
        "replay_value": float(replayed.value),
    }
    if spec.name == "parser-crossover":
        evidence_marker = json.loads((workspace / final.path / "crossover-evidence.json").read_text(encoding="utf-8"))
        materialized = all(
            (workspace / final.path / ".autorsi" / "parents" / parent / "manifest.json").is_file()
            for parent in final.parents
        )
        materialized_root = workspace / final.path / ".autorsi" / "parents"
        materialized_ids = sorted(path.name for path in materialized_root.iterdir() if path.is_dir())
        parent_digests = [item["digest"] for item in final.parent_evidence]
        result["crossover"] = {
            "parent_count": len(final.parents),
            "distinct_parent_artifacts": len(set(parent_digests)) == 2,
            "materialized_parent_evidence": materialized,
            "only_direct_parent_evidence": materialized_ids == sorted(final.parents),
            "used_both_parent_evidence": sorted(evidence_marker.get("digests", [])) == sorted(parent_digests),
        }
    if spec.name == "pareto-optimizer":
        archive = [next(item for item in candidates if item.id == identifier) for identifier in state.archive]
        archive.sort(key=lambda item: item.score)
        if len(archive) != 2:
            raise RuntimeError(f"pareto-optimizer: expected two archive entries, got {len(archive)}")
        cheap, quality = archive
        cheap_cost = float(cheap.backend["duration_seconds"])
        quality_cost = float(quality.backend["duration_seconds"])
        tradeoff = quality.score > cheap.score and quality_cost > cheap_cost
        result["pareto"] = {
            "archive": [labels[item.id] for item in archive],
            "higher_quality_costs_more": tradeoff,
            "genuine_tradeoff": tradeoff,
        }
    return result


def _run_example(spec: ExampleSpec, destination: Path) -> dict[str, object]:
    workspace = destination / spec.name / "workspace"
    source = ROOT / "examples" / spec.name / "project"
    backend = ROOT / "examples" / spec.name / "backend.py"
    store = WorkspaceStore(workspace)
    store.init(
        source,
        spec.mission,
        [_gate(*item) for item in spec.replica],
        [_gate(*item) for item in spec.innovation],
    )
    controller_backend = workspace / ".autorsi" / "example-backend.py"
    shutil.copyfile(backend, controller_backend)
    controller_backend.chmod(0o444)
    runner = HarnessRunner(
        workspace,
        CommandBackend(
            (Path(sys.executable).name, "../../.autorsi/example-backend.py"),
            timeout=20.0,
            max_output=16_384,
        ),
        heartbeat_interval=0.05,
        heartbeat_stall_after=10.0,
    )
    state = runner.run(max_steps=3)
    if state.status != "candidate_ready":
        raise RuntimeError(
            f"{spec.name}: expected candidate_ready after 3 steps, got {state.status} "
            f"({state.stopping_reason or state.last_error or 'no reason'})"
        )
    return _summarize(spec, workspace, state, runner)


def run_all(output: Path) -> dict[str, object]:
    if output.is_symlink():
        raise ValueError("output path must not be a symlink")
    output = output.absolute()
    if output.exists():
        existing = _existing_summary(output)
        if existing is not None:
            return existing
        if any(output.iterdir()):
            raise FileExistsError(f"non-empty output directory is not a completed AutoRSI example run: {output}")
        output.rmdir()
    output.parent.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix=f".{output.name}.staging-", dir=output.parent))
    try:
        with _portable_runtime_environment():
            examples = [_run_example(spec, staging) for spec in SPECS]
        _prepare_published_audit_paths(staging, output)
        required_operators = ["draft", "debug", "improve", "crossover"]
        observed_operators = {
            operator
            for example in examples
            for operator in example.get("operators", [])
            if isinstance(operator, str)
        }
        if observed_operators != set(required_operators):
            raise RuntimeError(
                "example suite did not exercise the exact required operators: "
                + ", ".join(sorted(observed_operators))
            )
        summary: dict[str, object] = {
            "schema": "autorsi-example-suite/1",
            "version": __version__,
            "operator_coverage": required_operators,
            "examples": examples,
        }
        raw = json.dumps(summary, indent=2, sort_keys=True, ensure_ascii=False).encode("utf-8") + b"\n"
        (staging / "summary.json").write_bytes(raw)
        complete = {
            "schema": "autorsi-example-suite-complete/1",
            "summary_sha256": hashlib.sha256(raw).hexdigest(),
            "tree_sha256": _tree_digest(staging),
        }
        (staging / "complete.json").write_text(
            json.dumps(complete, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        os.replace(staging, output)
        return summary
    except BaseException:
        if staging.exists():
            WorkspaceStore._remove_tree(staging)
        raise


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(description=__doc__)
    result.add_argument("--all", action="store_true", help="run all three deterministic examples")
    result.add_argument("--output", required=True, type=Path, help="new or previously completed output directory")
    return result


def main(argv: list[str] | None = None) -> int:
    arguments = parser().parse_args(argv)
    if not arguments.all:
        parser().error("--all is required in AutoRSI v0.1")
    try:
        summary = run_all(arguments.output)
    except (FileExistsError, OSError, RuntimeError, ValueError) as exc:
        print(f"run_examples: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(summary, sort_keys=True, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
