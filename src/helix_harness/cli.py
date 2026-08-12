from __future__ import annotations

import argparse
import json
import math
import sys
from pathlib import Path
from typing import Any, Sequence

from .backend import CodexBackend, CommandBackend
from .continual import HarnessMemory, NAMESPACES
from .evaluator import CommandEvaluator
from .execution import (
    CONTAINER_UNAVAILABLE_CLASSIFICATION,
    CONTAINER_UNAVAILABLE_MESSAGE,
    ResourceLimits,
)
from .heartbeat import Heartbeat, pid_matches, read_heartbeat, write_heartbeat
from .models import Candidate, GateSpec, HarnessState
from .protection import changed_protected, fingerprint_paths
from .runner import HarnessRunner
from .store import StateCorruptionError, WorkspaceStore
from .strategy import DeterministicStrategyExecutor, StrategyPack, StrategyStore


def _emit(data: dict[str, Any]) -> None:
    print(json.dumps(data, sort_keys=True))


def _parse_json_object(value: str, label: str) -> dict[str, Any]:
    try:
        data = json.loads(value)
    except json.JSONDecodeError as exc:
        raise ValueError(f"{label} must be valid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"{label} must be a JSON object")
    return data


def _parse_gate(value: str) -> GateSpec:
    return GateSpec.from_dict(_parse_json_object(value, "gate"))


def _parse_argv(value: str) -> tuple[str, ...]:
    try:
        data = json.loads(value)
    except json.JSONDecodeError as exc:
        raise ValueError(f"backend command must be valid JSON: {exc}") from exc
    if not isinstance(data, list) or not data or not all(isinstance(item, str) and item for item in data):
        raise ValueError("backend command must be a non-empty JSON argument array")
    return tuple(data)


def _state_payload(state: HarnessState) -> dict[str, Any]:
    return {
        "status": state.status,
        "phase": state.phase,
        "step": state.step,
        "run_id": state.run_id,
        "candidate_count": len(state.candidates),
        "consecutive_infra_failures": state.consecutive_infra_failures,
        "last_error": state.last_error,
    }


def _backend(args: argparse.Namespace) -> CommandBackend:
    limits = ResourceLimits(
        pids=args.limit_pids,
        cpus=args.limit_cpus,
        memory_bytes=args.limit_memory_bytes,
        disk_bytes=args.limit_disk_bytes,
        output_bytes=args.limit_output_bytes,
        wall_time_seconds=(
            args.backend_timeout
            if args.limit_wall_seconds is None
            else args.limit_wall_seconds
        ),
    )
    if args.backend_command_json:
        return CommandBackend(
            _parse_argv(args.backend_command_json),
            timeout=limits.wall_time_seconds,
            max_output=limits.output_bytes,
            credential_allowlist=tuple(args.credential_env),
            executor_mode=args.executor,
            container_image=args.container_image,
            container_runtime=args.container_runtime,
            resource_limits=limits,
        )
    if args.executor != "trusted-local" or args.container_image or args.container_runtime:
        raise ValueError("--codex currently requires --executor trusted-local without container options")
    return CodexBackend(
        model=args.model,
        timeout=limits.wall_time_seconds,
        max_output=limits.output_bytes,
        credential_allowlist=tuple(args.credential_env),
    )


def _cmd_init(args: argparse.Namespace) -> int:
    store = WorkspaceStore(args.workspace)
    state = store.init(
        source=args.source,
        mission=args.mission,
        replica_gates=[_parse_gate(value) for value in args.replica_gate],
        innovation_gates=[_parse_gate(value) for value in args.innovation_gate],
    )
    _emit({"workspace": str(store.root), **_state_payload(state)})
    return 0


def _cmd_status(args: argparse.Namespace) -> int:
    store = WorkspaceStore(args.workspace)
    state = store.load_state()
    heartbeat_path = store.root / "heartbeat.json"
    heartbeat_data: dict[str, Any] | None = None
    alive = False
    if heartbeat_path.is_file():
        heartbeat = read_heartbeat(store.root)
        heartbeat_data = heartbeat.to_dict()
        alive = pid_matches(heartbeat, store.root)
    _emit(
        {
            "workspace": str(store.root),
            **_state_payload(state),
            "process_alive": alive,
            "heartbeat": heartbeat_data,
        }
    )
    return 0


def _cmd_execute(args: argparse.Namespace, resume: bool) -> int:
    if args.executor == "container":
        _emit(
            {
                "classification": CONTAINER_UNAVAILABLE_CLASSIFICATION,
                "decision": "INCONCLUSIVE",
                "error": CONTAINER_UNAVAILABLE_MESSAGE,
                "workspace": str(Path(args.workspace).resolve()),
            }
        )
        return 1
    runner = HarnessRunner(args.workspace, _backend(args))
    state = runner.resume(args.max_steps) if resume else runner.run(args.max_steps)
    _emit(_state_payload(state))
    return 1 if state.status == "blocked" else 0


def _cmd_verify(args: argparse.Namespace) -> int:
    from .verification import WorkspaceVerificationError, verify_workspace_candidate

    try:
        result = verify_workspace_candidate(args.workspace, args.candidate)
    except WorkspaceVerificationError as exc:
        _emit({"decision": "INCONCLUSIVE", "candidate_id": exc.candidate_id, "error": str(exc)})
        return 1
    _emit({
        "decision": result.receipt.decision.value,
        "candidate_id": result.receipt.candidate_id,
        "proof_sha256": result.receipt.proof_sha256,
        "replay_sha256": result.receipt.replay_sha256,
    })
    return 0


def _cmd_export(args: argparse.Namespace) -> int:
    from .export import export_workspace
    from .verification import WorkspaceVerificationError

    try:
        count, destination = export_workspace(args.workspace, args.output, format=args.format)
    except WorkspaceVerificationError as exc:
        _emit({"decision": "INCONCLUSIVE", "candidate_id": exc.candidate_id, "error": str(exc)})
        return 1
    workspace = Path(args.workspace).resolve()
    try:
        output = destination.relative_to(workspace).as_posix()
    except ValueError:
        output = str(destination)
    _emit({"decision": "PASS", "count": count, "format": args.format, "output": output})
    return 0


def _cmd_replay(args: argparse.Namespace) -> int:
    from .verification import WorkspaceVerificationError, replay_workspace_candidate

    try:
        verified, result = replay_workspace_candidate(args.workspace, args.candidate)
    except WorkspaceVerificationError as exc:
        _emit({"decision": "INCONCLUSIVE", "candidate_id": exc.candidate_id, "error": str(exc)})
        return 1
    _emit({
        "decision": "PASS",
        "candidate_id": verified.receipt.candidate_id,
        "value": result.value,
        "replay_proof": result.proof_path.relative_to(verified.workspace).as_posix(),
        "replay_sha256": result.replay_sha256,
    })
    return 0


def _write_json(path: Path, value: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _cmd_eval(args: argparse.Namespace) -> int:
    store = WorkspaceStore(args.workspace)
    state = store.load_state()
    if state.status not in {"candidate_ready", "completed"}:
        raise ValueError(f"eval requires candidate_ready or completed status, got {state.status}")
    candidates = [Candidate.from_dict(item) for item in state.candidates]
    ready = next((item for item in reversed(candidates) if item.evaluation_passed), None)
    if ready is None:
        raise ValueError("candidate_ready state has no passing candidate")

    config = store.load_config()
    patterns = tuple(config["immutable_policy"].get("protected_paths", []))
    candidate_path = store.root / ready.path
    baseline_hashes = fingerprint_paths(store.root / "project", patterns)
    candidate_hashes = fingerprint_paths(candidate_path, patterns)
    protected_changes = changed_protected(baseline_hashes, candidate_hashes)
    gates = [
        GateSpec.from_dict(item)
        for item in [*config.get("replica_gates", []), *config.get("innovation_gates", [])]
    ]
    evaluation = CommandEvaluator().evaluate(candidate_path, gates)
    passed = evaluation.valid and evaluation.passed and not protected_changes
    report = {
        "candidate_id": ready.id,
        "candidate_path": str(candidate_path),
        "passed": passed,
        "protected_changes": protected_changes,
        "evaluation": evaluation.to_dict(),
        "status": "completed" if passed else "candidate_ready",
    }
    _write_json(store.root / "output" / "final_evaluation.json", report)
    if passed:
        if state.status != "completed":
            state.status = "completed"
            state.phase = "complete"
            state.last_error = None
            store.checkpoint(state)
        write_heartbeat(
            store.root,
            Heartbeat(
                "completed",
                state.run_id or "N/A",
                state.step,
                None,
                (),
                str((store.root / "output" / "final_evaluation.json").resolve()),
                "acceptance",
            ),
        )
    _emit(report)
    return 0 if passed else 1


def _recover_latest(store: WorkspaceStore) -> HarnessState:
    errors: list[str] = []
    for path in sorted((store.root / "checkpoints").glob("step-*.json"), reverse=True):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                raise TypeError("checkpoint is not an object")
            if isinstance(data.get("step"), bool) or not isinstance(data.get("step"), int):
                raise TypeError("checkpoint step is not an integer")
            candidates = data.get("candidates", [])
            if not isinstance(candidates, list):
                raise TypeError("checkpoint candidates are not an array")
            for candidate in candidates:
                if not isinstance(candidate, dict):
                    raise TypeError("checkpoint candidate is not an object")
                for field in ("evaluation_valid", "evaluation_passed"):
                    if field in candidate and not isinstance(candidate[field], bool):
                        raise TypeError(f"checkpoint candidate {field} is not a boolean")
                for field in ("score", "progress", "novelty"):
                    value = candidate.get(field, 0.0)
                    if (
                        isinstance(value, bool)
                        or not isinstance(value, (int, float))
                        or not math.isfinite(float(value))
                    ):
                        raise TypeError(f"checkpoint candidate {field} is not finite")
                if not isinstance(candidate.get("parents", []), list):
                    raise TypeError("checkpoint candidate parents are not an array")
                if not isinstance(candidate.get("evaluation", {}), dict):
                    raise TypeError("checkpoint candidate evaluation is not an object")
            state = HarnessState.from_dict(data)
            if path.stem != f"step-{state.step:06d}":
                raise ValueError("checkpoint filename and step disagree")
            store.save_state(state)
            return state
        except (json.JSONDecodeError, KeyError, TypeError, ValueError, OSError) as exc:
            errors.append(f"{path.name}: {exc}")
    detail = "; ".join(errors) if errors else "no checkpoints exist"
    raise StateCorruptionError(f"no valid checkpoint available: {detail}")


def _cmd_doctor(args: argparse.Namespace) -> int:
    store = WorkspaceStore(args.workspace)
    config = store.load_config()
    if not (store.root / "mission.md").is_file() or not (store.root / "eval_criteria.md").is_file():
        raise ValueError("workspace contract files are incomplete")
    recovered = False
    try:
        state = store.load_state()
    except StateCorruptionError:
        if not args.recover:
            raise
        state = _recover_latest(store)
        recovered = True

    if args.reset_breaker:
        if not args.reason:
            raise ValueError("--reset-breaker requires --reason")
        if state.status != "blocked":
            raise ValueError("circuit breaker is not blocked")
        state.status = "idle"
        state.consecutive_infra_failures = 0
        state.last_error = f"breaker reset: {args.reason}"
        store.checkpoint(state)

    alive = False
    if (store.root / "heartbeat.json").is_file():
        alive = pid_matches(read_heartbeat(store.root), store.root)
    _emit(
        {
            "ok": True,
            "workspace": str(store.root),
            "config_version": config.get("version"),
            "recovered": recovered,
            "process_alive": alive,
            **_state_payload(state),
        }
    )
    return 0


def _require(value: str | None, label: str) -> str:
    if value is None:
        raise ValueError(f"{label} is required for this harness action")
    return value


def _cmd_harness(args: argparse.Namespace) -> int:
    memory = HarnessMemory(args.workspace)
    if args.action == "rollback":
        version = memory.rollback(int(_require(args.namespace, "version")))
        _emit({"action": "rollback", "version": version})
        return 0

    namespace = _require(args.namespace, "namespace")
    if namespace not in NAMESPACES:
        raise ValueError(f"unknown supplemental namespace: {namespace}")
    if args.action == "list":
        _emit({"namespace": namespace, "items": memory.list(namespace)})
        return 0

    identifier = _require(args.identifier, "identifier")
    if args.action == "get":
        _emit({"namespace": namespace, "item": memory.get(namespace, identifier)})
        return 0
    evidence = tuple(args.evidence)
    if args.action == "create":
        version = memory.create(namespace, identifier, _require(args.content, "content"), evidence)
    elif args.action == "update":
        version = memory.update(namespace, identifier, _require(args.content, "content"), evidence)
    elif args.action == "delete":
        version = memory.delete(namespace, identifier, evidence)
    else:
        raise ValueError(f"unsupported harness action: {args.action}")
    _emit({"action": args.action, "namespace": namespace, "id": identifier, "version": version})
    return 0


def _cmd_strategy(args: argparse.Namespace) -> int:
    store = StrategyStore(args.workspace)
    if args.action == "propose":
        path = Path(args.file)
        if path.is_symlink() or not path.is_file():
            raise ValueError("strategy pack file must be a regular file")
        pack = StrategyPack.from_json(path.read_text(encoding="utf-8"))
        digest = store.propose(pack)
        _emit({
            "action": "propose",
            "proposal_digest": digest,
            "active_digest": store.active_digest(),
        })
        return 0
    if args.action == "evaluate":
        try:
            store.load_proposal(args.proposal)
            if args.contract is None:
                raise ValueError("content-addressed promotable --contract is required")
            digest = store.evaluate(
                args.proposal,
                args.contract,
                DeterministicStrategyExecutor(profile=f"{args.executor}-command/2"),
            )
            verdict = store.evaluation_verdict(digest)
        except (OSError, TypeError, ValueError) as exc:
            _emit({"action": "evaluate", "decision": "INCONCLUSIVE", "error": str(exc)})
            return 1
        _emit({
            "action": "evaluate",
            "decision": verdict.decision.value,
            "reason": verdict.reason,
            "evaluation_digest": digest,
            "aggregate_delta": verdict.aggregate_delta,
            "variance": verdict.variance,
        })
        return 0 if verdict.decision.value == "PASS" else 1
    if args.action == "promote":
        promoted = store.promote(args.proposal, args.evaluation)
        _emit({"action": "promote", "active_digest": promoted, "evaluation_digest": args.evaluation})
        return 0
    if args.action == "rollback":
        restored = store.rollback(args.to, reason=args.reason)
        _emit({"action": "rollback", "active_digest": restored, "reason": args.reason})
        return 0
    raise ValueError(f"unsupported strategy action: {args.action}")


def _add_backend_arguments(parser: argparse.ArgumentParser) -> None:
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--backend-command-json", help="backend argv as a JSON array")
    group.add_argument("--codex", action="store_true", help="use the local Codex CLI backend")
    parser.add_argument("--model", help="Codex model override")
    parser.add_argument("--backend-timeout", type=float, default=900.0)
    parser.add_argument(
        "--executor",
        choices=("trusted-local", "container"),
        default="trusted-local",
        help="trusted-local executes; container is unavailable in v0.1 and always INCONCLUSIVE",
    )
    parser.add_argument(
        "--container-image",
        help="reference-only container image; v0.1 never starts it",
    )
    parser.add_argument(
        "--container-runtime",
        help="reference-only runtime path; v0.1 never invokes it",
    )
    parser.add_argument("--credential-env", action="append", default=[], metavar="NAME")
    defaults = ResourceLimits()
    parser.add_argument("--limit-pids", type=int, default=defaults.pids)
    parser.add_argument("--limit-cpus", type=float, default=defaults.cpus)
    parser.add_argument("--limit-memory-bytes", type=int, default=defaults.memory_bytes)
    parser.add_argument("--limit-disk-bytes", type=int, default=defaults.disk_bytes)
    parser.add_argument("--limit-output-bytes", type=int, default=defaults.output_bytes)
    parser.add_argument("--limit-wall-seconds", type=float)
    parser.add_argument("--max-steps", type=int, default=1)


def build_parser(
    prog: str = "helix", description: str = "Evidence-driven self-improving project harness"
) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog=prog, description=description)
    subparsers = parser.add_subparsers(dest="command", required=True)

    init = subparsers.add_parser("init", help="initialize a resumable harness workspace")
    init.add_argument("workspace", type=Path)
    init.add_argument("--source", type=Path, required=True)
    init.add_argument("--mission", required=True)
    init.add_argument("--replica-gate", action="append", default=[], metavar="JSON")
    init.add_argument("--innovation-gate", action="append", default=[], metavar="JSON")
    init.set_defaults(handler=_cmd_init)

    status = subparsers.add_parser("status", help="report persisted and live process status")
    status.add_argument("workspace", type=Path)
    status.set_defaults(handler=_cmd_status)

    for name, resume in (("run", False), ("resume", True)):
        command = subparsers.add_parser(name, help=f"{name} the improvement loop")
        command.add_argument("workspace", type=Path)
        _add_backend_arguments(command)
        command.set_defaults(handler=lambda args, resume=resume: _cmd_execute(args, resume))

    evaluate = subparsers.add_parser("eval", help="independently evaluate a ready candidate")
    evaluate.add_argument("workspace", type=Path)
    evaluate.set_defaults(handler=_cmd_eval)

    verify = subparsers.add_parser("verify", help="verify a strict AutoRSI proof")
    verify.add_argument("workspace", type=Path, metavar="WORKSPACE")
    verify.add_argument("--candidate", metavar="ID")
    verify.add_argument("--require-pass", action="store_true")
    verify.set_defaults(handler=_cmd_verify)

    replay = subparsers.add_parser("replay", help="perform model-free replay")
    replay.add_argument("workspace", type=Path, metavar="WORKSPACE")
    replay.add_argument("--candidate", required=True, metavar="ID")
    replay.set_defaults(handler=_cmd_replay)

    export = subparsers.add_parser("export", help="export proof-verified trajectories")
    export.add_argument("workspace", type=Path, metavar="WORKSPACE")
    export.add_argument("--output", type=Path)
    export.add_argument("--format", default="openai-sft", choices=("openai-sft",))
    export.set_defaults(handler=_cmd_export)

    doctor = subparsers.add_parser("doctor", help="validate or recover harness state")
    doctor.add_argument("workspace", type=Path)
    doctor.add_argument("--recover", action="store_true")
    doctor.add_argument("--reset-breaker", action="store_true")
    doctor.add_argument("--reason")
    doctor.set_defaults(handler=_cmd_doctor)

    harness = subparsers.add_parser("harness", help="manage evidence-backed supplemental harness state")
    harness.add_argument("workspace", type=Path)
    harness.add_argument("action", choices=("list", "get", "create", "update", "delete", "rollback"))
    harness.add_argument("namespace", nargs="?")
    harness.add_argument("identifier", nargs="?")
    harness.add_argument("--content")
    harness.add_argument("--evidence", action="append", default=[])
    harness.set_defaults(handler=_cmd_harness)

    strategy = subparsers.add_parser("strategy", help="manage bounded, proof-evaluated strategy packs")
    strategy_actions = strategy.add_subparsers(dest="action", required=True)

    propose = strategy_actions.add_parser("propose", help="store a bounded strategy proposal")
    propose.add_argument("workspace", type=Path, metavar="WORKSPACE")
    propose.add_argument("--file", type=Path, required=True, metavar="PACK.json")
    propose.set_defaults(handler=_cmd_strategy)

    evaluate_strategy = strategy_actions.add_parser(
        "evaluate",
        help="execute a controller-owned paired evaluation",
        description="Execute a controller-owned paired strategy evaluation.",
    )
    evaluate_strategy.add_argument("workspace", type=Path, metavar="WORKSPACE")
    evaluate_strategy.add_argument("--proposal", required=True, metavar="SHA256")
    evaluate_strategy.add_argument("--contract", required=True, metavar="SHA256")
    evaluate_strategy.add_argument(
        "--executor", choices=("trusted-local",), default="trusted-local",
    )
    evaluate_strategy.set_defaults(handler=_cmd_strategy)

    promote = strategy_actions.add_parser(
        "promote", help="atomically promote a PASS controller evaluation"
    )
    promote.add_argument("workspace", type=Path, metavar="WORKSPACE")
    promote.add_argument("--proposal", required=True, metavar="SHA256")
    promote.add_argument("--evaluation", required=True, metavar="SHA256")
    promote.set_defaults(handler=_cmd_strategy)

    rollback_strategy = strategy_actions.add_parser(
        "rollback", help="restore an exact historical strategy snapshot"
    )
    rollback_strategy.add_argument("workspace", type=Path, metavar="WORKSPACE")
    rollback_strategy.add_argument("--to", required=True, metavar="SHA256")
    rollback_strategy.add_argument("--reason", required=True)
    rollback_strategy.set_defaults(handler=_cmd_strategy)
    return parser


def main(argv: Sequence[str] | None = None, *, parser: argparse.ArgumentParser | None = None) -> int:
    parser = parser or build_parser()
    try:
        args = parser.parse_args(argv)
        if getattr(args, "max_steps", 0) < 0:
            raise ValueError("--max-steps cannot be negative")
        if getattr(args, "backend_timeout", 1.0) <= 0:
            raise ValueError("--backend-timeout must be positive")
        return int(args.handler(args))
    except (FileExistsError, FileNotFoundError, KeyError, StateCorruptionError, ValueError) as exc:
        print(json.dumps({"error": str(exc)}, sort_keys=True), file=sys.stderr)
        return 2
