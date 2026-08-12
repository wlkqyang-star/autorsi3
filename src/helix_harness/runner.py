from __future__ import annotations

import hashlib
import json
import os
import signal
import shutil
import subprocess
import sys
import time
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .backend import CommandBackend
from .continual import HarnessMemory, promote_experience
from .deadline import DeadlineExceeded, MonotonicDeadline
from .evaluator import CommandEvaluator
from .experience import ExperienceBoard
from .execution import (
    capture_process_lifecycle_custody,
    terminate_captured_process_lifecycle_custody,
)
from .heartbeat import (
    Heartbeat,
    HeartbeatMonitor,
    pid_matches,
    process_start_token,
    read_heartbeat,
    workspace_identity,
    write_heartbeat,
)
from .lease import WorkspaceLease
from .models import Candidate, GateSpec, HarnessState, ObjectiveSpec, ObjectiveVector, OperatorContext, ParentArtifact
from .policy import choose_operator
from .protection import changed_protected, fingerprint_paths
from .proof import ProofError, build_proof, verify_proof
from .replay import ReplayError, replay, replay_manifest_digest
from .selection import select_parents
from .search import ParetoArchive, StoppingPolicy
from .strategy import StrategyPack, StrategyStore, _validated_strategy_proof_authority
from .store import WorkspaceStore, copytree_ignore_controller_generated
from .verification import (
    OpenVerifyAudit,
    VerificationReceiptError,
    issue_verification_receipt,
    workspace_contract_digest,
)


def _now() -> str:
    return datetime.now(UTC).isoformat()


def _controller_bundle_manifest(root: Path) -> list[dict[str, object]]:
    entries: list[dict[str, object]] = []
    for path in sorted(root.rglob("*")):
        relative = path.relative_to(root).as_posix()
        if path.is_symlink():
            raise ValueError(f"sealed evaluator bundle contains a symlink: {relative}")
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
            raise ValueError(f"sealed evaluator bundle contains a non-regular file: {relative}")
    return entries


def controller_evaluator_source(
    gates: list[GateSpec] | tuple[GateSpec, ...],
    *,
    evaluator_bundle: Path | None = None,
    evaluator_runtime: dict[str, str] | None = None,
) -> str:
    """Return the exact controller evaluator that is later replayed from frozen evidence."""
    gate_specs: list[dict[str, Any]] = []
    for gate in gates:
        gate_document = gate.to_dict()
        executable = Path(gate_document["argv"][0])
        if executable.is_absolute():
            try:
                gate_document["argv"][0] = str(executable.resolve(strict=True))
            except OSError:
                # A missing live executable remains recorded verbatim and fails
                # inside the evaluator as an ordinary non-passing gate.
                pass
        gate_specs.append(gate_document)
    if (evaluator_bundle is None) != (evaluator_runtime is None):
        raise ValueError("sealed evaluator bundle and runtime must be provided together")
    bundle_manifest = (
        None
        if evaluator_bundle is None
        else _controller_bundle_manifest(Path(evaluator_bundle).resolve(strict=True))
    )
    runtime = None if evaluator_runtime is None else dict(evaluator_runtime)
    return (
        "import hashlib, json, os, platform, signal, subprocess, sys, time\n"
        "from pathlib import Path\n"
        f"GATES = {gate_specs!r}\n"
        f"EXPECTED_BUNDLE = {bundle_manifest!r}\n"
        f"EXPECTED_RUNTIME = {runtime!r}\n"
        "BUNDLE_ROOT = ((Path(__file__).resolve().parent / 'evaluator-bundle').resolve() "
        "if EXPECTED_BUNDLE is not None else Path('.').resolve())\n"
        "SUBJECT_ROOT = Path.cwd().resolve()\n"
        "DEADLINE = time.monotonic() + 55.0\n"
        "def bundle_manifest(root):\n"
        "    entries = []\n"
        "    for path in sorted(root.rglob('*')):\n"
        "        relative = path.relative_to(root).as_posix()\n"
        "        if path.is_symlink(): return None\n"
        "        metadata = path.stat(follow_symlinks=False)\n"
        "        if path.is_dir():\n"
        "            entries.append({'path':relative,'type':'directory','mode':metadata.st_mode & 0o555})\n"
        "        elif path.is_file() and metadata.st_nlink == 1:\n"
        "            payload = path.read_bytes()\n"
        "            entries.append({'path':relative,'type':'file','mode':metadata.st_mode & 0o555,'sha256':hashlib.sha256(payload).hexdigest(),'size':len(payload)})\n"
        "        else: return None\n"
        "    return entries\n"
        "def runtime_identity():\n"
        "    executable = Path(sys.executable).resolve(strict=True)\n"
        "    return {'schema':'autorsi-evaluator-runtime/1','implementation':sys.implementation.name,'cache_tag':sys.implementation.cache_tag or '',"
        "'version':sys.version,'executable':str(executable),'executable_sha256':hashlib.sha256(executable.read_bytes()).hexdigest(),"
        "'platform':platform.platform(),'machine':platform.machine()}\n"
        "if EXPECTED_BUNDLE is not None and bundle_manifest(BUNDLE_ROOT) != EXPECTED_BUNDLE:\n"
        "    raise SystemExit('sealed evaluator bundle authority mismatch')\n"
        "if EXPECTED_RUNTIME is not None and runtime_identity() != EXPECTED_RUNTIME:\n"
        "    raise SystemExit('sealed evaluator runtime authority mismatch')\n"
        "def run_gate(gate):\n"
        "    remaining = DEADLINE - time.monotonic()\n"
        "    if remaining <= 0:\n"
        "        return None\n"
        "    requested_cwd = (BUNDLE_ROOT / gate.get('cwd', '.')).resolve()\n"
        "    if not requested_cwd.is_relative_to(BUNDLE_ROOT): return None\n"
        "    argv = list(gate['argv'])\n"
        "    if argv and argv[0] == '{python}': argv[0] = sys.executable\n"
        "    environment = {name:os.environ[name] for name in "
        "('LANG','LC_ALL','PATH','TZ','PYTHONHASHSEED','PYTHONDONTWRITEBYTECODE',"
        "'AUTORSI_NETWORK','AUTORSI_SEEDS','AUTORSI_LIFECYCLE_TOKEN') if name in os.environ}\n"
        "    if EXPECTED_BUNDLE is not None: environment['HELIX_SUBJECT_ROOT'] = str(SUBJECT_ROOT)\n"
        "    try:\n"
        "        process = subprocess.Popen(\n"
        "            argv, cwd=requested_cwd, env=environment,\n"
        "            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,\n"
        "            start_new_session=True,\n"
        "        )\n"
        "    except OSError:\n"
        "        return None\n"
        "    try:\n"
        "        return process.wait(timeout=min(float(gate.get('timeout', 60.0)), remaining))\n"
        "    except subprocess.TimeoutExpired:\n"
        "        return None\n"
        "    finally:\n"
        "        try:\n"
        "            os.killpg(process.pid, signal.SIGKILL)\n"
        "        except ProcessLookupError:\n"
        "            pass\n"
        "        try:\n"
        "            process.wait(timeout=1.0)\n"
        "        except subprocess.TimeoutExpired:\n"
        "            pass\n"
        "passed = 0.0\n"
        "total = 0.0\n"
        "for gate in GATES:\n"
        "    returncode = run_gate(gate)\n"
        "    weight = float(gate.get('weight', 1.0))\n"
        "    total += weight\n"
        "    if returncode == 0: passed += weight\n"
        "value = passed / total if total else 1.0\n"
        "Path('result.json').write_text(json.dumps({'schema':'autorsi-replay-output/1','value':value}))\n"
    )


class HarnessRunner:
    def __init__(
        self,
        workspace: Path | str,
        backend: CommandBackend,
        evaluator: CommandEvaluator | None = None,
        *,
        heartbeat_interval: float = 5.0,
        heartbeat_stall_after: float = 60.0,
    ):
        self.workspace = Path(workspace).resolve()
        self.store = WorkspaceStore(self.workspace)
        self.backend = backend
        self.evaluator = evaluator or CommandEvaluator()
        self.memory = HarnessMemory(self.workspace)
        self.experience = ExperienceBoard(self.workspace)
        self.strategies = StrategyStore(self.workspace)
        self.heartbeat_interval = heartbeat_interval
        self.heartbeat_stall_after = heartbeat_stall_after

    def candidates(self) -> list[Candidate]:
        return [Candidate.from_dict(item) for item in self.store.load_state().candidates]

    def run(
        self, max_steps: int, *, deadline: MonotonicDeadline | None = None,
    ) -> HarnessState:
        with WorkspaceLease(self.workspace):
            state = self.store.load_state()
            self._reap_orphaned_backend(state)
            if state.status in {"blocked", "candidate_ready", "completed"}:
                return state
            state.run_id = self._new_run_id()
            return self._execute(state, max_steps, deadline=deadline)

    def resume(
        self, max_steps: int, *, deadline: MonotonicDeadline | None = None,
    ) -> HarnessState:
        with WorkspaceLease(self.workspace):
            state = self.store.load_state()
            self._reap_orphaned_backend(state)
            if state.status in {"blocked", "candidate_ready", "completed"}:
                return state
            state.run_id = state.run_id or self._new_run_id()
            return self._execute(state, max_steps, deadline=deadline)

    def _execute(
        self,
        state: HarnessState,
        max_steps: int,
        *,
        deadline: MonotonicDeadline | None = None,
    ) -> HarnessState:
        if max_steps < 0:
            raise ValueError("max_steps cannot be negative")
        run_id = state.run_id or self._new_run_id()
        state.run_id = run_id
        main_log = self.workspace / "logs" / f"{run_id}.jsonl"
        monitor = HeartbeatMonitor(
            self.workspace,
            Heartbeat(
                status=state.status,
                run_id=run_id,
                step=state.step,
                pid=None,
                argv=(),
                log_path=str(main_log),
                operator="",
                workspace_id=workspace_identity(self.workspace),
                total_steps=state.step + max_steps,
                epoch=state.phase,
                tokens=state.token_usage or None,
                cost=state.cost_usage or None,
                resources={"wall_time_seconds": state.wall_time_seconds},
                health="normal",
            ),
            interval=self.heartbeat_interval,
            stall_after=self.heartbeat_stall_after,
        ).start()
        try:
            if state.explicit_stop:
                state.status = "completed"
                state.stopping_reason = "explicit_stop"
                self.store.checkpoint(state)
                return state
            self._archive_abandoned(state)
            for attempt_index in range(max_steps):
                if state.status in {"blocked", "candidate_ready", "completed"}:
                    break
                state = self._step(
                    state,
                    remaining_candidates=max_steps - attempt_index - 1,
                    monitor=monitor,
                    deadline=deadline,
                )
            return state
        except (KeyboardInterrupt, SystemExit):
            monitor.stop(status="interrupted", health="interrupted")
            raise
        except BaseException:
            monitor.stop(status="failed", health="error")
            raise
        finally:
            if monitor.is_alive:
                monitor.stop(
                    status=state.status,
                    health="normal" if state.status != "blocked" else "error",
                )

    def _step(
        self,
        state: HarnessState,
        remaining_candidates: int = 0,
        monitor: HeartbeatMonitor | None = None,
        *,
        deadline: MonotonicDeadline | None = None,
    ) -> HarnessState:
        if deadline is not None:
            deadline.check("candidate preparation")
        strategy = self.strategies.load_active()
        strategy_digest = strategy.digest()
        evaluation_epoch = self._canonical_digest(
            {"phase": state.phase, "strategy": strategy_digest}
        )
        if state.evaluation_epoch != evaluation_epoch:
            state.evaluation_epoch = evaluation_epoch
            state.plateau_steps = 0
            state.archive = []
            state.stopping_reason = None
        candidates = [Candidate.from_dict(item) for item in state.candidates]
        eligible_candidates = [
            item for item in candidates
            if (
                not item.evaluation.get("eligibility_blocked", False)
                and item.evaluation.get("strategy_digest") == strategy_digest
                and item.evaluation.get("evaluation_epoch") == self._canonical_digest(
                    {"phase": item.phase, "strategy": strategy_digest}
                )
            )
        ]
        epoch_candidates = [item for item in eligible_candidates if item.phase == state.phase]
        archive_ids = set(self._archive_ids(epoch_candidates, state.phase, evaluation_epoch))
        parent_pool = [item for item in epoch_candidates if item.id in archive_ids]
        bootstrap_candidates = eligible_candidates if not epoch_candidates else epoch_candidates
        operator = choose_operator(state, bootstrap_candidates)
        if not epoch_candidates and bootstrap_candidates:
            parent_pool = [bootstrap_candidates[-1]]
        if operator == "crossover" and len(parent_pool) < 2:
            parent_pool = epoch_candidates
        selection_seed = state.search_seed
        parent_ids = select_parents(
            operator,
            parent_pool,
            seed=selection_seed,
            weights=strategy.selector_weights.to_dict(),
        )
        state.search_seed = selection_seed + 1
        parent_map = {candidate.id: candidate for candidate in candidates}
        step = state.step + 1
        attempt = uuid.uuid4().hex[:8]
        candidate_id = f"c{step:06d}-{attempt}"
        relative_path = Path("candidates") / f"step-{step:06d}-attempt-{attempt}"
        candidate_path = self.workspace / relative_path
        base_path = self.workspace / "project"
        if parent_ids:
            base_path = self.workspace / parent_map[parent_ids[0]].path
        shutil.copytree(
            base_path,
            candidate_path,
            symlinks=True,
            ignore=copytree_ignore_controller_generated(base_path),
        )
        parent_evidence = tuple(
            self.store.materialize_parent_evidence(
                candidate_path,
                parent_id,
                self.workspace / parent_map[parent_id].path,
                self.workspace / "project",
                parent_map[parent_id].method_family,
            )
            for parent_id in parent_ids
        )

        run_id = state.run_id or self._new_run_id()
        main_log = self.workspace / "logs" / f"{run_id}.jsonl"
        backend_log = self.workspace / "logs" / run_id / f"step-{step:06d}-backend.jsonl"
        state.status = "running"
        self.store.save_state(state)
        if monitor is not None:
            monitor.update(
                status="running",
                active_step=step,
                pid=None,
                argv=(),
                log_path=str(main_log),
                operator=operator,
                epoch=state.phase,
                process_role="",
                process_start_token="",
            )
        self.store.append_jsonl(
            main_log.relative_to(self.workspace),
            {
                "event": "step_started",
                "run_id": run_id,
                "step": step,
                "operator": operator,
                "seed": selection_seed,
                "strategy_digest": strategy_digest,
                "at": _now(),
            },
        )

        protected_patterns = tuple(self.store.load_config()["immutable_policy"].get("protected_paths", []))
        before = fingerprint_paths(candidate_path, protected_patterns)
        memories = self.memory.verified_memories(
            max_items=strategy.retrieval.max_items,
            max_chars_per_item=strategy.retrieval.max_chars_per_item,
            evaluation_epoch=evaluation_epoch,
        )
        strategy_trace = self._strategy_trace(
            strategy,
            strategy_digest=strategy_digest,
            operator=operator,
            seed=selection_seed,
            step=step,
            selection_exercised=bool(parent_ids),
        )
        context = OperatorContext(
            run_id=run_id,
            step=step,
            operator=operator,
            phase=state.phase,
            mission=self._mission(),
            seed=selection_seed,
            failures=self._latest_failures(candidates),
            parents=parent_ids,
            memories=memories,
            parent_evidence=tuple(ParentArtifact(**item) for item in parent_evidence),
            objectives=("quality", "progress", "novelty", "cost"),
            remaining_budget={"candidates": remaining_candidates},
            operator_guidance=(strategy.prompt_for(operator),),
        )

        def observe(pid: int, argv: tuple[str, ...]) -> None:
            if monitor is not None:
                monitor.update(
                    status="running",
                    active_step=step,
                    pid=pid,
                    argv=argv,
                    log_path=str(backend_log),
                    operator=operator,
                    epoch=state.phase,
                    process_role="backend",
                    process_start_token=process_start_token(pid),
                )

        def observe_output(stream: str, chunk: str) -> None:
            if monitor is None:
                return
            lines = [line for line in chunk.splitlines() if line.strip()]
            summary = lines[-1] if lines else f"[{stream} output received]"
            monitor.record_output(summary[:512])

        if isinstance(self.backend, CommandBackend):
            backend_result = self.backend.execute(
                context,
                candidate_path,
                backend_log,
                observe,
                on_output=observe_output,
                deadline=deadline,
            )
        else:
            backend_result = self.backend.execute(context, candidate_path, backend_log, observe)
        if deadline is not None:
            deadline.check("backend completion")
        if not backend_result.completed:
            failed = self._commit_infrastructure_failure(
                state, step, run_id, operator, main_log, backend_result.stderr,
            )
            if monitor is not None:
                monitor.update(
                    status=failed.status,
                    step=failed.step,
                    active_step=None,
                    pid=None,
                    argv=(),
                    log_path=str(main_log),
                    tokens=failed.token_usage or None,
                    cost=failed.cost_usage or None,
                    resources={"wall_time_seconds": failed.wall_time_seconds},
                    process_role="",
                    process_start_token="",
                    health="error" if failed.status == "blocked" else "normal",
                )
            return failed

        if deadline is not None:
            deadline.check("candidate freeze")
        artifact = self.store.freeze_artifact(candidate_id, candidate_path)
        if deadline is not None:
            deadline.check("candidate freeze")
        frozen_candidate = (
            self.workspace / ".autorsi" / "artifacts" / str(artifact["digest"]) / "tree"
        )
        gates = self._gates_for_phase(state.phase)
        if deadline is None:
            evaluation = self.evaluator.evaluate(
                frozen_candidate, gates, protected_patterns,
            )
        else:
            evaluation = self.evaluator.evaluate(
                frozen_candidate, gates, protected_patterns, deadline=deadline,
            )
        if not evaluation.valid:
            failed = self._commit_infrastructure_failure(
                state,
                step,
                run_id,
                operator,
                main_log,
                "independent evaluator was infrastructure-invalid",
            )
            if monitor is not None:
                monitor.update(
                    status=failed.status,
                    step=failed.step,
                    active_step=None,
                    pid=None,
                    argv=(),
                    log_path=str(main_log),
                    process_role="",
                    process_start_token="",
                    health="error" if failed.status == "blocked" else "normal",
                )
            return failed

        after_evaluation = fingerprint_paths(frozen_candidate, protected_patterns)
        protected_changes = tuple(changed_protected(before, after_evaluation))
        evaluation_data = evaluation.to_dict()
        evaluation_data["strategy_digest"] = strategy_digest
        evaluation_data["evaluation_epoch"] = evaluation_epoch
        evaluation_data["strategy_trace"] = strategy_trace
        effective_score = 0.0 if protected_changes else evaluation.score
        same_epoch_parent = bool(parent_ids) and (
            parent_map[parent_ids[0]].evaluation.get("evaluation_epoch") == evaluation_epoch
        )
        parent_score = parent_map[parent_ids[0]].score if same_epoch_parent else effective_score
        progress = effective_score - parent_score if same_epoch_parent else 0.0
        content_fingerprint = str(artifact["digest"])
        verification_receipt = None
        proof_reference = None
        replay_reference = None
        evaluation_data["verification_decision"] = "INCONCLUSIVE"
        if evaluation.passed and not protected_changes:
            try:
                verification_receipt = self._verify_candidate(
                    candidate_id, state, operator, parent_ids, parent_map, artifact,
                    evaluation_data, effective_score, parent_score, strategy_digest,
                    deadline=deadline,
                )
                proof_reference = verification_receipt.proof_reference
                replay_reference = verification_receipt.replay_reference
                evaluation_data.update({
                    "verification_decision": "PASS",
                    "verification_receipt": verification_receipt.reference,
                    "proof_reference": proof_reference,
                    "replay_reference": replay_reference,
                    "proof_sha256": verification_receipt.proof_sha256,
                    "replay_sha256": verification_receipt.replay_sha256,
                })
            except DeadlineExceeded:
                raise
            except (ProofError, ReplayError, VerificationReceiptError, OSError, ValueError) as exc:
                evaluation_data["verification_error"] = str(exc)
        known_fingerprints = {item.content_fingerprint for item in epoch_candidates}
        candidate = Candidate(
            id=candidate_id,
            phase=state.phase,
            operator=operator,
            parents=parent_ids,
            path=relative_path.as_posix(),
            score=effective_score,
            evaluation_valid=True,
            evaluation_passed=evaluation.passed and not protected_changes and verification_receipt is not None,
            content_fingerprint=content_fingerprint,
            progress=progress,
            novelty=0.0 if content_fingerprint in known_fingerprints else 1.0,
            method_family=self._method_family(operator),
            artifact_digest=str(artifact["digest"]),
            parent_evidence=parent_evidence,
            protected_changes=protected_changes,
            backend=backend_result.to_dict(),
            evaluation=evaluation_data,
            created_at=_now(),
        )
        state.step = step
        state.status = "idle"
        state.consecutive_infra_failures = 0
        state.last_error = None
        state.wall_time_seconds += backend_result.duration_seconds + sum(item.duration_seconds for item in evaluation.results)
        state.plateau_steps = 0 if progress > 0 else state.plateau_steps + 1
        state.candidates.append(candidate.to_dict())
        state.lineage[candidate.id] = list(parent_ids)
        state.archive = self._archive_ids(
            [*candidates, candidate], candidate.phase, evaluation_epoch
        )

        if candidate.evaluation_passed:
            if state.phase == "replica":
                if self.store.load_config().get("innovation_gates"):
                    state.phase = "innovation"
                else:
                    state.phase = "acceptance"
                    state.status = "candidate_ready"
            elif state.phase == "innovation":
                state.phase = "acceptance"
            if state.phase == "acceptance":
                state.status = "idle"

        self.store.append_jsonl(
            "experiences/cards.jsonl",
            {
                "candidate_id": candidate.id,
                "operator": operator,
                "parents": list(parent_ids),
                "score": candidate.score,
                "progress": candidate.progress,
                "novelty": candidate.novelty,
                "protected_changes": list(protected_changes),
                "phase": candidate.phase,
                "at": _now(),
            },
        )
        self.store.save_state(state)
        if deadline is not None:
            deadline.check("candidate state commit")
        if parent_ids and candidate.evaluation_passed and candidate.progress > 0:
            card = {
                "candidate_id": candidate.id,
                "parent_id": parent_ids[0],
                "gate_ids": [item.name for item in evaluation.results if item.passed],
                "patch_digest": candidate.artifact_digest,
                "proof_reference": proof_reference,
                "replay_reference": replay_reference,
                "verification_receipt": verification_receipt.reference,
                "conditions": f"parent {parent_ids[0]} in {candidate.phase}",
                "action": operator,
                "effect": f"score {parent_score:.3f} -> {candidate.score:.3f}",
                "limitations": "bounded to the replayed independent gates",
            }
            try:
                verified = self.experience.promote(card)
                self.memory.create(
                    "memories", f"improvement-{candidate.id}",
                    "\n".join(f"{key}: {verified[key]}" for key in ("conditions", "action", "effect", "limitations")),
                    evidence=(candidate.id, parent_ids[0], candidate.artifact_digest, proof_reference, replay_reference,
                              verification_receipt.reference, f"epoch:{evaluation_epoch}"),
                )
            except ValueError:
                pass
        self._apply_stopping(state, candidate, strategy)
        self.store.checkpoint(state)
        self.store.append_jsonl(
            main_log.relative_to(self.workspace),
            {
                "event": "step_committed",
                "run_id": run_id,
                "step": step,
                "candidate_id": candidate.id,
                "score": candidate.score,
                "status": state.status,
                "at": _now(),
            },
        )
        if monitor is not None:
            monitor.update(
                status=state.status,
                step=state.step,
                active_step=None,
                pid=None,
                argv=(),
                log_path=str(main_log),
                operator=operator,
                epoch=state.phase,
                tokens=state.token_usage or None,
                cost=state.cost_usage or None,
                resources={"wall_time_seconds": state.wall_time_seconds},
                process_role="",
                process_start_token="",
                health="normal",
            )
        if deadline is not None:
            deadline.check("candidate commit")
        return state

    def _commit_infrastructure_failure(
        self,
        state: HarnessState,
        step: int,
        run_id: str,
        operator: str,
        main_log: Path,
        error: str,
    ) -> HarnessState:
        state.step = step
        state.consecutive_infra_failures += 1
        state.last_error = error
        limit = int(self.store.load_config()["immutable_policy"].get("max_infrastructure_failures", 3))
        state.status = "blocked" if state.consecutive_infra_failures >= limit else "idle"
        if state.status == "blocked":
            state.stopping_reason = "circuit_breaker"
        self.store.checkpoint(state)
        self.store.append_jsonl(
            main_log.relative_to(self.workspace),
            {
                "event": "infrastructure_failure",
                "run_id": run_id,
                "step": step,
                "error": error,
                "consecutive": state.consecutive_infra_failures,
                "status": state.status,
                "at": _now(),
            },
        )
        return state

    def _gates_for_phase(self, phase: str) -> list[GateSpec]:
        config = self.store.load_config()
        gates = [GateSpec.from_dict(item) for item in config.get("replica_gates", [])]
        if phase == "innovation":
            gates.extend(GateSpec.from_dict(item) for item in config.get("innovation_gates", []))
        return gates

    @staticmethod
    def _canonical_digest(value: Any) -> str:
        return hashlib.sha256(
            json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                       allow_nan=False).encode("utf-8")
        ).hexdigest()

    @classmethod
    def _strategy_trace(
        cls,
        strategy: StrategyPack,
        *,
        strategy_digest: str,
        operator: str,
        seed: int,
        step: int,
        selection_exercised: bool,
    ) -> dict[str, object]:
        values: list[tuple[str, str, object]] = [
            (f"operator_prompts.{operator}", operator, strategy.prompt_for(operator)),
            ("retrieval.max_items", "retrieval", strategy.retrieval.max_items),
            (
                "retrieval.max_chars_per_item",
                "retrieval",
                strategy.retrieval.max_chars_per_item,
            ),
            ("stopping.target_score", "stopping", strategy.stopping.target_score),
            ("stopping.patience", "stopping", strategy.stopping.patience),
        ]
        if selection_exercised:
            values.extend(
                (f"selector_weights.{name}", "selection", value)
                for name, value in strategy.selector_weights.to_dict().items()
            )
        return {
            "schema": "autorsi-strategy-trace/1",
            "strategy_digest": strategy_digest,
            "step": step,
            "seed": seed,
            "operator": operator,
            "coverage": [
                {
                    "field": field,
                    "consumer": consumer,
                    "value_digest": cls._canonical_digest(value),
                }
                for field, consumer, value in sorted(values)
            ],
        }

    def _verify_candidate(
        self,
        candidate_id: str,
        state: HarnessState,
        operator: str,
        parent_ids: tuple[str, ...],
        parent_map: dict[str, Candidate],
        artifact: dict[str, Any],
        evaluation_data: dict[str, Any],
        score: float,
        baseline: float,
        strategy_digest: str,
        *,
        deadline: MonotonicDeadline | None = None,
    ):
        """Build strict proof, replay from a fresh frozen copy, and issue a chained receipt."""
        if deadline is not None:
            deadline.check("candidate proof preparation")
        root = self.workspace / "verification" / candidate_id
        root.mkdir(parents=True, exist_ok=False)
        frozen = self.workspace / ".autorsi" / "artifacts" / str(artifact["digest"]) / "tree"
        shutil.copytree(frozen, root / "artifact", symlinks=True)
        gates = self._gates_for_phase(state.phase)
        sealed_bundle = self.evaluator.evaluator_bundle
        sealed_runtime = self.evaluator.evaluator_runtime
        if sealed_bundle is not None:
            if sealed_runtime is None:
                raise VerificationReceiptError(
                    "INCONCLUSIVE: sealed evaluator runtime binding is missing"
                )
            shutil.copytree(sealed_bundle, root / "evaluator-bundle")
        evaluator_source = controller_evaluator_source(
            gates,
            evaluator_bundle=(root / "evaluator-bundle") if sealed_bundle is not None else None,
            evaluator_runtime=sealed_runtime,
        )
        evaluator_path = root / "trusted-evaluator.py"
        evaluator_path.write_text(evaluator_source, encoding="utf-8")
        evaluator_digest = hashlib.sha256(evaluator_path.read_bytes()).hexdigest()
        strategy_trace = evaluation_data.get("strategy_trace")
        if not isinstance(strategy_trace, dict):
            raise VerificationReceiptError("INCONCLUSIVE: strategy execution trace is missing")
        trace_seed = strategy_trace.get("seed")
        if isinstance(trace_seed, bool) or not isinstance(trace_seed, int) or trace_seed < 0:
            raise VerificationReceiptError("INCONCLUSIVE: strategy execution seed is invalid")
        seeds = [trace_seed]
        seed_digest = self._canonical_digest(seeds)
        gate_outcomes = [{"id": item["name"], "passed": bool(item["passed"]),
                          "exit_code": item["exit_code"]} for item in evaluation_data["results"]]
        oracle = {"expected": score, "baseline": baseline, "direction": "maximize",
                  "tolerance": 1e-12, "metric": "weighted-required-gates/1"}
        epoch_digest = self._canonical_digest({"phase": state.phase, "strategy": strategy_digest})
        evaluator_spec: dict[str, Any] = {
            "path": "trusted-evaluator.py",
            "sha256": evaluator_digest,
            "kind": "trusted-local-file",
        }
        replay_schema = "autorsi-replay-manifest/2"
        if sealed_bundle is not None:
            replay_schema = "autorsi-replay-manifest/4"
            evaluator_spec = {
                "path": "trusted-evaluator.py",
                "sha256": evaluator_digest,
                "kind": "sealed-gate-plan",
                "bundle": {
                    "path": "evaluator-bundle",
                    "entries": _controller_bundle_manifest(root / "evaluator-bundle"),
                },
                "runtime": sealed_runtime,
                "gates": [gate.to_dict() for gate in gates],
                "max_output": self.evaluator.max_output,
            }
        replay_argv = ["{python}", "{evaluator}"]
        replay_environment = {
            "inherit": ["PATH", "LANG", "LC_ALL"],
            "fixed": {
                "PYTHONHASHSEED": "0", "PYTHONDONTWRITEBYTECODE": "1",
                "AUTORSI_NETWORK": "disabled",
            },
            "secret_policy": "autorsi-scrubbed-environment/1",
        }
        replay_output = {"path": "result.json", "schema": "autorsi-replay-output/1"}
        if replay_schema == "autorsi-replay-manifest/4":
            replay_argv = ["{sealed-gate-plan}"]
            replay_environment = {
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
            replay_output = {
                "schema": "autorsi-replay-score/1",
                "source": "manifest-bound-command-evaluator",
            }
        manifest = {
            "schema": replay_schema, "candidate_id": candidate_id,
            "artifact": "artifact", "files": artifact["files"],
            "directories": artifact["directories"], "containers": artifact["containers"],
            "artifact_digest": artifact["digest"],
            "evaluator": evaluator_spec,
            "argv": replay_argv, "seeds": seeds,
            "environment": replay_environment,
            "output": replay_output,
            "oracle": oracle, "evaluation_epoch": epoch_digest, "gates": gate_outcomes,
        }
        manifest_path = root / "replay-manifest.json"
        self.store._atomic_write_path(manifest_path, json.dumps(manifest, indent=2, sort_keys=True) + "\n")
        manifest_digest = replay_manifest_digest(manifest)
        config = self.store.load_config()
        strategy_authority = None
        if "strategy_authority" in config:
            strategy_authority = _validated_strategy_proof_authority(
                config["strategy_authority"]
            )
        parent_digests = [parent_map[parent].artifact_digest for parent in parent_ids]
        if not parent_digests:
            baseline_digest = config.get("immutable_policy", {}).get("baseline_artifact_digest")
            if not isinstance(baseline_digest, str):
                raise VerificationReceiptError("INCONCLUSIVE: frozen baseline binding is missing")
            self.store.validate_frozen_artifact(baseline_digest)
            parent_digests = [baseline_digest]
        hidden_commitment = {
            "protected_paths": config["immutable_policy"].get("protected_paths", []),
            "strategy_trace": strategy_trace,
            "sealed_evaluator_bundle": (
                _controller_bundle_manifest(root / "evaluator-bundle")
                if sealed_bundle is not None
                else None
            ),
            "sealed_evaluator_runtime": sealed_runtime,
        }
        if strategy_authority is not None:
            hidden_commitment["strategy_authority"] = strategy_authority
        bindings = {
            "artifact": artifact["digest"],
            "parents": parent_digests,
            "operator": operator,
            "contract": (
                strategy_authority["contract_digest"]
                if strategy_authority is not None
                else workspace_contract_digest(self.workspace)
            ),
            "evaluator": evaluator_digest,
            "metric": self._canonical_digest("weighted-required-gates/1"),
            "seed": seed_digest,
            "dataset_commitment": self._canonical_digest(artifact["files"]),
            "hidden_commitment": self._canonical_digest(hidden_commitment),
            "budget": self._canonical_digest(config.get("search", {})),
            "evaluation_epoch": epoch_digest,
            "replay_manifest": manifest_digest,
        }
        if strategy_authority is not None:
            bindings["strategy_authority"] = self._canonical_digest(strategy_authority)
        profile = {"profile": "autorsi-proof-profile/1", "bindings": bindings,
                   "reward": {"direction": "maximize", "aggregate": score - baseline,
                              "raw_evidence": "evidence/raw-results.json", "tolerance": 1e-12}}
        proof_path = root / "proof.json"
        open_verify_audit = OpenVerifyAudit(self.workspace, candidate_id, "candidate-verification")
        build_proof(proof_path, root, profile, {"baseline": baseline, "candidate": score},
                    receipt_recorder=open_verify_audit.record, deadline=deadline)
        verify_proof(
            proof_path, root, bindings, receipt_recorder=open_verify_audit.record,
            external_validation=False,
            deadline=deadline,
        )
        replay_result = replay(manifest_path, proof_path, root / "fresh-replay",
                               expected_bindings=bindings,
                               expected_manifest_digest=manifest_digest,
                               external_proof_validation=False,
                               deadline=deadline)
        return issue_verification_receipt(
            self.workspace, candidate_id=candidate_id, artifact_digest=str(artifact["digest"]),
            artifact_manifest_digest=self._canonical_digest(artifact), epoch=state.phase,
            expected_bindings=bindings, proof_path=proof_path, proof_root=root,
            replay_manifest_path=manifest_path, replay_path=replay_result.proof_path,
            gate_outcomes=gate_outcomes, oracle=oracle, open_verify_audit=open_verify_audit,
            external_proof_validation=False,
            deadline=deadline,
        )

    def _archive_abandoned(self, state: HarnessState) -> None:
        candidates_dir = self.workspace / "candidates"
        committed = {item["path"] for item in state.candidates}
        destination = self.workspace / "output" / "abandoned"
        for path in candidates_dir.iterdir():
            relative = path.relative_to(self.workspace).as_posix()
            if relative in committed:
                continue
            destination.mkdir(parents=True, exist_ok=True)
            target = destination / path.name
            if target.exists():
                shutil.rmtree(target)
            shutil.move(str(path), target)

    def _reap_orphaned_backend(self, state: HarnessState | None = None) -> None:
        heartbeat_path = self.workspace / "heartbeat.json"
        if not heartbeat_path.is_file():
            return
        try:
            heartbeat = read_heartbeat(self.workspace)
        except (json.JSONDecodeError, OSError, TypeError, ValueError):
            return
        pid = heartbeat.pid
        argv = heartbeat.argv
        if pid is None or pid <= 0:
            return
        log_path = Path(heartbeat.log_path).resolve()
        if not log_path.is_relative_to(self.workspace):
            return
        current = state or self.store.load_state()
        expected_run = current.run_id or None
        expected_step = current.step
        expected_active_step = current.step + 1
        if heartbeat.active_step != expected_active_step:
            return
        if not pid_matches(
            heartbeat,
            self.workspace,
            require_backend=True,
            expected_run_id=expected_run,
            expected_step=expected_step,
        ):
            return
        lifecycle_custody = capture_process_lifecycle_custody(pid)

        try:
            os.killpg(pid, signal.SIGTERM)
        except ProcessLookupError:
            terminate_captured_process_lifecycle_custody(lifecycle_custody)
            return
        deadline = time.monotonic() + 1.0
        while time.monotonic() < deadline and self._pid_alive(pid):
            time.sleep(0.02)
        if self._pid_alive(pid) and pid_matches(
            heartbeat,
            self.workspace,
            require_backend=True,
            expected_run_id=expected_run,
            expected_step=expected_step,
        ):
            try:
                os.killpg(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        terminate_captured_process_lifecycle_custody(lifecycle_custody)
        self.store.append_jsonl(
            log_path.relative_to(self.workspace),
            {"event": "orphan_reaped", "pid": pid, "argv": list(argv), "at": _now()},
        )
        write_heartbeat(
            self.workspace,
            Heartbeat(
                "interrupted",
                heartbeat.run_id,
                heartbeat.step,
                None,
                (),
                str(log_path),
                heartbeat.operator,
                workspace_id=workspace_identity(self.workspace),
                total_steps=heartbeat.total_steps,
                epoch=heartbeat.epoch,
                tokens=heartbeat.tokens,
                cost=heartbeat.cost,
                resources=heartbeat.resources,
                last_output=heartbeat.last_output,
                last_output_at=heartbeat.last_output_at,
                health="interrupted",
                revision=heartbeat.revision + 1,
            ),
        )

    @classmethod
    def _process_matches(cls, pid: int, argv: tuple[str, ...]) -> bool:
        if not cls._pid_alive(pid) or not argv:
            return False
        try:
            command = subprocess.check_output(
                ("ps", "-p", str(pid), "-o", "command="),
                text=True,
                stderr=subprocess.DEVNULL,
            ).strip()
        except (OSError, subprocess.CalledProcessError):
            return False
        if len(argv) > 1 and Path(argv[1]).name in command:
            return True
        return Path(argv[0]).name.lower() in command.lower()

    @staticmethod
    def _pid_alive(pid: int) -> bool:
        try:
            os.kill(pid, 0)
        except (ProcessLookupError, PermissionError):
            return False
        return True

    def _mission(self) -> str:
        text = (self.workspace / "mission.md").read_text(encoding="utf-8")
        return text.split("\n", 2)[-1].strip()

    @staticmethod
    def _latest_failures(candidates: list[Candidate]) -> tuple[str, ...]:
        for candidate in reversed(candidates):
            if not candidate.evaluation_valid:
                continue
            failures = []
            for result in candidate.evaluation.get("results", []):
                if not result.get("passed", False):
                    detail = result.get("stderr") or result.get("stdout") or "failed"
                    failures.append(f"{result.get('name', 'gate')}: {detail[:1000]}")
            return tuple(failures)
        return ()

    @staticmethod
    def _tree_fingerprint(root: Path) -> str:
        manifest = fingerprint_paths(root, ["**/*"])
        digest = hashlib.sha256()
        for path, value in manifest.items():
            digest.update(path.encode())
            digest.update(b"\0")
            digest.update(value.encode())
            digest.update(b"\n")
        return digest.hexdigest()

    @staticmethod
    def _method_family(operator: str) -> str:
        return {"debug": "repair", "improve": "improvement", "crossover": "crossover"}.get(operator, "exploration")

    @staticmethod
    def _archive_ids(
        candidates: list[Candidate], phase: str, evaluation_epoch: str
    ) -> list[str]:
        archive = ParetoArchive()
        schema = (
            ObjectiveSpec("quality", "maximize"),
            ObjectiveSpec("progress", "maximize"),
            ObjectiveSpec("novelty", "maximize"),
        )
        for item in candidates:
            if (
                item.phase != phase
                or item.evaluation.get("evaluation_epoch") != evaluation_epoch
                or not item.evaluation_valid
                or item.protected_changes
                or item.evaluation.get("eligibility_blocked", False)
            ):
                continue
            duration = float(item.backend.get("duration_seconds", 0.0))
            archive.add(
                item,
                ObjectiveVector(
                    evaluation_epoch,
                    {"quality": item.score, "progress": item.progress, "novelty": item.novelty},
                    {"runtime": max(0.0, duration)},
                    schema,
                ),
            )
        return [item.id for item in archive.entries]

    def _apply_stopping(
        self,
        state: HarnessState,
        candidate: Candidate,
        strategy: StrategyPack,
    ) -> None:
        config = self.store.load_config().get("search", {})
        limits = (
            ("max_candidates", state.step, int(config.get("max_candidates", 0))),
            ("max_wall_time_seconds", state.wall_time_seconds, float(config.get("max_wall_time_seconds", 0.0))),
            ("max_tokens", state.token_usage, int(config.get("max_tokens", 0))),
            ("max_cost", state.cost_usage, float(config.get("max_cost", 0.0))),
        )
        budget = next((name for name, value, limit in limits if limit and value >= limit), None)
        candidate_epoch = candidate.evaluation.get("evaluation_epoch")
        epoch = [
            Candidate.from_dict(item)
            for item in state.candidates
            if (
                item.get("phase") == candidate.phase
                and isinstance(item.get("evaluation"), dict)
                and item["evaluation"].get("evaluation_epoch") == candidate_epoch
            )
        ]
        best = max((item.score for item in epoch if item.evaluation_valid), default=0.0)
        breaker_limit = int(self.store.load_config()["immutable_policy"].get("max_infrastructure_failures", 3))
        reason = StoppingPolicy(
            strategy.stopping.target_score,
            strategy.stopping.patience,
        ).reason(
            passed=candidate.evaluation_passed and state.phase == "acceptance",
            best_score=best,
            steps=state.plateau_steps,
            budget_exhausted=budget,
            circuit_broken=state.consecutive_infra_failures >= breaker_limit,
            explicit_stop=state.explicit_stop,
        )
        if reason == "circuit_breaker":
            state.status = "blocked"
        elif reason:
            state.status = "candidate_ready" if reason == "target" else "completed"
        state.stopping_reason = {
            "target": "target_met",
            "max_candidates": "candidate_budget",
            "max_wall_time_seconds": "wall_time_budget",
            "max_tokens": "token_budget",
            "max_cost": "cost_budget",
        }.get(reason, reason)

    @staticmethod
    def _new_run_id() -> str:
        return f"run-{datetime.now(UTC).strftime('%Y%m%dT%H%M%SZ')}-{uuid.uuid4().hex[:8]}"
