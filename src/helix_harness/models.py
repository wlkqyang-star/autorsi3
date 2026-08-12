from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
import math
from types import MappingProxyType
from typing import Any, Mapping


class Decision(str, Enum):
    PASS = "PASS"
    FAIL = "FAIL"
    INCONCLUSIVE = "INCONCLUSIVE"


@dataclass(frozen=True)
class ObjectiveSpec:
    name: str
    direction: str
    required: bool = True

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not self.name:
            raise ValueError("objective name must be a non-empty string")
        if self.direction not in {"maximize", "minimize"}:
            raise ValueError("objective direction must be maximize or minimize")
        if not isinstance(self.required, bool):
            raise ValueError("objective required must be a boolean")

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _finite_number(value: object, label: str, *, non_negative: bool = False) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{label} must be a finite number")
    number = float(value)
    if not math.isfinite(number):
        raise ValueError(f"{label} must be finite")
    if non_negative and number < 0:
        raise ValueError(f"{label} must be non-negative")
    return number


@dataclass(frozen=True)
class ObjectiveVector:
    epoch: str
    values: Mapping[str, float]
    costs: Mapping[str, float]
    schema: tuple[ObjectiveSpec, ...]

    def __post_init__(self) -> None:
        if not isinstance(self.epoch, str) or not self.epoch:
            raise ValueError("objective epoch must be a non-empty string")
        schema = tuple(self.schema)
        if not schema or not all(isinstance(spec, ObjectiveSpec) for spec in schema):
            raise ValueError("objective schema must contain ObjectiveSpec values")
        names = tuple(spec.name for spec in schema)
        if len(set(names)) != len(names):
            raise ValueError("objective schema names must be unique")
        if not isinstance(self.values, Mapping) or not isinstance(self.costs, Mapping):
            raise ValueError("objective values and costs must be mappings")
        if not all(isinstance(name, str) for name in self.values):
            raise ValueError("objective dimensions must be strings")
        unknown = set(self.values).difference(names)
        if unknown:
            raise ValueError(f"unknown objective dimensions: {', '.join(sorted(unknown))}")
        missing = [spec.name for spec in schema if spec.required and spec.name not in self.values]
        if missing:
            raise ValueError(f"missing required objective dimensions: {', '.join(missing)}")
        if not all(isinstance(name, str) for name in self.costs):
            raise ValueError("cost dimensions must be strings")
        values = {name: _finite_number(value, f"objective {name}") for name, value in self.values.items()}
        costs = {
            name: _finite_number(value, f"cost {name}", non_negative=True)
            for name, value in self.costs.items()
        }
        object.__setattr__(self, "schema", schema)
        object.__setattr__(self, "values", MappingProxyType(values))
        object.__setattr__(self, "costs", MappingProxyType(costs))

    def dominates(self, other: "ObjectiveVector") -> bool:
        if self.epoch != other.epoch:
            raise ValueError("objective vectors must share an epoch for dominance")
        if self.schema != other.schema:
            raise ValueError("objective vectors must share a schema for dominance")
        if self.values.keys() != other.values.keys():
            raise ValueError("objective vectors must share value dimensions for dominance")
        if self.costs.keys() != other.costs.keys():
            raise ValueError("objective vectors must share cost dimensions for dominance")

        strictly_better = False
        for spec in self.schema:
            if spec.name not in self.values:
                continue
            mine, theirs = self.values[spec.name], other.values[spec.name]
            if spec.direction == "maximize":
                if mine < theirs:
                    return False
                strictly_better = strictly_better or mine > theirs
            else:
                if mine > theirs:
                    return False
                strictly_better = strictly_better or mine < theirs
        for name, mine in self.costs.items():
            theirs = other.costs[name]
            if mine > theirs:
                return False
            strictly_better = strictly_better or mine < theirs
        return strictly_better

    def to_dict(self) -> dict[str, Any]:
        return {
            "epoch": self.epoch,
            "values": dict(self.values),
            "costs": dict(self.costs),
            "schema": [spec.to_dict() for spec in self.schema],
        }


@dataclass(frozen=True)
class RunBudget:
    max_candidates: int
    max_wall_time_seconds: float
    max_tokens: int
    max_cost: float
    max_invalid_attempts: int

    def __post_init__(self) -> None:
        for name in ("max_candidates", "max_tokens", "max_invalid_attempts"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise ValueError(f"{name} must be a non-negative integer")
        for name in ("max_wall_time_seconds", "max_cost"):
            object.__setattr__(self, name, _finite_number(getattr(self, name), name, non_negative=True))

    def exhausted_reason(
        self,
        *,
        candidates: int,
        wall_time_seconds: float,
        tokens: int,
        cost: float,
        invalid_attempts: int,
    ) -> str | None:
        usage = (
            ("max_candidates", candidates, self.max_candidates, True),
            ("max_wall_time_seconds", wall_time_seconds, self.max_wall_time_seconds, False),
            ("max_tokens", tokens, self.max_tokens, True),
            ("max_cost", cost, self.max_cost, False),
            ("max_invalid_attempts", invalid_attempts, self.max_invalid_attempts, True),
        )
        for name, value, limit, integer in usage:
            if integer:
                if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                    raise ValueError(f"{name.removeprefix('max_')} usage must be a non-negative integer")
            else:
                _finite_number(value, f"{name.removeprefix('max_')} usage", non_negative=True)
            if value >= limit:
                return name
        return None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class GateSpec:
    name: str
    argv: tuple[str, ...]
    timeout: float = 60.0
    cwd: str = "."
    weight: float = 1.0
    required: bool = True

    def __post_init__(self) -> None:
        if isinstance(self.argv, str) or not isinstance(self.argv, (tuple, list)):
            raise ValueError("gate argv must be an argument array")
        if not self.argv or not all(isinstance(value, str) and value for value in self.argv):
            raise ValueError("gate argv must contain non-empty strings")
        if self.timeout <= 0:
            raise ValueError("gate timeout must be positive")
        if self.weight <= 0:
            raise ValueError("gate weight must be positive")
        object.__setattr__(self, "argv", tuple(self.argv))

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["argv"] = list(self.argv)
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "GateSpec":
        return cls(
            name=data["name"],
            argv=tuple(data["argv"]),
            timeout=float(data.get("timeout", 60.0)),
            cwd=data.get("cwd", "."),
            weight=float(data.get("weight", 1.0)),
            required=bool(data.get("required", True)),
        )


@dataclass(frozen=True)
class GateResult:
    name: str
    argv: tuple[str, ...]
    classification: str
    exit_code: int | None
    stdout: str
    stderr: str
    started_at: str
    finished_at: str
    duration_seconds: float
    timed_out: bool = False
    output_truncated: bool = False
    weight: float = 1.0
    required: bool = True

    @property
    def decision(self) -> Decision:
        if self.timed_out:
            return Decision.FAIL
        if self.classification != "scoreable_test_result":
            return Decision.INCONCLUSIVE
        return Decision.PASS if self.exit_code == 0 else Decision.FAIL

    @property
    def passed(self) -> bool:
        return not self.timed_out and self.classification == "scoreable_test_result" and self.exit_code == 0

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["argv"] = list(self.argv)
        data["decision"] = self.decision.value
        data["passed"] = self.passed
        return data


@dataclass(frozen=True)
class EvaluationResult:
    valid: bool
    passed: bool
    score: float
    results: tuple[GateResult, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "passed": self.passed,
            "score": self.score,
            "results": [result.to_dict() for result in self.results],
        }


@dataclass(frozen=True)
class ParentArtifact:
    id: str
    digest: str
    manifest: str
    diff: str
    method_family: str = "unknown"

    def __post_init__(self) -> None:
        if not isinstance(self.id, str) or not self.id:
            raise ValueError("parent artifact id must be non-empty")
        if not isinstance(self.digest, str) or len(self.digest) != 64:
            raise ValueError("parent artifact digest must be a sha256 hex digest")
        if not all(character in "0123456789abcdef" for character in self.digest):
            raise ValueError("parent artifact digest must be a sha256 hex digest")
        if not isinstance(self.manifest, str) or not isinstance(self.diff, str):
            raise ValueError("parent artifact manifest and diff must be text")
        if not isinstance(self.method_family, str) or not self.method_family:
            raise ValueError("parent artifact method family must be non-empty")

    def to_dict(self) -> dict[str, str]:
        return asdict(self)


@dataclass(frozen=True)
class OperatorContext:
    run_id: str
    step: int
    operator: str
    phase: str
    mission: str
    seed: int = 0
    failures: tuple[str, ...] = ()
    parents: tuple[str, ...] = ()
    memories: tuple[str, ...] = ()
    parent_evidence: tuple[ParentArtifact, ...] = ()
    objectives: tuple[str, ...] = ()
    remaining_budget: Mapping[str, float | int] = field(default_factory=dict)
    prompt_notes: tuple[str, ...] = ()
    operator_guidance: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if isinstance(self.seed, bool) or not isinstance(self.seed, int) or self.seed < 0:
            raise ValueError("operator seed must be a non-negative integer")
        expected = {"draft": 0, "debug": 1, "improve": 1, "crossover": 2}
        if self.operator not in expected:
            raise ValueError(f"unknown operator: {self.operator}")
        if len(self.parents) != expected[self.operator]:
            if self.operator == "crossover":
                raise ValueError("crossover requires two distinct parents")
            raise ValueError(f"{self.operator} requires one parent" if expected[self.operator] else "draft requires no parents")
        if self.operator == "crossover" and len(set(self.parents)) != 2:
            raise ValueError("crossover requires two distinct parents")
        evidence = tuple(
            item if isinstance(item, ParentArtifact) else ParentArtifact(**item)
            for item in self.parent_evidence
        )
        if evidence and tuple(item.id for item in evidence) != self.parents:
            raise ValueError("parent evidence must match parents in order")
        if self.operator == "crossover" and evidence and evidence[0].digest == evidence[1].digest:
            raise ValueError("crossover parents must have different content digests")
        if not all(isinstance(item, str) and item for item in self.objectives):
            raise ValueError("objectives must contain non-empty strings")
        if not all(isinstance(key, str) and key and isinstance(value, (int, float)) for key, value in self.remaining_budget.items()):
            raise ValueError("remaining budget must map names to numbers")
        if not all(isinstance(item, str) and item for item in (*self.prompt_notes, *self.operator_guidance)):
            raise ValueError("prompt notes and guidance must contain strings")
        object.__setattr__(self, "parent_evidence", evidence)
        object.__setattr__(self, "remaining_budget", MappingProxyType(dict(self.remaining_budget)))

    def to_dict(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "step": self.step,
            "operator": self.operator,
            "phase": self.phase,
            "mission": self.mission,
            "seed": self.seed,
            "failures": list(self.failures),
            "parents": list(self.parents),
            "memories": list(self.memories),
            "parent_evidence": [item.to_dict() for item in self.parent_evidence],
            "objectives": list(self.objectives),
            "remaining_budget": dict(self.remaining_budget),
            "prompt_notes": list(self.prompt_notes),
            "operator_guidance": list(self.operator_guidance),
        }


@dataclass(frozen=True)
class BackendResult:
    classification: str
    exit_code: int | None
    pid: int
    argv: tuple[str, ...]
    log_path: str
    stdout: str
    stderr: str
    started_at: str
    finished_at: str
    duration_seconds: float
    timed_out: bool = False

    @property
    def completed(self) -> bool:
        return self.classification == "completed" and self.exit_code == 0

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["argv"] = list(self.argv)
        data["completed"] = self.completed
        return data


@dataclass(frozen=True)
class Candidate:
    id: str
    phase: str
    operator: str
    parents: tuple[str, ...]
    path: str
    score: float
    evaluation_valid: bool
    evaluation_passed: bool
    content_fingerprint: str
    progress: float = 0.0
    novelty: float = 0.0
    method_family: str = "general"
    artifact_digest: str = ""
    parent_evidence: tuple[dict[str, Any], ...] = ()
    protected_changes: tuple[str, ...] = ()
    backend: dict[str, Any] = field(default_factory=dict)
    evaluation: dict[str, Any] = field(default_factory=dict)
    created_at: str = ""

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["parents"] = list(self.parents)
        data["protected_changes"] = list(self.protected_changes)
        data["parent_evidence"] = [dict(item) for item in self.parent_evidence]
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Candidate":
        return cls(
            id=data["id"],
            phase=data["phase"],
            operator=data["operator"],
            parents=tuple(data.get("parents", [])),
            path=data["path"],
            score=float(data.get("score", 0.0)),
            evaluation_valid=bool(data.get("evaluation_valid", False)),
            evaluation_passed=bool(data.get("evaluation_passed", False)),
            content_fingerprint=data.get("content_fingerprint", ""),
            progress=float(data.get("progress", 0.0)),
            novelty=float(data.get("novelty", 0.0)),
            method_family=data.get("method_family", "general"),
            artifact_digest=data.get("artifact_digest", data.get("content_fingerprint", "")),
            parent_evidence=tuple(dict(item) for item in data.get("parent_evidence", [])),
            protected_changes=tuple(data.get("protected_changes", [])),
            backend=dict(data.get("backend", {})),
            evaluation=dict(data.get("evaluation", {})),
            created_at=data.get("created_at", ""),
        )


@dataclass
class HarnessState:
    phase: str = "replica"
    step: int = 0
    status: str = "idle"
    run_id: str | None = None
    candidates: list[dict[str, Any]] = field(default_factory=list)
    consecutive_infra_failures: int = 0
    plateau_steps: int = 0
    archive: list[str] = field(default_factory=list)
    lineage: dict[str, list[str]] = field(default_factory=dict)
    search_seed: int = 0
    evaluation_epoch: str | None = None
    explicit_stop: bool = False
    wall_time_seconds: float = 0.0
    token_usage: int = 0
    cost_usage: float = 0.0
    stopping_reason: str | None = None
    last_error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "HarnessState":
        return cls(
            phase=data.get("phase", "replica"),
            step=int(data.get("step", 0)),
            status=data.get("status", "idle"),
            run_id=data.get("run_id"),
            candidates=list(data.get("candidates", [])),
            consecutive_infra_failures=int(data.get("consecutive_infra_failures", 0)),
            plateau_steps=int(data.get("plateau_steps", 0)),
            archive=list(data.get("archive", [])),
            lineage={str(key): list(value) for key, value in data.get("lineage", {}).items()},
            search_seed=int(data.get("search_seed", 0)),
            evaluation_epoch=data.get("evaluation_epoch"),
            explicit_stop=bool(data.get("explicit_stop", False)),
            wall_time_seconds=float(data.get("wall_time_seconds", 0.0)),
            token_usage=int(data.get("token_usage", 0)),
            cost_usage=float(data.get("cost_usage", 0.0)),
            stopping_reason=data.get("stopping_reason"),
            last_error=data.get("last_error"),
        )
