"""Bounded, content-addressed strategy packs and controller-owned evaluation."""

from __future__ import annotations

import ast
import fcntl
import hashlib
import json
import math
import os
import platform
import shutil
import stat
import sys
import tempfile
import time
import uuid
from collections.abc import Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from types import MappingProxyType
from typing import Any, Iterator

from .models import Candidate, Decision, HarnessState
from .deadline import MonotonicDeadline


OPERATORS = ("draft", "debug", "improve", "crossover")
PACK_SCHEMA = "autorsi-strategy-pack/1"
ACTIVE_SCHEMA = "autorsi-active-strategy/1"
EVALUATION_SCHEMA = "autorsi-strategy-evaluation/1"
CONTRACT_SCHEMA = "autorsi-strategy-evaluation-contract/1"
PROMOTABLE_CONTRACT_SCHEMA = "autorsi-strategy-evaluation-contract/4"
PROMOTABLE_EVALUATION_SCHEMA = "autorsi-strategy-evaluation/4"
CELL_RECEIPT_SCHEMA = "autorsi-strategy-cell-receipt/3"
RUN_MANIFEST_SCHEMA = "autorsi-strategy-run-manifest/2"
STRATEGY_PROOF_AUTHORITY_SCHEMA = "autorsi-strategy-proof-authority/1"
PROMOTION_AUTHORITY_SCHEMA = "autorsi-strategy-promotion-authority/2"
TRANSITION_SCHEMA = "autorsi-strategy-transition/2"
PROMOTE_TRANSITION_SCHEMA = "autorsi-strategy-transition/3"
_DIGEST_LENGTH = 64
_MAX_PROMPT_CHARS = 160
_MAX_RETRIEVAL_ITEMS = 8
_MAX_PATIENCE = 10_000
_SEALED_EVALUATOR_BOOTSTRAP = (
    "import runpy,sys;sys.path.insert(0,'.');"
    "runpy.run_path(sys.argv[1],run_name='__main__')"
)

_DEFAULT_PROMPTS = {
    "draft": "Establish a minimal reproducible baseline.",
    "debug": "Diagnose the latest independent failure before changing code.",
    "improve": "Make a measurable improvement while preserving verified behavior.",
    "crossover": "Merge complementary evidence from both read-only parent artifacts.",
}


def _canonical(value: object) -> bytes:
    try:
        return json.dumps(
            value,
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ValueError(f"value is not canonical JSON: {exc}") from exc


def _digest(value: object) -> str:
    return hashlib.sha256(_canonical(value)).hexdigest()


def _valid_digest(value: object, label: str) -> str:
    if (
        not isinstance(value, str)
        or len(value) != _DIGEST_LENGTH
        or any(character not in "0123456789abcdef" for character in value)
    ):
        raise ValueError(f"{label} must be a lowercase SHA-256 digest")
    return value


def _validated_strategy_proof_authority(value: object) -> dict[str, object]:
    """Return the exact strategy-controller authority bound into child proofs."""
    authority = _mapping(value, "strategy proof authority")
    _exact_fields(
        authority,
        {"schema", "run_nonce", "contract_digest", "cell"},
        "strategy proof authority",
    )
    run_nonce = authority["run_nonce"]
    if (
        authority["schema"] != STRATEGY_PROOF_AUTHORITY_SCHEMA
        or not isinstance(run_nonce, str)
        or len(run_nonce) != 32
        or any(character not in "0123456789abcdef" for character in run_nonce)
    ):
        raise ValueError("strategy proof authority run cohort is invalid")
    contract_digest = _valid_digest(
        authority["contract_digest"], "strategy proof authority contract digest",
    )
    cell = _mapping(authority["cell"], "strategy proof authority cell")
    _exact_fields(cell, {"split", "task", "seed", "role"}, "strategy proof authority cell")
    if (
        not isinstance(cell["split"], str)
        or not cell["split"]
        or not isinstance(cell["task"], str)
        or not cell["task"]
        or isinstance(cell["seed"], bool)
        or not isinstance(cell["seed"], int)
        or cell["seed"] < 0
        or cell["role"] not in {"baseline", "proposal"}
    ):
        raise ValueError("strategy proof authority cell is invalid")
    return {
        "schema": STRATEGY_PROOF_AUTHORITY_SCHEMA,
        "run_nonce": run_nonce,
        "contract_digest": contract_digest,
        "cell": {
            "split": cell["split"],
            "task": cell["task"],
            "seed": cell["seed"],
            "role": cell["role"],
        },
    }


def _finite(value: object, label: str, *, minimum: float | None = None,
            maximum: float | None = None) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{label} must be a finite number")
    number = float(value)
    if not math.isfinite(number):
        raise ValueError(f"{label} must be finite")
    if minimum is not None and number < minimum:
        raise ValueError(f"{label} must be at least {minimum}")
    if maximum is not None and number > maximum:
        raise ValueError(f"{label} must be at most {maximum}")
    return number


def _integer(value: object, label: str, *, minimum: int, maximum: int | None = None) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{label} must be an integer")
    if value < minimum or (maximum is not None and value > maximum):
        upper = f" and at most {maximum}" if maximum is not None else ""
        raise ValueError(f"{label} must be at least {minimum}{upper}")
    return value


def _mapping(value: object, label: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise ValueError(f"{label} must be an object")
    if not all(isinstance(key, str) for key in value):
        raise ValueError(f"{label} keys must be strings")
    return value


def _exact_fields(value: Mapping[str, Any], expected: set[str], label: str) -> None:
    actual = set(value)
    unknown = actual - expected
    missing = expected - actual
    if unknown:
        raise ValueError(f"{label} has unknown fields: {', '.join(sorted(unknown))}")
    if missing:
        raise ValueError(f"{label} is missing fields: {', '.join(sorted(missing))}")


def _strict_json(text: str, label: str) -> object:
    def pairs(items: list[tuple[str, object]]) -> dict[str, object]:
        result: dict[str, object] = {}
        for key, value in items:
            if key in result:
                raise ValueError(f"duplicate JSON key: {key}")
            result[key] = value
        return result

    try:
        return json.loads(
            text,
            object_pairs_hook=pairs,
            parse_constant=lambda value: (_ for _ in ()).throw(ValueError(f"invalid number: {value}")),
        )
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid {label} JSON: {exc}") from exc


def _freeze_budget(value: object) -> Mapping[str, float | int]:
    source = _mapping(value, "evaluation budget")
    result: dict[str, float | int] = {}
    for key, item in source.items():
        if not key:
            raise ValueError("evaluation budget names must be non-empty")
        if isinstance(item, bool) or not isinstance(item, (int, float)):
            raise ValueError(f"evaluation budget {key} must be a finite non-negative number")
        if not math.isfinite(float(item)) or item < 0:
            raise ValueError(f"evaluation budget {key} must be a finite non-negative number")
        result[key] = item
    return MappingProxyType(result)


def _normalized_budget(
    value: object,
    *,
    label: str,
    fields: Mapping[str, type],
) -> Mapping[str, float | int]:
    source = _mapping(value, label)
    _exact_fields(source, set(fields), label)
    normalized: dict[str, float | int] = {}
    for name, expected_type in fields.items():
        item = source[name]
        if expected_type is int:
            normalized[name] = _integer(item, f"{label} {name}", minimum=0)
        else:
            normalized[name] = _finite(item, f"{label} {name}", minimum=0.0)
    if label == "resource budget":
        for name in ("output_bytes", "wall_time_seconds"):
            if normalized[name] <= 0:
                raise ValueError(f"resource budget {name} must be positive")
    return MappingProxyType(normalized)


@dataclass(frozen=True, slots=True)
class RetrievalParameters:
    max_items: int
    max_chars_per_item: int

    def __post_init__(self) -> None:
        object.__setattr__(self, "max_items", _integer(
            self.max_items, "retrieval max_items", minimum=0, maximum=_MAX_RETRIEVAL_ITEMS,
        ))
        object.__setattr__(self, "max_chars_per_item", _integer(
            self.max_chars_per_item, "retrieval max_chars_per_item", minimum=0,
            maximum=_MAX_PROMPT_CHARS,
        ))

    @classmethod
    def from_dict(cls, value: object) -> "RetrievalParameters":
        data = _mapping(value, "retrieval parameters")
        _exact_fields(data, {"max_items", "max_chars_per_item"}, "retrieval parameters")
        return cls(data["max_items"], data["max_chars_per_item"])

    def to_dict(self) -> dict[str, int]:
        return {"max_items": self.max_items, "max_chars_per_item": self.max_chars_per_item}


@dataclass(frozen=True, slots=True)
class SelectorWeights:
    quality: float
    progress: float
    novelty: float
    cost: float

    def __post_init__(self) -> None:
        for name in ("quality", "progress", "novelty", "cost"):
            object.__setattr__(self, name, _finite(getattr(self, name), f"selector weight {name}",
                                                    minimum=0.0, maximum=1.0))
        if not math.isclose(sum((self.quality, self.progress, self.novelty, self.cost)),
                            1.0, rel_tol=0.0, abs_tol=1e-12):
            raise ValueError("selector weights must sum to 1")

    @classmethod
    def from_dict(cls, value: object) -> "SelectorWeights":
        data = _mapping(value, "selector weights")
        fields = {"quality", "progress", "novelty", "cost"}
        _exact_fields(data, fields, "selector weights")
        return cls(*(data[name] for name in ("quality", "progress", "novelty", "cost")))

    def to_dict(self) -> dict[str, float]:
        return {
            "quality": self.quality,
            "progress": self.progress,
            "novelty": self.novelty,
            "cost": self.cost,
        }


@dataclass(frozen=True, slots=True)
class StoppingParameters:
    target_score: float
    patience: int

    def __post_init__(self) -> None:
        object.__setattr__(self, "target_score", _finite(
            self.target_score, "stopping target_score", minimum=0.0, maximum=1.0,
        ))
        object.__setattr__(self, "patience", _integer(
            self.patience, "stopping patience", minimum=1, maximum=_MAX_PATIENCE,
        ))

    @classmethod
    def from_dict(cls, value: object) -> "StoppingParameters":
        data = _mapping(value, "stopping parameters")
        _exact_fields(data, {"target_score", "patience"}, "stopping parameters")
        return cls(data["target_score"], data["patience"])

    def to_dict(self) -> dict[str, float | int]:
        return {"target_score": self.target_score, "patience": self.patience}


@dataclass(frozen=True, slots=True)
class StrategyPack:
    schema: str
    operator_prompts: Mapping[str, str]
    retrieval: RetrievalParameters
    selector_weights: SelectorWeights
    stopping: StoppingParameters

    def __post_init__(self) -> None:
        if self.schema != PACK_SCHEMA:
            raise ValueError(f"strategy pack schema must be {PACK_SCHEMA}")
        prompts = _mapping(self.operator_prompts, "operator prompts")
        if set(prompts) != set(OPERATORS):
            raise ValueError("operator prompts must contain exactly draft, debug, improve, and crossover")
        frozen: dict[str, str] = {}
        for operator in OPERATORS:
            prompt = prompts[operator]
            if (not isinstance(prompt, str) or not prompt or len(prompt) > _MAX_PROMPT_CHARS
                    or "\x00" in prompt):
                raise ValueError(f"operator prompt {operator} must contain 1..{_MAX_PROMPT_CHARS} safe characters")
            frozen[operator] = prompt
        if not isinstance(self.retrieval, RetrievalParameters):
            raise ValueError("retrieval must be RetrievalParameters")
        if not isinstance(self.selector_weights, SelectorWeights):
            raise ValueError("selector_weights must be SelectorWeights")
        if not isinstance(self.stopping, StoppingParameters):
            raise ValueError("stopping must be StoppingParameters")
        object.__setattr__(self, "operator_prompts", MappingProxyType(frozen))

    @classmethod
    def from_json(cls, text: str) -> "StrategyPack":
        if not isinstance(text, str):
            raise ValueError("strategy pack JSON must be text")
        return cls.from_dict(_strict_json(text, "strategy pack"))

    @classmethod
    def from_dict(cls, value: object) -> "StrategyPack":
        data = _mapping(value, "strategy pack")
        fields = {"schema", "operator_prompts", "retrieval", "selector_weights", "stopping"}
        _exact_fields(data, fields, "strategy pack")
        return cls(
            schema=data["schema"],
            operator_prompts=_mapping(data["operator_prompts"], "operator prompts"),
            retrieval=RetrievalParameters.from_dict(data["retrieval"]),
            selector_weights=SelectorWeights.from_dict(data["selector_weights"]),
            stopping=StoppingParameters.from_dict(data["stopping"]),
        )

    @classmethod
    def default(cls, *, target_score: float = 1.0, patience: int = 5) -> "StrategyPack":
        return cls(
            schema=PACK_SCHEMA,
            operator_prompts=_DEFAULT_PROMPTS,
            retrieval=RetrievalParameters(4, 160),
            selector_weights=SelectorWeights(0.45, 0.25, 0.20, 0.10),
            stopping=StoppingParameters(target_score, patience),
        )

    def to_dict(self) -> dict[str, object]:
        return {
            "schema": self.schema,
            "operator_prompts": {operator: self.operator_prompts[operator] for operator in OPERATORS},
            "retrieval": self.retrieval.to_dict(),
            "selector_weights": self.selector_weights.to_dict(),
            "stopping": self.stopping.to_dict(),
        }

    def canonical_bytes(self) -> bytes:
        return _canonical(self.to_dict())

    def digest(self) -> str:
        return hashlib.sha256(self.canonical_bytes()).hexdigest()

    def prompt_for(self, operator: str) -> str:
        if operator not in self.operator_prompts:
            raise ValueError(f"unknown operator: {operator}")
        return self.operator_prompts[operator]


def _identifier_tuple(value: object, label: str) -> tuple[str, ...]:
    if isinstance(value, str) or not isinstance(value, Sequence):
        raise ValueError(f"{label} must be an array")
    result = tuple(value)
    if not all(isinstance(item, str) and item for item in result):
        raise ValueError(f"{label} must contain non-empty strings")
    if len(set(result)) != len(result):
        raise ValueError(f"{label} must not contain duplicates")
    return result


def _safe_relative_paths(value: object, label: str) -> tuple[str, ...]:
    paths = _identifier_tuple(value, label)
    for item in paths:
        path = Path(item)
        if path.is_absolute() or any(part in {"", ".", ".."} for part in path.parts):
            raise ValueError(f"{label} must contain safe relative paths")
    return paths


@dataclass(frozen=True, slots=True)
class StrategyEvaluationContract:
    train_suite: tuple[str, ...]
    heldout_suite: tuple[str, ...]
    seeds: tuple[int, ...]
    budget: Mapping[str, float | int]
    minimum_aggregate_delta: float
    maximum_variance: float
    schema: str = CONTRACT_SCHEMA

    def __post_init__(self) -> None:
        if self.schema != CONTRACT_SCHEMA:
            raise ValueError(f"evaluation contract schema must be {CONTRACT_SCHEMA}")
        object.__setattr__(self, "train_suite", _identifier_tuple(self.train_suite, "train suite"))
        object.__setattr__(self, "heldout_suite", _identifier_tuple(self.heldout_suite, "heldout suite"))
        if isinstance(self.seeds, (str, bytes)) or not isinstance(self.seeds, Sequence):
            raise ValueError("evaluation seeds must be an array")
        seeds = tuple(_integer(seed, "evaluation seed", minimum=0) for seed in self.seeds)
        if len(set(seeds)) != len(seeds):
            raise ValueError("evaluation seeds must not contain duplicates")
        object.__setattr__(self, "seeds", seeds)
        object.__setattr__(self, "budget", _freeze_budget(self.budget))
        object.__setattr__(self, "minimum_aggregate_delta", _finite(
            self.minimum_aggregate_delta, "minimum aggregate delta", minimum=0.0,
        ))
        object.__setattr__(self, "maximum_variance", _finite(
            self.maximum_variance, "maximum variance", minimum=0.0,
        ))

    @property
    def has_immutable_matrix(self) -> bool:
        return bool(self.train_suite and self.heldout_suite and self.seeds and self.budget)

    def to_dict(self) -> dict[str, object]:
        return {
            "schema": self.schema,
            "train_suite": list(self.train_suite),
            "heldout_suite": list(self.heldout_suite),
            "seeds": list(self.seeds),
            "budget": dict(self.budget),
            "minimum_aggregate_delta": self.minimum_aggregate_delta,
            "maximum_variance": self.maximum_variance,
        }

    @classmethod
    def from_dict(cls, value: object) -> "StrategyEvaluationContract":
        data = _mapping(value, "strategy evaluation contract")
        fields = {
            "schema", "train_suite", "heldout_suite", "seeds", "budget",
            "minimum_aggregate_delta", "maximum_variance",
        }
        _exact_fields(data, fields, "strategy evaluation contract")
        return cls(
            schema=data["schema"],
            train_suite=tuple(data["train_suite"]),
            heldout_suite=tuple(data["heldout_suite"]),
            seeds=tuple(data["seeds"]),
            budget=data["budget"],
            minimum_aggregate_delta=data["minimum_aggregate_delta"],
            maximum_variance=data["maximum_variance"],
        )

    def digest(self) -> str:
        return _digest(self.to_dict())


def controller_evaluator_digest(
    gates: Sequence[object],
    *,
    evaluator_bundle: Path | None = None,
    evaluator_runtime: Mapping[str, str] | None = None,
) -> str:
    """Recompute the digest of the evaluator source used by ``HarnessRunner``."""
    from .models import GateSpec
    from .runner import controller_evaluator_source

    if isinstance(gates, (str, bytes)) or not isinstance(gates, Sequence):
        raise ValueError("strategy task gates must be an array")
    normalized = tuple(
        GateSpec.from_dict(gate.to_dict()) if isinstance(gate, GateSpec)
        else GateSpec.from_dict(dict(_mapping(gate, "strategy task gate")))
        for gate in gates
    )
    return hashlib.sha256(controller_evaluator_source(
        normalized,
        evaluator_bundle=evaluator_bundle,
        evaluator_runtime=(
            None if evaluator_runtime is None else dict(evaluator_runtime)
        ),
    ).encode("utf-8")).hexdigest()


def evaluator_runtime_identity() -> dict[str, str]:
    """Return the exact interpreter/runtime identity trusted by strategy evaluators."""
    executable = Path(sys.executable).resolve(strict=True)
    if not executable.is_file():
        raise ValueError("strategy evaluator interpreter is not a regular file")
    payload = executable.read_bytes()
    return {
        "schema": "autorsi-evaluator-runtime/1",
        "implementation": sys.implementation.name,
        "cache_tag": sys.implementation.cache_tag or "",
        "version": sys.version,
        "executable": str(executable),
        "executable_sha256": hashlib.sha256(payload).hexdigest(),
        "platform": platform.platform(),
        "machine": platform.machine(),
    }


def trusted_evaluator_digest(
    gates: Sequence[object],
    evaluator_paths: Sequence[str],
    evaluator_bundle_digest: str,
) -> str:
    """Bind the replay evaluator to its declared immutable local file bundle."""
    paths = _safe_relative_paths(evaluator_paths, "strategy evaluator paths")
    return _digest({
        "schema": "autorsi-trusted-evaluator/3",
        "controller_source": controller_evaluator_digest(gates),
        "paths": list(paths),
        "bundle": _valid_digest(
            evaluator_bundle_digest, "strategy evaluator bundle digest",
        ),
        "runtime": evaluator_runtime_identity(),
        "execution_abi": _SEALED_EVALUATOR_BOOTSTRAP,
    })


def _pack_field_values(pack: StrategyPack) -> dict[str, object]:
    return {
        **{
            f"operator_prompts.{operator}": pack.operator_prompts[operator]
            for operator in OPERATORS
        },
        "retrieval.max_items": pack.retrieval.max_items,
        "retrieval.max_chars_per_item": pack.retrieval.max_chars_per_item,
        **{
            f"selector_weights.{name}": value
            for name, value in pack.selector_weights.to_dict().items()
        },
        "stopping.target_score": pack.stopping.target_score,
        "stopping.patience": pack.stopping.patience,
    }


def _changed_pack_fields(baseline: StrategyPack, proposal: StrategyPack) -> tuple[str, ...]:
    before = _pack_field_values(baseline)
    after = _pack_field_values(proposal)
    return tuple(sorted(field for field in before if before[field] != after[field]))


def _evaluator_bundle_root(evaluator_paths: Sequence[str]) -> Path:
    paths = _safe_relative_paths(evaluator_paths, "strategy evaluator paths")
    parents = [Path(relative).parent.as_posix() for relative in paths]
    common = Path(os.path.commonpath(parents))
    if common == Path(".") or not common.parts:
        raise ValueError(
            "strategy evaluator files must live in one dedicated evaluator directory"
        )
    return common


def _bundle_digest_from_tree(root: Path, evaluator_paths: Sequence[str]) -> str:
    base = root.resolve(strict=True)
    declared = _safe_relative_paths(evaluator_paths, "strategy evaluator paths")
    relative_bundle_root = _evaluator_bundle_root(declared)
    unresolved_bundle_root = base / relative_bundle_root
    if unresolved_bundle_root.is_symlink():
        raise ValueError("strategy evaluator bundle directory is a symlink")
    try:
        bundle_root = unresolved_bundle_root.resolve(strict=True)
    except OSError as exc:
        raise ValueError("strategy evaluator bundle directory is missing") from exc
    if not bundle_root.is_relative_to(base) or not bundle_root.is_dir():
        raise ValueError("strategy evaluator bundle directory is invalid")

    selected: list[dict[str, object]] = []
    directories: list[dict[str, object]] = []
    actual_files: set[str] = set()
    for entry in sorted(bundle_root.rglob("*")):
        relative = entry.relative_to(base).as_posix()
        if entry.is_symlink():
            raise ValueError(f"strategy evaluator bundle contains a symlink: {relative}")
        metadata = entry.stat(follow_symlinks=False)
        if entry.is_dir():
            directories.append({
                "path": relative,
                "mode": metadata.st_mode & 0o555,
            })
            continue
        if not entry.is_file() or metadata.st_nlink != 1:
            raise ValueError(
                f"strategy evaluator bundle contains a non-regular file: {relative}"
            )
        actual_files.add(relative)

    declared_files = set(declared)
    if actual_files != declared_files:
        missing = sorted(declared_files - actual_files)
        undeclared = sorted(actual_files - declared_files)
        detail = []
        if missing:
            detail.append(f"missing: {', '.join(missing)}")
        if undeclared:
            detail.append(f"undeclared: {', '.join(undeclared)}")
        raise ValueError(
            "strategy evaluator paths must declare the complete bundle directory"
            + (f" ({'; '.join(detail)})" if detail else "")
        )

    for relative in declared:
        unresolved = base / relative
        if unresolved.is_symlink():
            raise ValueError(f"declared evaluator path is a symlink: {relative}")
        try:
            path = unresolved.resolve(strict=True)
        except OSError as exc:
            raise ValueError(f"declared evaluator path is missing: {relative}") from exc
        if not path.is_relative_to(base) or not path.is_file() or path.stat().st_nlink != 1:
            raise ValueError(f"declared evaluator path is not a regular internal file: {relative}")
        content = path.read_bytes()
        selected.append({
            "path": relative,
            "type": "file",
            "mode": path.stat(follow_symlinks=False).st_mode & 0o555,
            "sha256": hashlib.sha256(content).hexdigest(),
            "size": len(content),
        })
    declared_inside_bundle = {
        (base / relative).relative_to(bundle_root).as_posix()
        for relative in declared
    }
    _validate_evaluator_python_closure(bundle_root, declared_inside_bundle)
    return _digest({
        "schema": "autorsi-evaluator-bundle/2",
        "root": relative_bundle_root.as_posix(),
        "directories": directories,
        "files": selected,
    })


def _validate_evaluator_python_closure(root: Path, declared: set[str]) -> None:
    """Require local Python imports to stay inside the declared evaluator bundle."""
    modules: dict[str, str] = {}
    for path in root.rglob("*.py"):
        relative = path.relative_to(root)
        parts = list(relative.with_suffix("").parts)
        if parts and parts[-1] == "__init__":
            parts.pop()
        if parts:
            modules[".".join(parts)] = relative.as_posix()

    def require_module(module: str) -> None:
        parts = module.split(".") if module else []
        for length in range(1, len(parts) + 1):
            imported = ".".join(parts[:length])
            relative = modules.get(imported)
            if relative is not None and relative not in declared:
                raise ValueError(
                    f"local evaluator import is not declared: {relative}"
                )

    for relative in sorted(declared):
        if not relative.endswith(".py"):
            continue
        path = root / relative
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=relative)
        except (OSError, SyntaxError, UnicodeError) as exc:
            raise ValueError(f"declared evaluator Python is invalid: {relative}") from exc
        package = list(Path(relative).parent.parts)
        if package == ["."]:
            package = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    require_module(alias.name)
            elif isinstance(node, ast.ImportFrom):
                if node.level:
                    keep = max(0, len(package) - node.level + 1)
                    prefix = package[:keep]
                else:
                    prefix = []
                if node.module:
                    prefix.extend(node.module.split("."))
                module = ".".join(prefix)
                require_module(module)
                for alias in node.names:
                    if alias.name != "*":
                        require_module(".".join((*prefix, alias.name)))
            elif isinstance(node, ast.Call) and node.args:
                function = node.func
                is_path_constructor = (
                    isinstance(function, ast.Name)
                    and function.id in {"open", "Path"}
                ) or (
                    isinstance(function, ast.Attribute)
                    and function.attr in {"open", "Path"}
                )
                if not is_path_constructor:
                    continue
                value = node.args[0]
                if not isinstance(value, ast.Constant) or not isinstance(value.value, str):
                    continue
                referenced = Path(value.value)
                if referenced.is_absolute() or ".." in referenced.parts:
                    raise ValueError(
                        f"evaluator source contains an external path: {relative}"
                    )


@dataclass(frozen=True, slots=True)
class StrategyTaskSpec:
    split: str
    task_id: str
    artifact_digest: str
    evaluator_paths: tuple[str, ...]
    evaluator_bundle_digest: str
    mission: str
    mission_argv: tuple[str, ...]
    gates: tuple[object, ...]
    evaluator_digest: str
    evaluator_runtime: Mapping[str, str] | None = None

    def __post_init__(self) -> None:
        from .models import GateSpec

        if self.split not in {"train", "heldout"}:
            raise ValueError("strategy task split must be train or heldout")
        if (not isinstance(self.task_id, str) or not self.task_id
                or Path(self.task_id).name != self.task_id):
            raise ValueError("strategy task id must be a safe non-empty identifier")
        _valid_digest(self.artifact_digest, "strategy task artifact digest")
        evaluator_paths = _safe_relative_paths(
            self.evaluator_paths, "strategy evaluator paths",
        )
        _valid_digest(self.evaluator_bundle_digest, "strategy evaluator bundle digest")
        runtime = dict(
            evaluator_runtime_identity()
            if self.evaluator_runtime is None
            else _mapping(self.evaluator_runtime, "strategy evaluator runtime")
        )
        _exact_fields(
            runtime,
            {
                "schema", "implementation", "cache_tag", "version", "executable",
                "executable_sha256", "platform", "machine",
            },
            "strategy evaluator runtime",
        )
        if runtime != evaluator_runtime_identity():
            raise ValueError("strategy evaluator runtime/interpreter identity mismatch")
        if not isinstance(self.mission, str) or not self.mission.strip() or "\x00" in self.mission:
            raise ValueError("strategy task mission must be non-empty text")
        if (isinstance(self.mission_argv, (str, bytes))
                or not isinstance(self.mission_argv, Sequence)
                or not self.mission_argv
                or not all(isinstance(item, str) and item and "\x00" not in item
                           for item in self.mission_argv)):
            raise ValueError("strategy task mission argv must be a non-empty string array")
        if isinstance(self.gates, (str, bytes)) or not isinstance(self.gates, Sequence):
            raise ValueError("strategy task gates must be an array")
        gates = tuple(
            GateSpec.from_dict(gate.to_dict()) if isinstance(gate, GateSpec)
            else GateSpec.from_dict(dict(_mapping(gate, "strategy task gate")))
            for gate in self.gates
        )
        if not gates or not any(gate.required for gate in gates):
            raise ValueError("strategy task requires at least one required gate")
        if len({gate.name for gate in gates}) != len(gates):
            raise ValueError("strategy task gate names must be unique")
        evaluator_path_set = set(evaluator_paths)
        for gate in gates:
            cwd = Path(gate.cwd)
            if cwd.is_absolute() or ".." in cwd.parts:
                raise ValueError("strategy gate cwd must stay inside the task artifact")
            entry_index = 1 if gate.argv[0] == "{python}" else 0
            expected_arity = 2 if gate.argv[0] == "{python}" else 1
            if len(gate.argv) != expected_arity:
                raise ValueError("strategy gate evaluator ABI forbids extra arguments")
            if len(gate.argv) <= entry_index:
                raise ValueError("strategy gate evaluator entrypoint is missing")
            entry = Path(gate.argv[entry_index])
            if entry.is_absolute() or ".." in entry.parts:
                raise ValueError("strategy gate evaluator entrypoint is external")
            resolved_entry = (cwd / entry).as_posix()
            if resolved_entry.startswith("./"):
                resolved_entry = resolved_entry[2:]
            if resolved_entry not in evaluator_path_set:
                raise ValueError("strategy gate evaluator entrypoint is not declared")
        expected_evaluator = trusted_evaluator_digest(
            gates, evaluator_paths, self.evaluator_bundle_digest,
        )
        if _valid_digest(self.evaluator_digest, "strategy evaluator digest") != expected_evaluator:
            raise ValueError("strategy evaluator digest does not match controller evaluator")
        object.__setattr__(self, "mission", self.mission.strip())
        object.__setattr__(self, "mission_argv", tuple(self.mission_argv))
        object.__setattr__(self, "gates", gates)
        object.__setattr__(self, "evaluator_paths", evaluator_paths)
        object.__setattr__(self, "evaluator_runtime", MappingProxyType(runtime))

    @property
    def mission_argv_digest(self) -> str:
        return _digest(list(self.mission_argv))

    def to_dict(self) -> dict[str, object]:
        return {
            "split": self.split,
            "task_id": self.task_id,
            "artifact_digest": self.artifact_digest,
            "evaluator_paths": list(self.evaluator_paths),
            "evaluator_bundle_digest": self.evaluator_bundle_digest,
            "mission": self.mission,
            "mission_argv": list(self.mission_argv),
            "mission_argv_digest": self.mission_argv_digest,
            "gates": [gate.to_dict() for gate in self.gates],
            "evaluator_digest": self.evaluator_digest,
            "evaluator_runtime": dict(self.evaluator_runtime),
        }

    @classmethod
    def from_dict(cls, value: object) -> "StrategyTaskSpec":
        data = _mapping(value, "strategy task")
        fields = {
            "split", "task_id", "artifact_digest", "evaluator_paths",
            "evaluator_bundle_digest", "mission", "mission_argv",
            "mission_argv_digest", "gates", "evaluator_digest", "evaluator_runtime",
        }
        _exact_fields(data, fields, "strategy task")
        task = cls(
            split=data["split"],
            task_id=data["task_id"],
            artifact_digest=data["artifact_digest"],
            evaluator_paths=tuple(data["evaluator_paths"]),
            evaluator_bundle_digest=data["evaluator_bundle_digest"],
            mission=data["mission"],
            mission_argv=tuple(data["mission_argv"]),
            gates=tuple(data["gates"]),
            evaluator_digest=data["evaluator_digest"],
            evaluator_runtime=data["evaluator_runtime"],
        )
        if data["mission_argv_digest"] != task.mission_argv_digest:
            raise ValueError("strategy task mission argv digest mismatch")
        return task


_SEARCH_BUDGET_FIELDS: Mapping[str, type] = MappingProxyType({
    "max_candidates": int,
    "max_wall_time_seconds": float,
    "max_tokens": int,
    "max_cost": float,
})
_RESOURCE_BUDGET_FIELDS: Mapping[str, type] = MappingProxyType({
    "output_bytes": int,
    "wall_time_seconds": float,
})


@dataclass(frozen=True, slots=True)
class PromotableStrategyContract:
    baseline_digest: str
    proposal_digest: str
    tasks: tuple[StrategyTaskSpec, ...]
    seeds: tuple[int, ...]
    search_budget: Mapping[str, float | int]
    resource_budget: Mapping[str, float | int]
    backend_profile: str
    minimum_aggregate_delta: float
    maximum_variance: float
    schema: str = PROMOTABLE_CONTRACT_SCHEMA

    def __post_init__(self) -> None:
        if self.schema != PROMOTABLE_CONTRACT_SCHEMA:
            raise ValueError(f"promotable evaluation contract schema must be {PROMOTABLE_CONTRACT_SCHEMA}")
        _valid_digest(self.baseline_digest, "baseline strategy digest")
        _valid_digest(self.proposal_digest, "proposal strategy digest")
        if self.baseline_digest == self.proposal_digest:
            raise ValueError("baseline and proposal strategy digests must differ")
        if isinstance(self.tasks, (str, bytes)) or not isinstance(self.tasks, Sequence):
            raise ValueError("strategy contract tasks must be an array")
        tasks = tuple(
            item if isinstance(item, StrategyTaskSpec) else StrategyTaskSpec.from_dict(item)
            for item in self.tasks
        )
        identities = [(item.split, item.task_id) for item in tasks]
        if (len(identities) != len(set(identities))
                or not any(item.split == "train" for item in tasks)
                or not any(item.split == "heldout" for item in tasks)):
            raise ValueError("strategy contract requires unique train and heldout tasks")
        if isinstance(self.seeds, (str, bytes)) or not isinstance(self.seeds, Sequence):
            raise ValueError("strategy contract seeds must be an array")
        seeds = tuple(_integer(seed, "strategy contract seed", minimum=0) for seed in self.seeds)
        if not seeds or len(seeds) != len(set(seeds)):
            raise ValueError("strategy contract seeds must be non-empty and unique")
        if self.backend_profile != "trusted-local-command/2":
            raise ValueError("strategy backend profile must be trusted-local-command/2")
        object.__setattr__(self, "tasks", tasks)
        object.__setattr__(self, "seeds", seeds)
        object.__setattr__(self, "search_budget", _normalized_budget(
            self.search_budget, label="search budget", fields=_SEARCH_BUDGET_FIELDS,
        ))
        object.__setattr__(self, "resource_budget", _normalized_budget(
            self.resource_budget, label="resource budget", fields=_RESOURCE_BUDGET_FIELDS,
        ))
        if self.search_budget["max_candidates"] <= 0:
            raise ValueError("search budget max_candidates must be positive")
        if self.search_budget["max_wall_time_seconds"] <= 0:
            raise ValueError("search budget max_wall_time_seconds must be positive")
        if self.search_budget["max_tokens"] != 0 or self.search_budget["max_cost"] != 0:
            raise ValueError("trusted-local token and cost budgets are unsupported and must be zero")
        train_artifacts = {item.artifact_digest for item in tasks if item.split == "train"}
        heldout_artifacts = {item.artifact_digest for item in tasks if item.split == "heldout"}
        train_evaluators = {item.evaluator_digest for item in tasks if item.split == "train"}
        heldout_evaluators = {item.evaluator_digest for item in tasks if item.split == "heldout"}
        train_controller_sources = {
            controller_evaluator_digest(item.gates)
            for item in tasks if item.split == "train"
        }
        heldout_controller_sources = {
            controller_evaluator_digest(item.gates)
            for item in tasks if item.split == "heldout"
        }
        train_bundles = {
            item.evaluator_bundle_digest for item in tasks if item.split == "train"
        }
        heldout_bundles = {
            item.evaluator_bundle_digest for item in tasks if item.split == "heldout"
        }
        if train_artifacts & heldout_artifacts:
            raise ValueError("train and heldout task artifact commitments must be disjoint")
        if (
            train_evaluators & heldout_evaluators
            or train_bundles & heldout_bundles
            or train_controller_sources & heldout_controller_sources
        ):
            raise ValueError("train and heldout evaluator commitments must be disjoint")
        object.__setattr__(self, "minimum_aggregate_delta", _finite(
            self.minimum_aggregate_delta, "minimum aggregate delta", minimum=0.0,
        ))
        object.__setattr__(self, "maximum_variance", _finite(
            self.maximum_variance, "maximum variance", minimum=0.0,
        ))

    @property
    def backend_argv_digest(self) -> str:
        return _digest([
            {"split": item.split, "task": item.task_id, "argv": list(item.mission_argv)}
            for item in self.tasks
        ])

    @property
    def backend_profile_digest(self) -> str:
        return _digest({
            "profile": self.backend_profile,
            "argv_digest": self.backend_argv_digest,
            "resource_budget": dict(self.resource_budget),
        })

    @property
    def train_suite(self) -> tuple[str, ...]:
        return tuple(item.task_id for item in self.tasks if item.split == "train")

    @property
    def heldout_suite(self) -> tuple[str, ...]:
        return tuple(item.task_id for item in self.tasks if item.split == "heldout")

    @property
    def budget(self) -> Mapping[str, float | int]:
        return self.search_budget

    @property
    def has_immutable_matrix(self) -> bool:
        return True

    def to_dict(self) -> dict[str, object]:
        return {
            "schema": self.schema,
            "baseline_digest": self.baseline_digest,
            "proposal_digest": self.proposal_digest,
            "tasks": [item.to_dict() for item in self.tasks],
            "seeds": list(self.seeds),
            "search_budget": dict(self.search_budget),
            "resource_budget": dict(self.resource_budget),
            "backend": {
                "profile": self.backend_profile,
                "argv_digest": self.backend_argv_digest,
                "profile_digest": self.backend_profile_digest,
            },
            "thresholds": {
                "minimum_aggregate_delta": self.minimum_aggregate_delta,
                "maximum_variance": self.maximum_variance,
            },
        }

    @classmethod
    def from_dict(cls, value: object) -> "PromotableStrategyContract":
        data = _mapping(value, "promotable strategy contract")
        _exact_fields(data, {
            "schema", "baseline_digest", "proposal_digest", "tasks", "seeds",
            "search_budget", "resource_budget", "backend", "thresholds",
        }, "promotable strategy contract")
        backend = _mapping(data["backend"], "strategy backend")
        _exact_fields(backend, {"profile", "argv_digest", "profile_digest"}, "strategy backend")
        thresholds = _mapping(data["thresholds"], "strategy thresholds")
        _exact_fields(
            thresholds, {"minimum_aggregate_delta", "maximum_variance"}, "strategy thresholds",
        )
        contract = cls(
            schema=data["schema"],
            baseline_digest=data["baseline_digest"],
            proposal_digest=data["proposal_digest"],
            tasks=tuple(StrategyTaskSpec.from_dict(item) for item in data["tasks"]),
            seeds=tuple(data["seeds"]),
            search_budget=data["search_budget"],
            resource_budget=data["resource_budget"],
            backend_profile=backend["profile"],
            minimum_aggregate_delta=thresholds["minimum_aggregate_delta"],
            maximum_variance=thresholds["maximum_variance"],
        )
        if (backend["argv_digest"] != contract.backend_argv_digest
                or backend["profile_digest"] != contract.backend_profile_digest):
            raise ValueError("strategy backend profile or argv digest mismatch")
        return contract

    def digest(self) -> str:
        return _digest(self.to_dict())


@dataclass(frozen=True, slots=True)
class PairedStrategyResult:
    split: str
    task: str
    seed: int
    budget: Mapping[str, float | int]
    baseline_score: float
    proposal_score: float
    required_gate_regression: bool
    proof_verified: bool
    clean_replay: bool

    def __post_init__(self) -> None:
        if self.split not in {"train", "heldout"}:
            raise ValueError("paired result split must be train or heldout")
        if not isinstance(self.task, str) or not self.task:
            raise ValueError("paired result task must be a non-empty string")
        object.__setattr__(self, "seed", _integer(self.seed, "paired result seed", minimum=0))
        object.__setattr__(self, "budget", _freeze_budget(self.budget))
        object.__setattr__(self, "baseline_score", _finite(self.baseline_score, "baseline score"))
        object.__setattr__(self, "proposal_score", _finite(self.proposal_score, "proposal score"))
        for name in ("required_gate_regression", "proof_verified", "clean_replay"):
            if not isinstance(getattr(self, name), bool):
                raise ValueError(f"{name} must be a boolean")

    @property
    def cell(self) -> tuple[str, str, int]:
        return self.split, self.task, self.seed

    @property
    def delta(self) -> float:
        return self.proposal_score - self.baseline_score

    def to_dict(self) -> dict[str, object]:
        return {
            "split": self.split,
            "task": self.task,
            "seed": self.seed,
            "budget": dict(self.budget),
            "baseline_score": self.baseline_score,
            "proposal_score": self.proposal_score,
            "required_gate_regression": self.required_gate_regression,
            "proof_verified": self.proof_verified,
            "clean_replay": self.clean_replay,
        }

    @classmethod
    def from_dict(cls, value: object) -> "PairedStrategyResult":
        data = _mapping(value, "paired strategy result")
        fields = {
            "split", "task", "seed", "budget", "baseline_score", "proposal_score",
            "required_gate_regression", "proof_verified", "clean_replay",
        }
        _exact_fields(data, fields, "paired strategy result")
        return cls(**dict(data))


@dataclass(frozen=True, slots=True)
class StrategyVerdict:
    decision: Decision
    reason: str
    aggregate_delta: float | None
    variance: float | None
    evaluation_digest: str


@dataclass(frozen=True, slots=True)
class DeterministicStrategyExecutor:
    """Capability token for the controller's fixed local command execution path."""

    profile: str = "trusted-local-command/2"

    def __post_init__(self) -> None:
        if self.profile != "trusted-local-command/2":
            raise ValueError("unsupported deterministic strategy executor profile")


@dataclass(frozen=True, slots=True)
class StrategyEvaluation:
    baseline_digest: str
    proposal_digest: str
    contract_digest: str
    results: tuple[PairedStrategyResult, ...]
    schema: str = EVALUATION_SCHEMA
    run_manifest_digest: str | None = None

    def __post_init__(self) -> None:
        if self.schema not in {EVALUATION_SCHEMA, PROMOTABLE_EVALUATION_SCHEMA}:
            raise ValueError("strategy evaluation schema is unsupported")
        _valid_digest(self.baseline_digest, "baseline strategy digest")
        _valid_digest(self.proposal_digest, "proposal strategy digest")
        _valid_digest(self.contract_digest, "evaluation contract digest")
        if isinstance(self.results, (str, bytes)) or not isinstance(self.results, Sequence):
            raise ValueError("strategy evaluation results must be an array")
        results = tuple(self.results)
        if not all(isinstance(result, PairedStrategyResult) for result in results):
            raise ValueError("strategy evaluation results must be paired result objects")
        if self.schema == PROMOTABLE_EVALUATION_SCHEMA:
            _valid_digest(self.run_manifest_digest, "strategy run manifest digest")
        elif self.run_manifest_digest is not None:
            raise ValueError("legacy strategy evaluation cannot bind a run manifest")
        object.__setattr__(self, "results", results)

    def to_dict(self) -> dict[str, object]:
        document: dict[str, object] = {
            "schema": self.schema,
            "baseline_digest": self.baseline_digest,
            "proposal_digest": self.proposal_digest,
            "contract_digest": self.contract_digest,
            "results": [result.to_dict() for result in self.results],
        }
        if self.schema == PROMOTABLE_EVALUATION_SCHEMA:
            document["run_manifest_digest"] = self.run_manifest_digest
        return document

    @classmethod
    def from_dict(cls, value: object) -> "StrategyEvaluation":
        data = _mapping(value, "strategy evaluation")
        schema = data.get("schema")
        fields = {"schema", "baseline_digest", "proposal_digest", "contract_digest", "results"}
        if schema == PROMOTABLE_EVALUATION_SCHEMA:
            fields.add("run_manifest_digest")
        _exact_fields(data, fields, "strategy evaluation")
        results = data["results"]
        if isinstance(results, (str, bytes)) or not isinstance(results, Sequence):
            raise ValueError("strategy evaluation results must be an array")
        return cls(
            schema=data["schema"],
            baseline_digest=data["baseline_digest"],
            proposal_digest=data["proposal_digest"],
            contract_digest=data["contract_digest"],
            results=tuple(PairedStrategyResult.from_dict(item) for item in results),
            run_manifest_digest=data.get("run_manifest_digest"),
        )

    def digest(self) -> str:
        return _digest(self.to_dict())

    def verdict(
        self,
        contract: StrategyEvaluationContract | PromotableStrategyContract,
    ) -> StrategyVerdict:
        if not isinstance(contract, (StrategyEvaluationContract, PromotableStrategyContract)):
            raise TypeError("contract must be a strategy evaluation contract")
        evaluation_digest = self.digest()

        def result(decision: Decision, reason: str, aggregate: float | None = None,
                   variance: float | None = None) -> StrategyVerdict:
            return StrategyVerdict(decision, reason, aggregate, variance, evaluation_digest)

        if not contract.has_immutable_matrix:
            return result(Decision.INCONCLUSIVE, "immutable train/heldout suite, seeds, and budget are required")
        if self.contract_digest != contract.digest():
            return result(Decision.INCONCLUSIVE, "evaluation contract digest mismatch")
        if isinstance(contract, PromotableStrategyContract) and (
            self.schema != PROMOTABLE_EVALUATION_SCHEMA
            or self.baseline_digest != contract.baseline_digest
            or self.proposal_digest != contract.proposal_digest
        ):
            return result(Decision.INCONCLUSIVE, "promotable evaluation strategy binding mismatch")
        if self.baseline_digest == self.proposal_digest:
            return result(Decision.INCONCLUSIVE, "baseline and proposal digests must differ")
        expected = {
            (split, task, seed)
            for split, tasks in (("train", contract.train_suite), ("heldout", contract.heldout_suite))
            for task in tasks
            for seed in contract.seeds
        }
        cells = [item.cell for item in self.results]
        if len(cells) != len(set(cells)) or set(cells) != expected:
            return result(Decision.INCONCLUSIVE, "paired evaluation matrix is missing, duplicated, or extra")
        if any(dict(item.budget) != dict(contract.budget) for item in self.results):
            return result(Decision.INCONCLUSIVE, "paired evaluation budget mismatch")
        if any(not item.proof_verified or not item.clean_replay for item in self.results):
            return result(Decision.INCONCLUSIVE, "proof verification and clean replay are required")
        deltas = [item.delta for item in self.results]
        aggregate = sum(deltas) / len(deltas)
        variance = sum((delta - aggregate) ** 2 for delta in deltas) / len(deltas)
        if any(item.required_gate_regression for item in self.results):
            return result(Decision.FAIL, "required gate regression", aggregate, variance)
        if aggregate < contract.minimum_aggregate_delta:
            return result(Decision.FAIL, "minimum aggregate delta was not met", aggregate, variance)
        if variance > contract.maximum_variance:
            return result(Decision.FAIL, "maximum variance was exceeded", aggregate, variance)
        return result(Decision.PASS, "paired strategy evaluation passed", aggregate, variance)


class _ControllerChildAuthority:
    __slots__ = ()


_CONTROLLER_CHILD_AUTHORITY = _ControllerChildAuthority()


class StrategyStore:
    """Filesystem store with immutable pack bodies and an atomic active pointer."""

    def __init__(self, workspace: Path | str, *, config: Mapping[str, Any] | None = None):
        self.workspace = Path(workspace).resolve()
        self.config = config
        self.root = self.workspace / ".autorsi" / "strategies"
        self.proposals = self.root / "proposals"
        self.snapshots = self.root / "snapshots"
        self.evaluations = self.root / "evaluations"
        self.evaluation_receipts = self.root / "evaluation-receipts"
        self.promotion_authorities = self.root / "promotion-authorities"
        self.contracts = self.root / "contracts"
        self.cell_receipts = self.root / "cell-receipts"
        self.run_manifests = self.root / "run-manifests"
        self.run_workspaces = self.root / "run-workspaces"
        self.evaluator_bundles = (
            self.workspace / ".autorsi" / "strategy" / "evaluator-bundles"
        )
        self.contract_path = self.root / "evaluation-contract.json"
        self.active_path = self.root / "active.json"
        self.history_path = self.root / "history.jsonl"
        self.transition_path = self.root / "transition.json"
        self.lock_path = self.root / ".lock"

    def _ensure_layout(self) -> None:
        self.workspace.mkdir(parents=True, exist_ok=True)
        paths = (
            self.workspace / ".autorsi", self.root, self.proposals, self.snapshots,
            self.evaluations, self.evaluation_receipts, self.promotion_authorities,
            self.contracts,
            self.cell_receipts, self.run_manifests, self.run_workspaces,
            self.evaluator_bundles,
        )
        for path in paths:
            if path.is_symlink():
                raise ValueError(f"strategy store directory is a symlink: {path}")
            path.mkdir(parents=True, exist_ok=True)
            if not path.is_dir():
                raise ValueError(f"strategy store path is not a directory: {path}")
        if (self.history_path.is_symlink() or self.lock_path.is_symlink()
                or self.transition_path.is_symlink()):
            raise ValueError("strategy store metadata must not be symlinked")
        self.history_path.touch(exist_ok=True)
        self.lock_path.touch(exist_ok=True)

    @contextmanager
    def _locked(self) -> Iterator[None]:
        self._ensure_layout()
        with self.lock_path.open("r+") as stream:
            fcntl.flock(stream.fileno(), fcntl.LOCK_EX)
            try:
                self._recover_transition_locked()
                yield
            finally:
                fcntl.flock(stream.fileno(), fcntl.LOCK_UN)

    @staticmethod
    def _fsync_directory(path: Path) -> None:
        descriptor = os.open(path, os.O_RDONLY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)

    def _atomic_write(self, path: Path, content: bytes, *, read_only: bool = False) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        descriptor, temporary_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
        temporary = Path(temporary_name)
        try:
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(content)
                stream.flush()
                os.fsync(stream.fileno())
            if read_only:
                temporary.chmod(0o444)
            os.replace(temporary, path)
            self._fsync_directory(path.parent)
        finally:
            if temporary.exists():
                temporary.unlink()

    def _write_immutable(self, path: Path, content: bytes) -> bool:
        if path.is_symlink():
            raise ValueError(f"immutable strategy path is a symlink: {path}")
        if path.exists():
            metadata = path.stat()
            if (
                not path.is_file()
                or metadata.st_nlink != 1
                or stat.S_IMODE(metadata.st_mode) != 0o444
                or path.read_bytes() != content
            ):
                raise ValueError(f"immutable strategy artifact is invalid: {path.name}")
            return False
        self._atomic_write(path, content, read_only=True)
        return True

    def _append_history(self, record: Mapping[str, object]) -> None:
        if self.history_path.is_symlink() or not self.history_path.is_file():
            raise ValueError("strategy history is not a regular file")
        payload = (
            dict(record)
            if "at" in record
            else {**record, "at": datetime.now(UTC).isoformat()}
        )
        records, _ = self._history_records()
        content = b"".join(_canonical(item) + b"\n" for item in (*records, payload))
        self._atomic_write(self.history_path, content)

    def _history_records(self) -> tuple[tuple[Mapping[str, Any], ...], bool]:
        """Parse framed records, ignoring only a non-newline-terminated final tail."""
        if self.history_path.is_symlink() or not self.history_path.is_file():
            raise ValueError("strategy history is not a regular file")
        content = self.history_path.read_bytes()
        pieces = content.split(b"\n")
        if content.endswith(b"\n"):
            pieces.pop()
            torn_tail = False
        else:
            tail = pieces.pop()
            torn_tail = bool(tail)
        records: list[Mapping[str, Any]] = []
        for raw in pieces:
            if not raw:
                raise ValueError("strategy history contains an empty middle record")
            try:
                text = raw.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise ValueError("strategy history contains invalid UTF-8") from exc
            records.append(
                _mapping(_strict_json(text, "strategy history record"), "strategy history record")
            )
        return tuple(records), torn_tail

    def _history_has_transaction(self, transaction: str) -> bool:
        records, _ = self._history_records()
        return any(record.get("transaction") == transaction for record in records)

    def _recover_transition_locked(self) -> None:
        """Finish one durable pointer/history intent exactly once after interruption."""
        if not self.transition_path.exists():
            return
        if self.transition_path.is_symlink() or not self.transition_path.is_file():
            raise ValueError("strategy transition journal is invalid")
        raw_journal = self.transition_path.read_bytes()
        try:
            journal_text = raw_journal.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError("strategy transition journal is not UTF-8") from exc
        document = _mapping(
            _strict_json(journal_text, "strategy transition journal"),
            "strategy transition journal",
        )
        if raw_journal != _canonical(document) + b"\n":
            raise ValueError("strategy transition journal is not canonical")
        schema = document.get("schema")
        journal_fields = {
            "schema", "nonce", "transaction", "from", "to", "preimages", "history",
        }
        if schema == PROMOTE_TRANSITION_SCHEMA:
            journal_fields.add("promotion_authority")
        _exact_fields(document, journal_fields, "strategy transition journal")
        if schema not in {TRANSITION_SCHEMA, PROMOTE_TRANSITION_SCHEMA}:
            raise ValueError("strategy transition journal schema is invalid")
        nonce = document["nonce"]
        if (
            not isinstance(nonce, str)
            or len(nonce) != 32
            or any(character not in "0123456789abcdef" for character in nonce)
        ):
            raise ValueError("strategy transition nonce is invalid")
        transaction = _valid_digest(document["transaction"], "strategy transition transaction")
        source = _valid_digest(document["from"], "strategy transition source")
        target = _valid_digest(document["to"], "strategy transition target")
        preimages = _mapping(document["preimages"], "strategy transition preimages")
        _exact_fields(
            preimages,
            {
                "active_pointer_sha256",
                "history_sha256",
                "source_snapshot_sha256",
                "target_snapshot_sha256",
            },
            "strategy transition preimages",
        )
        for label, value in preimages.items():
            _valid_digest(value, f"strategy transition {label}")
        history = _mapping(document["history"], "strategy transition history")
        if history.get("transaction") != transaction:
            raise ValueError("strategy transition history binding mismatch")
        history_without_transaction = dict(history)
        history_without_transaction.pop("transaction", None)
        transaction_payload = {
            "nonce": nonce,
            "from": source,
            "to": target,
            "history": history_without_transaction,
            "preimages": dict(preimages),
        }
        if schema == PROMOTE_TRANSITION_SCHEMA:
            transaction_payload["promotion_authority"] = document[
                "promotion_authority"
            ]
        expected_transaction = _digest(transaction_payload)
        if transaction != expected_transaction:
            raise ValueError("strategy transition transaction digest mismatch")
        self._validate_transition_history(history, source=source, target=target)

        source_path = self._pack_path(self.snapshots, source)
        target_path = self._pack_path(self.snapshots, target)
        self._read_pack(source_path, source)
        self._read_pack(target_path, target)
        if hashlib.sha256(source_path.read_bytes()).hexdigest() != preimages[
            "source_snapshot_sha256"
        ]:
            raise ValueError("strategy transition source snapshot preimage mismatch")
        if hashlib.sha256(target_path.read_bytes()).hexdigest() != preimages[
            "target_snapshot_sha256"
        ]:
            raise ValueError("strategy transition target snapshot preimage mismatch")
        promotion_authority: str | None = None
        if history.get("action") == "promote":
            if schema != PROMOTE_TRANSITION_SCHEMA:
                raise ValueError("legacy transition journal cannot authorize promotion")
            promotion_authority = _valid_digest(
                document["promotion_authority"], "journal promotion authority",
            )
            if history.get("promotion_authority") != promotion_authority:
                raise ValueError("promotion journal/history authority binding mismatch")
            self._validate_promotion_authority_locked(
                promotion_authority,
                evaluation_digest=str(history["evaluation"]),
                source=source,
                target=target,
                reverify_evaluation=True,
            )
        elif schema != TRANSITION_SCHEMA:
            raise ValueError("promotion transition schema cannot authorize rollback")

        if self.active_path.is_symlink() or not self.active_path.is_file():
            raise ValueError("strategy transition active pointer is missing")
        active_bytes = self.active_path.read_bytes()
        active_document = _mapping(
            _strict_json(active_bytes.decode("utf-8"), "active strategy pointer"),
            "active strategy pointer",
        )
        _exact_fields(active_document, {"schema", "digest"}, "active strategy pointer")
        if active_document["schema"] != ACTIVE_SCHEMA:
            raise ValueError("active strategy pointer schema is invalid")
        active = _valid_digest(active_document.get("digest"), "active strategy digest")
        if active not in {source, target}:
            raise ValueError("strategy transition active pointer diverged from journal")
        source_pointer = _canonical({"schema": ACTIVE_SCHEMA, "digest": source}) + b"\n"
        target_pointer = _canonical({"schema": ACTIVE_SCHEMA, "digest": target}) + b"\n"
        if hashlib.sha256(source_pointer).hexdigest() != preimages[
            "active_pointer_sha256"
        ]:
            raise ValueError("strategy transition source pointer preimage mismatch")
        if active == source and active_bytes != source_pointer:
            raise ValueError("strategy transition active pointer preimage mismatch")
        if active == target and active_bytes != target_pointer:
            raise ValueError("strategy transition target pointer is not canonical")

        records, torn_tail = self._history_records()
        transaction_indexes = [
            index for index, record in enumerate(records)
            if record.get("transaction") == transaction
        ]
        if len(transaction_indexes) > 1:
            raise ValueError("strategy transition history transaction is duplicated")
        transaction_present = bool(transaction_indexes)
        if transaction_present:
            index = transaction_indexes[0]
            if index != len(records) - 1 or torn_tail or dict(records[index]) != dict(history):
                raise ValueError("strategy transition history record diverged from journal")
            prefix_records = records[:index]
        else:
            prefix_records = records
        history_prefix = b"".join(_canonical(item) + b"\n" for item in prefix_records)
        if hashlib.sha256(history_prefix).hexdigest() != preimages["history_sha256"]:
            raise ValueError("strategy transition history preimage mismatch")
        if active == source:
            self._atomic_write(self.active_path, target_pointer)
            if promotion_authority is not None:
                self._validate_promotion_authority_locked(
                    promotion_authority,
                    evaluation_digest=str(history["evaluation"]),
                    source=source,
                    target=target,
                    reverify_evaluation=True,
                )
        if not transaction_present:
            self._atomic_write(
                self.history_path,
                history_prefix + _canonical(history) + b"\n",
            )
            if promotion_authority is not None:
                self._validate_promotion_authority_locked(
                    promotion_authority,
                    evaluation_digest=str(history["evaluation"]),
                    source=source,
                    target=target,
                    reverify_evaluation=True,
                )
        if promotion_authority is not None:
            self._validate_promotion_authority_locked(
                promotion_authority,
                evaluation_digest=str(history["evaluation"]),
                source=source,
                target=target,
                reverify_evaluation=True,
            )
        self.transition_path.unlink()
        self._fsync_directory(self.transition_path.parent)

    @staticmethod
    def _validate_transition_history(
        history: Mapping[str, object], *, source: str, target: str,
    ) -> None:
        action = history.get("action")
        if action == "promote":
            expected_fields = {
                "action", "from", "to", "evaluation", "promotion_authority",
                "at", "transaction",
            }
            authority = history.get("evaluation")
            if not isinstance(authority, str) or not authority:
                raise ValueError("strategy promote history evaluation is invalid")
            _valid_digest(
                history.get("promotion_authority"),
                "strategy promote history authority",
            )
        elif action == "rollback":
            expected_fields = {"action", "from", "to", "reason", "at", "transaction"}
            reason = history.get("reason")
            if not isinstance(reason, str) or not reason.strip() or reason != reason.strip():
                raise ValueError("strategy rollback history reason is invalid")
        else:
            raise ValueError("strategy transition history action is invalid")
        _exact_fields(history, expected_fields, "strategy transition history")
        if history.get("from") != source or history.get("to") != target:
            raise ValueError("strategy transition history endpoints contradict journal")
        at = history.get("at")
        if not isinstance(at, str) or not at:
            raise ValueError("strategy transition history timestamp is invalid")
        try:
            parsed_at = datetime.fromisoformat(at)
        except ValueError as exc:
            raise ValueError("strategy transition history timestamp is invalid") from exc
        if parsed_at.tzinfo is None:
            raise ValueError("strategy transition history timestamp must be timezone-aware")

    def _transition_locked(
        self,
        *,
        source: str,
        target: str,
        history: Mapping[str, object],
        promotion_authority: str | None = None,
    ) -> None:
        source = _valid_digest(source, "strategy transition source")
        target = _valid_digest(target, "strategy transition target")
        if self._active_digest_locked() != source:
            raise ValueError("strategy transition source is not active")
        source_pointer = _canonical({"schema": ACTIVE_SCHEMA, "digest": source}) + b"\n"
        if self.active_path.read_bytes() != source_pointer:
            raise ValueError("strategy transition source pointer is not canonical")
        source_path = self._pack_path(self.snapshots, source)
        target_path = self._pack_path(self.snapshots, target)
        self._read_pack(source_path, source)
        self._read_pack(target_path, target)
        history_payload = dict(history)
        action = history_payload.get("action")
        if action == "promote":
            if promotion_authority is None:
                raise ValueError("strategy promote transition requires sealed authority")
            promotion_authority = _valid_digest(
                promotion_authority, "strategy transition promotion authority",
            )
            evaluation_digest = _valid_digest(
                history_payload.get("evaluation"), "strategy promote history evaluation",
            )
            history_payload["promotion_authority"] = promotion_authority
            self._validate_promotion_authority_locked(
                promotion_authority,
                evaluation_digest=evaluation_digest,
                source=source,
                target=target,
                reverify_evaluation=True,
            )
        elif promotion_authority is not None:
            raise ValueError("rollback transition cannot carry promotion authority")
        history_without_transaction = {
            **history_payload, "at": datetime.now(UTC).isoformat(),
        }
        preimages = {
            "active_pointer_sha256": hashlib.sha256(source_pointer).hexdigest(),
            "history_sha256": hashlib.sha256(self.history_path.read_bytes()).hexdigest(),
            "source_snapshot_sha256": hashlib.sha256(source_path.read_bytes()).hexdigest(),
            "target_snapshot_sha256": hashlib.sha256(target_path.read_bytes()).hexdigest(),
        }
        nonce = uuid.uuid4().hex
        transaction_payload = {
            "nonce": nonce,
            "from": source,
            "to": target,
            "history": history_without_transaction,
            "preimages": preimages,
        }
        if promotion_authority is not None:
            transaction_payload["promotion_authority"] = promotion_authority
        transaction = _digest(transaction_payload)
        history_record = {**history_without_transaction, "transaction": transaction}
        self._validate_transition_history(history_record, source=source, target=target)
        journal = {
            "schema": (
                PROMOTE_TRANSITION_SCHEMA
                if promotion_authority is not None
                else TRANSITION_SCHEMA
            ),
            "nonce": nonce,
            "transaction": transaction,
            "from": source,
            "to": target,
            "preimages": preimages,
            "history": history_record,
        }
        if promotion_authority is not None:
            journal["promotion_authority"] = promotion_authority
        self._atomic_write(self.transition_path, _canonical(journal) + b"\n")
        if promotion_authority is not None:
            self._validate_promotion_authority_locked(
                promotion_authority,
                evaluation_digest=str(history_record["evaluation"]),
                source=source,
                target=target,
                reverify_evaluation=True,
            )
        self._atomic_write(
            self.active_path,
            _canonical({"schema": ACTIVE_SCHEMA, "digest": target}) + b"\n",
        )
        if promotion_authority is not None:
            self._validate_promotion_authority_locked(
                promotion_authority,
                evaluation_digest=str(history_record["evaluation"]),
                source=source,
                target=target,
                reverify_evaluation=True,
            )
        self._append_history(history_record)
        if promotion_authority is not None:
            self._validate_promotion_authority_locked(
                promotion_authority,
                evaluation_digest=str(history_record["evaluation"]),
                source=source,
                target=target,
                reverify_evaluation=True,
            )
            self._validate_promotion_authority_locked(
                promotion_authority,
                evaluation_digest=str(history_record["evaluation"]),
                source=source,
                target=target,
                reverify_evaluation=True,
            )
        self.transition_path.unlink()
        self._fsync_directory(self.transition_path.parent)

    def _configured_search(self) -> Mapping[str, Any]:
        if self.config is not None:
            data = _mapping(self.config, "workspace config")
        else:
            config_path = self.workspace / "helix.json"
            if not config_path.is_file() or config_path.is_symlink():
                return {}
            parsed = _strict_json(config_path.read_text(encoding="utf-8"), "workspace config")
            data = _mapping(parsed, "workspace config")
        search = data.get("search", {})
        return _mapping(search, "workspace search config")

    def _default_pack(self) -> StrategyPack:
        search = self._configured_search()
        return StrategyPack.default(
            target_score=search.get("target_score", 1.0),
            patience=search.get("patience", 5),
        )

    def _pack_path(self, directory: Path, digest: str) -> Path:
        return directory / f"{_valid_digest(digest, 'strategy digest')}.json"

    def _read_pack(self, path: Path, expected_digest: str) -> StrategyPack:
        if path.is_symlink():
            raise ValueError(f"strategy pack is a symlink: {path.name}")
        metadata = path.stat()
        if not path.is_file() or metadata.st_nlink != 1:
            raise ValueError(f"strategy pack is not a regular controller-owned file: {path.name}")
        if stat.S_IMODE(metadata.st_mode) != 0o444:
            raise ValueError(f"strategy pack mode mismatch: {path.name}")
        pack = StrategyPack.from_json(path.read_text(encoding="utf-8"))
        if pack.digest() != expected_digest:
            raise ValueError(f"strategy pack digest mismatch: {path.name}")
        if path.read_bytes() != pack.canonical_bytes():
            raise ValueError(f"strategy pack is not canonical: {path.name}")
        return pack

    def _active_digest_locked(self) -> str:
        if self.active_path.is_symlink():
            raise ValueError("active strategy pointer is a symlink")
        if not self.active_path.exists():
            pack = self._default_pack()
            digest = pack.digest()
            self._write_immutable(self._pack_path(self.snapshots, digest), pack.canonical_bytes())
            self._atomic_write(
                self.active_path,
                _canonical({"schema": ACTIVE_SCHEMA, "digest": digest}) + b"\n",
            )
            self._append_history({"action": "bootstrap", "to": digest})
            return digest
        if not self.active_path.is_file() or self.active_path.stat().st_nlink != 1:
            raise ValueError("active strategy pointer is not a regular file")
        data = _mapping(
            _strict_json(self.active_path.read_text(encoding="utf-8"), "active strategy pointer"),
            "active strategy pointer",
        )
        _exact_fields(data, {"schema", "digest"}, "active strategy pointer")
        if data["schema"] != ACTIVE_SCHEMA:
            raise ValueError("active strategy pointer schema is invalid")
        return _valid_digest(data["digest"], "active strategy digest")

    def load_active(self) -> StrategyPack:
        with self._locked():
            digest = self._active_digest_locked()
            return self._read_pack(self._pack_path(self.snapshots, digest), digest)

    def active_digest(self) -> str:
        with self._locked():
            digest = self._active_digest_locked()
            self._read_pack(self._pack_path(self.snapshots, digest), digest)
            return digest

    def load_snapshot(self, digest: str) -> StrategyPack:
        """Load one historical controller-owned strategy without consulting the active pointer."""
        with self._locked():
            return self._read_pack(self._pack_path(self.snapshots, digest), digest)

    def install_task_artifact(self, source: Path | str) -> str:
        """Freeze one task source tree with the existing artifact authority."""
        from .store import WorkspaceStore

        manifest = WorkspaceStore(self.workspace).freeze_artifact("strategy-task", source)
        return _valid_digest(manifest.get("digest"), "strategy task artifact digest")

    def evaluator_bundle_digest(
        self,
        artifact_digest: str,
        evaluator_paths: Sequence[str],
    ) -> str:
        """Commit only declared, regular evaluator files inside a frozen task artifact."""
        from .store import WorkspaceStore

        paths = _safe_relative_paths(evaluator_paths, "strategy evaluator paths")
        WorkspaceStore(self.workspace).validate_frozen_artifact(artifact_digest)
        tree = self.workspace / ".autorsi" / "artifacts" / artifact_digest / "tree"
        return _bundle_digest_from_tree(tree, paths)

    @staticmethod
    def _evaluator_bundle_manifest(task: StrategyTaskSpec) -> dict[str, object]:
        return {
            "schema": "autorsi-materialized-evaluator-bundle/1",
            "bundle_digest": task.evaluator_bundle_digest,
            "bundle_root": _evaluator_bundle_root(task.evaluator_paths).as_posix(),
            "evaluator_paths": list(task.evaluator_paths),
        }

    def _validated_evaluator_bundle_locked(self, task: StrategyTaskSpec) -> Path:
        destination = self.evaluator_bundles / task.evaluator_bundle_digest
        manifest_path = destination / "manifest.json"
        tree = destination / "tree"
        if (
            destination.is_symlink()
            or not destination.is_dir()
            or manifest_path.is_symlink()
            or not manifest_path.is_file()
            or tree.is_symlink()
            or not tree.is_dir()
            or {path.name for path in destination.iterdir()} != {"manifest.json", "tree"}
        ):
            raise ValueError("sealed strategy evaluator bundle structure is invalid")
        expected_manifest = self._evaluator_bundle_manifest(task)
        expected_bytes = _canonical(expected_manifest) + b"\n"
        if (
            manifest_path.stat(follow_symlinks=False).st_nlink != 1
            or manifest_path.read_bytes() != expected_bytes
        ):
            raise ValueError("sealed strategy evaluator bundle manifest mismatch")
        for path in (destination, manifest_path, tree, *destination.rglob("*")):
            if path.is_symlink() or path.stat(follow_symlinks=False).st_mode & 0o222:
                raise ValueError("sealed strategy evaluator bundle is not read-only")
        if _bundle_digest_from_tree(tree, task.evaluator_paths) != task.evaluator_bundle_digest:
            raise ValueError("sealed strategy evaluator bundle content mismatch")
        return tree

    def _materialize_evaluator_bundle_locked(self, task: StrategyTaskSpec) -> Path:
        from .store import WorkspaceStore

        destination = self.evaluator_bundles / task.evaluator_bundle_digest
        if destination.exists() or destination.is_symlink():
            return self._validated_evaluator_bundle_locked(task)
        artifact_tree = (
            self.workspace / ".autorsi" / "artifacts" / task.artifact_digest / "tree"
        )
        if _bundle_digest_from_tree(
            artifact_tree, task.evaluator_paths,
        ) != task.evaluator_bundle_digest:
            raise ValueError("strategy evaluator bundle digest mismatch before sealing")
        relative_root = _evaluator_bundle_root(task.evaluator_paths)
        staging = Path(tempfile.mkdtemp(
            prefix=f".{task.evaluator_bundle_digest}.",
            dir=self.evaluator_bundles,
        ))
        try:
            shutil.copytree(
                artifact_tree / relative_root,
                staging / "tree" / relative_root,
            )
            self._atomic_write(
                staging / "manifest.json",
                _canonical(self._evaluator_bundle_manifest(task)) + b"\n",
            )
            if _bundle_digest_from_tree(
                staging / "tree", task.evaluator_paths,
            ) != task.evaluator_bundle_digest:
                raise ValueError("staged strategy evaluator bundle digest mismatch")
            for path in sorted(staging.rglob("*"), key=lambda item: len(item.parts), reverse=True):
                if not path.is_symlink():
                    path.chmod(path.stat(follow_symlinks=False).st_mode & 0o555)
            (staging / "manifest.json").chmod(0o444)
            os.replace(staging, destination)
            destination.chmod(0o555)
            self._fsync_directory(self.evaluator_bundles)
        except BaseException:
            if staging.exists():
                WorkspaceStore._remove_tree(staging)
            raise
        return self._validated_evaluator_bundle_locked(task)

    def install_contract(
        self,
        contract: StrategyEvaluationContract | PromotableStrategyContract,
    ) -> str:
        """Install a legacy audit contract or a content-addressed promotable contract."""
        if not isinstance(contract, (StrategyEvaluationContract, PromotableStrategyContract)):
            raise TypeError("contract must be a strategy evaluation contract")
        content = _canonical(contract.to_dict())
        with self._locked():
            if isinstance(contract, StrategyEvaluationContract):
                self._write_immutable(self.contract_path, content)
            else:
                active = self._active_digest_locked()
                if contract.baseline_digest != active:
                    raise ValueError("promotable contract baseline is not the current active strategy")
                self._read_pack(
                    self._pack_path(self.proposals, contract.proposal_digest),
                    contract.proposal_digest,
                )
                self._validate_contract_tasks_locked(contract, materialize=True)
                self._write_immutable(self.contracts / f"{contract.digest()}.json", content)
        return contract.digest()

    def load_contract(
        self,
        digest: str | None = None,
    ) -> StrategyEvaluationContract | PromotableStrategyContract:
        with self._locked():
            if digest is not None:
                return self._read_promotable_contract_locked(digest)
            path = self.contract_path
            if path.is_symlink() or not path.is_file():
                raise ValueError("immutable strategy evaluation contract is missing")
            metadata = path.stat()
            if metadata.st_nlink != 1 or stat.S_IMODE(metadata.st_mode) != 0o444:
                raise ValueError("immutable strategy evaluation contract is invalid")
            value = _strict_json(path.read_text(encoding="utf-8"), "strategy evaluation contract")
            contract = StrategyEvaluationContract.from_dict(value)
            if path.read_bytes() != _canonical(contract.to_dict()):
                raise ValueError("strategy evaluation contract is not canonical")
            return contract

    def _read_promotable_contract_locked(self, digest: str) -> PromotableStrategyContract:
        path = self.contracts / f"{_valid_digest(digest, 'strategy contract digest')}.json"
        if path.is_symlink() or not path.is_file():
            raise ValueError("promotable strategy evaluation contract is missing")
        metadata = path.stat()
        if metadata.st_nlink != 1 or stat.S_IMODE(metadata.st_mode) != 0o444:
            raise ValueError("promotable strategy evaluation contract is invalid")
        document = _strict_json(path.read_text(encoding="utf-8"), "promotable strategy contract")
        contract = PromotableStrategyContract.from_dict(document)
        if contract.digest() != digest or path.read_bytes() != _canonical(contract.to_dict()):
            raise ValueError("promotable strategy evaluation contract digest mismatch")
        return contract

    def _validate_contract_tasks_locked(
        self,
        contract: PromotableStrategyContract,
        *,
        materialize: bool = False,
    ) -> None:
        from .store import WorkspaceStore

        artifacts = WorkspaceStore(self.workspace)
        for task in contract.tasks:
            artifacts.validate_frozen_artifact(task.artifact_digest)
            bundle = self.evaluator_bundle_digest(
                task.artifact_digest, task.evaluator_paths,
            )
            if bundle != task.evaluator_bundle_digest:
                raise ValueError("strategy evaluator bundle digest mismatch")
            if trusted_evaluator_digest(
                task.gates, task.evaluator_paths, bundle,
            ) != task.evaluator_digest:
                raise ValueError("strategy evaluator digest mismatch")
            if materialize:
                self._materialize_evaluator_bundle_locked(task)
            else:
                self._validated_evaluator_bundle_locked(task)

    @staticmethod
    def _resolved_task_gates(
        task: StrategyTaskSpec, *, max_timeout: float | None = None,
    ) -> tuple[object, ...]:
        from .models import GateSpec

        resolved: list[GateSpec] = []
        for gate in task.gates:
            argv = list(gate.argv)
            if argv[0] == "{python}":
                argv = [
                    str(task.evaluator_runtime["executable"]),
                    "-I",
                    "-c",
                    _SEALED_EVALUATOR_BOOTSTRAP,
                    argv[1],
                ]
            resolved.append(GateSpec(
                gate.name,
                tuple(argv),
                timeout=(
                    gate.timeout
                    if max_timeout is None
                    else min(gate.timeout, max_timeout)
                ),
                cwd=gate.cwd,
                weight=gate.weight,
                required=gate.required,
            ))
        return tuple(resolved)

    @staticmethod
    def _contract_gate_timeout(contract: PromotableStrategyContract) -> float:
        return min(
            float(contract.resource_budget["wall_time_seconds"]),
            float(contract.search_budget["max_wall_time_seconds"]),
        )

    def _seed_fresh_controller_child(
        self,
        child: Path | str,
        pack: StrategyPack,
        expected_digest: str,
        run_id: str,
        authority: object,
    ) -> None:
        """Seed one fresh child created by this controller run; never mutate this root."""
        if authority is not _CONTROLLER_CHILD_AUTHORITY:
            raise TypeError("controller child seeding authority is required")
        if (
            not isinstance(run_id, str)
            or len(run_id) != 32
            or any(character not in "0123456789abcdef" for character in run_id)
        ):
            raise ValueError("controller child run identity is invalid")
        unresolved_run_root = self.run_workspaces / run_id
        if unresolved_run_root.is_symlink() or not unresolved_run_root.is_dir():
            raise ValueError("controller strategy run root is not controller-owned")
        run_root = unresolved_run_root.resolve(strict=True)
        if run_root.parent != self.run_workspaces.resolve(strict=True):
            raise ValueError("controller strategy run root escapes controller storage")
        child_path = Path(child).resolve(strict=True)
        if child_path == self.workspace or child_path.parent != run_root:
            raise ValueError("controller strategy may be seeded only into its fresh run child")
        if pack.digest() != _valid_digest(expected_digest, "pinned strategy digest"):
            raise ValueError("pinned strategy pack digest mismatch")
        child_store = StrategyStore(child_path)
        with child_store._locked():
            if (
                child_store.active_path.exists()
                or child_store.history_path.read_bytes()
                or any(child_store.snapshots.iterdir())
            ):
                raise ValueError("controller strategy child is not fresh")
            child_store._write_immutable(
                child_store._pack_path(child_store.snapshots, expected_digest),
                pack.canonical_bytes(),
            )
            child_store._atomic_write(
                child_store.active_path,
                _canonical({"schema": ACTIVE_SCHEMA, "digest": expected_digest}) + b"\n",
            )
            child_store._append_history({
                "action": "controller-seed",
                "to": expected_digest,
                "run_id": run_id,
            })

    def record_evaluation(self, evaluation: StrategyEvaluation) -> str:
        """Reject caller-assembled verdict material; only controller runs have authority."""
        if not isinstance(evaluation, StrategyEvaluation):
            raise TypeError("evaluation must be a StrategyEvaluation")
        raise ValueError("controller-run evidence is required; caller receipt/score ingestion is disabled")

    def record_evaluation_from_receipts(
        self,
        proposal_digest: str,
        receipt_pairs: Sequence[Mapping[str, object]],
    ) -> str:
        del proposal_digest, receipt_pairs
        raise ValueError("caller-supplied strategy receipts are audit-only and never promotable")

    @staticmethod
    def _failed_coverage_attestation_ids(
        baseline: StrategyPack,
        proposal: StrategyPack,
        *,
        role: str,
        strategy_digest: str,
        candidates: Sequence[Mapping[str, object]],
    ) -> tuple[str, ...]:
        """Choose only failed candidates whose proof adds authoritative evidence.

        Proof-verified raw winners remain mandatory so paired scores and required-gate
        outcomes cannot disappear.  Other failed candidates are retained only when
        their exact proposal-field/operator authority has not already been proved.
        """
        if not isinstance(baseline, StrategyPack) or not isinstance(proposal, StrategyPack):
            raise TypeError("strategy attestation planning requires strategy packs")
        if role not in {"baseline", "proposal"}:
            raise ValueError("strategy attestation planning role is invalid")
        _valid_digest(strategy_digest, "strategy attestation planning digest")
        if isinstance(candidates, (str, bytes)) or not isinstance(candidates, Sequence):
            raise ValueError("strategy attestation planning candidates must be an array")

        changed_values = {
            field: _pack_field_values(proposal)[field]
            for field in _changed_pack_fields(baseline, proposal)
        }

        def expected_consumer(field: str) -> str:
            if field.startswith("operator_prompts."):
                return field.removeprefix("operator_prompts.")
            if field.startswith("retrieval."):
                return "retrieval"
            if field.startswith("selector_weights."):
                return "selection"
            if field.startswith("stopping."):
                return "stopping"
            raise ValueError(f"unknown strategy coverage field: {field}")

        def evaluation_for(candidate: Mapping[str, object]) -> Mapping[str, object]:
            return _mapping(
                candidate.get("evaluation"), "strategy attestation candidate evaluation",
            )

        def is_verified(candidate: Mapping[str, object]) -> bool:
            evaluation = evaluation_for(candidate)
            return (
                evaluation.get("verification_decision") == Decision.PASS.value
                and isinstance(evaluation.get("verification_receipt"), str)
                and bool(evaluation.get("verification_receipt"))
            )

        def authorities(candidate: Mapping[str, object]) -> set[tuple[str, ...]]:
            if role != "proposal":
                return set()
            evaluation = evaluation_for(candidate)
            trace = evaluation.get("strategy_trace")
            if not isinstance(trace, Mapping):
                return set()
            operator = candidate.get("operator")
            if (
                trace.get("schema") != "autorsi-strategy-trace/1"
                or trace.get("strategy_digest") != strategy_digest
                or not isinstance(operator, str)
                or trace.get("operator") != operator
            ):
                return set()
            raw_coverage = trace.get("coverage")
            if (
                isinstance(raw_coverage, (str, bytes))
                or not isinstance(raw_coverage, Sequence)
            ):
                return set()
            result: set[tuple[str, ...]] = set()
            for raw_item in raw_coverage:
                if not isinstance(raw_item, Mapping):
                    continue
                field = raw_item.get("field")
                if not isinstance(field, str) or field not in changed_values:
                    continue
                consumer = expected_consumer(field)
                value_digest = _digest(changed_values[field])
                if (
                    raw_item.get("consumer") != consumer
                    or raw_item.get("value_digest") != value_digest
                ):
                    continue
                result.add((
                    role,
                    strategy_digest,
                    operator,
                    field,
                    consumer,
                    value_digest,
                ))
            return result

        eligible: list[tuple[int, Mapping[str, object]]] = []
        seen_ids: set[str] = set()
        for index, raw_candidate in enumerate(candidates):
            candidate = _mapping(raw_candidate, "strategy attestation candidate")
            candidate_id = candidate.get("id")
            if (
                not isinstance(candidate_id, str)
                or not candidate_id
                or candidate_id in seen_ids
            ):
                raise ValueError("strategy attestation candidate identity is invalid")
            seen_ids.add(candidate_id)
            evaluation = evaluation_for(candidate)
            if (
                candidate.get("evaluation_valid") is True
                and not candidate.get("protected_changes")
                and (is_verified(candidate) or evaluation.get("passed") is False)
            ):
                eligible.append((index, candidate))

        covered: set[tuple[str, ...]] = set()
        for _, candidate in eligible:
            if is_verified(candidate):
                covered.update(authorities(candidate))

        planned: list[str] = []
        planned_ids: set[str] = set()
        for _, candidate in eligible:
            if is_verified(candidate):
                continue
            missing = authorities(candidate) - covered
            if not missing:
                continue
            candidate_id = str(candidate["id"])
            planned.append(candidate_id)
            planned_ids.add(candidate_id)
            covered.update(authorities(candidate))

        if eligible:
            _, raw_winner = max(
                eligible,
                key=lambda pair: (
                    _finite(pair[1].get("score"), "strategy child score"),
                    pair[0],
                ),
            )
            winner_id = str(raw_winner["id"])
            if not is_verified(raw_winner) and winner_id not in planned_ids:
                planned.append(winner_id)
        return tuple(planned)

    def evaluate(
        self,
        proposal_digest: str,
        contract_digest: str,
        executor: DeterministicStrategyExecutor,
    ) -> str:
        """Execute and verify every frozen contract cell under controller authority."""
        from .backend import CommandBackend
        from .evaluator import CommandEvaluator
        from .execution import ResourceLimits
        from .runner import HarnessRunner
        from .store import WorkspaceStore

        evaluation_started_at = time.monotonic()
        if type(executor) is not DeterministicStrategyExecutor:
            raise TypeError("executor must be the controller-owned deterministic strategy executor")
        _valid_digest(proposal_digest, "proposal strategy digest")
        _valid_digest(contract_digest, "strategy contract digest")
        with self._locked():
            contract = self._read_promotable_contract_locked(contract_digest)
            if contract.proposal_digest != proposal_digest:
                raise ValueError("strategy contract proposal digest mismatch")
            active = self._active_digest_locked()
            if active != contract.baseline_digest:
                raise ValueError("active strategy changed before controller evaluation")
            baseline_pack = self._read_pack(self._pack_path(self.snapshots, active), active)
            proposal_pack = self._read_pack(
                self._pack_path(self.proposals, proposal_digest), proposal_digest,
            )
            self._validate_contract_tasks_locked(contract)
            evaluator_bundle_paths = {
                task.evaluator_bundle_digest: self._validated_evaluator_bundle_locked(task)
                for task in contract.tasks
            }
        deadline = MonotonicDeadline(
            evaluation_started_at
            + float(contract.search_budget["max_wall_time_seconds"])
        )
        deadline.check("strategy controller preparation")
        if executor.profile != contract.backend_profile:
            raise ValueError("strategy executor profile mismatch")

        run_nonce = uuid.uuid4().hex
        run_root = self.run_workspaces / run_nonce
        run_root.mkdir(parents=True, exist_ok=False)
        cell_entries: list[dict[str, object]] = []
        coverage_sources: list[tuple[str, tuple[dict[str, object], ...]]] = []
        resource_limits = ResourceLimits(**dict(contract.resource_budget))
        for task in contract.tasks:
            for seed in contract.seeds:
                for role, strategy_digest, pack in (
                    ("baseline", contract.baseline_digest, baseline_pack),
                    ("proposal", contract.proposal_digest, proposal_pack),
                ):
                    deadline.check("strategy cell preparation")
                    self._require_active_baseline(contract)
                    child = run_root / f"{task.split}-{task.task_id}-s{seed}-{role}"
                    source = (
                        self.workspace / ".autorsi" / "artifacts"
                        / task.artifact_digest / "tree"
                    )
                    materialized_source = run_root / f".source-{task.split}-{task.task_id}-s{seed}-{role}"
                    shutil.copytree(source, materialized_source)
                    for source_path in (materialized_source, *materialized_source.rglob("*")):
                        if not source_path.is_symlink():
                            source_path.chmod(source_path.stat().st_mode | stat.S_IWUSR)
                    if _bundle_digest_from_tree(
                        materialized_source, task.evaluator_paths,
                    ) != task.evaluator_bundle_digest:
                        raise ValueError("strategy evaluator bundle changed before child creation")
                    resolved_gates = self._resolved_task_gates(
                        task, max_timeout=self._contract_gate_timeout(contract),
                    )
                    child_store = WorkspaceStore(child)
                    child_store.init(materialized_source, task.mission, resolved_gates, ())
                    shutil.rmtree(materialized_source)
                    config = child_store.load_config()
                    config["search"] = dict(contract.search_budget)
                    config["strategy_authority"] = _validated_strategy_proof_authority({
                        "schema": STRATEGY_PROOF_AUTHORITY_SCHEMA,
                        "run_nonce": run_nonce,
                        "contract_digest": contract.digest(),
                        "cell": {
                            "split": task.split,
                            "task": task.task_id,
                            "seed": seed,
                            "role": role,
                        },
                    })
                    protected = list(config["immutable_policy"].get("protected_paths", []))
                    for relative in task.evaluator_paths:
                        if relative not in protected:
                            protected.append(relative)
                    config["immutable_policy"]["protected_paths"] = protected
                    child_store._atomic_write_json("helix.json", config)
                    if _bundle_digest_from_tree(
                        child / "project", task.evaluator_paths,
                    ) != task.evaluator_bundle_digest:
                        raise ValueError("strategy evaluator bundle changed before generation")
                    state = child_store.load_state()
                    state.search_seed = seed
                    child_store.save_state(state)
                    self._seed_fresh_controller_child(
                        child, pack, strategy_digest, run_nonce, _CONTROLLER_CHILD_AUTHORITY,
                    )
                    deadline.check("strategy cell preparation")
                    backend = CommandBackend(
                        task.mission_argv,
                        timeout=min(
                            float(contract.resource_budget["wall_time_seconds"]),
                            float(contract.search_budget["max_wall_time_seconds"]),
                        ),
                        max_output=int(contract.resource_budget["output_bytes"]),
                        resource_limits=resource_limits,
                    )
                    runner = HarnessRunner(
                        child,
                        backend,
                        evaluator=CommandEvaluator(
                            max_output=int(contract.resource_budget["output_bytes"]),
                            evaluator_bundle=evaluator_bundle_paths[
                                task.evaluator_bundle_digest
                            ],
                            evaluator_runtime=task.evaluator_runtime,
                        ),
                        heartbeat_interval=0.02,
                        heartbeat_stall_after=5.0,
                    )
                    result = runner.run(
                        max_steps=int(contract.search_budget["max_candidates"]),
                        deadline=deadline,
                    )
                    deadline.check("strategy child runner completion")
                    if result.wall_time_seconds > float(
                        contract.search_budget["max_wall_time_seconds"]
                    ):
                        raise ValueError("strategy controller child exceeded search wall budget")
                    if not result.candidates:
                        raise ValueError(
                            "strategy controller child was infrastructure-invalid before "
                            f"a scoreable candidate: {result.last_error or result.status}"
                        )
                    if len(result.candidates) > int(contract.search_budget["max_candidates"]):
                        raise ValueError("strategy controller exceeded max_candidates")
                    candidate_models = {
                        str(item.get("id")): Candidate.from_dict(item)
                        for item in result.candidates
                    }
                    failed_attestation_ids = set(
                        self._failed_coverage_attestation_ids(
                            baseline_pack,
                            proposal_pack,
                            role=role,
                            strategy_digest=strategy_digest,
                            candidates=result.candidates,
                        )
                    )
                    issued_failed_attestation = False
                    for item in result.candidates:
                        candidate_evaluation = _mapping(
                            item.get("evaluation"), "strategy child evaluation",
                        )
                        if (
                            item.get("id") not in failed_attestation_ids
                            or item.get("evaluation_valid") is not True
                            or item.get("protected_changes")
                            or candidate_evaluation.get("passed") is not False
                            or isinstance(
                                candidate_evaluation.get("verification_receipt"), str,
                            )
                        ):
                            continue
                        candidate_id = str(item.get("id"))
                        candidate_model = candidate_models[candidate_id]
                        parent_ids = tuple(candidate_model.parents)
                        parent_score = float(candidate_model.score)
                        if parent_ids:
                            first_parent = candidate_models[parent_ids[0]]
                            if first_parent.evaluation.get(
                                "evaluation_epoch"
                            ) == candidate_evaluation.get("evaluation_epoch"):
                                parent_score = float(first_parent.score)
                        artifact = child_store.validate_frozen_artifact(
                            str(item.get("artifact_digest")),
                        )
                        attestation_state = HarnessState.from_dict(result.to_dict())
                        attestation_state.phase = str(item.get("phase"))
                        receipt = runner._verify_candidate(
                            candidate_id,
                            attestation_state,
                            str(item.get("operator")),
                            parent_ids,
                            candidate_models,
                            artifact,
                            dict(candidate_evaluation),
                            float(item.get("score")),
                            parent_score,
                            strategy_digest,
                            deadline=deadline,
                        )
                        candidate_evaluation = {
                            **dict(candidate_evaluation),
                            "verification_decision": "PASS",
                            "verification_receipt": receipt.reference,
                            "proof_reference": receipt.proof_reference,
                            "replay_reference": receipt.replay_reference,
                            "proof_sha256": receipt.proof_sha256,
                            "replay_sha256": receipt.replay_sha256,
                        }
                        item["evaluation"] = candidate_evaluation
                        issued_failed_attestation = True
                    if issued_failed_attestation:
                        child_store.save_state(result)
                    verified_candidates: list[tuple[int, dict[str, object]]] = []
                    for index, item in enumerate(result.candidates):
                        if _bundle_digest_from_tree(
                            child / str(item.get("path")), task.evaluator_paths,
                        ) != task.evaluator_bundle_digest:
                            raise ValueError("strategy evaluator bundle changed during generation")
                        candidate_evaluation = _mapping(
                            item.get("evaluation"), "strategy child evaluation",
                        )
                        if (
                            item.get("evaluation_valid") is True
                            and not item.get("protected_changes")
                            and candidate_evaluation.get("verification_decision") == "PASS"
                            and isinstance(
                                candidate_evaluation.get("verification_receipt"), str,
                            )
                        ):
                            verified_candidates.append((index, item))
                    if not verified_candidates:
                        verification_errors = [
                            str(_mapping(
                                item.get("evaluation"), "strategy child evaluation",
                            ).get("verification_error", "missing verification receipt"))
                            for item in result.candidates
                        ]
                        raise ValueError(
                            "strategy controller child produced no proof-verified candidate: "
                            + "; ".join(verification_errors)
                        )
                    _, candidate = max(
                        verified_candidates,
                        key=lambda pair: (
                            _finite(pair[1].get("score"), "strategy child score"),
                            pair[0],
                        ),
                    )
                    evaluation_data = _mapping(
                        candidate.get("evaluation"), "strategy child evaluation",
                    )
                    reference, receipt_digest, operator_trace = self._issue_cell_receipt(
                        contract, task, seed, role, strategy_digest, child, candidate,
                        run_nonce, deadline=deadline,
                    )
                    cell_entries.append({
                        "split": task.split,
                        "task": task.task_id,
                        "seed": seed,
                        "role": role,
                        "run_nonce": run_nonce,
                        "child_workspace": child.resolve().relative_to(self.workspace).as_posix(),
                        "receipt_reference": reference,
                        "receipt_digest": receipt_digest,
                    })
                    coverage_sources.append((receipt_digest, operator_trace))

        deadline.check("strategy coverage aggregation")
        self._require_active_baseline(contract)
        strategy_coverage = self._strategy_coverage(
            baseline_pack, proposal_pack, coverage_sources,
        )
        deadline.check("strategy run manifest commit")
        manifest = {
            "schema": RUN_MANIFEST_SCHEMA,
            "run_nonce": run_nonce,
            "contract_digest": contract.digest(),
            "baseline_digest": contract.baseline_digest,
            "proposal_digest": contract.proposal_digest,
            "backend_profile_digest": contract.backend_profile_digest,
            "backend_argv_digest": contract.backend_argv_digest,
            "search_budget": dict(contract.search_budget),
            "resource_budget": dict(contract.resource_budget),
            "strategy_coverage": strategy_coverage,
            "cells": cell_entries,
        }
        run_digest = _digest(manifest)
        with self._locked():
            if self._active_digest_locked() != contract.baseline_digest:
                raise ValueError("active strategy changed during controller evaluation")
            self._write_immutable(
                self.run_manifests / f"{run_digest}.json", _canonical(manifest),
            )
        deadline.check("strategy run manifest commit")
        evaluation = self._recompute_evaluation(
            contract, run_digest, deadline=deadline,
        )
        evaluation_digest = evaluation.digest()
        deadline.check("strategy evaluation commit")
        with self._locked():
            if self._active_digest_locked() != contract.baseline_digest:
                raise ValueError("active strategy changed before evaluation commit")
            self._write_immutable(
                self.evaluations / f"{evaluation_digest}.json",
                _canonical(evaluation.to_dict()),
            )
        deadline.check("strategy evaluation commit")
        return evaluation_digest

    def _require_active_baseline(self, contract: PromotableStrategyContract) -> None:
        with self._locked():
            if self._active_digest_locked() != contract.baseline_digest:
                raise ValueError("active strategy changed during controller evaluation")

    @staticmethod
    def _strategy_coverage(
        baseline: StrategyPack,
        proposal: StrategyPack,
        sources: Sequence[tuple[str, tuple[dict[str, object], ...]]],
    ) -> dict[str, object]:
        coverage: dict[str, dict[str, object]] = {}
        proposal_values = _pack_field_values(proposal)
        proposal_digest = proposal.digest()
        for field in _changed_pack_fields(baseline, proposal):
            evidence: list[dict[str, object]] = []
            consumer: str | None = None
            for receipt_digest, traces in sources:
                for trace in traces:
                    if trace.get("strategy_digest") != proposal_digest:
                        continue
                    for item in trace["coverage"]:
                        if (
                            item["field"] != field
                            or item["value_digest"] != _digest(proposal_values[field])
                        ):
                            continue
                        if consumer is None:
                            consumer = str(item["consumer"])
                        elif consumer != item["consumer"]:
                            raise ValueError("strategy coverage consumer is inconsistent")
                        evidence.append({
                            "cell_receipt_digest": receipt_digest,
                            "child_candidate_id": trace["child_candidate_id"],
                            "operator": trace["operator"],
                            "seed": trace["seed"],
                            "value_digest": item["value_digest"],
                            "verification_receipt": trace["verification_receipt"],
                            "verification_receipt_sha256": trace[
                                "verification_receipt_sha256"
                            ],
                            "proof_sha256": trace["proof_sha256"],
                            "replay_manifest_sha256": trace[
                                "replay_manifest_sha256"
                            ],
                            "replay_sha256": trace["replay_sha256"],
                            "proof_binding_digest": trace["proof_binding_digest"],
                            "outcome_artifact_digest": trace[
                                "outcome_artifact_digest"
                            ],
                            "backend_argv_digest": trace["backend_argv_digest"],
                            "backend_record_digest": trace["backend_record_digest"],
                            "strategy_authority_digest": trace[
                                "strategy_authority_digest"
                            ],
                        })
            if not evidence or consumer is None:
                raise ValueError(f"strategy coverage field was unexercised: {field}")
            coverage[field] = {
                "status": "exercised",
                "consumer": consumer,
                "evidence": evidence,
            }
        return coverage

    def _verified_coverage_candidate(
        self,
        *,
        child: Path,
        state: HarnessState,
        candidate: Mapping[str, object],
        index: int,
        pack: StrategyPack,
        strategy_digest: str,
        seed: int,
        task: StrategyTaskSpec,
        contract: PromotableStrategyContract,
        strategy_authority: Mapping[str, object],
        fresh_replay_required: bool = True,
        deadline: MonotonicDeadline | None = None,
    ) -> tuple[dict[str, object], object, dict[str, object]] | None:
        """Independently verify one candidate before it may contribute coverage."""
        from .runner import HarnessRunner, _controller_bundle_manifest
        from .store import WorkspaceStore
        from .verification import verify_verification_receipt, verify_workspace_candidate

        if deadline is not None:
            deadline.check("strategy coverage candidate verification")
        candidate_id = candidate.get("id")
        if not isinstance(candidate_id, str) or not candidate_id:
            raise ValueError("strategy coverage candidate identity is missing")
        candidate_evaluation = _mapping(
            candidate.get("evaluation"), "strategy coverage candidate evaluation",
        )
        if candidate_evaluation.get("verification_decision") != Decision.PASS.value:
            return None
        receipt_reference = candidate_evaluation.get("verification_receipt")
        if not isinstance(receipt_reference, str) or not receipt_reference:
            raise ValueError("proof-verified strategy coverage receipt is missing")

        expected_trace = HarnessRunner._strategy_trace(
            pack,
            strategy_digest=strategy_digest,
            operator=str(candidate.get("operator")),
            seed=seed + index,
            step=index + 1,
            selection_exercised=bool(candidate.get("parents")),
        )
        if candidate_evaluation.get("strategy_trace") != expected_trace:
            raise ValueError("strategy operator coverage or seed trace mismatch")

        backend = dict(_mapping(candidate.get("backend"), "strategy candidate backend"))
        backend_argv = backend.get("argv")
        if (
            backend.get("classification") != "completed"
            or backend.get("completed") is not True
            or backend.get("exit_code") != 0
            or backend_argv != list(task.mission_argv)
        ):
            raise ValueError("strategy coverage backend evidence is not completed or bound")

        artifact_digest = _valid_digest(
            candidate.get("artifact_digest"), "strategy coverage artifact digest",
        )
        child_store = WorkspaceStore(child)
        child_store.validate_frozen_artifact(artifact_digest)
        artifact_tree = child / ".autorsi" / "artifacts" / artifact_digest / "tree"
        if _bundle_digest_from_tree(
            artifact_tree, task.evaluator_paths,
        ) != task.evaluator_bundle_digest:
            raise ValueError("strategy evaluator bundle changed in coverage artifact")

        results = candidate_evaluation.get("results")
        if not isinstance(results, list) or not results:
            raise ValueError("strategy coverage candidate gate results are missing")
        gate_ids = [str(item.get("name")) for item in results]
        if fresh_replay_required and candidate.get("evaluation_passed") is True:
            verified = verify_workspace_candidate(
                child, candidate_id, operation="strategy-coverage-reverify",
                external_proof_validation=fresh_replay_required,
                deadline=deadline,
            )
            receipt = verified.receipt
            receipt_document = dict(verified.receipt_document)
        else:
            receipt = verify_verification_receipt(
                child,
                receipt_reference,
                candidate_id=candidate_id,
                artifact_digest=artifact_digest,
                epoch=str(candidate.get("phase")),
                gate_ids=gate_ids,
                external_proof_validation=fresh_replay_required,
                deadline=deadline,
            )
            receipt_path = child / receipt.reference
            receipt_document = dict(_mapping(
                _strict_json(
                    receipt_path.read_text(encoding="utf-8"),
                    "strategy coverage verification receipt",
                ),
                "strategy coverage verification receipt",
            ))
        if receipt.reference != receipt_reference or receipt.artifact_digest != artifact_digest:
            raise ValueError("strategy coverage verification receipt binding mismatch")

        bindings = _mapping(
            receipt_document.get("bindings"), "strategy coverage proof bindings",
        )
        parent_ids = candidate.get("parents")
        if (
            isinstance(parent_ids, (str, bytes))
            or not isinstance(parent_ids, Sequence)
            or not all(isinstance(item, str) for item in parent_ids)
        ):
            raise ValueError("strategy coverage candidate parent IDs are invalid")
        by_id = {str(item.get("id")): item for item in state.candidates}
        if parent_ids:
            expected_parents: list[str] = []
            for parent_id in parent_ids:
                parent = by_id.get(parent_id)
                if not isinstance(parent, Mapping):
                    raise ValueError("strategy coverage parent candidate is missing")
                parent_digest = _valid_digest(
                    parent.get("artifact_digest"), "strategy coverage parent artifact digest",
                )
                child_store.validate_frozen_artifact(parent_digest)
                expected_parents.append(parent_digest)
        else:
            expected_parents = [task.artifact_digest]
        expected_controller_evaluator = controller_evaluator_digest(
            self._resolved_task_gates(
                task, max_timeout=self._contract_gate_timeout(contract),
            ),
            evaluator_bundle=(
                self.evaluator_bundles / task.evaluator_bundle_digest / "tree"
            ),
            evaluator_runtime=task.evaluator_runtime,
        )
        config = child_store.load_config()
        protected_paths = config.get("immutable_policy", {}).get("protected_paths", [])
        expected_hidden_commitment = _digest({
            "protected_paths": protected_paths,
            "strategy_trace": expected_trace,
            "sealed_evaluator_bundle": _controller_bundle_manifest(
                self.evaluator_bundles / task.evaluator_bundle_digest / "tree"
            ),
            "sealed_evaluator_runtime": dict(task.evaluator_runtime),
            "strategy_authority": dict(strategy_authority),
        })
        expected_bindings = {
            "artifact": artifact_digest,
            "parents": expected_parents,
            "operator": candidate.get("operator"),
            "contract": contract.digest(),
            "evaluator": expected_controller_evaluator,
            "seed": _digest([expected_trace["seed"]]),
            "hidden_commitment": expected_hidden_commitment,
            "budget": _digest(dict(contract.search_budget)),
            "evaluation_epoch": _digest({
                "phase": candidate.get("phase"),
                "strategy": strategy_digest,
            }),
            "strategy_authority": _digest(strategy_authority),
        }
        mismatched = [
            name for name, expected in expected_bindings.items()
            if bindings.get(name) != expected
        ]
        if mismatched:
            raise ValueError(
                "strategy coverage proof binding mismatch: " + ", ".join(mismatched)
            )
        normalized_gates = [
            {
                "id": item.get("name"),
                "passed": item.get("passed"),
                "exit_code": item.get("exit_code"),
            }
            for item in results
        ]
        if normalized_gates != receipt_document.get("gate_outcomes"):
            raise ValueError("strategy coverage gate outcomes are not receipt-bound")

        receipt_path = child / receipt.reference
        trace = {
            **expected_trace,
            "child_candidate_id": candidate_id,
            "verification_receipt": receipt.reference,
            "verification_receipt_sha256": hashlib.sha256(
                receipt_path.read_bytes()
            ).hexdigest(),
            "proof_sha256": receipt.proof_sha256,
            "replay_manifest_sha256": receipt.replay_manifest_sha256,
            "replay_sha256": receipt.replay_sha256,
            "proof_binding_digest": _digest(bindings),
            "outcome_artifact_digest": artifact_digest,
            "backend_argv_digest": _digest(backend_argv),
            "backend_record_digest": _digest(backend),
            "strategy_authority_digest": _digest(strategy_authority),
        }
        if deadline is not None:
            deadline.check("strategy coverage candidate verification commit")
        return trace, receipt, receipt_document

    def _issue_cell_receipt(
        self,
        contract: PromotableStrategyContract,
        task: StrategyTaskSpec,
        seed: int,
        role: str,
        strategy_digest: str,
        child: Path,
        candidate: Mapping[str, object],
        run_nonce: str,
        *,
        deadline: MonotonicDeadline | None = None,
    ) -> tuple[str, str, tuple[dict[str, object], ...]]:
        from .store import WorkspaceStore

        if deadline is not None:
            deadline.check("strategy cell receipt preparation")
        candidate_id = candidate.get("id")
        if not isinstance(candidate_id, str):
            raise ValueError("strategy child candidate identity is missing")
        child_store = WorkspaceStore(child)
        state = child_store.load_state()
        pack = StrategyStore(child).load_snapshot(strategy_digest)
        config = child_store.load_config()
        strategy_authority = _validated_strategy_proof_authority(
            config.get("strategy_authority")
        )
        expected_strategy_authority = _validated_strategy_proof_authority({
            "schema": STRATEGY_PROOF_AUTHORITY_SCHEMA,
            "run_nonce": run_nonce,
            "contract_digest": contract.digest(),
            "cell": {
                "split": task.split,
                "task": task.task_id,
                "seed": seed,
                "role": role,
            },
        })
        if strategy_authority != expected_strategy_authority:
            raise ValueError("strategy proof authority mismatch")
        seed_history: list[dict[str, object]] = []
        operator_trace: list[dict[str, object]] = []
        verified_by_id: dict[str, tuple[dict[str, object], object, dict[str, object]]] = {}
        for index, item in enumerate(state.candidates):
            item_id = item.get("id")
            if not isinstance(item_id, str) or not item_id:
                raise ValueError("strategy seed history candidate identity is missing")
            seed_history.append({
                "child_candidate_id": item_id,
                "step": index + 1,
                "seed": seed + index,
                "operator": item.get("operator"),
            })
            verified = self._verified_coverage_candidate(
                child=child,
                state=state,
                candidate=item,
                index=index,
                pack=pack,
                strategy_digest=strategy_digest,
                seed=seed,
                task=task,
                contract=contract,
                strategy_authority=strategy_authority,
                fresh_replay_required=False,
                deadline=deadline,
            )
            if verified is None:
                continue
            trace, _, _ = verified
            operator_trace.append(trace)
            verified_by_id[item_id] = verified
        selected_verified = verified_by_id.get(candidate_id)
        if selected_verified is None:
            raise ValueError("selected strategy child candidate is not proof-verified")
        selected_trace, receipt, _ = selected_verified
        replay_path = child / receipt.replay_reference
        replay = _mapping(
            _strict_json(replay_path.read_text(encoding="utf-8"), "strategy replay proof"),
            "strategy replay proof",
        )
        score = _finite(replay.get("value"), "strategy replay score", minimum=0.0, maximum=1.0)
        child_relative = child.resolve().relative_to(self.workspace).as_posix()
        candidate_evaluation = _mapping(candidate.get("evaluation"), "strategy child evaluation")
        gate_results = candidate_evaluation.get("results")
        if not isinstance(gate_results, list):
            raise ValueError("strategy child gate results are missing")
        gates = [
            {
                "id": item["name"],
                "passed": item["passed"],
                "exit_code": item["exit_code"],
                "required": item["required"],
            }
            for item in gate_results
        ]
        bundle_before = _bundle_digest_from_tree(child / "project", task.evaluator_paths)
        bundle_after = _bundle_digest_from_tree(
            child / str(candidate.get("path")), task.evaluator_paths,
        )
        if bundle_before != task.evaluator_bundle_digest or bundle_after != task.evaluator_bundle_digest:
            raise ValueError("strategy evaluator bundle changed during controller evaluation")
        document = {
            "schema": CELL_RECEIPT_SCHEMA,
            "run_nonce": run_nonce,
            "contract_digest": contract.digest(),
            "cell": {
                "split": task.split,
                "task": task.task_id,
                "seed": seed,
                "role": role,
            },
            "strategy_digest": strategy_digest,
            "task_artifact_digest": task.artifact_digest,
            "evaluator_paths": list(task.evaluator_paths),
            "evaluator_bundle_digest": task.evaluator_bundle_digest,
            "evaluator_bundle_before": bundle_before,
            "evaluator_bundle_after": bundle_after,
            "mission_argv_digest": task.mission_argv_digest,
            "evaluator_digest": task.evaluator_digest,
            "controller_evaluator_digest": controller_evaluator_digest(
                self._resolved_task_gates(
                    task, max_timeout=self._contract_gate_timeout(contract),
                ),
                evaluator_bundle=(
                    self.evaluator_bundles / task.evaluator_bundle_digest / "tree"
                ),
                evaluator_runtime=task.evaluator_runtime,
            ),
            "backend_profile_digest": contract.backend_profile_digest,
            "backend_argv_digest": selected_trace["backend_argv_digest"],
            "search_budget": dict(contract.search_budget),
            "resource_budget": dict(contract.resource_budget),
            "child_workspace": child_relative,
            "child_candidate_id": candidate_id,
            "child_verification_receipt": receipt.reference,
            "child_verification_receipt_sha256": selected_trace[
                "verification_receipt_sha256"
            ],
            "outcome_artifact_digest": receipt.artifact_digest,
            "replay_sha256": receipt.replay_sha256,
            "score": score,
            "gates": gates,
            "seed_history": seed_history,
            "operator_trace": operator_trace,
        }
        digest = _digest(document)
        reference = (self.cell_receipts / f"{digest}.json").relative_to(self.workspace).as_posix()
        with self._locked():
            if deadline is not None:
                deadline.check("strategy cell receipt commit")
            self._write_immutable(self.workspace / reference, _canonical(document))
        if deadline is not None:
            deadline.check("strategy cell receipt commit")
        return reference, digest, tuple(operator_trace)

    def load_run_manifest(self, digest: str) -> dict[str, object]:
        with self._locked():
            return self._read_run_manifest_locked(digest)

    def _read_run_manifest_locked(self, digest: str) -> dict[str, object]:
        path = self.run_manifests / f"{_valid_digest(digest, 'strategy run manifest digest')}.json"
        if path.is_symlink() or not path.is_file():
            raise ValueError("strategy run manifest is missing")
        metadata = path.stat()
        if metadata.st_nlink != 1 or stat.S_IMODE(metadata.st_mode) != 0o444:
            raise ValueError("strategy run manifest is invalid")
        document = _mapping(
            _strict_json(path.read_text(encoding="utf-8"), "strategy run manifest"),
            "strategy run manifest",
        )
        _exact_fields(document, {
            "schema", "run_nonce", "contract_digest", "baseline_digest", "proposal_digest",
            "backend_profile_digest", "backend_argv_digest", "search_budget",
            "resource_budget", "strategy_coverage", "cells",
        }, "strategy run manifest")
        run_nonce = document["run_nonce"]
        if (
                not isinstance(run_nonce, str)
                or len(run_nonce) != 32
                or any(character not in "0123456789abcdef" for character in run_nonce)
        ):
            raise ValueError("strategy run manifest nonce is invalid")
        if (document["schema"] != RUN_MANIFEST_SCHEMA
                or _digest(document) != digest
                or path.read_bytes() != _canonical(document)):
            raise ValueError("strategy run manifest digest mismatch")
        return dict(document)

    def _verify_cell_receipt(
        self,
        reference: str,
        expected_digest: str,
        contract: PromotableStrategyContract,
        *,
        expected_run_nonce: str | None = None,
        deadline: MonotonicDeadline | None = None,
    ) -> dict[str, object]:
        from .runner import _controller_bundle_manifest
        from .store import WorkspaceStore

        if deadline is not None:
            deadline.check("strategy cell receipt verification")
        _valid_digest(expected_digest, "strategy cell receipt digest")
        unresolved = self.workspace / reference
        if unresolved.is_symlink():
            raise ValueError("strategy cell receipt is not controller-owned")
        path = unresolved.resolve(strict=True)
        metadata = path.stat()
        if (not path.is_file() or not path.is_relative_to(self.cell_receipts.resolve())
                or metadata.st_nlink != 1 or stat.S_IMODE(metadata.st_mode) != 0o444
                or path.name != f"{expected_digest}.json"):
            raise ValueError("strategy cell receipt is not controller-owned")
        document = _mapping(
            _strict_json(path.read_text(encoding="utf-8"), "strategy cell receipt"),
            "strategy cell receipt",
        )
        _exact_fields(document, {
            "schema", "run_nonce", "contract_digest", "cell", "strategy_digest",
            "task_artifact_digest", "evaluator_paths", "evaluator_bundle_digest",
            "evaluator_bundle_before", "evaluator_bundle_after",
            "mission_argv_digest", "evaluator_digest", "controller_evaluator_digest",
            "backend_profile_digest", "backend_argv_digest", "search_budget",
            "resource_budget", "child_workspace", "child_candidate_id",
            "child_verification_receipt", "child_verification_receipt_sha256",
            "outcome_artifact_digest", "replay_sha256", "score", "gates",
            "seed_history", "operator_trace",
        }, "strategy cell receipt")
        run_nonce = document["run_nonce"]
        if (
            not isinstance(run_nonce, str)
            or len(run_nonce) != 32
            or any(character not in "0123456789abcdef" for character in run_nonce)
            or (expected_run_nonce is not None and run_nonce != expected_run_nonce)
        ):
            raise ValueError("strategy cell run cohort nonce mismatch")
        if (document["schema"] != CELL_RECEIPT_SCHEMA
                or document["contract_digest"] != contract.digest()
                or _digest(document) != expected_digest
                or path.read_bytes() != _canonical(document)):
            raise ValueError("strategy cell receipt digest or contract mismatch")
        cell = _mapping(document["cell"], "strategy cell identity")
        _exact_fields(cell, {"split", "task", "seed", "role"}, "strategy cell identity")
        role = cell["role"]
        if role not in {"baseline", "proposal"}:
            raise ValueError("strategy cell role is invalid")
        task = next((item for item in contract.tasks if (
            item.split == cell["split"] and item.task_id == cell["task"]
        )), None)
        if task is None or cell["seed"] not in contract.seeds:
            raise ValueError("strategy cell task or seed mismatch")
        expected_strategy = (
            contract.baseline_digest if role == "baseline" else contract.proposal_digest
        )
        expected_task_bindings = {
            "strategy_digest": expected_strategy,
            "task_artifact_digest": task.artifact_digest,
            "evaluator_paths": list(task.evaluator_paths),
            "evaluator_bundle_digest": task.evaluator_bundle_digest,
            "evaluator_bundle_before": task.evaluator_bundle_digest,
            "evaluator_bundle_after": task.evaluator_bundle_digest,
            "mission_argv_digest": task.mission_argv_digest,
            "evaluator_digest": task.evaluator_digest,
            "controller_evaluator_digest": controller_evaluator_digest(
                    self._resolved_task_gates(
                        task, max_timeout=self._contract_gate_timeout(contract),
                    ),
                    evaluator_bundle=(
                        self.evaluator_bundles / task.evaluator_bundle_digest / "tree"
                    ),
                    evaluator_runtime=task.evaluator_runtime,
                ),
            "backend_profile_digest": contract.backend_profile_digest,
            "search_budget": dict(contract.search_budget),
            "resource_budget": dict(contract.resource_budget),
        }
        mismatched_bindings = [
            name for name, expected in expected_task_bindings.items()
            if document[name] != expected
        ]
        if mismatched_bindings:
            raise ValueError(
                "strategy cell is swapped, duplicated, or reused, or its evaluator/task/"
                "artifact/strategy/budget binding mismatches: "
                + ", ".join(mismatched_bindings)
            )
        WorkspaceStore(self.workspace).validate_frozen_artifact(task.artifact_digest)
        if self.evaluator_bundle_digest(
            task.artifact_digest, task.evaluator_paths,
        ) != task.evaluator_bundle_digest:
            raise ValueError("strategy evaluator bundle commitment mismatch")
        child_value = document["child_workspace"]
        if not isinstance(child_value, str) or not child_value:
            raise ValueError("strategy child workspace binding is invalid")
        unresolved_child = self.workspace / child_value
        if unresolved_child.is_symlink():
            raise ValueError("strategy child workspace is symlinked")
        child = unresolved_child.resolve(strict=True)
        unresolved_run_root = self.run_workspaces / run_nonce
        if unresolved_run_root.is_symlink() or not unresolved_run_root.is_dir():
            raise ValueError("strategy controller run root is not controller-owned")
        expected_run_root = unresolved_run_root.resolve(strict=True)
        if expected_run_root.parent != self.run_workspaces.resolve(strict=True):
            raise ValueError("strategy controller run root escapes controller storage")
        if not child.is_dir() or child.parent != expected_run_root:
            raise ValueError("strategy child workspace escapes controller run root")
        child_store = WorkspaceStore(child)
        config = child_store.load_config()
        expected_strategy_authority = _validated_strategy_proof_authority({
            "schema": STRATEGY_PROOF_AUTHORITY_SCHEMA,
            "run_nonce": run_nonce,
            "contract_digest": contract.digest(),
            "cell": {
                "split": cell["split"],
                "task": cell["task"],
                "seed": cell["seed"],
                "role": role,
            },
        })
        try:
            actual_strategy_authority = _validated_strategy_proof_authority(
                config.get("strategy_authority")
            )
        except ValueError as exc:
            raise ValueError("strategy proof authority mismatch") from exc
        if actual_strategy_authority != expected_strategy_authority:
            raise ValueError("strategy proof authority mismatch")
        expected_gates = [
            gate.to_dict()
            for gate in self._resolved_task_gates(
                task, max_timeout=self._contract_gate_timeout(contract),
            )
        ]
        protected_paths = config.get("immutable_policy", {}).get("protected_paths", [])
        if (config.get("search") != dict(contract.search_budget)
                or config.get("immutable_policy", {}).get("baseline_artifact_digest")
                != task.artifact_digest
                or config.get("replica_gates") != expected_gates
                or config.get("innovation_gates") != []
                or not isinstance(protected_paths, list)
                or any(path not in protected_paths for path in task.evaluator_paths)
                or (child / "mission.md").read_text(encoding="utf-8")
                != f"# Mission\n\n{task.mission}\n"):
            raise ValueError("strategy child task, artifact, mission, or budget mismatch")
        if _bundle_digest_from_tree(
            child / "project", task.evaluator_paths,
        ) != task.evaluator_bundle_digest:
            raise ValueError("strategy child pristine evaluator bundle mismatch")
        if StrategyStore(child).active_digest() != expected_strategy:
            raise ValueError("strategy child active pack mismatch")
        state = child_store.load_state()
        if not state.candidates:
            raise ValueError("strategy child run has no candidates")
        expected_seed_history: list[dict[str, object]] = []
        candidates_by_id: dict[str, tuple[int, Mapping[str, object]]] = {}
        for index, candidate_item in enumerate(state.candidates):
            candidate_id = candidate_item.get("id")
            if (
                not isinstance(candidate_id, str)
                or not candidate_id
                or candidate_id in candidates_by_id
            ):
                raise ValueError("strategy seed history candidate identity is invalid")
            candidates_by_id[candidate_id] = (index, candidate_item)
            expected_seed_history.append({
                "child_candidate_id": candidate_id,
                "step": index + 1,
                "seed": cell["seed"] + index,
                "operator": candidate_item.get("operator"),
            })
        if document["seed_history"] != expected_seed_history:
            raise ValueError("strategy child seed history mismatch")
        if state.search_seed != cell["seed"] + len(state.candidates):
            raise ValueError("strategy child actually-used seed sequence mismatch")
        raw_trace = document["operator_trace"]
        if isinstance(raw_trace, (str, bytes)) or not isinstance(raw_trace, Sequence):
            raise ValueError("strategy operator trace is invalid")
        if not raw_trace or len(raw_trace) > len(state.candidates):
            raise ValueError("strategy operator trace has no proof-verified contributors")
        pack = StrategyStore(child).load_snapshot(expected_strategy)
        verified_trace: list[dict[str, object]] = []
        verified_details: dict[str, tuple[dict[str, object], object, dict[str, object]]] = {}
        seen_trace_ids: set[str] = set()
        for trace_item in raw_trace:
            trace = dict(_mapping(trace_item, "strategy operator trace item"))
            trace_candidate_id = trace.get("child_candidate_id")
            if (
                not isinstance(trace_candidate_id, str)
                or trace_candidate_id in seen_trace_ids
                or trace_candidate_id not in candidates_by_id
            ):
                raise ValueError("strategy proof-verified operator trace identity mismatch")
            seen_trace_ids.add(trace_candidate_id)
            index, candidate_item = candidates_by_id[trace_candidate_id]
            verified = self._verified_coverage_candidate(
                child=child,
                state=state,
                candidate=candidate_item,
                index=index,
                pack=pack,
                strategy_digest=expected_strategy,
                seed=int(cell["seed"]),
                task=task,
                contract=contract,
                strategy_authority=expected_strategy_authority,
                deadline=deadline,
            )
            if verified is None or trace != verified[0]:
                raise ValueError("strategy operator trace is not independently proof-verified")
            verified_trace.append(trace)
            verified_details[trace_candidate_id] = verified
        candidates = [item for item in state.candidates if item.get("id") == document["child_candidate_id"]]
        if len(candidates) != 1:
            raise ValueError("strategy child candidate binding mismatch")
        candidate = candidates[0]
        evaluation = _mapping(candidate.get("evaluation"), "strategy child evaluation")
        results = evaluation.get("results")
        expected_gate_specs = expected_gates
        if (evaluation.get("strategy_digest") != expected_strategy
                or not isinstance(results, list)
                or len(results) != len(expected_gate_specs)):
            raise ValueError("strategy child strategy or gate matrix mismatch")
        for actual, expected in zip(results, expected_gate_specs, strict=True):
            if any(actual.get(name) != expected[name] for name in (
                "name", "argv", "weight", "required",
            )):
                raise ValueError("strategy child exact gate specification mismatch")
        backend_argv = candidate.get("backend", {}).get("argv")
        if (backend_argv != list(task.mission_argv)
                or document["backend_argv_digest"] != _digest(backend_argv)):
            raise ValueError("strategy child mission argv mismatch")
        selected_verified = verified_details.get(str(document["child_candidate_id"]))
        if selected_verified is None:
            raise ValueError("selected strategy child is not a proof-verified coverage contributor")
        _, receipt, receipt_document = selected_verified
        if (receipt.reference != document["child_verification_receipt"]
                or receipt.artifact_digest != document["outcome_artifact_digest"]
                or receipt.evaluator_digest != document["controller_evaluator_digest"]
                or receipt.replay_sha256 != document["replay_sha256"]):
            raise ValueError("strategy child verification evidence binding mismatch")
        child_receipt = child / receipt.reference
        if hashlib.sha256(child_receipt.read_bytes()).hexdigest() != document[
            "child_verification_receipt_sha256"
        ]:
            raise ValueError("strategy child verification receipt was modified")
        bindings = _mapping(receipt_document.get("bindings"), "child verification bindings")
        selected_strategy_trace = dict(_mapping(
            evaluation.get("strategy_trace"), "selected strategy execution trace",
        ))
        expected_seed_digest = _digest([selected_strategy_trace["seed"]])
        expected_budget_digest = _digest(dict(contract.search_budget))
        if (bindings.get("contract") != contract.digest()
                or bindings.get("strategy_authority")
                != _digest(expected_strategy_authority)):
            raise ValueError("strategy proof authority mismatch")
        if (bindings.get("seed") != expected_seed_digest
                or bindings.get("budget") != expected_budget_digest
                or bindings.get("hidden_commitment") != _digest({
                    "protected_paths": protected_paths,
                    "strategy_trace": selected_strategy_trace,
                    "sealed_evaluator_bundle": _controller_bundle_manifest(
                        self.evaluator_bundles
                        / task.evaluator_bundle_digest
                        / "tree"
                    ),
                    "sealed_evaluator_runtime": dict(task.evaluator_runtime),
                    "strategy_authority": expected_strategy_authority,
                })):
            raise ValueError("strategy child seed or budget proof binding mismatch")
        replay_path = child / receipt.replay_reference
        replay = _mapping(
            _strict_json(replay_path.read_text(encoding="utf-8"), "strategy replay proof"),
            "strategy replay proof",
        )
        score = _finite(replay.get("value"), "strategy replay score", minimum=0.0, maximum=1.0)
        artifact_tree = (
            child / ".autorsi" / "artifacts" / str(document["outcome_artifact_digest"])
            / "tree"
        )
        if _bundle_digest_from_tree(
            artifact_tree, task.evaluator_paths,
        ) != task.evaluator_bundle_digest:
            raise ValueError("strategy replay outcome evaluator bundle mismatch")
        gate_outcomes = [
            {
                "id": item.get("name"),
                "passed": item.get("passed"),
                "exit_code": item.get("exit_code"),
                "required": item.get("required"),
            }
            for item in results
        ]
        if score != document["score"] or gate_outcomes != document["gates"]:
            raise ValueError("strategy child score or gate evidence mismatch")
        result = {
            "split": cell["split"],
            "task": cell["task"],
            "seed": cell["seed"],
            "role": role,
            "run_nonce": run_nonce,
            "child_workspace": child_value,
            "score": score,
            "gates": gate_outcomes,
            "operator_trace": tuple(verified_trace),
        }
        if deadline is not None:
            deadline.check("strategy cell receipt verification commit")
        return result

    def _recompute_evaluation(
        self,
        contract: PromotableStrategyContract,
        run_digest: str,
        *,
        _already_locked: bool = False,
        deadline: MonotonicDeadline | None = None,
    ) -> StrategyEvaluation:
        if deadline is not None:
            deadline.check("strategy evaluation recomputation")
        if not _already_locked:
            with self._locked():
                return self._recompute_evaluation(
                    contract, run_digest, _already_locked=True, deadline=deadline,
                )
        manifest = self._read_run_manifest_locked(run_digest)
        run_nonce = manifest["run_nonce"]
        if (manifest["contract_digest"] != contract.digest()
                or manifest["baseline_digest"] != contract.baseline_digest
                or manifest["proposal_digest"] != contract.proposal_digest
                or manifest["backend_profile_digest"] != contract.backend_profile_digest
                or manifest["backend_argv_digest"] != contract.backend_argv_digest
                or manifest["search_budget"] != dict(contract.search_budget)
                or manifest["resource_budget"] != dict(contract.resource_budget)):
            raise ValueError("strategy run manifest contract binding mismatch")
        raw_cells = manifest["cells"]
        if isinstance(raw_cells, (str, bytes)) or not isinstance(raw_cells, Sequence):
            raise ValueError("strategy run manifest cells are invalid")
        observed: dict[tuple[str, str, int, str], dict[str, object]] = {}
        references: set[str] = set()
        coverage_sources: list[tuple[str, tuple[dict[str, object], ...]]] = []
        for raw in raw_cells:
            item = _mapping(raw, "strategy run cell")
            _exact_fields(item, {
                "split", "task", "seed", "role", "run_nonce", "child_workspace",
                "receipt_reference", "receipt_digest",
            }, "strategy run cell")
            identity = (item["split"], item["task"], item["seed"], item["role"])
            reference = item["receipt_reference"]
            if (
                identity in observed
                or item["run_nonce"] != run_nonce
                or not isinstance(reference, str)
                or reference in references
            ):
                raise ValueError("strategy run cell is duplicated or reused")
            measurement = self._verify_cell_receipt(
                reference, item["receipt_digest"], contract,
                expected_run_nonce=str(run_nonce),
                deadline=deadline,
            )
            if identity != (
                measurement["split"], measurement["task"], measurement["seed"],
                measurement["role"],
            ) or item["child_workspace"] != measurement["child_workspace"]:
                raise ValueError("strategy run cell identity was swapped")
            observed[identity] = measurement
            references.add(reference)
            coverage_sources.append((item["receipt_digest"], measurement["operator_trace"]))
        expected = {
            (task.split, task.task_id, seed, role)
            for task in contract.tasks for seed in contract.seeds
            for role in ("baseline", "proposal")
        }
        if set(observed) != expected:
            raise ValueError("strategy run matrix is missing, duplicated, or extra")
        baseline_pack = self._read_pack(
            self._pack_path(self.snapshots, contract.baseline_digest),
            contract.baseline_digest,
        )
        proposal_pack = self._read_pack(
            self._pack_path(self.proposals, contract.proposal_digest),
            contract.proposal_digest,
        )
        expected_coverage = self._strategy_coverage(
            baseline_pack, proposal_pack, coverage_sources,
        )
        if manifest["strategy_coverage"] != expected_coverage:
            raise ValueError("strategy run coverage evidence mismatch")
        results: list[PairedStrategyResult] = []
        for task in contract.tasks:
            for seed in contract.seeds:
                baseline = observed[(task.split, task.task_id, seed, "baseline")]
                proposal = observed[(task.split, task.task_id, seed, "proposal")]
                baseline_gates = {item["id"]: item for item in baseline["gates"]}
                proposal_gates = {item["id"]: item for item in proposal["gates"]}
                if set(baseline_gates) != set(proposal_gates):
                    raise ValueError("strategy paired gate matrix mismatch")
                results.append(PairedStrategyResult(
                    split=task.split,
                    task=task.task_id,
                    seed=seed,
                    budget=contract.search_budget,
                    baseline_score=baseline["score"],
                    proposal_score=proposal["score"],
                    required_gate_regression=any(
                        item["required"]
                        and (
                            not proposal_gates[name]["passed"]
                            or (item["passed"] and not proposal_gates[name]["passed"])
                        )
                        for name, item in baseline_gates.items()
                    ),
                    proof_verified=True,
                    clean_replay=True,
                ))
        result = StrategyEvaluation(
            schema=PROMOTABLE_EVALUATION_SCHEMA,
            baseline_digest=contract.baseline_digest,
            proposal_digest=contract.proposal_digest,
            contract_digest=contract.digest(),
            results=tuple(results),
            run_manifest_digest=run_digest,
        )
        if deadline is not None:
            deadline.check("strategy evaluation recomputation commit")
        return result

    def _load_evaluation_receipt_pairs(self, digest: str) -> tuple[dict[str, object], ...]:
        _valid_digest(digest, "strategy evaluation digest")
        with self._locked():
            path = self.evaluation_receipts / f"{digest}.json"
            if path.is_symlink() or not path.is_file():
                raise ValueError("controller strategy evaluation receipt evidence is missing")
            metadata = path.stat()
            if metadata.st_nlink != 1 or stat.S_IMODE(metadata.st_mode) != 0o444:
                raise ValueError("controller strategy evaluation receipt evidence is invalid")
            document = _mapping(
                _strict_json(path.read_text(encoding="utf-8"), "strategy evaluation receipt evidence"),
                "strategy evaluation receipt evidence",
            )
            _exact_fields(
                document, {"schema", "evaluation", "proposal", "contract", "pairs"},
                "strategy evaluation receipt evidence",
            )
            if (document["schema"] != "autorsi-strategy-evaluation-receipts/1"
                    or document["evaluation"] != digest):
                raise ValueError("controller strategy evaluation receipt evidence is invalid")
            pairs = document["pairs"]
            if isinstance(pairs, (str, bytes)) or not isinstance(pairs, Sequence):
                raise ValueError("controller strategy evaluation receipt pairs are invalid")
            normalized = tuple(dict(_mapping(pair, "strategy receipt pair")) for pair in pairs)
            if path.read_bytes() != _canonical({**dict(document), "pairs": list(normalized)}):
                raise ValueError("controller strategy evaluation receipt evidence is not canonical")
            return normalized

    def load_evaluation(self, digest: str) -> StrategyEvaluation:
        _valid_digest(digest, "strategy evaluation digest")
        with self._locked():
            return self._read_evaluation_locked(digest)

    def evaluation_verdict(self, digest: str) -> StrategyVerdict:
        _valid_digest(digest, "strategy evaluation digest")
        with self._locked():
            evaluation = self._read_evaluation_locked(digest)
            contract = (
                self._read_promotable_contract_locked(evaluation.contract_digest)
                if evaluation.schema == PROMOTABLE_EVALUATION_SCHEMA
                else self._load_contract_locked()
            )
            return evaluation.verdict(contract)

    def _load_contract_locked(self) -> StrategyEvaluationContract:
        path = self.contract_path
        if path.is_symlink() or not path.is_file():
            raise ValueError("immutable strategy evaluation contract is missing")
        metadata = path.stat()
        if metadata.st_nlink != 1 or stat.S_IMODE(metadata.st_mode) != 0o444:
            raise ValueError("immutable strategy evaluation contract is invalid")
        value = _strict_json(path.read_text(encoding="utf-8"), "strategy evaluation contract")
        contract = StrategyEvaluationContract.from_dict(value)
        if path.read_bytes() != _canonical(contract.to_dict()):
            raise ValueError("strategy evaluation contract is not canonical")
        return contract

    def _read_evaluation_locked(self, digest: str) -> StrategyEvaluation:
        path = self.evaluations / f"{_valid_digest(digest, 'strategy evaluation digest')}.json"
        if path.is_symlink() or not path.is_file():
            raise ValueError("controller strategy evaluation is missing")
        metadata = path.stat()
        if metadata.st_nlink != 1 or stat.S_IMODE(metadata.st_mode) != 0o444:
            raise ValueError("controller strategy evaluation is invalid")
        value = _strict_json(path.read_text(encoding="utf-8"), "strategy evaluation")
        evaluation = StrategyEvaluation.from_dict(value)
        if evaluation.digest() != digest or path.read_bytes() != _canonical(evaluation.to_dict()):
            raise ValueError("controller strategy evaluation digest mismatch")
        return evaluation

    def propose(self, pack: StrategyPack) -> str:
        if not isinstance(pack, StrategyPack):
            raise TypeError("proposal must be a StrategyPack")
        digest = pack.digest()
        with self._locked():
            created = self._write_immutable(
                self._pack_path(self.proposals, digest), pack.canonical_bytes(),
            )
            if created:
                self._append_history({"action": "propose", "proposal": digest})
        return digest

    def load_proposal(self, digest: str) -> StrategyPack:
        with self._locked():
            return self._read_pack(self._pack_path(self.proposals, digest), digest)

    @staticmethod
    def _promotion_authority_entry(workspace: Path, path: Path) -> dict[str, object]:
        if path.is_symlink():
            raise ValueError("promotion authority evidence contains a symlink")
        try:
            resolved = path.resolve(strict=True)
            relative = resolved.relative_to(workspace).as_posix()
            metadata = resolved.stat(follow_symlinks=False)
        except (OSError, ValueError) as exc:
            raise ValueError("promotion authority evidence escapes or is missing") from exc
        entry: dict[str, object] = {
            "reference": relative,
            "mode": stat.S_IMODE(metadata.st_mode),
        }
        if resolved.is_dir():
            entry["kind"] = "directory"
        elif resolved.is_file() and metadata.st_nlink == 1:
            payload = resolved.read_bytes()
            entry.update({
                "kind": "file",
                "size": len(payload),
                "sha256": hashlib.sha256(payload).hexdigest(),
            })
        else:
            raise ValueError("promotion authority evidence is not a regular owned entry")
        return entry

    def _promotion_open_verify_audit_authority_locked(
        self, *, run_root: Path, cell_receipt_path: Path,
    ) -> dict[str, object]:
        """Bind a receipt audit prefix while validating the complete live chain."""
        from .verification import verify_open_verify_audit

        cell = _mapping(
            _strict_json(
                cell_receipt_path.read_text(encoding="utf-8"),
                "promotion authority cell receipt",
            ),
            "promotion authority cell receipt",
        )
        child_reference = cell.get("child_workspace")
        candidate_id = cell.get("child_candidate_id")
        receipt_reference = cell.get("child_verification_receipt")
        if (
            not isinstance(child_reference, str)
            or not child_reference
            or not isinstance(candidate_id, str)
            or not candidate_id
            or Path(candidate_id).name != candidate_id
            or not isinstance(receipt_reference, str)
            or not receipt_reference
        ):
            raise ValueError("promotion authority Open Verify binding is invalid")

        child_relative = Path(child_reference)
        if child_relative.is_absolute() or ".." in child_relative.parts:
            raise ValueError("promotion authority child workspace escapes")
        unresolved_child = self.workspace / child_relative
        if unresolved_child.is_symlink():
            raise ValueError("promotion authority child workspace is symlinked")
        try:
            child = unresolved_child.resolve(strict=True)
            expected_run_root = run_root.resolve(strict=True)
        except OSError as exc:
            raise ValueError("promotion authority child workspace is missing") from exc
        if not child.is_dir() or child.parent != expected_run_root:
            raise ValueError("promotion authority child workspace is not run-owned")

        receipt_relative = Path(receipt_reference)
        if receipt_relative.is_absolute() or ".." in receipt_relative.parts:
            raise ValueError("promotion authority verification receipt escapes")
        unresolved_receipt = child / receipt_relative
        if unresolved_receipt.is_symlink():
            raise ValueError("promotion authority verification receipt is symlinked")
        try:
            receipt_path = unresolved_receipt.resolve(strict=True)
            receipt_metadata = receipt_path.stat(follow_symlinks=False)
        except OSError as exc:
            raise ValueError("promotion authority verification receipt is missing") from exc
        expected_receipt = (
            child / ".autorsi" / "receipts" / f"{candidate_id}.json"
        ).resolve()
        if (
            not receipt_path.is_file()
            or receipt_path != expected_receipt
            or receipt_metadata.st_nlink != 1
        ):
            raise ValueError("promotion authority verification receipt is not child-owned")
        receipt = _mapping(
            _strict_json(
                receipt_path.read_text(encoding="utf-8"),
                "promotion authority verification receipt",
            ),
            "promotion authority verification receipt",
        )
        _exact_fields(receipt, {
            "schema", "decision", "candidate_id", "artifact_digest",
            "artifact_manifest_digest", "epoch", "evaluator_digest", "bindings",
            "gate_outcomes", "oracle", "proof_root", "proof_reference",
            "proof_sha256", "replay_manifest_reference", "replay_manifest_sha256",
            "replay_reference", "replay_sha256", "open_verify_audit",
            "open_verify_audit_head",
        }, "promotion authority verification receipt")
        if (
            receipt.get("schema") != "autorsi-verification-receipt/1"
            or receipt.get("decision") != "PASS"
            or receipt.get("candidate_id") != candidate_id
        ):
            raise ValueError("promotion authority verification receipt is invalid")

        def child_entry(reference: object, *, directory: bool = False) -> Path:
            if not isinstance(reference, str) or not reference:
                raise ValueError("promotion authority proof reference is invalid")
            relative = Path(reference)
            if relative.is_absolute() or ".." in relative.parts:
                raise ValueError("promotion authority proof reference escapes")
            unresolved = child / relative
            if unresolved.is_symlink():
                raise ValueError("promotion authority proof reference is symlinked")
            try:
                resolved = unresolved.resolve(strict=True)
            except OSError as exc:
                raise ValueError("promotion authority proof reference is missing") from exc
            if not resolved.is_relative_to(child) or (
                not resolved.is_dir() if directory else not resolved.is_file()
            ):
                raise ValueError("promotion authority proof reference is invalid")
            return resolved

        proof_path = child_entry(receipt.get("proof_reference"))
        proof_root = child_entry(receipt.get("proof_root"), directory=True)
        audit_log = child / ".autorsi" / "open-verify-audit.jsonl"
        audit_head = child / ".autorsi" / "open-verify-audit-head.json"
        for audit_path in (audit_log, audit_head):
            if audit_path.is_symlink():
                raise ValueError("promotion authority Open Verify audit is symlinked")
            try:
                metadata = audit_path.stat(follow_symlinks=False)
            except OSError as exc:
                raise ValueError("promotion authority Open Verify audit is missing") from exc
            if not audit_path.is_file() or metadata.st_nlink != 1:
                raise ValueError("promotion authority Open Verify audit is not child-owned")
        verify_open_verify_audit(
            child,
            receipt.get("open_verify_audit"),
            candidate_id=candidate_id,
            proof_path=proof_path,
            proof_root=proof_root,
            audit_head=receipt.get("open_verify_audit_head"),
        )
        return {
            "child_workspace": child.relative_to(self.workspace).as_posix(),
            "candidate_id": candidate_id,
            "verification_receipt": receipt_path.relative_to(self.workspace).as_posix(),
            "audit_log": audit_log.relative_to(self.workspace).as_posix(),
            "audit_head": audit_head.relative_to(self.workspace).as_posix(),
            "receipt_audit_prefix_digest": _digest({
                "links": receipt.get("open_verify_audit"),
                "head": receipt.get("open_verify_audit_head"),
            }),
        }

    def _promotion_authority_document_locked(
        self,
        *,
        evaluation_digest: str,
        source: str,
        target: str,
    ) -> dict[str, object]:
        """Materialize the exact transitive filesystem graph authorizing promotion."""
        evaluation_digest = _valid_digest(
            evaluation_digest, "promotion authority evaluation digest",
        )
        source = _valid_digest(source, "promotion authority source digest")
        target = _valid_digest(target, "promotion authority target digest")
        evaluation = self._read_evaluation_locked(evaluation_digest)
        if (
            evaluation.schema != PROMOTABLE_EVALUATION_SCHEMA
            or evaluation.baseline_digest != source
            or evaluation.proposal_digest != target
            or evaluation.run_manifest_digest is None
        ):
            raise ValueError("promotion authority evaluation endpoints are invalid")
        contract = self._read_promotable_contract_locked(evaluation.contract_digest)
        if contract.baseline_digest != source or contract.proposal_digest != target:
            raise ValueError("promotion authority contract endpoints are invalid")
        run_digest = _valid_digest(
            evaluation.run_manifest_digest, "promotion authority run manifest digest",
        )
        run_manifest = self._read_run_manifest_locked(run_digest)
        run_nonce = run_manifest["run_nonce"]
        run_root = self.run_workspaces / str(run_nonce)
        if (
            run_root.is_symlink()
            or not run_root.is_dir()
            or run_root.resolve(strict=True).parent
            != self.run_workspaces.resolve(strict=True)
        ):
            raise ValueError("promotion authority run root is not controller-owned")

        sealed_roots = {
            run_root,
            *(
                self.workspace / ".autorsi" / "artifacts" / task.artifact_digest
                for task in contract.tasks
            ),
            *(
                self.evaluator_bundles / task.evaluator_bundle_digest
                for task in contract.tasks
            ),
        }
        sealed_files = {
            self._pack_path(self.snapshots, source),
            self._pack_path(self.snapshots, target),
            self._pack_path(self.proposals, target),
            self.evaluations / f"{evaluation_digest}.json",
            self.contracts / f"{evaluation.contract_digest}.json",
            self.run_manifests / f"{run_digest}.json",
        }
        cells = run_manifest.get("cells")
        if isinstance(cells, (str, bytes)) or not isinstance(cells, Sequence):
            raise ValueError("promotion authority run cells are invalid")
        open_verify_audit_authorities: list[dict[str, object]] = []
        for raw_cell in cells:
            cell = _mapping(raw_cell, "promotion authority run cell")
            reference = cell.get("receipt_reference")
            if not isinstance(reference, str) or not reference:
                raise ValueError("promotion authority cell receipt reference is invalid")
            relative = Path(reference)
            if relative.is_absolute() or ".." in relative.parts:
                raise ValueError("promotion authority cell receipt reference escapes")
            receipt_path = self.workspace / relative
            if receipt_path.resolve(strict=True).parent != self.cell_receipts.resolve(strict=True):
                raise ValueError("promotion authority cell receipt is not controller-owned")
            sealed_files.add(receipt_path)
            open_verify_audit_authorities.append(
                self._promotion_open_verify_audit_authority_locked(
                    run_root=run_root, cell_receipt_path=receipt_path,
                )
            )

        excluded_suffixes = (
            ".autorsi/open-verify-audit.jsonl",
            ".autorsi/open-verify-audit-head.json",
            ".autorsi/verification-audit.jsonl",
        )
        entries_by_reference: dict[str, dict[str, object]] = {}
        root_references: list[str] = []
        for root in sorted(sealed_roots, key=lambda item: item.as_posix()):
            if root.is_symlink() or not root.is_dir():
                raise ValueError("promotion authority sealed root is invalid")
            root_entry = self._promotion_authority_entry(self.workspace, root)
            root_reference = str(root_entry["reference"])
            root_references.append(root_reference)
            for path in (root, *sorted(root.rglob("*"))):
                if path.is_symlink():
                    raise ValueError("promotion authority sealed root contains a symlink")
                relative = path.resolve(strict=True).relative_to(self.workspace).as_posix()
                if relative.endswith(excluded_suffixes):
                    continue
                entry = self._promotion_authority_entry(self.workspace, path)
                previous = entries_by_reference.get(relative)
                if previous is not None and previous != entry:
                    raise ValueError("promotion authority evidence entry is inconsistent")
                entries_by_reference[relative] = entry
        file_references: list[str] = []
        for path in sorted(sealed_files, key=lambda item: item.as_posix()):
            entry = self._promotion_authority_entry(self.workspace, path)
            if entry.get("kind") != "file":
                raise ValueError("promotion authority sealed file is not regular")
            relative = str(entry["reference"])
            file_references.append(relative)
            previous = entries_by_reference.get(relative)
            if previous is not None and previous != entry:
                raise ValueError("promotion authority evidence file is inconsistent")
            entries_by_reference[relative] = entry
        return {
            "schema": PROMOTION_AUTHORITY_SCHEMA,
            "source_digest": source,
            "target_digest": target,
            "proposal_digest": target,
            "evaluation_digest": evaluation_digest,
            "contract_digest": evaluation.contract_digest,
            "run_manifest_digest": run_digest,
            "run_nonce": run_nonce,
            "sealed_roots": sorted(set(root_references)),
            "sealed_files": sorted(set(file_references)),
            "open_verify_audit_authorities": sorted(
                open_verify_audit_authorities,
                key=lambda item: (
                    str(item["child_workspace"]), str(item["candidate_id"]),
                ),
            ),
            "evidence_entries": [
                entries_by_reference[name] for name in sorted(entries_by_reference)
            ],
        }

    def _seal_promotion_authority_locked(
        self, *, evaluation_digest: str, source: str, target: str,
    ) -> str:
        document = self._promotion_authority_document_locked(
            evaluation_digest=evaluation_digest, source=source, target=target,
        )
        digest = _digest(document)
        self._write_immutable(
            self.promotion_authorities / f"{digest}.json", _canonical(document),
        )
        return digest

    def _read_promotion_authority_locked(self, digest: str) -> dict[str, object]:
        digest = _valid_digest(digest, "promotion authority digest")
        path = self.promotion_authorities / f"{digest}.json"
        if path.is_symlink() or not path.is_file():
            raise ValueError("sealed promotion authority is missing")
        metadata = path.stat()
        if metadata.st_nlink != 1 or stat.S_IMODE(metadata.st_mode) != 0o444:
            raise ValueError("sealed promotion authority is not immutable")
        document = dict(_mapping(
            _strict_json(path.read_text(encoding="utf-8"), "promotion authority"),
            "promotion authority",
        ))
        _exact_fields(document, {
            "schema", "source_digest", "target_digest", "proposal_digest",
            "evaluation_digest", "contract_digest", "run_manifest_digest",
            "run_nonce", "sealed_roots", "sealed_files",
            "open_verify_audit_authorities", "evidence_entries",
        }, "promotion authority")
        if (
            document["schema"] != PROMOTION_AUTHORITY_SCHEMA
            or _digest(document) != digest
            or path.read_bytes() != _canonical(document)
        ):
            raise ValueError("sealed promotion authority digest mismatch")
        return document

    def _revalidate_promote_evaluation_locked(
        self, evaluation_digest: str, *, source: str, target: str,
    ) -> None:
        evaluation_digest = _valid_digest(
            evaluation_digest, "strategy promote history evaluation",
        )
        evaluation = self._read_evaluation_locked(evaluation_digest)
        if (
            evaluation.schema != PROMOTABLE_EVALUATION_SCHEMA
            or evaluation.baseline_digest != source
            or evaluation.proposal_digest != target
            or evaluation.run_manifest_digest is None
        ):
            raise ValueError("strategy promote recovery evaluation endpoints are invalid")
        contract = self._read_promotable_contract_locked(evaluation.contract_digest)
        if contract.baseline_digest != source or contract.proposal_digest != target:
            raise ValueError("strategy promote recovery contract endpoints are invalid")
        self._validate_contract_tasks_locked(contract)
        recomputed = self._recompute_evaluation(
            contract, str(evaluation.run_manifest_digest), _already_locked=True,
        )
        if recomputed.digest() != evaluation_digest:
            raise ValueError("strategy promote recovery evaluation evidence mismatch")
        verdict = evaluation.verdict(contract)
        if verdict.decision is not Decision.PASS:
            raise ValueError("strategy promote recovery requires a PASS evaluation")

    def _validate_promotion_authority_locked(
        self,
        authority_digest: str,
        *,
        evaluation_digest: str,
        source: str,
        target: str,
        reverify_evaluation: bool,
    ) -> str:
        document = self._read_promotion_authority_locked(authority_digest)
        if (
            document.get("source_digest") != source
            or document.get("target_digest") != target
            or document.get("proposal_digest") != target
            or document.get("evaluation_digest") != evaluation_digest
        ):
            raise ValueError("sealed promotion authority endpoints mismatch")
        if reverify_evaluation:
            try:
                self._revalidate_promote_evaluation_locked(
                    evaluation_digest, source=source, target=target,
                )
            except ValueError as exc:
                raise ValueError(
                    "sealed promotion authority evaluation evidence changed"
                ) from exc
        recomputed = self._promotion_authority_document_locked(
            evaluation_digest=evaluation_digest, source=source, target=target,
        )
        if recomputed != document or _digest(recomputed) != authority_digest:
            raise ValueError("sealed promotion authority evidence graph changed")
        self._read_promotion_authority_locked(authority_digest)
        return authority_digest

    def promote(self, proposal_digest: str, evaluation_digest: str) -> str:
        _valid_digest(proposal_digest, "proposal strategy digest")
        _valid_digest(evaluation_digest, "strategy evaluation digest")
        with self._locked():
            evaluation = self._read_evaluation_locked(evaluation_digest)
            if evaluation.schema != PROMOTABLE_EVALUATION_SCHEMA:
                raise ValueError("legacy v1 strategy evaluations are audit-only and never promotable")
            if evaluation.proposal_digest != proposal_digest:
                raise ValueError("evaluation proposal digest mismatch")
            contract = self._read_promotable_contract_locked(evaluation.contract_digest)
            if self._active_digest_locked() != contract.baseline_digest:
                raise ValueError("evaluation baseline is not the current active strategy")
            self._validate_contract_tasks_locked(contract)
            recomputed = self._recompute_evaluation(
                contract,
                str(evaluation.run_manifest_digest),
                _already_locked=True,
            )
            recomputed_digest = recomputed.digest()
            if recomputed_digest != evaluation_digest:
                raise ValueError(
                    "strategy evaluation does not match fully reverified controller evidence"
                )

            # Re-read every root authority under the same lock immediately before commit.
            active = self._active_digest_locked()
            self._read_pack(self._pack_path(self.snapshots, active), active)
            proposal = self._read_pack(self._pack_path(self.proposals, proposal_digest), proposal_digest)
            evaluation = self._read_evaluation_locked(evaluation_digest)
            contract = self._read_promotable_contract_locked(evaluation.contract_digest)
            self._validate_contract_tasks_locked(contract)
            if evaluation.proposal_digest != proposal_digest:
                raise ValueError("evaluation proposal digest mismatch")
            if evaluation.baseline_digest != active:
                raise ValueError("evaluation baseline is not the current active strategy")
            verdict = evaluation.verdict(contract)
            if verdict.decision is not Decision.PASS:
                raise ValueError(f"strategy promotion requires PASS, got {verdict.decision.value}: {verdict.reason}")
            self._write_immutable(self._pack_path(self.snapshots, proposal_digest), proposal.canonical_bytes())
            promotion_authority = self._seal_promotion_authority_locked(
                evaluation_digest=evaluation_digest,
                source=active,
                target=proposal_digest,
            )
            self._validate_promotion_authority_locked(
                promotion_authority,
                evaluation_digest=evaluation_digest,
                source=active,
                target=proposal_digest,
                reverify_evaluation=True,
            )
            self._transition_locked(
                source=active,
                target=proposal_digest,
                history={
                    "action": "promote",
                    "from": active,
                    "to": proposal_digest,
                    "evaluation": evaluation.digest(),
                },
                promotion_authority=promotion_authority,
            )
        return proposal_digest

    def rollback(self, digest: str, *, reason: str) -> str:
        _valid_digest(digest, "rollback strategy digest")
        if not isinstance(reason, str) or not reason.strip():
            raise ValueError("rollback reason must be a non-empty string")
        with self._locked():
            active = self._active_digest_locked()
            self._read_pack(self._pack_path(self.snapshots, active), active)
            self._read_pack(self._pack_path(self.snapshots, digest), digest)
            self._transition_locked(
                source=active,
                target=digest,
                history={
                    "action": "rollback",
                    "from": active,
                    "to": digest,
                    "reason": reason.strip(),
                },
            )
        return digest
