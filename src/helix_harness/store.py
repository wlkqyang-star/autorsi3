from __future__ import annotations

import json
import os
import shutil
import tempfile
import difflib
import hashlib
from pathlib import Path
from typing import Any, Iterable

from .models import GateSpec, HarnessState


CONTROLLER_GENERATED_ROOTS = frozenset({".autorsi", ".autorsi-bytecode"})


def is_controller_generated_path(relative_parts: tuple[str, ...]) -> bool:
    """Identify only reserved root metadata and ordinary Python bytecode caches."""
    return bool(
        relative_parts
        and (
            relative_parts[0] in CONTROLLER_GENERATED_ROOTS
            or "__pycache__" in relative_parts
        )
    )


def copytree_ignore_controller_generated(source: Path | str):
    """Build a copytree ignore callback without hiding similarly named user files."""
    source_root = Path(source).resolve()

    def ignore(current: str, names: list[str]) -> list[str]:
        ignored = [name for name in names if name == "__pycache__"]
        if Path(current).resolve() == source_root:
            ignored.extend(name for name in names if name in CONTROLLER_GENERATED_ROOTS)
        return ignored

    return ignore


class StateCorruptionError(RuntimeError):
    """Raised when persisted state cannot be decoded faithfully."""


class WorkspaceStore:
    def __init__(self, root: Path | str):
        self.root = Path(root).resolve()

    def init(
        self,
        source: Path | str,
        mission: str,
        replica_gates: Iterable[GateSpec],
        innovation_gates: Iterable[GateSpec],
    ) -> HarnessState:
        source_path = Path(source).resolve()
        if not source_path.is_dir():
            raise ValueError(f"source project is not a directory: {source_path}")
        if self.root.exists() and any(self.root.iterdir()):
            raise FileExistsError(f"workspace is not empty: {self.root}")

        for relative in (
            "candidates",
            "checkpoints",
            "experiences",
            "knowledge",
            "logs",
            "output",
        ):
            (self.root / relative).mkdir(parents=True, exist_ok=True)
        shutil.copytree(source_path, self.root / "project", symlinks=True)
        baseline = self.freeze_artifact("baseline", self.root / "project")

        replica = list(replica_gates)
        innovation = list(innovation_gates)
        config = {
            "version": 1,
            "immutable_policy": {
                "max_infrastructure_failures": 3,
                "protected_paths": ["tests/**", "innovation_tests/**"],
                "allow_shell_strings": False,
                "baseline_artifact_digest": baseline["digest"],
            },
            "replica_gates": [gate.to_dict() for gate in replica],
            "innovation_gates": [gate.to_dict() for gate in innovation],
            "search": {
                "target_score": 1.0, "patience": 5, "max_candidates": 0,
                "max_wall_time_seconds": 0.0, "max_tokens": 0, "max_cost": 0.0,
            },
        }
        self._atomic_write_text("mission.md", f"# Mission\n\n{mission.strip()}\n")
        self._atomic_write_text(
            "playbook.md",
            "# Playbook\n\n1. Reproduce the current state.\n2. Execute one atomic operator.\n"
            "3. Evaluate independently.\n4. Checkpoint verified evidence.\n",
        )
        self._atomic_write_text(
            "eval_criteria.md",
            "# Evaluation Criteria\n\nReplica gates must pass before innovation gates. "
            "Completion requires all required gates and independent acceptance.\n",
        )
        self._atomic_write_text("cron_config.md", "# Schedule\n\nManual by default.\n")
        self._atomic_write_text(
            "heartbeat.md",
            "# Heartbeat\n\nStatus: idle\nRun ID: N/A\nStep: 0\nPID: N/A\nLog: N/A\n",
        )
        self._atomic_write_text("progress.md", "# Progress\n")
        self._atomic_write_json("helix.json", config)
        (self.root / "experiences" / "cards.jsonl").touch()

        state = HarnessState()
        self.save_state(state)
        return state

    def load_config(self) -> dict[str, Any]:
        return self._read_json("helix.json")

    def load_state(self) -> HarnessState:
        try:
            return HarnessState.from_dict(self._read_json("state.json"))
        except (json.JSONDecodeError, KeyError, TypeError, ValueError, OSError) as exc:
            raise StateCorruptionError(f"invalid state.json: {exc}") from exc

    def save_state(self, state: HarnessState) -> None:
        self._atomic_write_json("state.json", state.to_dict())

    def checkpoint(self, state: HarnessState) -> Path:
        path = self.root / "checkpoints" / f"step-{state.step:06d}.json"
        self._atomic_write_path(path, json.dumps(state.to_dict(), indent=2, sort_keys=True) + "\n")
        self.save_state(state)
        return path

    def append_jsonl(self, relative: str | Path, record: dict[str, Any]) -> None:
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(record, sort_keys=True) + "\n")
            stream.flush()
            os.fsync(stream.fileno())

    def freeze_artifact(self, candidate_id: str, source: Path | str) -> dict[str, Any]:
        """Freeze a candidate tree under its content digest and return its manifest."""
        source_path = Path(source).resolve()
        files = self.tree_manifest(source_path)
        directories = self.directory_manifest(source_path)
        containers = {
            "artifact": 0o555,
            "manifest.json": 0o444,
            "tree": source_path.stat(follow_symlinks=False).st_mode & 0o555,
        }
        identity = {
            "containers": containers,
            "directories": directories,
            "files": files,
        }
        encoded = json.dumps(identity, separators=(",", ":"), sort_keys=True).encode("utf-8")
        digest = hashlib.sha256(encoded).hexdigest()
        manifest = {"digest": digest, **identity}
        artifacts = self.root / ".autorsi" / "artifacts"
        artifacts.mkdir(parents=True, exist_ok=True)
        artifact = artifacts / digest
        if artifact.exists():
            if not self._valid_frozen_artifact(artifact, manifest):
                raise RuntimeError(f"artifact exists but is incomplete or invalid: {digest}")
            return manifest
        staging = Path(tempfile.mkdtemp(prefix=f".{digest}.", dir=artifacts))
        try:
            self._atomic_write_path(staging / "manifest.json", json.dumps(manifest, indent=2, sort_keys=True) + "\n")
            shutil.copytree(
                source_path,
                staging / "tree",
                symlinks=True,
                ignore=copytree_ignore_controller_generated(source_path),
            )
            if not self._valid_frozen_artifact(staging, manifest, require_read_only=False):
                raise RuntimeError("staged artifact validation failed")
            os.replace(staging, artifact)
            self._make_read_only(artifact)
            if not self._valid_frozen_artifact(artifact, manifest):
                raise RuntimeError("frozen artifact read-only validation failed")
        except BaseException:
            if staging.exists():
                self._remove_tree(staging)
            raise
        return manifest

    def validate_frozen_artifact(self, digest: str) -> dict[str, Any]:
        """Recompute and validate one content-addressed frozen artifact."""
        if (
            not isinstance(digest, str)
            or len(digest) != 64
            or any(character not in "0123456789abcdef" for character in digest)
        ):
            raise ValueError("frozen artifact digest is invalid")
        artifacts = self.root / ".autorsi" / "artifacts"
        artifact = artifacts / digest
        manifest_path = artifact / "manifest.json"
        tree = artifact / "tree"
        if (
            artifact.is_symlink()
            or not artifact.is_dir()
            or manifest_path.is_symlink()
            or not manifest_path.is_file()
            or tree.is_symlink()
            or not tree.is_dir()
        ):
            raise ValueError("frozen artifact structure is invalid")
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError, TypeError) as exc:
            raise ValueError("frozen artifact manifest is malformed") from exc
        if (
            not isinstance(manifest, dict)
            or set(manifest) != {"containers", "digest", "directories", "files"}
            or manifest.get("digest") != digest
            or not isinstance(manifest.get("containers"), dict)
            or not isinstance(manifest.get("directories"), list)
            or not isinstance(manifest.get("files"), list)
            or not self._valid_frozen_artifact(artifact, manifest)
        ):
            raise ValueError("frozen artifact tree does not match its manifest")
        return manifest

    def materialize_parent_evidence(
        self,
        candidate_root: Path | str,
        parent_id: str,
        parent_root: Path | str,
        baseline_root: Path | str,
        method_family: str = "general",
        max_diff_chars: int = 4_000,
    ) -> dict[str, str]:
        manifest = self.freeze_artifact(parent_id, parent_root)
        destination = Path(candidate_root) / ".autorsi" / "parents" / parent_id
        destination.mkdir(parents=True, exist_ok=False)
        local_manifest = {"candidate_id": parent_id, **manifest}
        self._atomic_write_path(destination / "manifest.json", json.dumps(local_manifest, indent=2, sort_keys=True) + "\n")
        diff = self._bounded_tree_diff(Path(baseline_root), Path(parent_root), max_diff_chars)
        self._atomic_write_path(destination / "diff.patch", diff)
        self._make_read_only(destination)
        return {
            "id": parent_id,
            "digest": str(manifest["digest"]),
            "manifest": self._bounded_text(json.dumps(manifest["files"], sort_keys=True), 2_000),
            "diff": diff,
            "method_family": method_family,
        }

    @staticmethod
    def tree_manifest(root: Path | str, *, ignore_generated: bool = True) -> list[dict[str, Any]]:
        source = Path(root).resolve()
        entries: list[dict[str, Any]] = []
        for path in sorted(source.rglob("*")):
            relative_parts = path.relative_to(source).parts
            if ignore_generated and is_controller_generated_path(relative_parts):
                continue
            relative = path.relative_to(source).as_posix()
            if path.is_symlink():
                target = (path.parent / os.readlink(path)).resolve()
                if not target.is_relative_to(source):
                    raise ValueError(f"artifact source contains external symlink: {relative}")
                entries.append({"path": relative, "type": "symlink", "mode": path.lstat().st_mode & 0o555, "target": os.readlink(path)})
                continue
            if path.is_dir():
                continue
            stat = path.stat(follow_symlinks=False)
            content = path.read_bytes()
            entries.append({"path": relative, "type": "file", "mode": stat.st_mode & 0o555, "sha256": hashlib.sha256(content).hexdigest(), "size": len(content)})
        return entries

    @staticmethod
    def directory_manifest(root: Path | str, *, ignore_generated: bool = True) -> list[dict[str, Any]]:
        source = Path(root).resolve()
        entries: list[dict[str, Any]] = []
        for path in sorted(source.rglob("*")):
            relative_parts = path.relative_to(source).parts
            if ignore_generated and is_controller_generated_path(relative_parts):
                continue
            if path.is_symlink() or not path.is_dir():
                continue
            entries.append({
                "path": path.relative_to(source).as_posix(),
                "type": "directory",
                "mode": path.stat(follow_symlinks=False).st_mode & 0o555,
            })
        return entries

    @staticmethod
    def _bounded_tree_diff(baseline: Path, parent: Path, max_chars: int) -> str:
        paths = sorted(
            {item["path"] for item in WorkspaceStore.tree_manifest(baseline)}
            | {item["path"] for item in WorkspaceStore.tree_manifest(parent)}
        )
        chunks: list[str] = []
        for relative in paths:
            before_path, after_path = baseline / relative, parent / relative
            before = before_path.read_text(encoding="utf-8", errors="replace").splitlines(keepends=True) if before_path.exists() else []
            after = after_path.read_text(encoding="utf-8", errors="replace").splitlines(keepends=True) if after_path.exists() else []
            chunks.extend(difflib.unified_diff(before, after, fromfile=f"baseline/{relative}", tofile=f"parent/{relative}"))
        return WorkspaceStore._bounded_text("".join(chunks) or "# no textual diff\n", max_chars)

    @staticmethod
    def _bounded_text(text: str, max_chars: int) -> str:
        marker = "\n[truncated]\n"
        return text if len(text) <= max_chars else text[: max_chars - len(marker)] + marker

    @staticmethod
    def _make_read_only(root: Path) -> None:
        for path in sorted(root.rglob("*"), reverse=True):
            if path.is_symlink():
                continue
            path.chmod(path.stat(follow_symlinks=False).st_mode & 0o555)
        (root / "manifest.json").chmod(0o444)
        root.chmod(0o555)

    @staticmethod
    def _remove_tree(root: Path) -> None:
        try:
            for path in root.rglob("*"):
                if not path.is_symlink() and path.is_dir():
                    path.chmod(0o755)
            root.chmod(0o755)
        except OSError:
            pass
        shutil.rmtree(root, ignore_errors=True)

    @staticmethod
    def _valid_frozen_artifact(
        artifact: Path,
        expected: dict[str, Any],
        *,
        require_read_only: bool = True,
    ) -> bool:
        try:
            manifest_path = artifact / "manifest.json"
            tree = artifact / "tree"
            if (artifact.is_symlink() or not artifact.is_dir() or manifest_path.is_symlink()
                    or tree.is_symlink() or not tree.is_dir()):
                return False
            if {path.name for path in artifact.iterdir()} != {"manifest.json", "tree"}:
                return False
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            if manifest != expected:
                return False
            files = expected.get("files")
            directories = expected.get("directories")
            containers = expected.get("containers")
            if (
                not isinstance(files, list)
                or not isinstance(directories, list)
                or containers != {
                    "artifact": 0o555,
                    "manifest.json": 0o444,
                    "tree": containers.get("tree") if isinstance(containers, dict) else None,
                }
                or isinstance(containers.get("tree"), bool)
                or not isinstance(containers.get("tree"), int)
                or containers["tree"] < 0
                or containers["tree"] > 0o555
                or containers["tree"] & 0o222
            ):
                return False
            identity = {
                "containers": containers,
                "directories": directories,
                "files": files,
            }
            encoded = json.dumps(identity, separators=(",", ":"), sort_keys=True).encode("utf-8")
            if expected.get("digest") != hashlib.sha256(encoded).hexdigest():
                return False
            actual_directories = WorkspaceStore.directory_manifest(tree, ignore_generated=False)
            if actual_directories != directories:
                return False
            for path in (manifest_path, *tree.rglob("*")):
                if not path.is_symlink() and path.is_file() and path.stat(follow_symlinks=False).st_nlink != 1:
                    return False
            if require_read_only:
                actual_containers = {
                    "artifact": artifact.stat(follow_symlinks=False).st_mode & 0o777,
                    "manifest.json": manifest_path.stat(follow_symlinks=False).st_mode & 0o777,
                    "tree": tree.stat(follow_symlinks=False).st_mode & 0o777,
                }
                if actual_containers != containers:
                    return False
                for path in (artifact, manifest_path, tree, *artifact.rglob("*")):
                    if (
                        not path.is_symlink()
                        and path.stat(follow_symlinks=False).st_mode & 0o222
                    ):
                        return False
            actual = WorkspaceStore.tree_manifest(tree, ignore_generated=False)
            def identity(item: dict[str, Any]) -> dict[str, Any]:
                keys = ("path", "type", "mode", "sha256", "size") if item["type"] == "file" else ("path", "type", "mode", "target")
                return {key: item[key] for key in keys}
            return [identity(item) for item in actual] == [identity(item) for item in expected["files"]]
        except (OSError, ValueError, json.JSONDecodeError, KeyError, TypeError):
            return False

    def _read_json(self, relative: str | Path) -> dict[str, Any]:
        path = self.root / relative
        with path.open("r", encoding="utf-8") as stream:
            data = json.load(stream)
        if not isinstance(data, dict):
            raise TypeError(f"expected JSON object in {path}")
        return data

    def _atomic_write_json(self, relative: str | Path, data: dict[str, Any]) -> None:
        self._atomic_write_path(
            self.root / relative,
            json.dumps(data, indent=2, sort_keys=True) + "\n",
        )

    def _atomic_write_text(self, relative: str | Path, text: str) -> None:
        self._atomic_write_path(self.root / relative, text)

    @staticmethod
    def _atomic_write_path(path: Path, text: str) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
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
