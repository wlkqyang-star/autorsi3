#!/usr/bin/env python3
"""Prepare the fixed strategy release scenario without deciding its outcome.

The independent release gate owns evaluate, promote, and rollback.  This driver
only materializes controller inputs through public production APIs and emits the
content-addressed handles needed by that gate.
"""
from __future__ import annotations

import argparse
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
from typing import Sequence


CHECKOUT_ROOT = Path(__file__).resolve().parents[1]
SOURCE_ROOT = CHECKOUT_ROOT / "src"
if SOURCE_ROOT.is_dir():
    sys.path.insert(0, str(SOURCE_ROOT))

from helix_harness.models import GateSpec
from helix_harness.store import WorkspaceStore
from helix_harness.strategy import (
    PromotableStrategyContract,
    StrategyPack,
    StrategyStore,
    StrategyTaskSpec,
    evaluator_runtime_identity,
    trusted_evaluator_digest,
)


SCHEMA = "autorsi-strategy-release-preparation/1"
RELEASE_MARKER = "AUTORSI_RELEASE_CANDIDATE_V1"
FIXTURE_DIRECTORY = "release_fixture"


def _git(project: Path, *arguments: str, binary: bool = False) -> str | bytes:
    executable = shutil.which("git")
    if executable is None:
        raise ValueError("git executable is unavailable")
    completed = subprocess.run(
        (executable, "-C", str(project), *arguments),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=not binary,
        timeout=30,
        check=False,
    )
    if completed.returncode != 0:
        error = (
            completed.stderr.decode("utf-8", errors="replace")
            if binary
            else completed.stderr
        )
        raise ValueError(f"git {' '.join(arguments)} failed: {error.strip()}")
    return completed.stdout


def _project_revision(project: Path) -> str:
    revision = str(_git(project, "rev-parse", "--verify", "HEAD^{commit}")).strip()
    if (
        len(revision) != 40
        or any(character not in "0123456789abcdef" for character in revision)
    ):
        raise ValueError("project HEAD is not a full lowercase SHA-1 commit identity")
    return revision


def _extract_revision(project: Path, revision: str, destination: Path) -> None:
    payload = _git(project, "archive", "--format=tar", revision, binary=True)
    if not isinstance(payload, bytes):  # pragma: no cover - fixed by binary=True
        raise TypeError("git archive did not return bytes")
    destination.mkdir(parents=True, exist_ok=False)
    root = destination.resolve(strict=True)
    with tarfile.open(fileobj=io.BytesIO(payload), mode="r:") as archive:
        for member in archive.getmembers():
            relative = Path(member.name)
            if (
                not member.name
                or relative.is_absolute()
                or any(part in {"", ".", ".."} for part in relative.parts)
            ):
                raise ValueError("project archive contains an unsafe path")
            target = destination / relative
            resolved_parent = target.parent.resolve(strict=False)
            if not resolved_parent.is_relative_to(root):
                raise ValueError("project archive path escapes the staging root")
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
                target.chmod(0o755)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            if member.isfile():
                source = archive.extractfile(member)
                if source is None:
                    raise ValueError("project archive regular file has no payload")
                with target.open("xb") as stream:
                    shutil.copyfileobj(source, stream)
                target.chmod(0o755 if member.mode & 0o111 else 0o644)
                continue
            if member.issym():
                link = Path(member.linkname)
                if link.is_absolute() or ".." in link.parts:
                    raise ValueError("project archive contains an external symlink")
                link_target = (target.parent / link).resolve(strict=False)
                if not link_target.is_relative_to(root):
                    raise ValueError("project archive symlink escapes the staging root")
                target.symlink_to(member.linkname)
                continue
            raise ValueError("project archive contains an unsupported entry type")


def _write_release_backend(path: Path) -> None:
    path.write_text(
        "import json, os\n"
        "from pathlib import Path\n"
        "context = json.loads(os.environ['HELIX_CONTEXT_JSON'])\n"
        "guidance = context['operator_guidance']\n"
        "Path('release-observed.json').write_text(json.dumps({\n"
        "    'operator': os.environ['HELIX_OPERATOR'], 'guidance': guidance,\n"
        "}, sort_keys=True) + '\\n', encoding='utf-8')\n"
        f"if any({RELEASE_MARKER!r} in item for item in guidance):\n"
        "    Path('release-ready.txt').write_text('ready\\n', encoding='utf-8')\n",
        encoding="utf-8",
    )


def _task(
    store: StrategyStore,
    source: Path,
    *,
    split: str,
    runtime: dict[str, str],
) -> StrategyTaskSpec:
    task_source = source.parent / f"task-{split}"
    shutil.copytree(source, task_source)
    evaluator = task_source / FIXTURE_DIRECTORY / "evaluator"
    evaluator.mkdir()
    (evaluator / "split.txt").write_text(split + "\n", encoding="utf-8")
    (evaluator / "required.py").write_text(
        "import os\n"
        "from pathlib import Path\n"
        "subject = Path(os.environ['HELIX_SUBJECT_ROOT'])\n"
        f"expected = {split!r} + '\\n'\n"
        "raise SystemExit(0 if Path(__file__).with_name('split.txt').read_text(encoding='utf-8') == expected "
        "and (subject / 'release-observed.json').is_file() else 1)\n",
        encoding="utf-8",
    )
    (evaluator / "improved.py").write_text(
        "import os\n"
        "from pathlib import Path\n"
        "subject = Path(os.environ['HELIX_SUBJECT_ROOT'])\n"
        f"expected = {split!r} + '\\n'\n"
        "raise SystemExit(0 if Path(__file__).with_name('split.txt').read_text(encoding='utf-8') == expected "
        "and (subject / 'release-ready.txt').read_text(encoding='utf-8') == 'ready\\n' else 1)\n",
        encoding="utf-8",
    )
    evaluator_paths = (
        f"{FIXTURE_DIRECTORY}/evaluator/improved.py",
        f"{FIXTURE_DIRECTORY}/evaluator/required.py",
        f"{FIXTURE_DIRECTORY}/evaluator/split.txt",
    )
    gates = (
        GateSpec(
            f"{split}-release-observed",
            ("{python}", "required.py"),
            timeout=5.0,
            cwd=f"{FIXTURE_DIRECTORY}/evaluator",
            required=True,
        ),
        GateSpec(
            f"{split}-release-improved",
            ("{python}", "improved.py"),
            timeout=5.0,
            cwd=f"{FIXTURE_DIRECTORY}/evaluator",
            required=False,
        ),
    )
    artifact_digest = store.install_task_artifact(task_source)
    bundle_digest = store.evaluator_bundle_digest(artifact_digest, evaluator_paths)
    return StrategyTaskSpec(
        split=split,
        task_id=f"release-{split}",
        artifact_digest=artifact_digest,
        evaluator_paths=evaluator_paths,
        evaluator_bundle_digest=bundle_digest,
        mission=f"Run the fixed AutoRSI {split} release task.",
        mission_argv=(
            runtime["executable"], f"{FIXTURE_DIRECTORY}/backend.py",
        ),
        gates=gates,
        evaluator_digest=trusted_evaluator_digest(
            gates, evaluator_paths, bundle_digest,
        ),
        evaluator_runtime=runtime,
    )


def prepare(project: Path, workspace: Path, output: Path) -> dict[str, str]:
    project = project.resolve(strict=True)
    if project.is_symlink() or not project.is_dir():
        raise ValueError("project must be a real directory")
    workspace = workspace.resolve(strict=False)
    output = output.resolve(strict=False)
    if workspace.exists() or workspace.is_symlink():
        raise FileExistsError("workspace must be a fresh, nonexistent path")
    if output.exists() or output.is_symlink():
        raise FileExistsError("output must not already exist")
    revision = _project_revision(project)

    workspace.parent.mkdir(parents=True, exist_ok=True)
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="autorsi-strategy-release-") as temporary:
        staging = Path(temporary)
        source = staging / "project"
        _extract_revision(project, revision, source)
        fixture = source / FIXTURE_DIRECTORY
        if fixture.exists() or fixture.is_symlink():
            raise ValueError(f"project already contains reserved path: {FIXTURE_DIRECTORY}")
        fixture.mkdir()
        _write_release_backend(fixture / "backend.py")

        workspace.mkdir()
        WorkspaceStore(workspace).init(
            source,
            "Prepare and independently verify the fixed AutoRSI strategy release scenario.",
            (),
            (),
        )
        store = StrategyStore(workspace)
        baseline_digest = store.active_digest()
        proposal_document = store.load_active().to_dict()
        proposal_document["operator_prompts"]["draft"] = (
            f"{RELEASE_MARKER}: create the deterministic release-ready artifact."
        )
        proposal_digest = store.propose(StrategyPack.from_dict(proposal_document))
        runtime = evaluator_runtime_identity()
        tasks = tuple(
            _task(store, source, split=split, runtime=runtime)
            for split in ("train", "heldout")
        )
        contract = PromotableStrategyContract(
            baseline_digest=baseline_digest,
            proposal_digest=proposal_digest,
            tasks=tasks,
            seeds=(7,),
            search_budget={
                "max_candidates": 1,
                "max_wall_time_seconds": 60.0,
                "max_tokens": 0,
                "max_cost": 0.0,
            },
            resource_budget={
                "output_bytes": 16_384,
                "wall_time_seconds": 10.0,
            },
            backend_profile="trusted-local-command/2",
            minimum_aggregate_delta=0.5,
            maximum_variance=0.0,
        )
        contract_digest = store.install_contract(contract)

    document = {
        "schema": SCHEMA,
        "project": str(project),
        "revision": revision,
        "workspace": str(workspace),
        "baseline_digest": baseline_digest,
        "proposal_digest": proposal_digest,
        "contract_digest": contract_digest,
    }
    payload = json.dumps(document, indent=2, sort_keys=True) + "\n"
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{output.name}.", dir=output.parent,
    )
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary_name, output)
    except BaseException:
        try:
            os.unlink(temporary_name)
        except FileNotFoundError:
            pass
        raise
    return document


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Prepare the fixed production AutoRSI strategy release protocol.",
    )
    parser.add_argument("--project", type=Path, required=True)
    parser.add_argument("--workspace", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        document = prepare(args.project, args.workspace, args.output)
    except (OSError, subprocess.SubprocessError, tarfile.TarError, TypeError, ValueError) as exc:
        parser.exit(2, f"strategy release preparation failed: {exc}\n")
    print(json.dumps(document, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
