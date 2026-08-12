"""Scan AutoRSI public release inputs or a built archive for unsafe content."""

from __future__ import annotations

import argparse
import base64
import binascii
import csv
import hashlib
import io
import json
import re
import stat
import subprocess
import sys
import tarfile
import zipfile
from dataclasses import asdict, dataclass
from email import policy
from email.parser import BytesParser
from pathlib import Path, PurePosixPath

if __name__ == "__main__":
    # Direct release-gate invocations must not dirty a clean source tree.
    sys.dont_write_bytecode = True

try:
    from scripts.build_release import (
        PUBLIC_FILES,
        RELEASE_PREFIX,
        RETAINED_PNG_CHUNKS,
        ReleaseBuildError,
        collect_release_files,
        is_release_path_allowed,
        png_chunk_types,
    )
except ModuleNotFoundError:  # Direct execution from the scripts directory.
    from build_release import (
        PUBLIC_FILES,
        RELEASE_PREFIX,
        RETAINED_PNG_CHUNKS,
        ReleaseBuildError,
        collect_release_files,
        is_release_path_allowed,
        png_chunk_types,
    )


@dataclass(frozen=True)
class ScanIssue:
    path: str
    rule: str
    detail: str


_ZIP_DECOMPRESSION_ERRORS: tuple[type[BaseException], ...] = ()
try:
    import zlib as _zlib
except ImportError:  # pragma: no cover - mirrors optional ZIP decoder support.
    pass
else:
    _ZIP_DECOMPRESSION_ERRORS += (_zlib.error,)
try:
    import lzma as _lzma
except ImportError:  # pragma: no cover - mirrors optional ZIP decoder support.
    pass
else:
    _ZIP_DECOMPRESSION_ERRORS += (_lzma.LZMAError,)
_DISTRIBUTION_MEMBER_READ_ERRORS: tuple[type[BaseException], ...] = (
    OSError,
    EOFError,
    RuntimeError,
    ValueError,
    NotImplementedError,
    tarfile.TarError,
    zipfile.BadZipFile,
) + _ZIP_DECOMPRESSION_ERRORS


_PRIVATE_PATH_PATTERNS = (
    re.compile(re.escape("/" + "Users/"), re.IGNORECASE),
    re.compile(re.escape("/private/" + "var/"), re.IGNORECASE),
    re.compile(re.escape("/var/" + "folders/"), re.IGNORECASE),
    re.compile(r"/home/[A-Za-z0-9._-]+/"),
    re.compile(r"[A-Za-z]:\\Users\\", re.IGNORECASE),
    re.compile(re.escape("Library/" + "Containers/"), re.IGNORECASE),
    re.compile(re.escape("." + "codex/"), re.IGNORECASE),
)
_CREDENTIAL_PATTERNS = (
    ("github-token", re.compile(r"\bgh" + r"[pousr]_[A-Za-z0-9]{36,255}\b")),
    ("aws-access-key", re.compile(r"\bAKIA[A-Z0-9]{16}\b")),
    (
        "pem-private-key",
        re.compile(
            re.escape("-----" + "BEGIN ")
            + r"(?:(?:OPENSSH|RSA|EC|DSA|ENCRYPTED) )?PRIVATE KEY"
            + re.escape("-----")
        ),
    ),
    (
        "pgp-private-key",
        re.compile(
            re.escape("-----" + "BEGIN PGP ")
            + re.escape("PRIVATE KEY BLOCK" + "-----")
        ),
    ),
    ("credential-url", re.compile(r"https?://[^/@\s:]+:[^/@\s]+@[^/\s]+")),
)
_MANIFEST_LINE = re.compile(r"([0-9a-f]{64})  ([^\r\n]+)")
_TRACKED_INTERNAL_ROOTS = frozenset({".codex-harness", "acceptance"})
_DISTRIBUTION_NAME = "autorsi"
_DISTRIBUTION_VERSION = "0.1.0"
_DISTRIBUTION_LICENSE_FILES = ("LICENSE", "NOTICE", "THIRD_PARTY_NOTICES.md")
_DISTRIBUTION_ROOT = f"{_DISTRIBUTION_NAME}-{_DISTRIBUTION_VERSION}"
_DISTRIBUTION_DIST_INFO = f"{_DISTRIBUTION_ROOT}.dist-info"
_DISTRIBUTION_ARCHIVE_LIMIT = 32 * 1024 * 1024
_DISTRIBUTION_MEMBER_COUNT_LIMIT = 512
_DISTRIBUTION_MEMBER_LIMIT = 8 * 1024 * 1024
_DISTRIBUTION_AGGREGATE_LIMIT = 32 * 1024 * 1024
_DISTRIBUTION_READ_CHUNK = 64 * 1024
_DISTRIBUTION_WHEEL_FILES = frozenset(
    """autorsi/__init__.py
autorsi/__main__.py
autorsi/cli.py
autorsi-0.1.0.dist-info/licenses/LICENSE
autorsi-0.1.0.dist-info/licenses/NOTICE
autorsi-0.1.0.dist-info/licenses/THIRD_PARTY_NOTICES.md
helix_harness/__init__.py
helix_harness/__main__.py
helix_harness/backend.py
helix_harness/cli.py
helix_harness/continual.py
helix_harness/deadline.py
helix_harness/evaluator.py
helix_harness/execution.py
helix_harness/experience.py
helix_harness/export.py
helix_harness/heartbeat.py
helix_harness/isolation.py
helix_harness/lease.py
helix_harness/models.py
helix_harness/policy.py
helix_harness/prompts.py
helix_harness/proof.py
helix_harness/protection.py
helix_harness/replay.py
helix_harness/runner.py
helix_harness/search.py
helix_harness/selection.py
helix_harness/store.py
helix_harness/strategy.py
helix_harness/verification.py
helix_harness/resources/autorsi-proof-profile-v1.schema.json
helix_harness/resources/open-verify-LICENSE
helix_harness/resources/open-verify-NOTICE
helix_harness/resources/open-verify-PROVENANCE.md
open_verify/__init__.py
open_verify/__main__.py
open_verify/canonical.py
open_verify/cli.py
open_verify/sealing.py
open_verify/validation.py
open_verify/schema/open-verify-proof-v1.schema.json
autorsi-0.1.0.dist-info/METADATA
autorsi-0.1.0.dist-info/WHEEL
autorsi-0.1.0.dist-info/entry_points.txt
autorsi-0.1.0.dist-info/top_level.txt
autorsi-0.1.0.dist-info/RECORD""".splitlines()
)
_DISTRIBUTION_SDIST_SOURCE_FILES = frozenset(
    """.gitignore
CHANGELOG.md
CITATION.cff
CODE_OF_CONDUCT.md
CONTRIBUTING.md
LICENSE
MANIFEST.in
NOTICE
README.md
README.zh-CN.md
RELEASE_NOTES.md
SECURITY.md
THIRD_PARTY_NOTICES.md
VISION.md
pyproject.toml
.github/workflows/ci.yml
assets/PROVENANCE.md
assets/autorsi-wordmark.svg
assets/badges/gates.svg
assets/badges/license.svg
assets/badges/python.svg
assets/badges/release.svg
assets/hero.png
assets/icons/evidence.svg
assets/icons/evolution.svg
assets/icons/recovery.svg
assets/icons/replay.svg
assets/logo.png
assets/proof-carrying-evolution.png
assets/social-card-background.png
docs/architecture.md
docs/cli.md
docs/proof-profile.md
docs/publishing.md
docs/threat-model.md
docs/superpowers/plans/2026-08-08-helix-harness.md
docs/superpowers/plans/2026-08-09-autorsi.md
docs/superpowers/plans/2026-08-10-autorsi-release-surface-v2.md
docs/superpowers/plans/2026-08-10-autorsi-strategy-fix5.md
docs/superpowers/specs/2026-08-08-helix-harness-design.md
docs/superpowers/specs/2026-08-09-autorsi-design.md
examples/backends/fix_counter.py
examples/buggy_counter/counter.py
examples/buggy_counter/innovation_tests/test_batch.py
examples/buggy_counter/tests/test_counter.py
examples/counter/backend.py
examples/counter/project/counter.py
examples/counter/project/innovation_tests/__init__.py
examples/counter/project/innovation_tests/batch_gate.py
examples/counter/project/tests/__init__.py
examples/counter/project/tests/replica_gate.py
examples/pareto-optimizer/backend.py
examples/pareto-optimizer/project/optimizer.py
examples/pareto-optimizer/project/innovation_tests/__init__.py
examples/pareto-optimizer/project/innovation_tests/feasible_gate.py
examples/pareto-optimizer/project/innovation_tests/optimal_gate.py
examples/pareto-optimizer/project/tests/__init__.py
examples/pareto-optimizer/project/tests/replica_gate.py
examples/parser-crossover/backend.py
examples/parser-crossover/project/parser.py
examples/parser-crossover/project/tests/__init__.py
examples/parser-crossover/project/tests/malformed_record_gate.py
examples/parser-crossover/project/tests/valid_record_gate.py
schemas/autorsi-proof-profile-v1.schema.json
scripts/__init__.py
scripts/acceptance.py
scripts/build_release.py
scripts/release_acceptance.py
scripts/release_scenarios.py
scripts/run_examples.py
scripts/scan_release.py
scripts/strategy_release_driver.py
scripts/validate_acceptance.py
src/autorsi/__init__.py
src/autorsi/__main__.py
src/autorsi/cli.py
src/autorsi.egg-info/PKG-INFO
src/autorsi.egg-info/SOURCES.txt
src/autorsi.egg-info/dependency_links.txt
src/autorsi.egg-info/entry_points.txt
src/autorsi.egg-info/requires.txt
src/autorsi.egg-info/top_level.txt
src/helix_harness/__init__.py
src/helix_harness/__main__.py
src/helix_harness/backend.py
src/helix_harness/cli.py
src/helix_harness/continual.py
src/helix_harness/deadline.py
src/helix_harness/evaluator.py
src/helix_harness/execution.py
src/helix_harness/experience.py
src/helix_harness/export.py
src/helix_harness/heartbeat.py
src/helix_harness/isolation.py
src/helix_harness/lease.py
src/helix_harness/models.py
src/helix_harness/policy.py
src/helix_harness/prompts.py
src/helix_harness/proof.py
src/helix_harness/protection.py
src/helix_harness/replay.py
src/helix_harness/runner.py
src/helix_harness/search.py
src/helix_harness/selection.py
src/helix_harness/store.py
src/helix_harness/strategy.py
src/helix_harness/verification.py
src/helix_harness/resources/autorsi-proof-profile-v1.schema.json
src/helix_harness/resources/open-verify-LICENSE
src/helix_harness/resources/open-verify-NOTICE
src/helix_harness/resources/open-verify-PROVENANCE.md
src/open_verify/__init__.py
src/open_verify/__main__.py
src/open_verify/canonical.py
src/open_verify/cli.py
src/open_verify/sealing.py
src/open_verify/validation.py
src/open_verify/schema/open-verify-proof-v1.schema.json
tests/__init__.py
tests/acceptance_v3_fixture.py
tests/test_acceptance.py
tests/test_autorsi_identity.py
tests/test_backend.py
tests/test_cli.py
tests/test_continual.py
tests/test_contracts.py
tests/test_documentation.py
tests/test_evaluator.py
tests/test_examples.py
tests/test_execution.py
tests/test_execution_isolation.py
tests/test_experience.py
tests/test_export.py
tests/test_lease.py
tests/test_monitoring.py
tests/test_open_verify_adapter.py
tests/test_operators.py
tests/test_package.py
tests/test_package_resources.py
tests/test_policy.py
tests/test_prompts.py
tests/test_proof_profile.py
tests/test_protection.py
tests/test_recovery.py
tests/test_release.py
tests/test_release_acceptance.py
tests/test_release_review.py
tests/test_replay.py
tests/test_runner.py
tests/test_search.py
tests/test_selection.py
tests/test_store.py
tests/test_strategy.py
tests/test_strategy_authority_round2.py
tests/test_strategy_controller.py
tests/test_strategy_release_driver.py
tests/test_strategy_semantics_round2.py
tests/test_timeout_classification_regression.py
vendor/open-verify/LICENSE
vendor/open-verify/NOTICE
vendor/open-verify/PROVENANCE.md""".splitlines()
)
_DISTRIBUTION_SDIST_FILES = frozenset(
    {
        f"{_DISTRIBUTION_ROOT}/{relative}"
        for relative in _DISTRIBUTION_SDIST_SOURCE_FILES
    }
    | {
        f"{_DISTRIBUTION_ROOT}/PKG-INFO",
        f"{_DISTRIBUTION_ROOT}/setup.cfg",
    }
)
_DISTRIBUTION_SDIST_REQUIRED_FILES = tuple(
    sorted(_DISTRIBUTION_SDIST_SOURCE_FILES)
)
_ALLOWED_PAX_HEADERS = frozenset({"mtime"})
_JSONSCHEMA_REQUIREMENT = re.compile(
    r"^jsonschema\s*(?:>=\s*4\.23\s*,\s*<\s*5|<\s*5\s*,\s*>=\s*4\.23)$",
    re.IGNORECASE,
)
_CITATION_EXPECTED = {
    "cff-version": "1.2.0",
    "message": "If you use AutoRSI, please cite it using this metadata.",
    "title": "AutoRSI: Proof-carrying evolutionary search for bounded software improvement",
    "type": "software",
    "authors": [{"name": "AutoRSI Contributors"}],
    "version": "0.1.0",
    "date-released": "2026-08-10",
    "license": "Apache-2.0",
}


def _scan_citation_metadata(path: str, text: str) -> list[ScanIssue]:
    issues: list[ScanIssue] = []

    def scalar(key: str) -> str | None:
        matches = re.findall(rf"(?m)^{re.escape(key)}:[ \t]*(.*?)[ \t]*$", text)
        if len(matches) != 1:
            return None
        value = matches[0]
        if value.startswith('"') and value.endswith('"'):
            try:
                decoded = json.loads(value)
            except json.JSONDecodeError:
                return None
            return decoded if isinstance(decoded, str) else None
        return value

    for key, expected in _CITATION_EXPECTED.items():
        if key == "authors":
            author_block = re.search(
                r"(?m)^authors:[ \t]*\n(?P<block>(?:^[ \t]+.*(?:\n|$))*)",
                text,
            )
            actual = None
            if author_block is not None:
                lines = [line.strip() for line in author_block.group("block").splitlines()]
                if lines == ['- name: "AutoRSI Contributors"']:
                    actual = [{"name": "AutoRSI Contributors"}]
        else:
            actual = scalar(key)
        if actual != expected:
            issues.append(
                ScanIssue(
                    path,
                    "citation-metadata",
                    f"CITATION.cff field {key} is missing or incorrect",
                )
            )
    repository_matches = re.findall(r"(?m)^repository-code:[ \t]*(.*?)[ \t]*$", text)
    if len(repository_matches) > 1:
        issues.append(
            ScanIssue(
                path,
                "citation-metadata",
                "CITATION.cff repository-code is duplicated",
            )
        )
    elif repository_matches:
        repository = scalar("repository-code")
        valid_repository = (
            isinstance(repository, str)
            and repository.startswith("https://")
            and "OWNER" not in repository
            and "REPO" not in repository
            and ".invalid" not in repository
        )
        if not valid_repository:
            issues.append(
                ScanIssue(
                    path,
                    "citation-metadata",
                    "CITATION.cff repository-code is a placeholder or invalid URL",
                )
            )
    return issues


def scan_bytes(path: Path | PurePosixPath, payload: bytes) -> list[ScanIssue]:
    """Scan one public file without echoing matched secret material."""

    display_path = PurePosixPath(path.as_posix()).as_posix()
    issues: list[ScanIssue] = []
    if display_path.lower().endswith(".png"):
        try:
            chunks = png_chunk_types(payload)
        except ReleaseBuildError as error:
            return [ScanIssue(display_path, "invalid-png", str(error))]
        omitted = sorted(
            kind.decode("ascii", "replace")
            for kind in chunks
            if kind not in RETAINED_PNG_CHUNKS
        )
        if omitted:
            issues.append(
                ScanIssue(
                    display_path,
                    "png-metadata",
                    "non-release PNG chunks are present: " + ", ".join(omitted),
                )
            )

    # Decode lossily for high-confidence ASCII signatures so a single binary
    # byte cannot hide a path or credential later in an otherwise opaque file.
    text = payload.decode("utf-8", errors="replace")
    if PurePosixPath(display_path).name == "CITATION.cff":
        issues.extend(_scan_citation_metadata(display_path, text))
    normalized = text.replace("\\/", "/").replace("\\\\", "\\")
    if any(pattern.search(normalized) for pattern in _PRIVATE_PATH_PATTERNS):
        issues.append(
            ScanIssue(display_path, "private-path", "local machine path detected")
        )
    has_credential = False
    for credential_kind, pattern in _CREDENTIAL_PATTERNS:
        for match in pattern.finditer(normalized):
            matched = match.group(0)
            if credential_kind == "aws-access-key" and "EXAMPLE" in matched:
                continue
            if credential_kind == "credential-url" and ".invalid" in matched.lower():
                continue
            has_credential = True
            break
        if has_credential:
            break
    if has_credential:
        issues.append(
            ScanIssue(display_path, "credential", "high-confidence credential detected")
        )
    return issues


def scan_tree(root: Path) -> list[ScanIssue]:
    """Scan only the same finite public allowlist used by the archive builder."""

    issues: list[ScanIssue] = []
    try:
        selected = collect_release_files(root)
    except ReleaseBuildError as error:
        return [ScanIssue(".", "release-input", str(error))]
    for relative, path in selected:
        issues.extend(scan_bytes(relative, path.read_bytes()))
    return issues


def scan_git_public_tree(root: Path) -> list[ScanIssue]:
    """Scan every Git-tracked file, including files outside the ZIP allowlist."""

    root = root.resolve()
    result = subprocess.run(
        ["git", "-C", str(root), "ls-files", "-z", "--cached"],
        capture_output=True,
        check=False,
    )
    if result.returncode != 0:
        return [
            ScanIssue(".", "git-public-tree", "unable to enumerate Git-tracked files")
        ]

    issues: list[ScanIssue] = []
    for encoded_name in result.stdout.split(b"\0"):
        if not encoded_name:
            continue
        try:
            name = encoded_name.decode("utf-8")
        except UnicodeDecodeError:
            issues.append(
                ScanIssue(".", "tracked-path-encoding", "tracked path is not UTF-8")
            )
            continue
        if _unsafe_member_name(name):
            issues.append(
                ScanIssue(name, "unsafe-tracked-path", "tracked path is unsafe")
            )
            continue
        relative = PurePosixPath(name)
        if relative.parts[0] in _TRACKED_INTERNAL_ROOTS:
            issues.append(
                ScanIssue(
                    name,
                    "tracked-internal-evidence",
                    "legacy internal evidence must not be tracked publicly",
                )
            )

        path = root.joinpath(*relative.parts)
        if path.is_symlink():
            issues.append(
                ScanIssue(name, "tracked-symlink", "tracked symbolic link is not public input")
            )
            continue
        try:
            mode = path.stat().st_mode
        except FileNotFoundError:
            issues.append(
                ScanIssue(name, "tracked-file-missing", "tracked file is missing from worktree")
            )
            continue
        if not stat.S_ISREG(mode):
            issues.append(
                ScanIssue(name, "tracked-special-file", "tracked path is not a regular file")
            )
            continue
        issues.extend(scan_bytes(relative, path.read_bytes()))
    return issues


def _unsafe_member_name(name: str) -> bool:
    if (
        not name
        or name.startswith("/")
        or "\\" in name
        or ":" in name
        or "\x00" in name
    ):
        return True
    raw_parts = name.split("/")
    if any(part in {"", ".", ".."} for part in raw_parts):
        return True
    return PurePosixPath(name).as_posix() != name


def _normalized_member_name(name: str, *, is_directory: bool) -> str:
    """Remove at most one structural directory slash before validation."""

    if is_directory and name.endswith("/"):
        return name[:-1]
    return name


def _read_tar_header(archive: tarfile.TarFile, offset: int) -> bytes | None:
    try:
        archive.fileobj.seek(offset)
        header = archive.fileobj.read(tarfile.BLOCKSIZE)
    except (OSError, ValueError):
        return None
    if len(header) != tarfile.BLOCKSIZE:
        return None
    return header


def _tar_header_path_issue(
    archive: tarfile.TarFile,
    member: tarfile.TarInfo,
    *,
    is_directory: bool,
) -> str | None:
    """Validate the unnormalized tar header and a narrow PAX contract."""

    if archive.pax_headers:
        return "sdist global PAX headers are not supported"
    actual_header_offset = member.offset_data - tarfile.BLOCKSIZE
    if actual_header_offset < member.offset:
        return "sdist member header offsets are invalid"
    actual_header = _read_tar_header(archive, actual_header_offset)
    if actual_header is None:
        return "sdist member header is unreadable"
    if actual_header[156:157] != member.type:
        return "sdist member type changed during extension processing"

    if member.pax_headers:
        if not set(member.pax_headers).issubset(_ALLOWED_PAX_HEADERS):
            return "sdist PAX headers may contain only mtime"
        extension_header = _read_tar_header(archive, member.offset)
        if extension_header is None or extension_header[156:157] != tarfile.XHDTYPE:
            return "sdist member uses an unsupported extension header"
        size_field = extension_header[124:136].rstrip(b"\0 ")
        if size_field[:1] and size_field[0] & 0x80:
            return "sdist PAX header size encoding is unsupported"
        try:
            extension_size = int(size_field or b"0", 8)
        except ValueError:
            return "sdist PAX header size is invalid"
        padded_size = (
            (extension_size + tarfile.BLOCKSIZE - 1) // tarfile.BLOCKSIZE
        ) * tarfile.BLOCKSIZE
        if member.offset + tarfile.BLOCKSIZE + padded_size != actual_header_offset:
            return "sdist member has unsupported chained extension headers"
    elif member.offset != actual_header_offset:
        return "sdist GNU and chained extension headers are not supported"

    raw_name = actual_header[:100].split(b"\0", 1)[0]
    raw_prefix = actual_header[345:500].split(b"\0", 1)[0]
    if raw_prefix:
        raw_name = raw_prefix + b"/" + raw_name
    try:
        decoded_name = raw_name.decode(archive.encoding, archive.errors)
    except UnicodeDecodeError:
        return "sdist member header path is not decodable"
    normalized_name = _normalized_member_name(
        decoded_name,
        is_directory=is_directory,
    )
    if normalized_name != member.name or _unsafe_member_name(normalized_name):
        return "sdist member header path is not canonical"
    return None


def _scan_manifest(
    archive: zipfile.ZipFile,
    files: dict[str, zipfile.ZipInfo],
    prefix: str | None,
) -> list[ScanIssue]:
    if prefix is None:
        return [ScanIssue(".", "archive-root", "archive must have one root directory")]
    manifest_name = f"{prefix}/MANIFEST.sha256"
    if manifest_name not in files:
        return [ScanIssue(manifest_name, "manifest-missing", "release manifest is missing")]
    try:
        manifest_text = archive.read(files[manifest_name]).decode("utf-8")
    except (UnicodeDecodeError, KeyError, RuntimeError):
        return [ScanIssue(manifest_name, "manifest-invalid", "manifest is unreadable")]

    declared: dict[str, str] = {}
    for line in manifest_text.splitlines():
        match = _MANIFEST_LINE.fullmatch(line)
        if match is None or match.group(2) in declared:
            return [
                ScanIssue(manifest_name, "manifest-invalid", "manifest syntax is invalid")
            ]
        digest, relative = match.groups()
        if _unsafe_member_name(relative):
            return [
                ScanIssue(manifest_name, "manifest-invalid", "manifest path is unsafe")
            ]
        declared[relative] = digest

    expected = {
        name.removeprefix(f"{prefix}/")
        for name in files
        if name != manifest_name and name.startswith(f"{prefix}/")
    }
    if set(declared) != expected:
        return [
            ScanIssue(manifest_name, "manifest-mismatch", "manifest file set does not match archive")
        ]
    issues: list[ScanIssue] = []
    for relative in sorted(expected):
        name = f"{prefix}/{relative}"
        digest = hashlib.sha256(archive.read(files[name])).hexdigest()
        if digest != declared[relative]:
            issues.append(
                ScanIssue(name, "manifest-mismatch", "archive member digest does not match")
            )
    return issues


def scan_archive(path: Path) -> list[ScanIssue]:
    """Scan ZIP paths, types, contents, and the digest manifest."""

    issues: list[ScanIssue] = []
    try:
        archive = zipfile.ZipFile(path)
    except (FileNotFoundError, zipfile.BadZipFile) as error:
        return [ScanIssue(path.name, "invalid-archive", type(error).__name__)]

    with archive:
        files: dict[str, zipfile.ZipInfo] = {}
        prefixes: set[str] = set()
        seen_paths: set[str] = set()
        for info in archive.infolist():
            name = info.filename
            directory_shaped = info.is_dir()
            normalized_name = _normalized_member_name(
                name,
                is_directory=directory_shaped,
            )
            unsafe = _unsafe_member_name(normalized_name)
            if unsafe:
                issues.append(
                    ScanIssue(name, "unsafe-archive-path", "archive member path is unsafe")
                )
            duplicate = normalized_name in seen_paths
            if duplicate:
                issues.append(
                    ScanIssue(name, "duplicate-archive-path", "archive member is duplicated")
                )
            else:
                seen_paths.add(normalized_name)

            parts = name.split("/")
            if parts and parts[0]:
                prefixes.add(parts[0])
            mode = info.external_attr >> 16
            if stat.S_ISLNK(mode):
                issues.append(
                    ScanIssue(name, "archive-symlink", "symbolic links are not release inputs")
                )
                supported_type = False
            elif directory_shaped:
                supported_type = stat.S_ISDIR(mode)
            else:
                supported_type = stat.S_ISREG(mode)
            if not supported_type and not stat.S_ISLNK(mode):
                issues.append(
                    ScanIssue(
                        name,
                        "archive-special-file",
                        "archive member is not a regular file or directory",
                    )
                )
            if mode & 0o002:
                issues.append(
                    ScanIssue(name, "unsafe-permissions", "archive member is world-writable")
                )
            if directory_shaped:
                continue
            if duplicate or not supported_type:
                continue

            files[name] = info
            try:
                payload = archive.read(info)
            except (KeyError, RuntimeError, zipfile.BadZipFile):
                issues.append(ScanIssue(name, "unreadable-member", "archive member is unreadable"))
                continue
            relative = PurePosixPath(*parts[1:]) if len(parts) > 1 else PurePosixPath(name)
            if relative.name != "MANIFEST.sha256" and not is_release_path_allowed(relative):
                issues.append(
                    ScanIssue(
                        name,
                        "archive-not-allowlisted",
                        "archive member is outside the public release allowlist",
                    )
                )
            issues.extend(scan_bytes(relative, payload))

        prefix = RELEASE_PREFIX if prefixes == {RELEASE_PREFIX} else None
        if prefix is None:
            issues.append(
                ScanIssue(
                    ".",
                    "archive-root",
                    f"archive root must be exactly {RELEASE_PREFIX}",
                )
            )
        else:
            missing = [
                name for name in PUBLIC_FILES if f"{prefix}/{name}" not in files
            ]
            if missing:
                issues.append(
                    ScanIssue(
                        ".",
                        "archive-required-file",
                        "archive is missing required public files: "
                        + ", ".join(missing),
                    )
                )
            issues.extend(_scan_manifest(archive, files, prefix))
    return issues


def _distribution_archive_preflight(path: Path, kind: str) -> list[ScanIssue]:
    try:
        size = path.stat().st_size
    except OSError:
        return [
            ScanIssue(
                path.name,
                "distribution-archive",
                f"{kind} artifact is unreadable",
            )
        ]
    if size > _DISTRIBUTION_ARCHIVE_LIMIT:
        return [
            ScanIssue(
                path.name,
                "distribution-limit",
                f"{kind} artifact exceeds the compressed-size limit",
            )
        ]
    return []


def _read_distribution_member(
    stream: object,
    *,
    display_path: str,
    declared_size: int,
) -> tuple[bytes | None, list[ScanIssue]]:
    """Read one already-size-checked member without an unbounded read call."""

    if declared_size < 0 or declared_size > _DISTRIBUTION_MEMBER_LIMIT:
        return None, [
            ScanIssue(
                display_path,
                "distribution-limit",
                "distribution member exceeds the per-member size limit",
            )
        ]
    chunks: list[bytes] = []
    total = 0
    try:
        while True:
            remaining = _DISTRIBUTION_MEMBER_LIMIT + 1 - total
            if remaining <= 0:
                return None, [
                    ScanIssue(
                        display_path,
                        "distribution-limit",
                        "distribution member exceeds the per-member size limit",
                    )
                ]
            chunk = stream.read(min(_DISTRIBUTION_READ_CHUNK, remaining))  # type: ignore[attr-defined]
            if not isinstance(chunk, bytes):
                raise OSError("archive reader returned non-bytes")
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
    except _DISTRIBUTION_MEMBER_READ_ERRORS:
        return None, [
            ScanIssue(
                display_path,
                "distribution-archive",
                "distribution member is unreadable",
            )
        ]
    if total != declared_size:
        return None, [
            ScanIssue(
                display_path,
                "distribution-archive",
                "distribution member size does not match its header",
            )
        ]
    return b"".join(chunks), []


def _allowed_distribution_directories(expected_files: frozenset[str]) -> set[str]:
    allowed: set[str] = set()
    for filename in expected_files:
        parent = PurePosixPath(filename).parent
        while parent != PurePosixPath("."):
            allowed.add(parent.as_posix())
            parent = parent.parent
    return allowed


def _scan_distribution_surface(
    *,
    artifact_name: str,
    actual_files: set[str],
    actual_directories: set[str],
    expected_files: frozenset[str],
) -> list[ScanIssue]:
    missing = expected_files.difference(actual_files)
    unexpected = actual_files.difference(expected_files)
    unexpected_directories = actual_directories.difference(
        _allowed_distribution_directories(expected_files)
    )
    if not (missing or unexpected or unexpected_directories):
        return []
    return [
        ScanIssue(
            artifact_name,
            "distribution-surface",
            "distribution file surface differs from the exact public allowlist "
            f"(missing={len(missing)}, unexpected={len(unexpected)}, "
            f"unexpected_directories={len(unexpected_directories)})",
        )
    ]


def _scan_wheel_record(payloads: dict[str, bytes]) -> list[ScanIssue]:
    record_name = f"{_DISTRIBUTION_DIST_INFO}/RECORD"
    record_payload = payloads.get(record_name)
    if record_payload is None:
        return [
            ScanIssue(
                record_name,
                "distribution-record",
                "wheel RECORD is missing or unreadable",
            )
        ]
    try:
        text = record_payload.decode("utf-8")
        rows = list(csv.reader(io.StringIO(text, newline=""), strict=True))
    except (UnicodeDecodeError, csv.Error):
        return [
            ScanIssue(
                record_name,
                "distribution-record",
                "wheel RECORD is not strict UTF-8 CSV",
            )
        ]

    declared: dict[str, tuple[str, str]] = {}
    for row in rows:
        if len(row) != 3:
            return [
                ScanIssue(
                    record_name,
                    "distribution-record",
                    "wheel RECORD row shape is invalid",
                )
            ]
        name, digest, size = row
        if _unsafe_member_name(name) or name in declared:
            return [
                ScanIssue(
                    record_name,
                    "distribution-record",
                    "wheel RECORD contains an unsafe or duplicate path",
                )
            ]
        declared[name] = (digest, size)
    if set(declared) != set(payloads):
        return [
            ScanIssue(
                record_name,
                "distribution-record",
                "wheel RECORD file set does not match the wheel",
            )
        ]

    issues: list[ScanIssue] = []
    for name, payload in payloads.items():
        digest, size = declared[name]
        if name == record_name:
            if digest or size:
                issues.append(
                    ScanIssue(
                        record_name,
                        "distribution-record",
                        "wheel RECORD must leave its own hash and size empty",
                    )
                )
            continue
        expected_digest = base64.urlsafe_b64encode(
            hashlib.sha256(payload).digest()
        ).rstrip(b"=").decode("ascii")
        if digest != f"sha256={expected_digest}" or size != str(len(payload)):
            issues.append(
                ScanIssue(
                    record_name,
                    "distribution-record",
                    "wheel RECORD digest or size does not match a member",
                )
            )
            break
        encoded = digest.removeprefix("sha256=")
        try:
            decoded = base64.b64decode(
                encoded + "=" * (-len(encoded) % 4),
                altchars=b"-_",
                validate=True,
            )
        except (ValueError, binascii.Error):
            decoded = b""
        if len(decoded) != hashlib.sha256().digest_size:
            issues.append(
                ScanIssue(
                    record_name,
                    "distribution-record",
                    "wheel RECORD uses an invalid SHA-256 encoding",
                )
            )
            break
    return issues


def _scan_sdist_sources(payloads: dict[str, bytes]) -> list[ScanIssue]:
    sources_name = f"{_DISTRIBUTION_ROOT}/src/autorsi.egg-info/SOURCES.txt"
    payload = payloads.get(sources_name)
    if payload is None:
        return [
            ScanIssue(
                sources_name,
                "distribution-source-surface",
                "sdist source manifest is missing or unreadable",
            )
        ]
    try:
        lines = payload.decode("utf-8").splitlines()
    except UnicodeDecodeError:
        lines = []
    valid = (
        len(lines) == len(set(lines))
        and all(not _unsafe_member_name(line) for line in lines)
        and set(lines) == set(_DISTRIBUTION_SDIST_SOURCE_FILES)
    )
    if valid:
        return []
    return [
        ScanIssue(
            sources_name,
            "distribution-source-surface",
            "sdist source manifest differs from the exact public allowlist",
        )
    ]


def _scan_package_metadata(path: str, payload: bytes) -> list[ScanIssue]:
    try:
        metadata = BytesParser(policy=policy.default).parsebytes(payload)
    except Exception:
        return [ScanIssue(path, "distribution-metadata", "package metadata is unreadable")]

    issues: list[ScanIssue] = []
    expected = {
        "Name": _DISTRIBUTION_NAME,
        "Version": _DISTRIBUTION_VERSION,
        "License-Expression": "Apache-2.0",
    }
    for field, value in expected.items():
        if metadata.get(field) != value:
            issues.append(
                ScanIssue(
                    path,
                    "distribution-metadata",
                    f"package metadata field {field} is missing or incorrect",
                )
            )
    requirements = metadata.get_all("Requires-Dist", [])
    requirements_valid = (
        len(requirements) == 1
        and _JSONSCHEMA_REQUIREMENT.fullmatch(requirements[0].strip()) is not None
    )
    if not requirements_valid:
        issues.append(
            ScanIssue(
                path,
                "distribution-metadata",
                "jsonschema dependency bounds are missing or incorrect",
            )
        )
    return issues


def _scan_wheel(path: Path) -> list[ScanIssue]:
    issues = _distribution_archive_preflight(path, "wheel")
    if issues:
        return issues
    try:
        archive = zipfile.ZipFile(path)
    except (OSError, zipfile.BadZipFile):
        return [ScanIssue(path.name, "distribution-archive", "wheel is not a valid ZIP")]
    with archive:
        members = archive.infolist()
        if len(members) > _DISTRIBUTION_MEMBER_COUNT_LIMIT:
            return [
                ScanIssue(
                    path.name,
                    "distribution-limit",
                    "wheel exceeds the member-count limit",
                )
            ]
        files: dict[str, zipfile.ZipInfo] = {}
        directories: set[str] = set()
        seen_paths: set[str] = set()
        declared_aggregate = 0
        for member in members:
            name = member.filename
            directory_shaped = member.is_dir()
            normalized_name = _normalized_member_name(
                name,
                is_directory=directory_shaped,
            )
            unsafe = _unsafe_member_name(normalized_name)
            if unsafe:
                issues.append(
                    ScanIssue(name, "distribution-archive", "wheel member path is unsafe")
                )
            duplicate = normalized_name in seen_paths
            if duplicate:
                issues.append(
                    ScanIssue(name, "distribution-archive", "wheel member is duplicated")
                )
            else:
                seen_paths.add(normalized_name)

            mode = member.external_attr >> 16
            if stat.S_ISLNK(mode):
                supported_type = False
            elif directory_shaped:
                supported_type = stat.S_ISDIR(mode)
            else:
                supported_type = stat.S_ISREG(mode)
            if not supported_type:
                issues.append(
                    ScanIssue(
                        name,
                        "distribution-archive",
                        "wheel member is not a regular file or directory",
                    )
                )
            if mode & 0o002:
                issues.append(
                    ScanIssue(
                        name,
                        "distribution-archive",
                        "wheel member is world-writable",
                    )
                )
            if member.flag_bits & 0x1:
                issues.append(
                    ScanIssue(
                        name,
                        "distribution-archive",
                        "encrypted wheel members are not supported",
                    )
                )
                supported_type = False
            if directory_shaped and not unsafe and not duplicate and supported_type:
                directories.add(normalized_name)
            if directory_shaped or unsafe or duplicate or not supported_type:
                continue
            files[name] = member
            declared_aggregate += member.file_size
            if member.file_size < 0 or member.file_size > _DISTRIBUTION_MEMBER_LIMIT:
                issues.append(
                    ScanIssue(
                        name,
                        "distribution-limit",
                        "wheel member exceeds the per-member size limit",
                    )
                )

        issues.extend(
            _scan_distribution_surface(
                artifact_name=path.name,
                actual_files=set(files),
                actual_directories=directories,
                expected_files=_DISTRIBUTION_WHEEL_FILES,
            )
        )
        if declared_aggregate > _DISTRIBUTION_AGGREGATE_LIMIT:
            issues.append(
                ScanIssue(
                    path.name,
                    "distribution-limit",
                    "wheel exceeds the aggregate uncompressed-size limit",
                )
            )
            return issues

        payloads: dict[str, bytes] = {}
        for name, member in files.items():
            if member.file_size > _DISTRIBUTION_MEMBER_LIMIT:
                continue
            try:
                stream = archive.open(member, mode="r")
            except (
                KeyError,
                RuntimeError,
                OSError,
                ValueError,
                NotImplementedError,
                zipfile.BadZipFile,
            ):
                issues.append(
                    ScanIssue(
                        name,
                        "distribution-archive",
                        "wheel member is unreadable",
                    )
                )
                continue
            with stream:
                payload, read_issues = _read_distribution_member(
                    stream,
                    display_path=name,
                    declared_size=member.file_size,
                )
            issues.extend(read_issues)
            if payload is None:
                continue
            payloads[name] = payload
            issues.extend(scan_bytes(PurePosixPath(name), payload))

        metadata_name = f"{_DISTRIBUTION_DIST_INFO}/METADATA"
        metadata_names = [
            name for name in files if name.endswith(".dist-info/METADATA")
        ]
        if metadata_names != [metadata_name]:
            issues.append(
                ScanIssue(
                    path.name,
                    "distribution-metadata",
                    f"wheel must contain only {metadata_name}",
                )
            )
        else:
            metadata_payload = payloads.get(metadata_name)
            if metadata_payload is None:
                issues.append(
                    ScanIssue(
                        metadata_name,
                        "distribution-metadata",
                        "wheel METADATA is unreadable",
                    )
                )
            else:
                issues.extend(_scan_package_metadata(metadata_name, metadata_payload))
        for filename in _DISTRIBUTION_LICENSE_FILES:
            license_name = f"{_DISTRIBUTION_DIST_INFO}/licenses/{filename}"
            if license_name not in files:
                issues.append(
                    ScanIssue(
                        path.name,
                        "distribution-license",
                        f"wheel is missing {filename}",
                    )
                )
        issues.extend(_scan_wheel_record(payloads))
    return issues


def _scan_sdist(path: Path) -> list[ScanIssue]:
    issues = _distribution_archive_preflight(path, "sdist")
    if issues:
        return issues
    try:
        archive = tarfile.open(path, mode="r:gz")
    except (OSError, tarfile.TarError):
        return [ScanIssue(path.name, "distribution-archive", "sdist is not a valid tarball")]
    with archive:
        members: list[tarfile.TarInfo] = []
        enumerated_aggregate = 0
        try:
            while True:
                member = archive.next()
                if member is None:
                    break
                members.append(member)
                if len(members) > _DISTRIBUTION_MEMBER_COUNT_LIMIT:
                    return [
                        ScanIssue(
                            path.name,
                            "distribution-limit",
                            "sdist exceeds the member-count limit",
                        )
                    ]
                if member.type in {tarfile.REGTYPE, tarfile.AREGTYPE}:
                    if member.size < 0 or member.size > _DISTRIBUTION_MEMBER_LIMIT:
                        return [
                            ScanIssue(
                                member.name,
                                "distribution-limit",
                                "sdist member exceeds the per-member size limit",
                            )
                        ]
                    enumerated_aggregate += member.size
                    if enumerated_aggregate > _DISTRIBUTION_AGGREGATE_LIMIT:
                        return [
                            ScanIssue(
                                path.name,
                                "distribution-limit",
                                "sdist exceeds the aggregate uncompressed-size limit",
                            )
                        ]
        except (OSError, tarfile.TarError):
            return [
                ScanIssue(
                    path.name,
                    "distribution-archive",
                    "sdist member table is unreadable",
                )
            ]
        files: dict[str, tarfile.TarInfo] = {}
        directories: set[str] = set()
        seen_paths: set[str] = set()
        roots: set[str] = set()
        declared_aggregate = 0
        for member in members:
            regular_file = member.type in {tarfile.REGTYPE, tarfile.AREGTYPE}
            directory = member.type == tarfile.DIRTYPE
            normalized_name = _normalized_member_name(
                member.name,
                is_directory=directory,
            )
            unsafe = _unsafe_member_name(normalized_name)
            if unsafe:
                issues.append(
                    ScanIssue(member.name, "distribution-archive", "sdist member path is unsafe")
                )
            header_issue = _tar_header_path_issue(
                archive,
                member,
                is_directory=directory,
            )
            if header_issue is not None:
                issues.append(
                    ScanIssue(member.name, "distribution-archive", header_issue)
                )
                unsafe = True
            duplicate = normalized_name in seen_paths
            if duplicate:
                issues.append(
                    ScanIssue(
                        member.name,
                        "distribution-archive",
                        "sdist member is duplicated",
                    )
                )
            else:
                seen_paths.add(normalized_name)
            supported_type = regular_file or directory
            if not supported_type:
                issues.append(
                    ScanIssue(
                        member.name,
                        "distribution-archive",
                        "sdist contains a non-regular member",
                    )
                )
            if member.mode & 0o002:
                issues.append(
                    ScanIssue(
                        member.name,
                        "distribution-archive",
                        "sdist member is world-writable",
                    )
                )
            if unsafe or duplicate or not supported_type:
                continue
            parts = PurePosixPath(normalized_name).parts
            roots.add(parts[0])
            if regular_file:
                files[normalized_name] = member
                declared_aggregate += member.size
                if member.size < 0 or member.size > _DISTRIBUTION_MEMBER_LIMIT:
                    issues.append(
                        ScanIssue(
                            member.name,
                            "distribution-limit",
                            "sdist member exceeds the per-member size limit",
                        )
                    )
            elif directory:
                directories.add(normalized_name)

        if roots != {_DISTRIBUTION_ROOT}:
            issues.append(
                ScanIssue(
                    path.name,
                    "distribution-archive",
                    f"sdist root must be exactly {_DISTRIBUTION_ROOT}",
                )
            )

        issues.extend(
            _scan_distribution_surface(
                artifact_name=path.name,
                actual_files=set(files),
                actual_directories=directories,
                expected_files=_DISTRIBUTION_SDIST_FILES,
            )
        )
        if declared_aggregate > _DISTRIBUTION_AGGREGATE_LIMIT:
            issues.append(
                ScanIssue(
                    path.name,
                    "distribution-limit",
                    "sdist exceeds the aggregate uncompressed-size limit",
                )
            )
            return issues

        payloads: dict[str, bytes] = {}
        for name, member in files.items():
            if member.size > _DISTRIBUTION_MEMBER_LIMIT:
                continue
            try:
                extracted = archive.extractfile(member)
            except (OSError, KeyError, tarfile.TarError):
                extracted = None
            if extracted is None:
                issues.append(
                    ScanIssue(
                        name,
                        "distribution-archive",
                        "sdist member is unreadable",
                    )
                )
                continue
            with extracted:
                payload, read_issues = _read_distribution_member(
                    extracted,
                    display_path=name,
                    declared_size=member.size,
                )
            issues.extend(read_issues)
            if payload is None:
                continue
            payloads[name] = payload
            issues.extend(scan_bytes(PurePosixPath(name), payload))

        metadata_name = f"{_DISTRIBUTION_ROOT}/PKG-INFO"
        metadata_member = files.get(metadata_name)
        if metadata_member is None:
            issues.append(
                ScanIssue(
                    path.name,
                    "distribution-metadata",
                    f"sdist must contain {metadata_name}",
                )
            )
        else:
            metadata_payload = payloads.get(metadata_name)
            if metadata_payload is None:
                issues.append(
                    ScanIssue(
                        metadata_name,
                        "distribution-metadata",
                        "sdist PKG-INFO is unreadable",
                    )
                )
            else:
                issues.extend(_scan_package_metadata(metadata_name, metadata_payload))
        for filename in _DISTRIBUTION_LICENSE_FILES:
            license_name = f"{_DISTRIBUTION_ROOT}/{filename}"
            if license_name not in files:
                issues.append(
                    ScanIssue(
                        path.name,
                        "distribution-license",
                        f"sdist is missing {filename}",
                    )
                )
        required_source_names = {
            f"{_DISTRIBUTION_ROOT}/{relative}"
            for relative in _DISTRIBUTION_SDIST_REQUIRED_FILES
        }
        missing_source = sorted(required_source_names.difference(files))
        if missing_source:
            issues.append(
                ScanIssue(
                    path.name,
                    "distribution-source-surface",
                    "sdist is missing required public source files: "
                    + ", ".join(
                        name.removeprefix(f"{_DISTRIBUTION_ROOT}/")
                        for name in missing_source
                    ),
                )
            )
        issues.extend(_scan_sdist_sources(payloads))
    return issues


def scan_distributions(directory: Path) -> list[ScanIssue]:
    """Verify one wheel and one sdist, including metadata and license payloads."""

    if not directory.is_dir() or directory.is_symlink():
        return [ScanIssue(directory.name, "distribution-set", "distribution directory is missing")]
    try:
        entries = sorted(directory.iterdir(), key=lambda item: item.name)
    except OSError:
        return [
            ScanIssue(
                directory.name,
                "distribution-set",
                "distribution directory is unreadable",
            )
        ]
    wheels = [path for path in entries if path.name.endswith(".whl")]
    sdists = sorted(
        path for path in entries if path.name.endswith(".tar.gz")
    )
    if len(wheels) != 1 or len(sdists) != 1:
        return [
            ScanIssue(
                directory.name,
                "distribution-set",
                "expected exactly one wheel and one sdist",
            )
        ]
    issues: list[ScanIssue] = []
    expected_wheel = f"{_DISTRIBUTION_ROOT}-py3-none-any.whl"
    expected_sdist = f"{_DISTRIBUTION_ROOT}.tar.gz"
    unexpected_entries = [
        path
        for path in entries
        if path.name not in {expected_wheel, expected_sdist}
    ]
    if unexpected_entries:
        issues.append(
            ScanIssue(
                directory.name,
                "distribution-set",
                "distribution directory contains unexpected entries",
            )
        )
    if wheels[0].name != expected_wheel or sdists[0].name != expected_sdist:
        issues.append(
            ScanIssue(
                directory.name,
                "distribution-set",
                f"expected {expected_wheel} and {expected_sdist}",
            )
        )
    try:
        artifact_modes = (wheels[0].lstat().st_mode, sdists[0].lstat().st_mode)
    except OSError:
        artifact_modes = (0, 0)
    if any(not stat.S_ISREG(mode) for mode in artifact_modes):
        issues.append(
            ScanIssue(
                directory.name,
                "distribution-set",
                "distribution artifacts must be regular non-symbolic files",
            )
        )
        return issues
    return issues + _scan_wheel(wheels[0]) + _scan_sdist(sdists[0])


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--tree", type=Path)
    source.add_argument("--git-public-tree", type=Path)
    source.add_argument("--archive", type=Path)
    source.add_argument("--dist", type=Path)
    args = parser.parse_args(argv)
    if args.tree is not None:
        issues = scan_tree(args.tree)
    elif args.git_public_tree is not None:
        issues = scan_git_public_tree(args.git_public_tree)
    elif args.dist is not None:
        issues = scan_distributions(args.dist)
    else:
        issues = scan_archive(args.archive)
    print(json.dumps({"valid": not issues, "issues": [asdict(issue) for issue in issues]}, indent=2))
    return 1 if issues else 0


if __name__ == "__main__":
    raise SystemExit(main())
