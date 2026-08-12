# AutoRSI Release Surface v2 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make AutoRSI 0.1.0's GitHub, citation, security, platform, and source-distribution surfaces truthful, complete, and independently installable.

**Architecture:** Keep runtime behavior unchanged. Extend release contracts at their serialized boundaries: PEP 621 metadata, a machine-readable CFF 1.2 citation, the allowlist/scanner, and setuptools' sdist manifest. Exercise actual ZIP/sdist/wheel artifacts rather than asserting only source text.

**Tech Stack:** Python 3.11+, unittest, setuptools/PEP 517, JSON-compatible CFF YAML, deterministic ZIP tooling, Twine.

## Global Constraints

- Work only on branch `fix/autorsi-release-surface-v2` based on `1368c28`.
- Do not modify strategy authority, execution lifecycle, or release-acceptance implementation files.
- Preserve AutoRSI version `0.1.0`, Apache-2.0 licensing, and deterministic ZIP output.
- Platform classifiers must name POSIX, Linux, and macOS; Windows and OS Independent must not be claimed.
- No repository remote or public project URL currently exists. Do not publish a future URL, placeholder, or private local email; record Project-URL as a post-creation publishing action instead.

---

### Task 1: Metadata and citation contract

**Files:**
- Create: `CITATION.cff`
- Modify: `pyproject.toml`
- Modify: `scripts/build_release.py`
- Modify: `scripts/scan_release.py`
- Modify: `tests/test_release.py`
- Modify: `tests/test_release_review.py`

**Interfaces:**
- Consumes: `PUBLIC_FILES`, `scan_bytes`, PEP 621 project metadata.
- Produces: required `CITATION.cff`, truthful classifiers/authorship, no fabricated Project-URL, and `citation-metadata` scanner failures for malformed citation data.

- [x] **Step 1: Write failing artifact-boundary tests**

  Add tests that build a release archive and require `AutoRSI-v0.1.0/CITATION.cff`; parse the JSON-compatible CFF and assert CFF 1.2.0, software type, title, version, date, Apache-2.0, and an entity author. Add scanner adversarial tests for malformed JSON, wrong version, missing author, and any placeholder repository URL. Extend PEP 621 assertions to require POSIX/Linux/macOS classifiers, reject OS Independent/Windows, require the entity author, and reject placeholder or nonexistent pre-publication Project-URLs.

- [x] **Step 2: Run the focused tests and verify RED**

  Run `python -m unittest tests.test_release tests.test_release_review -v`. Expected failure reasons: missing `CITATION.cff`, old platform classifier, missing identity metadata, and no citation validator.

- [x] **Step 3: Implement the minimal release contract**

  Add a JSON document valid as YAML 1.2/CFF 1.2.0, add it to required release files, add exact CFF validation in `scan_bytes`, and update PEP 621 metadata with literal release identity values.

- [x] **Step 4: Run focused tests and verify GREEN**

  Repeat the focused command and require zero failures/warnings.

### Task 2: Actionable security and citation documentation

**Files:**
- Modify: `SECURITY.md`
- Modify: `README.md`
- Modify: `README.zh-CN.md`
- Modify: `CONTRIBUTING.md`
- Modify: `tests/test_documentation.py`

**Interfaces:**
- Consumes: GitHub repository UI and private-vulnerability-reporting configuration.
- Produces: a no-placeholder reporting procedure and reciprocal citation documentation.

- [x] **Step 1: Write failing documentation-contract tests**

  Require both READMEs to link to `CITATION.cff`; require the release governance surface to state that private vulnerability reporting must be enabled before public release, that the Security tab's “Report a vulnerability” control is the private channel, and that public issues must contain no sensitive details. Reject `OWNER/REPO` placeholders.

- [x] **Step 2: Run the focused test and verify RED**

  Run `python -m unittest tests.test_documentation -v`. Expected failure: citation links and actionable private-report precondition are absent.

- [x] **Step 3: Write the minimal truthful documentation**

  Document the GitHub UI steps and fail-closed release precondition without inventing a private URL/email. Add English/Chinese citation sections and contributor release reminder.

- [x] **Step 4: Run the focused test and verify GREEN**

  Repeat the documentation test and require zero failures/warnings.

### Task 3: Complete source distribution

**Files:**
- Create: `MANIFEST.in`
- Modify: `scripts/build_release.py`
- Modify: `scripts/scan_release.py`
- Modify: `tests/test_package_resources.py`
- Modify: `tests/test_release_review.py`

**Interfaces:**
- Consumes: setuptools sdist file selection.
- Produces: an sdist containing `README.zh-CN.md`, citation/governance, assets, docs, examples, schemas, scripts, tests, and vendored provenance; scanner rejects incomplete sdists.

- [x] **Step 1: Write failing serialized-sdist tests**

  Build a real sdist, inspect tar member names for literal representative files from every required surface, safely extract it, install it in a clean venv, run `scripts/run_examples.py --all`, and verify all three summaries report PASS/replay. Add an adversarial distribution scan proving removal of one required source member yields `distribution-source-surface`.

- [x] **Step 2: Run focused package/release tests and verify RED**

  Run `python -m unittest tests.test_package_resources tests.test_release_review -v`. Expected failure: current sdist omits public source directories and scanner does not reject that omission.

- [x] **Step 3: Implement sdist inclusion and scanner gate**

  Add a conservative `MANIFEST.in`, require it in GitHub ZIPs, and enforce a literal representative source-surface list in `_scan_sdist` while preserving archive safety checks.

- [ ] **Step 4: Run focused package/release tests and verify GREEN**

  Repeat the focused command and require zero failures/warnings.

### Task 4: Freeze and verify release artifacts

**Files:**
- Modify only if a verified regression requires it; otherwise no production changes.

**Interfaces:**
- Consumes: committed source tree.
- Produces: reproducible ZIPs, scanned wheel/sdist, clean installs, Twine evidence, and a clean branch commit.

- [ ] **Step 1: Run all affected tests, then two full suites**

  Require affected tests green, followed by two independent `python -B -W error -m unittest discover -s tests -v` runs.

- [ ] **Step 2: Build and scan twice from clean source copies**

  Build two release ZIPs and require byte identity; build wheel/sdist, run Git-tree/archive/distribution scanners, and run Twine check.

- [ ] **Step 3: Exercise clean installs and source quickstart**

  Install wheel and sdist into separate fresh venvs, check CLI/import/resources, extract the sdist, install from it, and run all examples twice with byte-identical output.

- [ ] **Step 4: Commit and recheck identity/residual state**

  Commit the exact release-surface files, record the commit range, verify a clean worktree, artifact/log hashes, and no tracked child processes.
