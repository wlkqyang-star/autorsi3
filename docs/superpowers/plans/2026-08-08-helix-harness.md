# HelixHarness Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build and independently validate a resumable local CLI that evolves command-verifiable projects through reproduce, execute, evaluate, debug, improve, crossover, retest, and innovation phases.

**Architecture:** A standard-library Python package stores immutable task contracts, atomically committed state, candidate snapshots, structured experience, and append-only logs. A deterministic runner selects an operator and parent candidates, delegates edits to a replaceable backend, protects evaluation material, executes explicit argv gates, checkpoints each step, and promotes only evidence-backed harness knowledge.

**Tech Stack:** Python 3.11+ standard library, `unittest`, `argparse`, subprocess process groups, JSON/JSONL, Markdown contracts, Git for release history.

## Global Constraints

- Runtime dependencies are limited to the Python standard library.
- Commands are represented as argument arrays; shell strings are rejected.
- The default Codex backend uses `workspace-write` and never uses sandbox-bypass flags.
- Constitutional mission and immutable policy files are never changed by the runner.
- Three consecutive infrastructure-invalid attempts trip the circuit breaker; scoreable test failures do not.
- Every new behavior follows RED, verified RED, minimal GREEN, verified GREEN, then refactor.

---

### Task 1: Package skeleton, typed records, and atomic workspace storage

**Files:**
- Create: `pyproject.toml`
- Create: `src/helix_harness/__init__.py`
- Create: `src/helix_harness/models.py`
- Create: `src/helix_harness/store.py`
- Create: `tests/test_store.py`

**Interfaces:**
- Produces: `WorkspaceStore.init(source: Path, mission: str, replica_gates: list[GateSpec], innovation_gates: list[GateSpec]) -> HarnessState`
- Produces: `WorkspaceStore.load_state() -> HarnessState`, `save_state(state)`, `checkpoint(state)`, `append_jsonl(path, record)`
- Produces dataclasses: `GateSpec`, `GateResult`, `EvaluationResult`, `BackendResult`, `Candidate`, `HarnessState`

- [ ] **Step 1: Write failing storage tests**

```python
def test_init_creates_contract_and_state_files(self):
    store = WorkspaceStore(self.root / "task")
    state = store.init(self.source, "Repair and improve counter", [self.gate], [self.innovation])
    self.assertEqual(state.phase, "replica")
    self.assertTrue((store.root / "mission.md").is_file())
    self.assertTrue((store.root / "project" / "counter.py").is_file())

def test_checkpoint_round_trips_without_duplicate_step(self):
    state.step = 2
    store.checkpoint(state)
    store.checkpoint(state)
    self.assertEqual(len(list((store.root / "checkpoints").glob("step-000002.json"))), 1)
    self.assertEqual(store.load_state().step, 2)
```

- [ ] **Step 2: Run `python3 -m unittest tests.test_store -v` and confirm missing-module failure**
- [ ] **Step 3: Implement frozen gate records, serializable state records, secure source copying, atomic JSON writes, append-only JSONL, contract templates, and checkpoint idempotence**
- [ ] **Step 4: Run `python3 -m unittest tests.test_store -v` and confirm all storage tests pass**
- [ ] **Step 5: Commit with `git commit -am 'feat: add atomic harness workspace state'` after adding new files**

### Task 2: Independent evaluator and protected-path enforcement

**Files:**
- Create: `src/helix_harness/evaluator.py`
- Create: `src/helix_harness/protection.py`
- Create: `tests/test_evaluator.py`
- Create: `tests/test_protection.py`

**Interfaces:**
- Consumes: `GateSpec`, `GateResult`, `EvaluationResult`
- Produces: `CommandEvaluator.evaluate(candidate: Path, gates: Sequence[GateSpec]) -> EvaluationResult`
- Produces: `fingerprint_paths(root: Path, patterns: Sequence[str]) -> dict[str, str]`
- Produces: `changed_protected(before, after) -> list[str]`

- [ ] **Step 1: Write failing tests for passing, scoreable failure, timeout, spawn failure, output truncation, and protected-file mutation**

```python
def test_nonzero_gate_is_scoreable_failure(self):
    result = self.evaluator.evaluate(self.project, [GateSpec("fails", [sys.executable, "fail.py"], 2)])
    self.assertTrue(result.valid)
    self.assertFalse(result.passed)
    self.assertEqual(result.results[0].classification, "scoreable_test_result")

def test_changed_protected_file_is_reported(self):
    before = fingerprint_paths(self.project, ["tests/**"])
    (self.project / "tests" / "test_api.py").write_text("changed")
    after = fingerprint_paths(self.project, ["tests/**"])
    self.assertEqual(changed_protected(before, after), ["tests/test_api.py"])
```

- [ ] **Step 2: Run the two test modules and confirm missing-function failures**
- [ ] **Step 3: Implement argv validation, process-group timeout termination, bounded capture, result classification, weighted scores, stable SHA-256 manifests, and symlink-safe traversal**
- [ ] **Step 4: Run evaluator and protection tests, then the full suite**
- [ ] **Step 5: Commit `feat: add independent gates and reward-hack protection`**

### Task 3: Operator policy and experience-guided parent selection

**Files:**
- Create: `src/helix_harness/policy.py`
- Create: `src/helix_harness/selection.py`
- Create: `tests/test_policy.py`
- Create: `tests/test_selection.py`

**Interfaces:**
- Consumes: `HarnessState`, `Candidate`
- Produces: `choose_operator(state, candidates) -> str`
- Produces: `rank_parents(candidates) -> list[Candidate]`
- Produces: `select_parents(operator, candidates) -> tuple[str, ...]`

- [ ] **Step 1: Write failing tests that select Draft with no candidates, Debug after gate failure, Improve after progress, and Crossover after a two-step plateau with two viable lineages**
- [ ] **Step 2: Write failing ranking tests with explicit quality/progress/novelty examples and deterministic tie ordering**
- [ ] **Step 3: Run tests and confirm missing-module failures**
- [ ] **Step 4: Implement the minimal deterministic policy and normalized three-factor ranking**
- [ ] **Step 5: Run component and full tests, then commit `feat: add evolutionary operator policy`**

### Task 4: Backends, process evidence, and operator prompts

**Files:**
- Create: `src/helix_harness/backend.py`
- Create: `src/helix_harness/prompts.py`
- Create: `tests/test_backend.py`
- Create: `tests/test_prompts.py`

**Interfaces:**
- Produces protocol: `Backend.execute(context: OperatorContext, candidate: Path, log_path: Path) -> BackendResult`
- Produces: `CommandBackend(argv: Sequence[str], timeout: float)`
- Produces: `CodexBackend(model: str | None, timeout: float)`
- Produces: `build_operator_prompt(context) -> str`

- [ ] **Step 1: Write failing tests proving exact PID/argv/log capture, timeout classification, absence of dangerous Codex flags, and bounded evidence-based prompts**
- [ ] **Step 2: Run tests and confirm expected failures**
- [ ] **Step 3: Implement subprocess execution with a JSONL log, child process groups, full execution evidence, Codex argv construction, and prompt assembly from mission, failures, parents, and verified memory**
- [ ] **Step 4: Run component and full tests**
- [ ] **Step 5: Commit `feat: add monitored Codex and command backends`**

### Task 5: Versioned continual-harness state

**Files:**
- Create: `src/helix_harness/continual.py`
- Create: `tests/test_continual.py`

**Interfaces:**
- Produces: `HarnessMemory.create/update/delete/list/get/rollback`
- Produces: `promote_experience(parent, child, evaluation) -> MemoryItem | None`

- [ ] **Step 1: Write failing tests for all four namespaces, append-only mutation history, evidence-required promotion, immutable-policy preservation, and rollback**
- [ ] **Step 2: Run tests and verify the missing-module failure**
- [ ] **Step 3: Implement snapshot versions, CRUD validation, history records, evidence-backed promotion, and rollback restricted to supplemental state**
- [ ] **Step 4: Run component and full tests**
- [ ] **Step 5: Commit `feat: add reversible continual harness memory`**

### Task 6: Resumable evolutionary runner and circuit breaker

**Files:**
- Create: `src/helix_harness/runner.py`
- Create: `src/helix_harness/heartbeat.py`
- Create: `tests/test_runner.py`
- Create: `tests/test_recovery.py`

**Interfaces:**
- Consumes: workspace store, backend, evaluator, policy, selector, protection, continual memory
- Produces: `HarnessRunner.run(max_steps: int) -> HarnessState`
- Produces: `HarnessRunner.resume(max_steps: int) -> HarnessState`
- Produces: `read_heartbeat(root) -> Heartbeat`, `pid_matches(heartbeat) -> bool`

- [ ] **Step 1: Write a deterministic backend fixture and failing tests for replica failure, repair, phase advance, innovation, completion, protected-file rejection, and circuit breaking**
- [ ] **Step 2: Add a failing interruption test that leaves an uncommitted candidate, resumes from the prior checkpoint, and produces no duplicate candidate or experience IDs**
- [ ] **Step 3: Run tests and confirm runner symbols are missing**
- [ ] **Step 4: Implement ordered step commits, candidate copying, logging, evaluation, phase transitions, experience cards, heartbeat liveness, abandoned-attempt handling, and infrastructure-only failure counting**
- [ ] **Step 5: Run runner tests repeatedly and then the full suite**
- [ ] **Step 6: Commit `feat: add resumable self-improvement loop`**

### Task 7: CLI, deterministic demonstration project, and operator documentation

**Files:**
- Create: `src/helix_harness/cli.py`
- Create: `src/helix_harness/__main__.py`
- Create: `tests/test_cli.py`
- Create: `examples/buggy_counter/counter.py`
- Create: `examples/buggy_counter/tests/test_counter.py`
- Create: `examples/buggy_counter/innovation_tests/test_batch.py`
- Create: `examples/backends/fix_counter.py`
- Create: `README.md`

**Interfaces:**
- Produces console command: `helix`
- Produces commands: `init`, `run`, `resume`, `status`, `eval`, `doctor`, `harness`

- [ ] **Step 1: Write failing subprocess tests for command help, initialization, status JSON, run, resume, eval, doctor recovery, CRUD/rollback, invalid shell-string rejection, and nonzero exits**
- [ ] **Step 2: Run CLI tests and confirm entry-point failure**
- [ ] **Step 3: Implement argparse commands and stable JSON output; build a deterministic demonstration backend that repairs subtraction and adds batch increment without touching tests**
- [ ] **Step 4: Document installation, trust boundaries, config schema, monitored invocation, recovery, and the full demonstration**
- [ ] **Step 5: Run CLI tests and all tests, then perform the documented demo from a fresh temporary directory**
- [ ] **Step 6: Commit `feat: ship HelixHarness CLI and closed-loop demo`**

### Task 8: Harness workspace, clean acceptance, and artifact freeze

**Files:**
- Create: `.codex-harness/helix-release/mission.md`
- Create: `.codex-harness/helix-release/playbook.md`
- Create: `.codex-harness/helix-release/eval_criteria.md`
- Create: `.codex-harness/helix-release/cron_config.md`
- Create: `.codex-harness/helix-release/heartbeat.md`
- Create: `.codex-harness/helix-release/progress.md`
- Create: `scripts/acceptance.py`
- Create: `acceptance/acceptance.json`
- Create: `acceptance/SHA256SUMS`

**Interfaces:**
- Produces: `python3 scripts/acceptance.py --project PATH --report PATH`
- Produces authoritative decision record containing `target_identity`, `exact_contract`, `independent_oracle`, `clean_rerun`, `idempotence`, `artifact_integrity`, `residual_health`, `api_compatibility`, and `security_preservation`

- [ ] **Step 1: Initialize and fully populate the OpenHarness release workspace with measurable gates and a three-failure breaker**
- [ ] **Step 2: Write a failing acceptance test that rejects a missing gate and a live residual process**
- [ ] **Step 3: Implement the external acceptance runner using fresh copies, two cold runs, one same-workspace repeat, interruption/resume, adversarial protected-file mutation, immutable input hashing, and process cleanup checks**
- [ ] **Step 4: Launch the real demonstration in a monitored process and record its PID, full command, JSONL log, run ID, and step ID; report each completed step**
- [ ] **Step 5: Run the acceptance runner, inspect structured evidence rather than wrapper status, fix every valid failure through a new RED/GREEN cycle, and repeat until every gate passes**
- [ ] **Step 6: Freeze hashes after the final successful run, recheck after an observation interval, verify a clean Git status, and commit `test: complete independent HelixHarness acceptance`**
