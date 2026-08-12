# AutoRSI Strategy Fix5 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Close the independent-review C1/I1–I5/M lifecycle, hermetic replay, promotion-authority, journal-canonicality, and hard-deadline gaps without weakening existing strategy authority.

**Architecture:** Move process spawning and descendant custody into one execution-layer lifecycle primitive, using a pre-exec admission barrier, a non-removable Darwin Seatbelt policy marker, inherited token custody, and exact-identity process snapshots. Reuse that primitive for backends, live evaluators, and hermetic replay. Treat Open Verify audit records as append-only prefix authority referenced by sealed receipts, fully reverify evaluation authority at every promotion transaction boundary, require canonical journal bytes before recovery, and restore the entry-captured deadline check before first-cell materialization.

**Tech Stack:** Python 3.12, `unittest`, POSIX process groups/pipes, macOS kqueue process events, sandbox-exec, canonical JSON/SHA-256.

## Global Constraints

- Work only in `/tmp/autorsi-strategy-fix2-20260810` on the isolated `fix/autorsi-strategy-authority-round2` branch.
- Preserve the exact shared monotonic deadline across backend, gate, proof, replay, receipt, and commit phases; no backend may launch after expiry.
- All untrusted subprocess paths must clean root processes and detached/reparented descendants before returning.
- Promotion must fail closed if any receipt-bound Open Verify audit prefix is malformed or no longer present.
- Recovery must reject non-canonical journal bytes before pointer or history mutation.
- Every production change follows an observed behavior-level RED before implementation.

---

### Task 1: Process Capture and Descendant Custody

**Files:**
- Modify: `tests/test_backend.py`
- Modify: `tests/test_evaluator.py`
- Modify: `src/helix_harness/execution.py`
- Modify: `src/helix_harness/backend.py`
- Modify: `src/helix_harness/evaluator.py`

**Interfaces:**
- Produces: `spawn_tracked_process(argv, *, cwd, environment) -> tuple[subprocess.Popen[bytes], ProcessTreeTracker]` in `execution.py`.
- Produces: `ProcessTreeTracker.terminate() -> None`, which kills tracked process groups and exact-identity descendants.
- Extends: `capture_process_output(..., process_tree: ProcessTreeTracker | None = None)` so timeout and normal return share one cleanup authority.
- Consumes: existing `_process_snapshot`, `capture_process_output`, sandbox-wrapped argv, and bounded output contracts.

- [ ] **Step 1: Write failing root-exit pipe-holder and rapid-reparent tests**

```python
def test_root_exit_with_detached_pipe_holder_honors_timeout(self):
    result = evaluator.evaluate(project, [gate_that_spawns_new_session_pipe_holder])
    self.assertTrue(result.results[0].timed_out)
    self.assertLess(elapsed, 0.8)

def test_immediate_setsid_reparent_descendants_are_reaped(self):
    result = backend.execute(context(), candidate, log)
    self.assertEqual(result.classification, "completed")
    self.assertFalse(pid_alive(detached_pid))
```

- [ ] **Step 2: Run both tests and preserve expected RED output**

Run: `PYTHONPATH=src .venv/bin/python -m unittest tests.test_evaluator.CommandEvaluatorTests.test_root_exit_with_detached_pipe_holder_honors_timeout tests.test_backend.BackendTests.test_immediate_setsid_reparent_descendants_are_reaped`

Expected: the first exceeds its 0.2s contract or reports `timed_out=False`; the second leaves at least one detached PID alive.

- [ ] **Step 3: Implement one execution-layer lifecycle primitive**

```python
process, tracker = spawn_tracked_process(argv, cwd=cwd, environment=environment)
captured = capture_process_output(
    process, timeout=timeout, output_bytes=limit, process_tree=tracker,
)
```

The spawn helper starts a controller wrapper blocked on a private admission pipe, installs a kernel-enforced Darwin Seatbelt marker before release, and combines inherited-token recovery with PPID/identity snapshots. All read descriptors are nonblocking so a stale readiness event cannot block past the monotonic timeout.

- [ ] **Step 4: Route backend and both evaluator modes through the shared lifecycle**

Replace backend-local `_ProcessTreeTracker` and evaluator bare `Popen` calls with the execution-layer primitive; ensure cleanup happens on normal exit, timeout, callback error, and signal.

- [ ] **Step 5: Run focused lifecycle regressions**

Run: `PYTHONPATH=src .venv/bin/python -m unittest tests.test_backend tests.test_evaluator tests.test_runner.HarnessRunnerTests.test_detached_delayed_mutator_cannot_change_frozen_evaluation_or_proof_tree`

Expected: all pass, every captured PID is gone after return.

### Task 2: Hermetic Replay Parity

**Files:**
- Modify: `tests/test_replay.py`
- Modify: `src/helix_harness/execution.py`
- Modify: `src/helix_harness/replay.py`
- Modify: `src/helix_harness/runner.py`

**Interfaces:**
- Produces: `HermeticEvaluatorExecutor.execute(spec, *, evaluator_bundle, subject, scratch, ...) -> ExecutionResult`.
- Consumes: `sandboxed_evaluator_argv`, minimal manifest environment, and Task 1 lifecycle custody.

- [ ] **Step 1: Write failing host-read and detached-replay tests**

```python
def test_replay_evaluator_cannot_read_unbound_host_file(self):
    with self.assertRaisesRegex(ReplayError, "trusted evaluator"):
        replay(manifest_for_evaluator_that_reads_external_secret, proof, fresh_root)

def test_replay_reaps_detached_evaluator_descendants(self):
    replay(valid_manifest_that_spawns_detached_child, proof, fresh_root)
    self.assertFalse(pid_alive(detached_pid))
```

- [ ] **Step 2: Run tests and confirm current `TrustedLocalExecutor` path is RED**

Run: `PYTHONPATH=src .venv/bin/python -m unittest tests.test_replay.ReplayTests.test_replay_evaluator_cannot_read_unbound_host_file tests.test_replay.ReplayTests.test_replay_reaps_detached_evaluator_descendants`

Expected: external host read succeeds or detached descendant survives.

- [ ] **Step 3: Implement hermetic evaluator execution**

Copy the digest-verified evaluator into a dedicated read-only bundle, use only manifest-declared environment fields, wrap the process with `sandboxed_evaluator_argv`, and execute through Task 1 lifecycle custody.

- [ ] **Step 4: Keep generated replay gates within inherited sandbox and minimal environment**

Replace generated `os.environ.copy()` with an explicit allowlist/fixed map so replay never widens the outer evaluator environment.

- [ ] **Step 5: Run replay, proof, runner, and isolation regressions**

Run: `PYTHONPATH=src .venv/bin/python -m unittest tests.test_replay tests.test_proof tests.test_runner tests.test_execution_isolation`

Expected: all pass with no descendant process or host-file access.

### Task 3: Promotion Audit Authority and Canonical Recovery

**Files:**
- Modify: `tests/test_strategy_controller.py`
- Modify: `tests/test_strategy.py`
- Modify: `src/helix_harness/strategy.py`

**Interfaces:**
- Extends promotion authority schema with stable receipt-bound Open Verify audit-prefix authorities.
- Makes `_validate_promotion_authority_locked(...)` always revalidate the underlying evaluation at promotion boundaries.
- Requires `transition.json` bytes to equal `_canonical(document) + b"\n"` before recovery.

- [ ] **Step 1: Write failing post-journal audit-tamper test**

```python
def test_promote_rejects_open_verify_audit_tamper_after_journal(self):
    append_malformed_record_after_transition_write()
    with self.assertRaisesRegex(ValueError, "audit|authority|evidence"):
        store.promote(proposal, evaluation)
    self.assertEqual(active_before, store.active_path.read_bytes())
```

- [ ] **Step 2: Write failing non-canonical journal recovery test**

```python
def test_transition_recovery_rejects_noncanonical_journal_bytes(self):
    journal.write_text(json.dumps(document, indent=2) + "\n")
    with self.assertRaisesRegex(ValueError, "canonical"):
        StrategyStore(workspace)
```

- [ ] **Step 3: Run both tests and preserve RED evidence**

Run: `PYTHONPATH=src .venv/bin/python -m unittest tests.test_strategy_controller.StrategyControllerAuthorityTests.test_promote_rejects_open_verify_audit_tamper_after_journal tests.test_strategy.StrategyTests.test_transition_recovery_rejects_noncanonical_journal_bytes`

Expected: promotion succeeds despite malformed audit tail and recovery accepts pretty JSON.

- [ ] **Step 4: Bind append-only audit prefixes and force post-journal reverification**

Parse the already sealed child verification receipt, validate its `open_verify_audit` links/head against the live child audit chain, store a stable digest/reference in promotion authority, and repeat full evaluation reverification before pointer, history, and journal unlink.

- [ ] **Step 5: Enforce exact journal bytes at recovery entry**

Read bytes once, strict-decode JSON, and compare the bytes with `_canonical(document) + b"\n"` before any durable mutation.

- [ ] **Step 6: Run strategy controller and recovery regressions**

Run: `PYTHONPATH=src .venv/bin/python -m unittest tests.test_strategy tests.test_strategy_controller`

Expected: all pass, including crash recovery and all transaction-boundary tamper tests.

### Task 4: Strict First-Cell Deadline

**Files:**
- Modify: `tests/test_strategy_authority_round2.py`
- Modify: `tests/test_strategy_semantics_round2.py`
- Modify: `src/helix_harness/strategy.py`

**Interfaces:**
- Preserves one `MonotonicDeadline` created from the `evaluate()` entry timestamp.
- Requires `deadline.check("strategy controller preparation")` before run-root/child materialization and `deadline.check("strategy cell preparation")` before every cell.

- [ ] **Step 1: Write failing slow-materialization deadline test**

```python
def test_deadline_stops_before_first_cell_materialization(self):
    with patch("helix_harness.strategy.shutil.copytree", slow_copy), patch.object(CommandBackend, "execute") as backend:
        with self.assertRaisesRegex(RuntimeError, "deadline"):
            store.evaluate(proposal, contract_with_10ms_budget, executor)
    self.assertLess(elapsed, 0.2)
    backend.assert_not_called()
```

- [ ] **Step 2: Run test and preserve the approximately 0.6s RED overrun**

Run: `PYTHONPATH=src .venv/bin/python -m unittest tests.test_strategy_semantics_round2.StrategyRoundTwoSemanticRedTests.test_deadline_stops_before_first_cell_materialization`

Expected: elapsed exceeds 0.6s because the first check is delayed until after child setup.

- [ ] **Step 3: Restore pre-materialization deadline checks**

Remove the first-cell exemption and preparation-time `ValueError` translation. Adjust the older gate-timeout-cap test to use a realistic setup budget while continuing to verify the serialized gate cap.

- [ ] **Step 4: Run deadline and authority regressions**

Run: `PYTHONPATH=src .venv/bin/python -m unittest tests.test_strategy_authority_round2 tests.test_strategy_semantics_round2`

Expected: strict deadline, shared identity, proof timeout cleanup, and gate timeout cap all pass.

### Task 5: Final Acceptance

**Files:**
- Verify only; no production changes after the target commit is frozen.

**Interfaces:**
- Consumes the exact committed HEAD and all prior task tests.
- Produces hashed logs for focused, full, two cold, repeat, and residual-health gates.

- [ ] **Step 1: Run changed-module focused suites and `git diff --check`/compile gates**
- [ ] **Step 2: Commit the exact reviewed implementation and record HEAD/tree hashes**
- [ ] **Step 3: Run the full suite once, then two independent fresh-cache cold validations**
- [ ] **Step 4: Repeat the focused adversarial matrix in the same workspace**
- [ ] **Step 5: Check clean worktree, immutable inputs, no journals/temp/core files, no test/backend/evaluator/replay descendants, and no cache residuals**
- [ ] **Step 6: Report exact commit range, log SHA-256 values, valid test failures separately from infrastructure-invalid attempts, and do not integrate before independent ACCEPT**
