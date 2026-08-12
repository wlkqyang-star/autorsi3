# AutoRSI CLI reference

Install the package and inspect the exact command surface:

```bash
python -m pip install .
autorsi --help
autorsi COMMAND --help
```

Commands emit JSON on stdout. Usage/configuration errors use stderr and exit 2.
An evidence or infrastructure result that cannot be trusted returns a structured
`INCONCLUSIVE` decision and a nonzero exit where applicable.

## Initialize

```text
autorsi init WORKSPACE --source PROJECT --mission TEXT \
  [--replica-gate JSON]... [--innovation-gate JSON]...
```

Each gate JSON accepts `name`, an `argv` array, positive `timeout`, optional
`cwd`, positive `weight`, and `required`. Shell strings are rejected. The source
directory is copied; AutoRSI never aliases it as a writable candidate.

## Run and resume

```text
autorsi run WORKSPACE \
  (--backend-command-json JSON_ARRAY | --codex) \
  [--model NAME] [--backend-timeout SECONDS] [--max-steps N] \
  [--credential-env NAME]... \
  [--limit-pids N] [--limit-cpus N] [--limit-memory-bytes N] \
  [--limit-disk-bytes N] [--limit-output-bytes N] \
  [--limit-wall-seconds N]

autorsi resume WORKSPACE (same backend options)
```

`--backend-command-json` is an argv JSON array such as
`["python","/absolute/path/backend.py"]`; it is never passed through a shell.
`--codex` invokes the installed Codex CLI with bounded operator context.

In trusted-local mode, wall time and captured output are enforced. The CPU,
memory, PID, and disk flags are validated and recorded but are not enforced by a
shipped v0.1 local executor; use external isolation for those boundaries.

The default `--executor trusted-local` executes code. **trusted-local is not a
security boundary.** The container is unavailable in v0.1: run/resume returns
`INCONCLUSIVE` before resolving or invoking a container runtime and does not
mutate the initialized workspace. The image/runtime flags are reference-only
inputs for that fail-closed path.

`--max-steps` is the maximum work for this invocation, while configured search
budgets and patience persist in the workspace. Resume never turns a terminal
`candidate_ready`, `completed`, or `blocked` state back into a run implicitly.

## Inspect, evaluate, verify, and replay

```text
autorsi status WORKSPACE
autorsi eval WORKSPACE
autorsi verify WORKSPACE [--candidate ID] [--require-pass]
autorsi replay WORKSPACE --candidate ID
```

- `status` reports persisted state and a live heartbeat only when PID, argv, and
  workspace identity still match.
- `eval` is an explicit final gate rerun for a ready candidate and writes
  `output/final_evaluation.json`.
- `verify` resolves a controller receipt and revalidates candidate state, frozen
  parents, contract, proof, gate outcomes, evaluator and replay bindings. If no
  ID is provided it uses the newest candidate.
- `replay` first verifies the receipt, then executes the receipt-bound evaluator
  against the frozen artifact in a fresh directory. It never calls the model.

## Export

```text
autorsi export WORKSPACE [--format openai-sft] [--output FILE]
```

The exporter emits only proof-verified trajectories. Missing, tampered, or
inconclusive receipts fail closed. The default output lives inside the workspace.

## Recovery and circuit breaker

```text
autorsi doctor WORKSPACE
autorsi doctor WORKSPACE --recover
autorsi doctor WORKSPACE --reset-breaker --reason TEXT
```

Recovery selects the newest structurally valid checkpoint; it does not silently
accept corrupt `state.json`. Resetting a breaker is an explicit audited operator
action and requires a reason.

## Evidence-backed supplemental harness

```text
autorsi harness WORKSPACE list NAMESPACE
autorsi harness WORKSPACE get NAMESPACE ID
autorsi harness WORKSPACE create NAMESPACE ID --content TEXT --evidence REF...
autorsi harness WORKSPACE update NAMESPACE ID --content TEXT --evidence REF...
autorsi harness WORKSPACE delete NAMESPACE ID --evidence REF...
autorsi harness WORKSPACE rollback VERSION
```

Namespaces are `prompt_notes`, `memories`, `skills`, and `operator_guidance`.
Mutations create a versioned snapshot and require evidence.

## Bounded strategy packs

```text
autorsi strategy propose WORKSPACE --file PACK.json
autorsi strategy evaluate WORKSPACE --proposal SHA256
autorsi strategy promote WORKSPACE --proposal SHA256 --evaluation SHA256
autorsi strategy rollback WORKSPACE --to SHA256 --reason TEXT
```

`propose` validates and content-addresses a pack. `evaluate` reads one
controller-owned paired evaluation already present in the workspace; it does not
trust caller-authored scores or booleans. `promote` revalidates the exact evidence
at the pointer boundary and changes the active digest atomically. `rollback`
restores an exact historical digest and appends the reason to the journal.

## Exit interpretation

Do not treat an outer wrapper's zero exit as proof of improvement. The
authoritative result is the command's JSON decision plus the controller-owned
receipt/proof where required:

- `PASS`: the exact required verification succeeded;
- `FAIL`: a valid test/oracle ran and rejected the candidate;
- `INCONCLUSIVE`: infrastructure or evidence was insufficient for a verdict.
