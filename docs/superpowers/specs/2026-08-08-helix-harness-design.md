# HelixHarness Design

## Purpose

HelixHarness is a local, resumable task-improvement runtime for projects whose quality can be checked by commands. It repeatedly reproduces a target, executes it, evaluates it, diagnoses failures, repairs defects, retests, and then attempts measurable innovations. It does not claim to retrain model weights. It improves candidate projects and its supplemental operating knowledge while preserving an immutable safety policy.

## User-visible outcome

The delivered project provides a Python CLI that can:

- initialize an auditable workspace around an existing target project;
- run or resume an improvement loop using Codex or a deterministic command backend;
- choose among Draft, Debug, Improve, and Crossover operations;
- evaluate candidates with explicit replica and innovation gates;
- retain candidate lineage, structured experience, checkpoints, logs, and compact heartbeat state;
- reject protected-file modification and stop infrastructure retry cascades;
- refine supplemental prompt notes, memories, skills, and operator guidance through versioned, reversible changes;
- prove completion with repeated clean acceptance rather than a self-reported success flag.

## Scope boundaries

- The first release targets local source projects and command-verifiable experiments on macOS or Linux.
- Python 3.11 or newer is required. Runtime code uses only the Python standard library.
- Codex is the default intelligent backend when available. Backend interfaces remain replaceable.
- HelixHarness runs model-generated commands with the permissions granted to the selected backend. It is not an operating-system security boundary.
- Distributed training, model-weight optimization, a web UI, and remote multi-host scheduling are outside this release.
- A circuit breaker stops after three consecutive infrastructure failures. Ordinary failing candidate tests are valid search evidence and do not trip it.

## Architecture

### CLI

`helix` exposes `init`, `run`, `resume`, `status`, `eval`, `doctor`, and `harness` commands. `run` creates a new run identity. `resume` continues from the last committed step. `status` never infers liveness from a stale PID alone: it also verifies that the process exists and that its recorded command belongs to the workspace.

### Workspace

Each task workspace contains:

```text
mission.md
playbook.md
eval_criteria.md
cron_config.md
heartbeat.md
progress.md
helix.json
state.json
project/                  # immutable imported baseline
candidates/<candidate>/   # candidate working copies
checkpoints/<step>.json
experiences/cards.jsonl
knowledge/
logs/<run>.jsonl
output/
```

`mission.md` and the immutable policy in `helix.json` are constitutional inputs. Runtime code never rewrites them. State and checkpoints are written atomically through a temporary sibling followed by `os.replace`.

### Candidate model

Every candidate records an ID, phase, operator, zero/one/two parents, creation time, workspace-relative path, backend result, evaluation result, score, protected-file status, and content fingerprint. Candidate directories are never overwritten after evaluation. A child is copied from its selected parent; Crossover begins from the stronger parent and gives the backend read-only descriptions and diffs from both parents.

### Operators and policy

- **Draft** creates the first executable candidate from the imported baseline.
- **Debug** repairs a candidate that fails a required gate or cannot execute.
- **Improve** raises quality after a valid candidate exists.
- **Crossover** combines two non-identical candidates after search plateaus and at least two viable lineages exist.

The policy is deterministic and testable. It selects Draft when no candidate exists, Debug after a valid evaluation failure, Crossover after two non-improving steps with two viable lineages, and Improve otherwise. Backend or evaluator infrastructure errors trigger a retry record rather than a candidate failure.

Parent selection combines normalized quality, parent-relative progress, and novelty. Selection is deterministic for equal inputs. A candidate must have an evaluation record before it can be a parent.

### Evaluation

`helix.json` declares replica gates and innovation gates as argument arrays, timeouts, working directories, and required flags. Shell strings are not accepted. Each gate captures timestamps, exit code, bounded stdout/stderr, duration, and whether it was a valid test result or an infrastructure-invalid attempt.

Replica gates run first. Once every required replica gate passes, the state advances to innovation. Innovation gates are then added; completion requires both replica and innovation gates. The score is the weighted fraction of valid passing gates. Evaluator crashes, spawn errors, and timeouts are distinguished from scoreable failures.

Before and after every backend call, HelixHarness fingerprints configured protected paths. A changed protected file rejects the candidate regardless of its test score and records a reward-hacking event.

### Codex backend

The Codex backend invokes `codex exec` in the candidate directory with `workspace-write`, JSONL output, a bounded timeout, a stable output schema, and a prompt assembled from the selected operator, mission, current failures, parent evidence, and only verified memories. It never enables the dangerous sandbox-bypass flags. The full argv, PID, log path, start time, and run/step IDs are recorded before monitoring begins.

For automated and offline testing, a command backend executes a configured argument array with the same result contract. Tests use deterministic fixture programs rather than a live model.

### Continual harness

Supplemental harness state has four namespaces: prompt notes, memories, skills, and operator guidance. CRUD operations produce append-only history entries and versioned snapshots. Automatic promotion is conservative: a lesson is promoted only when a child improves on its parent or reproduces and then fixes a failure. Every promoted item includes evidence candidate IDs and gate IDs. Rollback restores a prior supplemental snapshot; it cannot alter the immutable policy or mission.

### Persistence and recovery

The runner commits in this order:

1. allocate run and step IDs;
2. write running heartbeat with PID, command, log, phase, and operator;
3. create the candidate copy;
4. execute the backend;
5. verify protected paths;
6. evaluate gates;
7. append candidate and experience records;
8. atomically write checkpoint and state;
9. write idle/completed/blocked heartbeat.

If a process dies before step 8, `resume` treats the uncommitted candidate as abandoned and repeats the same logical step with a new attempt ID. Committed candidate and experience IDs are idempotent and are never duplicated.

### Circuit breaker

Three consecutive infrastructure-invalid attempts set the task to blocked. Scoreable test failures reset the infrastructure-failure counter because they prove the loop is functioning. The breaker cannot be reset by `run`; `doctor --reset-breaker` requires an explicit reason, which is appended to progress history.

## Data flow

```text
contract + checkpoint + verified memory
              |
              v
       operator selection
              |
              v
       candidate snapshot ---- parent lineage
              |
              v
      backend modification
              |
       protected-path check
              |
              v
       independent evaluator
              |
        +-----+-----+
        |           |
     failure      improvement
        |           |
   Debug/Improve  experience promotion
        |           |
        +-----+-----+
              |
        checkpoint/resume
```

## Error handling

- Spawn failures, timeouts, malformed configuration, backend non-zero exits, invalid JSON, evaluator failures, protected-file changes, and state corruption have distinct typed errors.
- Logs are append-only JSONL and bounded command output is also embedded in evaluation records.
- A corrupted state file does not fall back silently. `doctor` reports it and can recover only from the newest valid checkpoint.
- SIGINT and SIGTERM attempt to terminate the active child process group, commit an interrupted heartbeat, and preserve the last completed checkpoint.
- No completion state is written unless an independent acceptance run succeeds.

## Testing strategy

Unit tests cover atomic persistence, state recovery, operator choice, parent scoring, evaluator semantics, timeouts, protected-path detection, experience promotion, rollback, circuit breaking, and PID liveness checks. Integration tests run the CLI in subprocesses against a deterministic buggy fixture project. The fixture requires at least one repair to pass replica gates and at least one new capability to pass innovation gates.

Final acceptance uses only shipped files in fresh temporary copies. It performs two cold runs and one repeat run, verifies interruption/resume, checks immutable-input hashes, confirms checkpoint/log/experience completeness, exercises malformed and adversarial inputs, freezes artifact hashes, and verifies that no runner process remains.

## Completion criteria

The project is complete only when:

1. all unit and integration tests pass without warnings;
2. a fixture run records reproduction failure, repair, retest, innovation, and final acceptance;
3. a forced interruption resumes from the last committed checkpoint without duplicate IDs;
4. protected-file modification is rejected;
5. three infrastructure failures trip the breaker while valid test failures do not;
6. every run has real PID, argv, log path, run ID, and step ID evidence;
7. two cold acceptance runs plus one same-workspace rerun agree;
8. all required artifacts and hashes are recorded in an external acceptance report;
9. no unresolved critical defect or live residual process remains.
