# AutoRSI Design

## Purpose

AutoRSI is an audit-first, resumable evolutionary harness for bounded software
improvement. It repeatedly proposes candidate changes, executes them against a
trusted evaluation contract, selects useful lineages, promotes only verified
experience, and publishes a replayable proof bundle with the result.

AutoRSI does not claim general recursive self-improvement. Version 0.1 evolves
software artifacts and bounded harness strategies. It does not update model
weights, operate an unbounded autonomous deployment loop, or reproduce the
Frontis-MA1 training system or its benchmark scores.

The project combines three ideas:

- OpenMLE-style execution-grounded Draft, Debug, Improve, and Crossover
  operators with long-horizon parent selection;
- durable Codex harness state, compact heartbeat pointers, checkpoints,
  circuit breaking, and evidence-gated memory;
- Open Verify proof-carrying outputs, strengthened by an AutoRSI proof profile,
  trusted reward recomputation, artifact binding, and clean replay.

## User-visible outcome

The release provides a Python 3.11+ package named `autorsi` and a matching CLI.
A user can initialize a task around a local source project, run or resume an
improvement search with a command, Codex, or OpenAI-compatible backend, inspect
the live process identity, replay any committed candidate without calling the
model again, verify its proof, and export accepted trajectories for an external
SFT or LoRA pipeline.

The first release includes three deterministic example tasks and one opt-in
Codex smoke path. Its published release carries its own acceptance report,
Open Verify bundle, source manifest, wheel, source distribution, and release
archive.

## Product identity

- Product name: `AutoRSI`
- Engine name: `Helix`
- Python distribution and import package: `autorsi`
- CLI: `autorsi`
- Tagline: `Search. Execute. Verify. Remember. Repeat.`
- Description: `Proof-carrying evolutionary search for bounded software improvement.`
- License: Apache-2.0

English is the canonical code and documentation language. `README.zh-CN.md`
provides the maintained Chinese introduction. Generated branding may not be
presented as benchmark evidence.

## Scope boundaries

Version 0.1 supports local source projects on macOS and Linux. The default
command and Codex backends remain offline-capable. Draft 2020-12 JSON Schema
validation is a required runtime dependency; optional extras provide an
OpenAI-compatible HTTP backend and development tooling.

The trusted local executor is a compatibility mode, not a security boundary.
It is the only executable editing mode shipped in v0.1. The container interface
is deliberately unavailable: every call is infrastructure-invalid
`INCONCLUSIVE` before any Docker, Podman, or caller-supplied runtime command.
Untrusted generated code therefore requires external isolation around AutoRSI.
The container CLI preflight leaves an initialized workspace byte-for-byte
unchanged. A direct call with no log path is also write-free; if a caller supplies
a controller audit log outside the candidate root, recording the stable
`INCONCLUSIVE` result there is the sole permitted control-plane write.
No candidate may modify the mission, evaluation contract, protected tests,
proof profile, verifier, hidden oracle, or controller state.

Version 0.1 deliberately excludes full-parameter model training, built-in RL,
multi-host scheduling, a web application, unattended production deployment,
and claims of autonomous or general RSI. It exports verified trajectories so
those capabilities can be attached later without weakening the core contract.

## Architecture

### Trusted control plane

The trusted control plane owns the mission, immutable policy, budgets,
evaluation epoch, hidden oracle, protected paths, candidate freezing, proof
construction, selector, checkpoints, and final release decision. Candidate
processes cannot write these files.

The control plane contains focused modules:

- `contracts`: mission, objective vector, gates, budgets, proof requirements;
- `state`: atomic task state, checkpoints, lease, heartbeat, recovery;
- `operators`: Draft, Debug, Improve, and Crossover context construction;
- `search`: population, candidate DAG, archive, parent sampling, stopping rules;
- `backends`: command, Codex CLI, and OpenAI-compatible implementations;
- `execution`: trusted-local execution plus a fail-closed, reference-only
  container interface;
- `evaluation`: raw gate execution and external score recomputation;
- `experience`: evidence cards, global board, retrieval, promotion, rollback;
- `proof`: strict AutoRSI profile, Open Verify adapter, artifact binding;
- `replay`: deterministic reconstruction and score comparison;
- `export`: JSONL trajectories for external training;
- `monitoring`: heartbeat metrics and machine-readable status.

### Candidate plane

Each candidate is an immutable directory derived from zero, one, or two parents.
The backend may edit only that directory. Before evaluation, the controller
freezes the candidate into a content-addressed artifact and records its tree
hash, parent hashes, operator, prompt/context hash, backend identity, sampling
configuration, seed, and evaluation epoch.

The controller evaluates the frozen content, not a live mutable directory.
Protected-path changes reject the candidate before reward calculation.

### Four operators

- **Draft** starts a fresh implementation from the imported baseline.
- **Debug** receives a failing parent plus matched error-signature evidence.
- **Improve** receives one parent, its objective vector, recent lineage, useful
  siblings, remaining budget, and relevant verified memories.
- **Crossover** receives two genuinely different parents, read-only manifests,
  bounded unified diffs, complementary method-family evidence, and explicit
  instructions to preserve compatible gains. The child starts from the stronger
  parent, but both parent contents are available to the backend as read-only
  evidence. The resulting manifest records which parent files and hunks were
  actually used.

### Objective vectors and search

Scores are vectors rather than one cross-phase scalar. A candidate records:

- replica correctness;
- innovation quality;
- optional continuous task metric;
- policy and proof validity;
- wall time, token use, monetary cost, and resource use.

Replica and innovation objectives are compared only inside compatible
evaluation epochs. Pareto dominance determines the archive. Parent utility
combines normalized quality, positive parent-relative progress, method-family
novelty, and cost efficiency. Seeded softmax sampling preserves reproducibility
while preventing greedy collapse onto one branch.

Search does not stop at the first passing candidate. It stops when a declared
quality target is met, every budget is exhausted, patience expires after a
configurable plateau, the circuit breaker opens, or the user stops it.

### Evidence-grounded experience

Every scoreable candidate creates a deterministic Experience Card containing:

- candidate and parent identities;
- operator and method family;
- patch summary and changed-file hashes;
- objective vector and parent-relative deltas;
- gate outcomes and error signature;
- runtime, tokens, cost, peak memory, and timeout status;
- rank, incumbent status, novelty, and evaluation epoch;
- proof ID and raw evidence references.

The Experience Board aggregates method-family performance, recurring failures,
underexplored directions, progress trends, and lineage structure. Natural
language memory is synthesized only after an operator selects relevant cards.
Promotion requires resolvable candidate, gate, patch, and proof references plus
a clean replay. Memory content uses the form `conditions -> action -> observed
effect -> applicability and limitations`. Arbitrary evidence strings are not
accepted.

Prompt notes, skills, operator guidance, and memories are either injected into
their declared operator context or omitted from the public API. AutoRSI does not
ship inert configuration surfaces.

### Bounded meta-improvement

The meta-loop evolves versioned Strategy Packs containing operator prompts,
retrieval settings, selector weights, and stopping parameters. It cannot mutate
the immutable policy, verifier, hidden oracle, sandbox policy, or AutoRSI source
code during a normal task run.

A strategy proposal is promoted only after baseline and proposal run the same
fixed training task suite and a separate held-out confirmation suite under equal
budgets and seeds. Promotion requires no protected changes, no required-gate
regression, a declared minimum aggregate improvement, bounded variance, a clean
replay, and a passing proof. Failed proposals remain in the append-only ledger
and can never silently replace the active strategy. Rollback is atomic.

### Proof-carrying evolution

Open Verify supplies the portable evidence, constraint, confidence, trace, and
hash-chain envelope. AutoRSI adds a mandatory `autorsi-proof-profile/1` because
the envelope alone is not a reward oracle.

The profile freezes before candidate generation and requires exact claim, test,
and constraint ID sets. It binds the candidate artifact, parents, operator,
contract, evaluator, dataset or test suite, hidden split commitment, metric,
seeds, resource limits, and evaluation epoch by digest.

A candidate can enter the parent archive or long-term memory only after:

1. full Draft 2020-12 schema validation;
2. strict AutoRSI profile validation;
3. candidate digest and manifest binding;
4. trusted recomputation of reward from raw results;
5. Open Verify validation with a passing decision;
6. clean replay in a fresh workspace;
7. optional signature or transparency-log validation when configured.

Candidate failure is `FAIL`. Infrastructure failure before a valid test begins
is `INCONCLUSIVE` and may be retried inside budget. Missing evidence, unknown
constraints, or invalid proof is also `INCONCLUSIVE`; it never becomes a zero
reward or an eligible parent.

### Replay

`autorsi replay WORKSPACE --candidate ID` validates the manifest and proof,
materializes the frozen artifact in a new directory, recreates the declared
execution environment where available, runs the recorded argv and seeds,
recomputes the result with the trusted oracle, compares raw and aggregate output
within declared tolerances, and writes a new replay proof referencing the
original proof hash.

Replay does not call the model. A separate optional regeneration experiment may
call a model but cannot substitute for deterministic artifact replay.

### Monitoring and recovery

Heartbeat JSON and Markdown contain the actual run ID, candidate step and total
budget, PID, argv, log path, operator, evaluation epoch, last update time, recent
step throughput, elapsed time, ETA when measurable, token/cost/resource totals,
and health state. PID liveness is checked together with command and workspace
identity.

State commits remain atomic. An interrupted uncommitted candidate is archived.
Resume continues from the newest structurally valid checkpoint without duplicate
candidate or event IDs. Three consecutive infrastructure-invalid attempts open
the circuit breaker; scoreable candidate failures do not.

## Workspace layout

```text
mission.md
playbook.md
eval_criteria.md
cron_config.md
autorsi.json
state.json
heartbeat.json
heartbeat.md
progress.md
project/                         # immutable imported baseline
contracts/                       # immutable evaluation epoch and proof profile
candidates/<candidate-id>/       # committed candidate directories
artifacts/sha256/<digest>/       # frozen candidate artifacts
checkpoints/<step>.json
experiences/cards.jsonl
experiences/board.json
strategies/active.json
strategies/history.jsonl
strategies/snapshots/
proofs/<candidate-id>/
replays/<candidate-id>/<replay-id>/
logs/<run-id>/
knowledge/
output/
```

## CLI surface

```text
autorsi init WORKSPACE --source PROJECT --mission TEXT --contract CONTRACT
autorsi run WORKSPACE [--codex | --backend-command-json JSON | --provider FILE]
autorsi resume WORKSPACE [...]
autorsi status WORKSPACE [--json]
autorsi eval WORKSPACE --candidate ID
autorsi replay WORKSPACE --candidate ID
autorsi verify WORKSPACE [--candidate ID] [--require-pass]
autorsi export WORKSPACE --format openai-sft --output FILE
autorsi strategy propose|evaluate|promote|rollback WORKSPACE ...
autorsi doctor WORKSPACE [--recover | --reset-breaker --reason TEXT]
```

All executable commands are argument arrays and run without a shell. Secrets are
scrubbed from candidate environments, manifests, logs, proofs, and release
archives.

## Error handling and safety

- Spawn errors, controller failures, evaluator failures, candidate failures,
  candidate timeouts, OOM, policy violations, proof failures, replay drift, and
  corrupted state have distinct typed outcomes.
- Candidate timeout, OOM, invalid output, or test failure is scoreable when the
  intended target actually ran. A missing executable is infrastructure-invalid;
  built-in container mode is always infrastructure-invalid in v0.1.
- NaN, infinity, duplicate IDs, missing outputs, invalid shapes, out-of-range
  values, and candidate-authored scores are rejected.
- Evaluators, protected tests, proof profiles, and hidden data are read-only and
  remain outside the candidate write surface.
- `ContainerExecutor.build_reference_argv` models a future non-root, offline,
  resource-bounded command for design review only. Version 0.1 never dispatches
  it and makes no container-isolation claim.
- Local trusted mode strips credential-like environment variables and carries a
  visible limitation in every proof.
- Every attempt, including failures and invalid retries, remains in the
  append-only event ledger to prevent selective disclosure.

## Demonstrations

The release includes three deterministic demonstrations:

1. a buggy counter requiring replica repair and a new batch operation;
2. a parser task with continuous fixture score, malformed-input failures, and a
   useful two-parent Crossover;
3. a small optimization task where quality, novelty, and cost create a genuine
   Pareto choice.

The deterministic backend must produce a known multi-step lineage. An opt-in
Codex smoke validates the real backend contract when the local CLI is available;
its result is not required for offline unit tests or claimed as a benchmark.

## Testing and acceptance

Implementation follows test-first development. Unit tests cover contracts,
objective vectors, Pareto selection, seeded sampling, true Crossover context,
failure classification, evidence references, proof profile validation, replay,
strategy A/B promotion, budgets, heartbeat metrics, secret scrubbing, and state
recovery. Integration tests invoke the installed CLI in subprocesses.

Release acceptance must use only shipped files and must:

1. pass all unit and integration tests without warnings;
2. execute all three deterministic demonstrations;
3. show Draft, Debug, Improve, and true Crossover in recorded lineages;
4. reject protected-file, proof, metric, and reward-hacking mutations;
5. distinguish valid product failures from infrastructure-invalid attempts;
6. perform two cold end-to-end runs and one same-workspace idempotent repeat;
7. interrupt and resume without duplicate IDs or leaked child processes;
8. replay the selected candidate in a fresh workspace and match its oracle;
9. produce and validate candidate and release proof bundles;
10. build, install, and exercise the wheel and source distribution in isolation;
11. scan source, archives, proofs, images, and metadata for secrets, private
    paths, stale project names, and undeclared provenance;
12. freeze hashes after all mutating validation and confirm no residual process;
13. package English and Chinese documentation, images, license, contribution,
    security, threat-model, changelog, and release notes;
14. record every unmet gate as `FAIL` or `INCONCLUSIVE` rather than declaring
    completion.

## Branding assets

Image generation produces four project-bound raster assets:

- `assets/hero.png`: dark proof-carrying candidate tree forming a helix;
- `assets/logo.png`: minimal helix/check/shield mark;
- `assets/proof-carrying-evolution.png`: conceptual candidate-gate lineage;
- `assets/social-card-background.png`: text-free social preview background.

Generated images contain no benchmark numbers or terminal output. Exact product
text is added deterministically outside the generated bitmap when needed.
Architecture diagrams, score plots, terminal recordings, and proof summaries are
generated only from real project data.

## Release posture

The README leads with what AutoRSI is and is not, a real quick start, an actual
candidate lineage, architecture, proof semantics, threat boundaries, and a
measured roadmap. It uses real CI and release badges only after those systems
exist. It does not claim affiliation with Frontis, OpenMLE, OpenAI, or the Open
Verify maintainers.

GitHub release preparation removes secrets, personal paths, temporary files,
EXIF/IPTC metadata, and internal configuration while preserving truthful author,
tool, license, and evidence provenance. The final deliverable is a clean source
tree plus a versioned release archive and independently validated proof bundle.
