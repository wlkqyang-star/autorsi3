<p align="center">
  <img src="assets/autorsi-wordmark.svg" alt="AutoRSI — proof-carrying evolution" width="640">
</p>

<h1 align="center">🧬 AutoRSI — Proof-carrying Evolution</h1>

<p align="center"><strong>Proof-carrying evolutionary search for bounded software improvement.</strong></p>

<p align="center">
  <a href="pyproject.toml"><img src="assets/badges/python.svg" alt="Python 3.11+"></a>
  <a href="RELEASE_NOTES.md"><img src="assets/badges/release.svg" alt="Release v0.1.0"></a>
  <a href="LICENSE"><img src="assets/badges/license.svg" alt="Apache-2.0 license"></a>
  <a href="docs/publishing.md"><img src="assets/badges/gates.svg" alt="Release gates G01 through G16"></a>
</p>

<p align="center">
  <a href="#-quick-start">Quick start</a> ·
  <a href="#-how-the-loop-works">Architecture</a> ·
  <a href="VISION.md">Vision</a> ·
  <a href="docs/cli.md">CLI</a> ·
  <a href="docs/threat-model.md">Threat model</a> ·
  <a href="README.zh-CN.md">简体中文</a>
</p>

![AutoRSI — proof-carrying evolutionary search](assets/hero.png)

> **Search. Execute. Verify. Remember. Repeat — but only reuse what the evidence can prove.**

AutoRSI is a local, resumable harness for bounded software improvement. A model
or deterministic backend proposes code; AutoRSI keeps the task contract,
evaluation, proof decision, strategy authority, and release decision outside the
candidate write surface. It executes independent gates, freezes the resulting
artifact, performs a clean model-free replay, and only then permits verified
evidence to influence later search.

AutoRSI v0.1 is **not model-weight training**, general recursive
self-improvement, or a benchmark result. It improves files inside one declared
task under explicit budgets and fail-closed verification rules.

<table>
  <tr>
    <td align="center" width="25%"><img src="assets/icons/evidence.svg" alt="Evidence-bound" width="52"><br><strong>Evidence-bound</strong></td>
    <td align="center" width="25%"><img src="assets/icons/replay.svg" alt="Clean replay" width="52"><br><strong>Clean replay</strong></td>
    <td align="center" width="25%"><img src="assets/icons/evolution.svg" alt="Bounded evolution" width="52"><br><strong>Bounded evolution</strong></td>
    <td align="center" width="25%"><img src="assets/icons/recovery.svg" alt="Resumable recovery" width="52"><br><strong>Resumable recovery</strong></td>
  </tr>
  <tr>
    <td align="center">Receipts bind claims to frozen artifacts.</td>
    <td align="center">Model-free gates rerun from frozen evidence.</td>
    <td align="center">Four operators search within explicit budgets.</td>
    <td align="center">Leases, checkpoints, and heartbeats survive interruption.</td>
  </tr>
</table>

## ✨ Why AutoRSI?

Many coding loops stop at “the command exited successfully.” AutoRSI treats that
as the beginning of verification, not the end.

| Concern | A basic edit-and-test loop | AutoRSI v0.1 |
| --- | --- | --- |
| Candidate history | Mutable working directory | Frozen artifacts with explicit lineage |
| Evaluation | Backend or wrapper reports success | Controller-owned gates recompute the result |
| Reuse | Any apparently good output | Only proof-bound, replayed improvements enter verified memory |
| Search | One linear attempt chain | Draft, Debug, Improve, and true two-parent Crossover |
| Selection | One scalar score | Seeded Pareto archive over quality, progress, novelty, and cost |
| Recovery | Restart from scratch | Atomic checkpoints, leases, heartbeat monitoring, and resume |
| Uncertain evidence | Often treated as failure or success | Structured `INCONCLUSIVE`, never an eligible success |

### What ships

- a Python 3.11+ package and the `autorsi` CLI;
- deterministic command and opt-in local Codex CLI backends;
- Draft, Debug, Improve, and two-parent Crossover over frozen parents;
- strict `autorsi-proof-profile/1` bindings and a vendored Open Verify adapter;
- clean, model-free replay against the frozen artifact;
- atomic checkpoints, single-writer leases, heartbeat monitoring, and recovery;
- bounded `StrategyPack` evaluation, promotion, and exact rollback;
- three executable examples and deterministic release/privacy tooling.

## 🚀 Quick start

Install from a source checkout and run the real example suite:

```bash
python -m pip install .
autorsi --help

OUT="$(mktemp -d)/autorsi-examples"
python scripts/run_examples.py --all --output "$OUT"
python -m json.tool "$OUT/summary.json"
```

The suite writes `autorsi-example-suite/1`. Repeating the same command validates
the completion digest and leaves the existing output byte-for-byte unchanged.

| Example | Observed lineage | What it demonstrates |
| --- | --- | --- |
| `counter` | Draft → Debug → Improve | reproduce a defect, repair it, then add a bounded innovation |
| `parser-crossover` | Draft → Debug → Crossover | combine two distinct, materialized parent artifacts |
| `pareto-optimizer` | Draft → Improve → Debug | retain a cheap partial result beside a slower exact result |

Every final example candidate is verified and replayed from frozen evidence.
The JSON records observed semantics rather than invented benchmark numbers.
`final_candidate` is a stable display label (`s1`, `s2`, …); use
`final_candidate_state_index` to resolve the run-specific controller ID in that
workspace's `state.json`.

## 🧬 How the loop works

```mermaid
flowchart LR
    A["Mission + immutable gates"] --> B["Select operator and parents"]
    B --> C["Backend edits candidate copy"]
    C --> D["Reap process + private evaluator snapshot"]
    D --> E["Freeze artifact + proof"]
    E --> F["One clean model-free replay"]
    F --> G["Pareto archive + verified memory"]
    G --> B
```

Draft has no parent. Debug and Improve have one. Crossover requires two distinct
parent IDs and two different artifact digests, with read-only manifests and
bounded diffs materialized for both. A backend exit code says only that editing
finished; it never supplies the reward or PASS verdict.

<p align="center">
  <img src="assets/proof-carrying-evolution.png" alt="Candidate paths passing through proof gates" width="860">
</p>

The detailed trust boundaries and data flow are documented in
[Architecture](docs/architecture.md), [Proof profile](docs/proof-profile.md), and
the [Threat model](docs/threat-model.md).

## 🛠️ Use AutoRSI on a project

Gates are JSON objects. `argv` is always an argument array, never a shell
command. This example initializes a bounded workspace; replace the paths,
mission, and gates with your own project contract:

```bash
PYTHON_BIN="$(command -v python)"
WORKSPACE="$(mktemp -d)/task"

autorsi init "$WORKSPACE" \
  --source examples/counter/project \
  --mission "Repair subtraction and add batch increment" \
  --replica-gate "{\"name\":\"subtraction\",\"argv\":[\"$PYTHON_BIN\",\"-m\",\"tests.replica_gate\"],\"timeout\":20}" \
  --innovation-gate "{\"name\":\"batch\",\"argv\":[\"$PYTHON_BIN\",\"-m\",\"innovation_tests.batch_gate\"],\"timeout\":20}"

BACKEND="$(pwd)/examples/counter/backend.py"
autorsi run "$WORKSPACE" \
  --backend-command-json "[\"$PYTHON_BIN\",\"$BACKEND\"]" \
  --max-steps 3
autorsi status "$WORKSPACE"
```

For a proof-carrying candidate returned by the run:

```text
autorsi verify WORKSPACE --candidate ID
autorsi replay WORKSPACE --candidate ID
autorsi export WORKSPACE --format openai-sft --output trajectories.jsonl
```

`autorsi verify WORKSPACE` also resolves the newest candidate when
`--candidate` is omitted. Replay uses the frozen artifact, evaluator, manifest,
and oracle; it does not ask the backend to regenerate code.

## 🔐 Evidence before reuse

Open Verify supplies a portable evidence envelope and seal. It is not trusted as
the reward oracle. AutoRSI independently recomputes gates and reward, then binds
the artifact, parents, operator, contract, evaluator, metric, seeds, budget,
evaluation epoch, and replay manifest into a controller-owned verification
receipt.

Only a passing, receipt-bound, cleanly replayed improvement can become reusable
long-term memory. Scoreable failures remain auditable and may guide a bounded
Debug step. Missing or inconsistent evidence is `INCONCLUSIVE`, never an
eligible success.

## 💓 Monitoring and recovery

Each workspace records state, checkpoints, candidates, content-addressed
artifacts, logs, receipts, experiences, `heartbeat.json`, and a human-readable
`heartbeat.md`. Heartbeats expose the live run ID, step, PID, argv, log, recent
speed, measurable ETA, and health. Resume reaps an identity-matched orphaned
backend before continuing.

```bash
autorsi status WORKSPACE
autorsi doctor WORKSPACE
autorsi doctor WORKSPACE --recover
autorsi doctor WORKSPACE --reset-breaker --reason "fixed missing executable"
```

Three consecutive infrastructure-invalid attempts open the circuit breaker;
ordinary failing tests do not.

## ⚠️ Security and honest scope

The executable mode in v0.1 is `trusted-local`. It scrubs credential-like
environment variables and enforces wall-time/output bounds, but **trusted-local
is not a security boundary**. CPU, memory, PID, disk, filesystem, and network
isolation are not enforced by the shipped local executor. Run only trusted code
or place the entire AutoRSI process inside isolation you control.

Built-in `--executor container` is deliberately unavailable: it returns
`INCONCLUSIVE` before starting Docker, Podman, or a caller-provided runtime.

The required examples are CPU-only. An **RTX 3090 is not required** because
AutoRSI is not training model weights. A 24 GB RTX 3090 may host an appropriately
quantized generation model, but model size, context, concurrency, and serving
software determine whether it fits; that service is separate from AutoRSI's
local evaluation budget.

AutoRSI is inspired by execution-grounded agent and AI-for-AI research, but it
is **not affiliated with Frontis**, OpenMLE, Prime Intellect, OpenAI, or the Open
Verify maintainers. This repository makes **no benchmark parity claim** with
Frontis-MA1, Prime Agent, ARC-AGI, MLE-Bench, or any proprietary model.

Version 0.1 does not ship RL, model fine-tuning, multi-host orchestration, a web
UI, or executable container isolation. See [VISION.md](VISION.md) for the
principles and roadmap, and [RELEASE_NOTES.md](RELEASE_NOTES.md) for the exact
release boundary.

## 📚 Documentation map

| Document | Start here when you need… |
| --- | --- |
| [Vision](VISION.md) | principles, non-goals, and roadmap |
| [Architecture](docs/architecture.md) | trust boundaries, components, and data flow |
| [CLI reference](docs/cli.md) | exact command surface and exit interpretation |
| [Proof profile](docs/proof-profile.md) | evidence schema and verification order |
| [Threat model](docs/threat-model.md) | trusted and untrusted surfaces |
| [Publishing checklist](docs/publishing.md) | final repository and package metadata steps |
| [Contributing](CONTRIBUTING.md) | development workflow and review expectations |
| [Security policy](SECURITY.md) | private vulnerability reporting |

## 📦 Development and release checks

```bash
python -m unittest discover -s tests -v
python scripts/run_examples.py --all --output /tmp/autorsi-examples
python scripts/build_release.py --root . --output /tmp/AutoRSI-v0.1.0.zip
python scripts/scan_release.py --archive /tmp/AutoRSI-v0.1.0.zip
```

The public release is allowlist-built, metadata-scrubbed, privacy-scanned, and
required to reproduce byte-for-byte. Apache-2.0 licensing and vendored Open
Verify provenance are recorded in [LICENSE](LICENSE), [NOTICE](NOTICE),
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md), and
[`vendor/open-verify/PROVENANCE.md`](vendor/open-verify/PROVENANCE.md).

## 🤝 Contributing, citation, and publishing

Read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a change and report
security issues through the private process in [SECURITY.md](SECURITY.md).
Cite this release with [CITATION.cff](CITATION.cff).

The source package does not claim a repository URL that did not exist when it
was prepared. Before creating a public repository or publishing package
metadata, follow the [Publishing checklist](docs/publishing.md) to add only the
real canonical URL and enable private vulnerability reporting.
