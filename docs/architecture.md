# AutoRSI architecture

AutoRSI separates a trusted control plane from a candidate write plane. The
candidate backend may change a copied project; it cannot author the evaluation
contract, reward, proof verdict, active strategy, or release decision.

## End-to-end data flow

```text
mission + gates + budget
          |
          v
parent selector ---- verified memory
          |
          v
Draft → Debug → Improve / two-parent Crossover
          |
          v
candidate subprocess -> reap process group -> private evaluator snapshot
          |
          v
freeze resulting candidate -> verification + model-free replay of frozen artifact
          |
          v
Pareto archive + checkpoint + evidence card
```

One workspace has one writer lease. `HarnessRunner` checkpoints a completed
attempt before starting the next. Candidate IDs contain a monotonic step and an
attempt nonce; lineage records zero parents for Draft, one for Debug/Improve,
and exactly two distinct parents for Crossover.

## Components

| Concern | Module | Authority |
|---|---|---|
| public command surface | `autorsi.cli`, `helix_harness.cli` | parses argv arrays and emits JSON |
| immutable task and state | `store.py`, `models.py` | initializes contracts and atomically checkpoints |
| operators and context | `policy.py`, `prompts.py`, `selection.py` | chooses Draft/Debug/Improve/Crossover and bounded context |
| evolutionary search | `search.py`, `runner.py` | Pareto archive, seeded selection, stopping and lineage |
| process lifecycle | `backend.py`, `execution.py`, `lease.py` | starts/reaps groups, limits output/time, owns one workspace writer |
| evaluation | `evaluator.py` | executes controller-declared gates and recomputes score |
| evidence and memory | `experience.py`, `continual.py` | promotes only receipt-bound improvements to reusable memory |
| proof and replay | `proof.py`, `verification.py`, `replay.py` | binds evidence, validates Open Verify, replays without a model |
| meta-improvement | `strategy.py` | evaluates and atomically promotes or rolls back a StrategyPack |
| observability | `heartbeat.py` | run/step/PID/argv/log/speed/ETA/health |

The distribution and CLI are named `autorsi`. The internal `helix_harness`
package is retained as the engine namespace for provenance and compatibility;
it is not a second product.

## Candidate lifecycle

1. Load one active `StrategyPack` and derive an evaluation epoch.
2. Select eligible parents with a persisted random seed.
3. Copy only the candidate subject. The controller-owned root `.autorsi/`, its
   bytecode cache, and ordinary `__pycache__` directories are not inherited;
   similarly named user files such as `.autorsi.toml` remain part of the subject.
4. Materialize read-only evidence for the direct parents. A two-parent Crossover
   receives two IDs, different frozen digests, manifests, and bounded diffs.
5. Start the backend in a new process group and stream bounded output into the
   controller log and heartbeat.
6. Reap the whole process group and run the declared gates against a private evaluator snapshot.
7. Classify each gate. A test that ran and failed is `FAIL`; an invalid execution
   environment or missing trustworthy evidence is `INCONCLUSIVE`.
8. Freeze the resulting candidate into a content-addressed artifact. One clean,
   model-free replay executes the gates against that frozen artifact. Controller
   verification then validates the proof bindings, replay oracle, and audit chain;
   it does not claim a second frozen-artifact gate execution.
9. Append lineage and objective data, recompute the Pareto archive, checkpoint,
   and apply budget/patience stopping rules.

A scoreable failed candidate can remain as auditable short-term search evidence
for Debug. It cannot become verified long-term memory. Passing alone is also not
enough: memory promotion requires positive parent-relative progress, a proof,
clean replay, and a valid verification receipt.

## Objectives and selection

Within one evaluation epoch, the archive compares:

- quality — independently computed weighted gate score;
- progress — improvement relative to a comparable parent;
- novelty — whether the artifact digest is new in the epoch;
- cost — measured backend runtime, minimized.

`ParetoArchive` retains non-dominated candidates. Scalar utility is used only
for seeded sampling among eligible candidates; it does not replace dominance.
Cross-epoch scores are never compared as parent-relative progress.

The parser example deliberately creates two equal-quality, different artifacts.
After a two-step plateau, Crossover reads both direct parent evidence sets and
produces a passing combined parser. The optimizer example retains a cheap partial
solution and a higher-quality result whose measured runtime is larger.

## Strategy meta-loop

A StrategyPack contains four bounded operator prompts, retrieval limits,
selector weights, and stopping parameters. It cannot redefine tests, reward,
proof rules, hidden data, executor isolation, or the task mission.

Strategy evaluation uses a controller-owned, equal-budget paired matrix over
declared seeds, suites, and operators. Every covered field must resolve to its
own frozen cell evidence. Promotion requires absolute required-gate success,
minimum improvement, bounded variance, proof/replay receipts, and the current
active digest. Promotion and rollback use an append-only transition journal and
content-addressed snapshots.

## Workspace layout

```text
WORKSPACE/
  mission.md  playbook.md  eval_criteria.md  helix.json
  state.json  heartbeat.json  heartbeat.md
  project/                         imported baseline
  candidates/step-*/               live committed candidate copies
  .autorsi/artifacts/<sha256>/tree  read-only frozen artifacts
  .autorsi/receipts/                controller verification receipts
  checkpoints/                     atomic resumable state
  experiences/                     raw attempts and verified cards
  harness/                         evidence-backed supplemental memory
  .autorsi/strategies/             active/proposed/evaluated packs and journal
  verification/                    proof, evaluator, raw evidence, first replay
  replays/                          later model-free replays
  logs/                             append-only run and backend events
  output/                           explicit exports/final evaluation
```

The workspace is an audit structure, not a sandbox. Protect it with operating
system permissions and external isolation appropriate to the code being run.
