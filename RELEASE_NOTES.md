# AutoRSI 0.1.0 release notes

AutoRSI 0.1.0 is the first open-source release of a local, resumable harness for
bounded software improvement. It couples evolutionary code search to
controller-owned execution, evidence, verification, and replay. It does not
train model weights and makes no benchmark-parity or general-RSI claim.

## Proof-carrying evolution

- Draft, Debug, Improve, and genuine two-parent Crossover are first-class search
  operators.
- Seeded parent selection, Pareto archives, budgets, patience, and compatible
  evaluation epochs support bounded long-horizon search.
- The controller owns gates, reward recomputation, protected paths, artifact
  freezing, proof decisions, and verified-memory promotion.
- Passing candidates use `autorsi-proof-profile/1`, a controller audit chain,
  Open Verify validation, and one clean model-free replay of the frozen artifact.
- Strategy packs can be compared under equal budgets and held-out confirmation;
  promotion and rollback remain controller-authorized and auditable.

## Deterministic examples

Three CPU-only examples exercise the full loop:

- `counter`: Draft → Debug → Improve;
- `parser-crossover`: Draft → Debug → Crossover with two materialized parents;
- `pareto-optimizer`: retains a real quality/cost trade-off.

Each final example emits machine-readable lineage, proof, replay, and a stable
summary. The examples do not call a model and do not report invented benchmark
numbers.

## Release verification

The repository includes a G01–G16 acceptance runner, deterministic allowlist ZIP
builder, complete Git-tree/archive/distribution scanners, machine-readable
citation metadata, and CI across Python 3.11–3.14. The wheel is the minimal
runtime artifact; the sdist additionally carries the public docs, examples,
schemas, scripts, tests, artwork, and vendored provenance needed to inspect and
exercise the project from source. A release is eligible only after two clean test runs, example
idempotence, recovery and strategy gates, separate wheel/sdist installation,
Twine metadata validation, byte-identical ZIP reproduction, hash revalidation,
and zero tracked child processes. Acceptance evidence is intentionally kept
outside the public source archive; the ZIP, wheel, sdist, and checksum files are
frozen release assets.

## Security boundary

`trusted-local` is a compatibility mode, not a sandbox. AutoRSI scrubs
credential-like environment values, uses argv execution, bounds time and output,
reaps tracked process descendants, protects declared controller files, and
fails closed when evidence is incomplete. These controls do not isolate hostile
native code running as the same operating-system user. Put the whole AutoRSI
process inside an isolation boundary you control when evaluating untrusted code.
The built-in container executor is deliberately non-executable in 0.1.0.

## Known limitations

- no model-weight training, RL loop, multi-host scheduler, web UI, or production
  deployment controller;
- no built-in CPU, memory, PID, disk, filesystem, or network sandbox;
- no remote attestation, public transparency service, or public-key signer;
- replay establishes the recorded artifact and declared gates, not whether a
  model would regenerate the same patch;
- correctness still depends on the user's mission, gates, and trusted outer
  isolation.

See `README.md`, `README.zh-CN.md`, `SECURITY.md`, and `docs/threat-model.md`
before use.
