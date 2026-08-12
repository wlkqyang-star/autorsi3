# Contributing to AutoRSI

Thank you for helping improve AutoRSI. Contributions should keep the system
bounded, replayable, evidence-backed, and honest about uncertainty.

## Before you start

- Read the [vision](VISION.md), [architecture](docs/architecture.md), and
  [threat model](docs/threat-model.md).
- Use a focused branch and describe the user-visible behavior being changed.
- Keep candidate authority separate from controller-owned tasks, gates, reward,
  proof decisions, and strategy promotion.
- Do not commit credentials, machine-local paths, generated workspaces, or
  unverifiable benchmark claims.
- Report security issues privately through [SECURITY.md](SECURITY.md), not in a
  public issue.

## Development setup

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip build
python -m pip install -e .
```

AutoRSI supports Python 3.11 and later. The public examples are CPU-only.

## Change workflow

1. Add a focused failing test that demonstrates the required behavior.
2. Implement the smallest complete change.
3. Preserve public schemas and interfaces, or document and test the migration.
4. Run the narrow affected tests with warnings treated as errors.
5. Run the full suite before requesting review.
6. Update both READMEs when user-visible behavior changes.
7. Explain security, compatibility, recovery, and packaging consequences in the
   pull request.

```bash
python -W error -m unittest tests.test_documentation -v
python -W error -m unittest discover -s tests -v
```

## Evidence expectations

A passing wrapper is not sufficient evidence. Tests and pull requests should
distinguish:

- `PASS` — the intended oracle executed and accepted the exact target;
- `FAIL` — the intended oracle executed and rejected the target;
- `INCONCLUSIVE` — infrastructure or evidence was insufficient for a trusted
  result;
- infrastructure-invalid setup — the intended test did not start and must not
  be counted as a product result.

For proof, replay, strategy, or release changes, include an independent oracle
or adversarial fixture that would still catch a self-consistent but false claim.

## Documentation changes

- Keep [README.md](README.md) and [README.zh-CN.md](README.zh-CN.md) aligned on
  commands, schemas, trust boundaries, and product limitations.
- Keep copy-pasteable commands on the shipped CLI surface.
- Do not add placeholder repository URLs, private email addresses, machine-local
  paths, or external status badges that imply an unconfigured service.
- Update [VISION.md](VISION.md) only for durable principles, non-goals, or
  capability directions; release commitments belong in
  [RELEASE_NOTES.md](RELEASE_NOTES.md).

## Release-sensitive changes

Changes to packaging, docs, assets, proof schemas, release scripts, or the public
file surface must pass:

```bash
python -W error -m unittest tests.test_release tests.test_release_review -v
python scripts/build_release.py --root . --output /tmp/AutoRSI-v0.1.0.zip
python scripts/scan_release.py --tree .
python scripts/scan_release.py --archive /tmp/AutoRSI-v0.1.0.zip
```

Generated images must remain decodable and metadata-scrubbed. Do not rewrite
artwork merely to change PNG compression: released asset digests are recorded in
[`assets/PROVENANCE.md`](assets/PROVENANCE.md).

Before the first public release, follow the
[publishing checklist](docs/publishing.md), enable GitHub private vulnerability
reporting, and add project URLs only after the public repository actually
exists. Never commit a placeholder URL or a private local email address.
Private vulnerability reporting must remain the public security entry point.

## Pull request checklist

- [ ] The change is scoped and the user-visible effect is explained.
- [ ] A focused regression or contract test covers the behavior.
- [ ] `FAIL`, `INCONCLUSIVE`, and setup failures are classified correctly.
- [ ] Documentation and examples match the implemented interface.
- [ ] Security and compatibility consequences are addressed.
- [ ] The affected tests and full-suite result are included.
- [ ] Generated artifacts and machine-local residue are not committed.

By submitting a contribution, you agree that it may be distributed under the
Apache License 2.0.
