# Security policy

## Supported versions

Security fixes are applied to the latest `0.1.x` release while the project is in
alpha. Older snapshots may not receive backports.

## Reporting a vulnerability

Private vulnerability reporting must be enabled before the repository is made public.
Before release, a maintainer must open repository **Settings**, choose **Code
security and analysis**, and enable **Private vulnerability reporting**.

To report privately, open the repository's `Security` tab and choose `Report a vulnerability`.
That control creates a private advisory visible to the reporter
and maintainers; it is the supported confidential channel for this release.

If the control is absent, do not disclose the vulnerability, an exploit,
credentials, private paths, or sensitive evidence. A public issue may ask the
maintainers to enable private vulnerability reporting, but it must contain no
vulnerability details. Do not put vulnerability details in a public issue.

In the private report, include the affected version, a minimal reproducer, impact, and any suggested
mitigation. Maintainers will acknowledge the report, validate it, and coordinate
disclosure after a fix is available; timing depends on severity and reproducibility.

## Execution boundary

AutoRSI `0.1.x` is a trusted-local research harness. Candidate programs and gate
commands can execute code with the permissions of the account running AutoRSI.
The project records proofs, receipts, digests, and replay evidence, but those
controls do not provide operating-system containment. Run untrusted candidates in
an independently configured container or virtual machine, restrict credentials
and network access, and inspect generated artifacts before publishing them.
