# Threat model

AutoRSI assumes generated code may be buggy or malicious. It aims to keep a
candidate from declaring its own success and to preserve enough evidence for an
independent replay. It does not turn the local operating system into a secure
multi-tenant execution service.

## Assets and trust boundaries

Controller-owned assets include the mission, gate specifications, protected
tests, reward calculation, strategy authority, hidden commitments, frozen
artifacts, proof profile, receipts, checkpoints, and release decision. Candidate
code and backend output are untrusted.

The default executor is explicitly documented as follows:
trusted-local is not a security boundary. Credential scrubbing, argv execution, process groups, and
wall-time/output bounds reduce accidents; they do not defend against hostile native code
with the same user privileges. Put AutoRSI itself inside a VM/container/account
boundary when evaluating untrusted code. The built-in container mode is
fail-closed and non-executable in v0.1.

## Threats, controls, and residual risk

| Threat | Control | Residual risk / decision |
|---|---|---|
| candidate-authored reward or fake PASS | evaluator, raw gate results, score recomputation, proof and receipt live in the controller plane | compromised controller means evidence is untrusted |
| protected-test edits | protected fingerprints, read-only evaluator bundle, frozen subject validation | a bad or incomplete human gate can still reward the wrong behavior |
| evaluator shadowing/import confusion | controller-owned content-addressed evaluator bundle and explicit candidate subject ABI | unsupported dynamic or undeclared dependencies are `INCONCLUSIVE` |
| post-exit mutation and TOCTOU | reap the backend process group, evaluate a private evaluator snapshot, freeze the result, run one clean replay against the frozen artifact, then validate proof/receipt bindings and revalidate the promotion seal at pointer commit | hostile same-user processes require external OS isolation |
| path escape through symlink or hardlink | source/frozen tree validation rejects escaping symlink, external hardlink, mode drift and unlisted entries | filesystem/kernel bugs are out of scope |
| credential leakage | credential-like environment variables are scrubbed; output is bounded/redacted; public tree and archive are scanned | values embedded in source or novel secret formats can evade heuristics |
| shell injection | executable fields are JSON argv arrays; no shell string execution | the selected executable itself remains trusted-local code |
| PID reuse or orphan process | heartbeat binds PID, argv, start token and workspace; process groups are reaped on success, timeout and signals | SIGKILL recovery depends on observable OS process metadata |
| OOM, timeout, output flood | enforced wall/output bounds, process-group cleanup, and typed classification | CPU, memory, PID, and disk limits are not enforced in trusted-local mode |
| forged experience memory | only positive, parent-relative, receipt-bound proof/replay evidence is promoted | short-term failed candidates remain untrusted debugging evidence |
| strategy takeover | bounded schema; paired controller evaluation; per-cell receipt; nonce/contract binding; sealed atomic promotion and rollback journal | strategy quality remains limited by the immutable evaluation suites |
| proof substitution | artifact/parents/operator/evaluator/metric/seed/budget/epoch/replay bindings plus Open Verify seal and controller audit chain | v0.1 does not provide remote transparency or public-key identity |
| release leakage | allowlist builder plus tracked-tree, secret, path, archive-type, PNG metadata and deterministic-build gates | scanners supplement, not replace, human release review |

## Failure semantics

`FAIL` means a declared test or oracle validly ran and rejected the candidate.
`INCONCLUSIVE` means AutoRSI cannot establish a trustworthy verdict—for example,
spawn failure, unsupported container execution, missing evaluator dependency,
tampered proof, replay drift, deadline exhaustion before a valid result, or
incomplete receipt linkage. `INCONCLUSIVE` is never converted to zero reward or
an eligible success.

Three consecutive infrastructure-invalid attempts open a circuit breaker. This
prevents an unavailable evaluator from being retried indefinitely. A human must
fix the infrastructure and explicitly reset the breaker with an audit reason.

## Out of scope in v0.1

- protection against malicious code running as the same OS user;
- network isolation in trusted-local mode;
- a functioning built-in container executor;
- correctness of user-authored tests and mission specifications;
- model alignment, weight training, or prevention of harmful model outputs;
- distributed Byzantine consensus, remote attestation, or a public transparency log;
- confidentiality after a secret has already been committed to source history.

## Reporting a vulnerability

Follow `SECURITY.md`. Do not attach real credentials, private datasets, personal
paths, or an exploit against a third party. A useful report identifies the exact
commit, trust boundary, minimal reproducer, expected decision, actual decision,
and whether candidate or controller authority was required.
