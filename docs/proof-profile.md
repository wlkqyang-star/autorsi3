# AutoRSI proof profile

AutoRSI combines four evidence layers:

1. an independently evaluated, content-addressed candidate artifact;
2. the strict `autorsi-proof-profile/1` binding document;
3. an Open Verify evidence envelope and seal;
4. a controller-owned verification receipt plus a clean replay proof.

**Open Verify is not the reward oracle.** It validates the portable envelope,
hashes, claims, tests, constraints, and evidence references. AutoRSI separately
runs controller-declared gates and recomputes the reward from raw results before
asking Open Verify to seal anything.

## Required bindings

The profile binds these values by canonical digest or exact value:

| Binding | Meaning |
|---|---|
| `artifact` | frozen candidate tree identity, including file/directory/container modes |
| `parents` | one baseline digest or the exact selected parent artifact digests |
| `operator` | Draft, Debug, Improve, or Crossover |
| `contract` | mission and executable replica/innovation gate contract |
| `evaluator` | controller-owned evaluator bundle/runtime identity |
| `metric` | weighted required-gate aggregation definition |
| `seed` | exact seed material used by the step |
| `dataset_commitment` | declared subject/test input commitment |
| `hidden_commitment` | protected/held-out authority commitment without revealing it |
| `budget` | candidate, wall-time, token and cost boundaries |
| `evaluation_epoch` | phase plus active strategy identity |
| `replay_manifest` | exact replay argv, environment policy, files, gates and oracle |

Strategy evaluation adds controller run nonce, cell identity, suite/seed/operator
coverage, subject, evaluator, deadline, and receipt bindings. An outer wrapper
cannot make evidence portable by merely relabeling it as a different cell.

## Construction and verification order

1. Resolve the immutable workspace contract and active strategy snapshot.
2. Run the backend against only the writable candidate copy.
3. Reap the backend process group, reject protected changes, and execute the
   controller-owned gates against a private evaluator snapshot.
4. Store raw gate outcomes and independently recompute score and parent-relative
   reward. Candidate-authored result files do not supply this value.
5. Freeze the resulting candidate as an exact content-addressed subject.
6. Write the profile and raw evidence, then construct the exact required Open
   Verify claim/test/constraint sets.
7. Invoke the vendored `python -m open_verify seal` and `validate --require-pass`
   CLI. Their stdout/stderr digests enter a separate controller audit chain.
8. Execute the `replay_manifest` in a fresh directory without a backend/model
   call, run the declared gates once against the frozen artifact, and compare
   the raw value to the receipt-bound oracle and tolerance.
9. Issue a verification receipt that binds artifact manifest, epoch, gate
   outcomes, oracle, proof, replay manifest, replay proof, and audit-chain head.
10. Revalidate the receipt against current controller state before verify,
    export, memory promotion, strategy promotion, or rollback-sensitive use.

Any missing dependency, unknown binding, malformed value, digest drift, wrong
gate outcome, failed Open Verify validation, or replay mismatch produces
`INCONCLUSIVE`. A proof file's existence or an old PASS marker is never enough.

## Claims, tests, and constraints

The v1 profile requires exact sets rather than “at least these” sets:

- claims: candidate identity, functional improvement, no regression,
  replayability, and policy compliance;
- tests: hidden evaluation, clean replay, regression, and tamper canary;
- constraints: patch scope, evaluator immutability, network policy, resource
  budget, and held-out isolation.

Unexpected or omitted IDs fail schema/profile validation. Raw evidence paths must
resolve inside the proof root and match their sealed SHA-256 and byte size.

## Verification receipt

The verification receipt is controller authority, not candidate output. It is
stored under `.autorsi/receipts/`, names one candidate, and links the exact proof
and replay artifacts. The receipt is re-derived against `state.json`, the active
strategy snapshot, frozen parent artifacts, gate list, expected score/progress,
and controller Open Verify audit prefix.

```bash
autorsi verify WORKSPACE --candidate ID
autorsi replay WORKSPACE --candidate ID
```

Replay creates a new replay proof referencing the original proof hash. It
validates reproducibility of the frozen artifact and evaluator; it does not show
that a model would generate the same patch again.

## Provenance and limitations

The bundled Open Verify v0.1.0 source/schema is preserved under Apache-2.0 with
license, notice, source archive digest, and provenance in
`vendor/open-verify/` and packaged resources. AutoRSI's stricter profile and
controller receipt are project-specific layers; they are not upstream Open
Verify features.

Version 0.1 uses local keyless evidence and a hash-linked controller audit. It
does not claim remote attestation, a public transparency service, or signer
identity. Anyone with controller-level filesystem authority can replace the
whole workspace; release and deployment security must protect that boundary.
