# CellCore 7.0 release evidence

Run `bash scripts/tests/test-v7-release.sh --self-test` for local negative fixtures.
Run `bash scripts/tests/test-v7-release.sh MANIFEST.json` on a redacted record.
This is a completeness check, not a signer, a device test or authorization.
Never promote from this check alone. Independently verify the reports, the
signed artifacts, the actual last-known-good revision and release approvals.

## Offline byte comparison

Use `bash scripts/tests/test-v7-release.sh --verify-files DIR` on a stable,
private evidence directory. Supply these nonempty regular files directly,
not symlinks. Do not use the build output directory as scratch space.

| File | Expected value |
| --- | --- |
| `manifest.json` | The redacted record below, not the bundle manifest |
| `candidate.ipk` | Exact package bytes identified by `packageSha256` |
| `staging.report`, `live.report`, `rollback.report`, `reliability.report` | Exact redacted report bytes identified by each role's `reportSha256` |

The package itself cannot serve as a report. The validator compares bytes
without interpreting report contents or extracting the package. A match
does not establish authenticity, hardware coverage or permission to ship.
Review the report contents and signed feed independently. Do not substitute
the single-manifest structural check for this comparison.

## Record format

Use a single UTF-8 JSON object of at most 65,536 bytes. Only the following
fields are accepted. Do not include secrets, subscriber IDs or raw logs.

- `evidenceKind`: `hardware`. The internal self-test uses `synthetic` and must fail the normal validator.
- `revision`: full lowercase Git SHA-1. `version`: 7.0.0 with a positive package revision. `rollbackVersion`: older package version including revision. `owner`: redacted operator alias.
- `packageSha256`: lowercase SHA-256 of the candidate package. Each scenario must cite that same candidate, including the rollback test that starts from it.
- `unknowns`: empty array. `unsafeWrites` and `unexplainedRestarts`: integer zero. `observedRestarts`, `monitoringGaps` and `flashWrites`: nonnegative integer counts. Review the underlying records; a count is not an explanation.
- `measurements`: positive integer `daemonBytes`, `webBytes` and `steadyAnonKiB` within the release scorecard limits. Report the maximum qualifying measurement, not an average that hides an overrun.
- `staging`, `live`, `rollback` and `reliability`: objects with `role` equal to their key, `firmware`, `elapsedSeconds` (nonnegative integer metadata, no minimum wait), `packageSha256`, `reportSha256` and `checks`. The checks below must each be JSON true and backed by the identified report.

| Scenario | Required checks |
| --- | --- |
| staging | tls, auth, ui, cli, inactivePlan, usbAdb, memory |
| live | activeBearer, downstreamV4, downstreamV6, route10Restored, serviceVerified |
| rollback | v6Migration, pendingTrialRestart, nMinusOne, accessRestored, pathsRestored |
| reliability | noSim, controllerLoss, management, offload, memoryStable, gapsReviewed, flashReviewed |

Staging with an inactive plan does not establish live service or a physically
absent SIM. Exercise each condition separately. Keep reports outside the
manifest and compare their bytes with the recorded digests before approval.
