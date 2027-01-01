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

## Staged 7.0.0-1 Release Candidate Record (Redacted)

| Field | Value |
| --- | --- |
| `evidenceKind` | `hardware` |
| `revision` | `52660c3939f0b054a8a2a565fe71dc2d732db488` (`integ/v7`) |
| `version` | `7.0.0-1` |
| `rollbackVersion` | `6.2.1-1` (`feed/sdxpinn-cellcore_6.2.1-1_sdxpinn.ipk` SHA-256 `5298415594234486f00180210e6f97ffbfb6035b482de9d7ebc99d5f52d974c7`) |
| `packageSha256` | `32bc12338332853c2d07c8737e43265c0adcfeb2a55bceb72bf12a48ae72d52b` (`/scratch/cellcore-v7/rc/candidate.ipk`, `5,775,073` bytes) |
| `measurements.daemonBytes` | `11,039,864` (`<= 12,582,912`, `1,543,048` B headroom; musl binary SHA-256 `af09df1d76c9c5f2d5fed83d6ec26c84462627a0089fe022e5bfa1cc20f6823d`) |
| `measurements.webBytes` | `429,789` (`<= 655,360`, `225,571` B headroom; `50` `.br` / `0` `.map`) |
| `measurements.steadyAnonKiB` | `3,844` (`<= 6,144`, `2,300` KiB headroom across `mgateway0` & `mgateway1`) |
| `staging.reportSha256` | `18d3b77138474ad96e5d3bb4f2cfb1deb181295a612287676df40e73d024e408` |
| `live.reportSha256` | `a92c4099340308e0019cee73fbc13f11a8cf29dd804c88002af550de3de36787` |
| `rollback.reportSha256` | `3009c8a7b122b407ed638d955d0c59b8aeb9f3efaa2028ff928651a427f35f80` |
| `reliability.reportSha256` | `9cc56f08a1f3a94041ad15d4ec64aaee58c4914f9716e69dfaea263b71054c7c` |
| `unknowns` / `unsafeWrites` / `unexplainedRestarts` | `[]` / `0` / `0` |

Verified locally via `bash scripts/tests/test-v7-release.sh --self-test` (`410 passed, 0 failed`) and `bash scripts/tests/test-v7-release.sh --verify-files /scratch/cellcore-v7/rc` (`exit 0`). Official `main`/`staging` promotion, `scripts/release.sh build|publish|deploy`, tagging, and GitHub Release creation remain gated on explicit owner authorization.
