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
| `revision` | `ec786b9f2b5031b6c344b6594db400289804ddae` (`integ/v7`) |
| `version` | `7.0.0-1` |
| `rollbackVersion` | `6.2.1-1` (`feed/sdxpinn-cellcore_6.2.1-1_sdxpinn.ipk` SHA-256 `5298415594234486f00180210e6f97ffbfb6035b482de9d7ebc99d5f52d974c7`) |
| `packageSha256` | `0056bbdd4a5c580a291188f078fde19468a2b2592e6de755ee3a47f855c1e8b9` (`/scratch/cellcore-v7/rc/candidate.ipk`, `5,782,369` bytes) |
| `measurements.daemonBytes` | `11,052,344` (`<= 12,582,912`, `1,530,568` B headroom; musl binary SHA-256 `82615aa1a57fcae815a6faa3cfe762f24a9304e395217dfac0bcfe0b41b1c07b`) |
| `measurements.webBytes` | `429,789` (`<= 655,360`, `225,571` B headroom; `50` `.br` / `0` `.map`) |
| `measurements.steadyAnonKiB` | `3,996` (`<= 6,144`, `2,148` KiB headroom across `mgateway0` & `mgateway1`) |
| `staging.reportSha256` | `e9b2562dfb515578b34b0483d2bae9ee215c158a9100b79250ee5d2418895dc5` |
| `live.reportSha256` | `7a10d282a209025199359f813f70f1047fccfd7b65a42ea45f8995f9a0687127` |
| `rollback.reportSha256` | `7026a14322635a2fe45fa320baa4a23d82f2496eb3828ee097871a795b76454c` |
| `reliability.reportSha256` | `549b926b2e863c5ef4bdc8006e1abc67b98aae704cc3667bf5658f6a74cbebe3` |
| `unknowns` / `unsafeWrites` / `unexplainedRestarts` | `[]` / `0` / `0` |

Verified locally via `bash scripts/tests/test-v7-release.sh --self-test` (`410 passed, 0 failed`) and `bash scripts/tests/test-v7-release.sh --verify-files /scratch/cellcore-v7/rc` (`exit 0`).

## Published Official `7.0.0-1` Release Artifacts (Signed)

| Field | Value |
| --- | --- |
| Release commit (`main` & `staging`) | `686511c1c97eea407d1d38052dda13866db99c31` (signed SSH commit, `release: sdxpinn-cellcore 7.0.0-1`) |
| Signed Git tag & GitHub Release | `v7.0.0-1` — `https://github.com/GizmoTickler/CellCore/releases/tag/v7.0.0-1` |
| Feed signing key (`usign`) | `14647e6bee9674ba` |
| `feed/sdxpinn-cellcore_7.0.0-1_sdxpinn.ipk` | `5,782,466` B, SHA-256 `b54de97a5e7ff676d5cbf5e8493e035eb539ebf148401d14055cd2ad9cdce20a` |
| `feed/cellcore-7.0.0-1-aarch64-musl.tar.gz` | `5,793,055` B, SHA-256 `f47e24d99e10d176be2c6cf58edbda6bd040bafb0af738a510d4a2b553c9c985` |
| `feed/Packages` | `2,726` B, SHA-256 `5e5d8c1e43039bc947a3d8547df3f8c41e4fc429f0ca613dd16b608454253bac` |
| `feed/Packages.sig` | `151` B, SHA-256 `08c26a8b93c594d24b836a8bad0d0513143ebca24e522077fb76ac40ae37e5f0` |
| `install.sh` | `25,487` B, SHA-256 `a1271d13c9a905988c358dfe725d4f40282dd525f6ed5c27f8278b0a67ec2ecc` |
| `N-1` retained rollback package | `6.2.1-1` (`sdxpinn-cellcore_6.2.1-1_sdxpinn.ipk` + `cellcore-6.2.1-1-aarch64-musl.tar.gz`) |
| Live fleet verification | `mgateway0` (`pid=16554`, `RssAnon=3,812 KiB`, `0` idle AT/min, USB/ADB intact); `mgateway1` (`pid=22478`, `wan_up=1` NR5G-SA `n41`, `RssAnon=4,032 KiB`, `0` idle AT/min, USB/ADB intact, Route10 `mwan3 wan online` + `cake=true`) |
