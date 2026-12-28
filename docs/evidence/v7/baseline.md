# V7-00: v6 baseline, 27 December 2026

**Blocked for qualification.** No new collectors until measured headroom exists.
Base: 6.2.1-1, `d93e00dd1cd802fde1f46a32c360ab95d562bb5d`, Linux,
Rust 1.100.1, locked dependencies. The isolated changes are tests, fixtures,
CI and evidence only. No daemon, UI, release profile or package changes.

## Measurements and checks

- AArch64 musl release: 10,882,552 bytes, static and stripped.
  The historical size gate passed with 127,496 bytes remaining against
  11,010,048. The revised 12,582,912-byte ceiling leaves 1,700,360 bytes
  for this v6 baseline, not necessarily for later integration builds.
  The build started before test-only edits finished. Its SHA-256 matches
  the shipped IPK daemon exactly (zero byte delta):
  `8609a0dfeec12ec8544cd7cb45c8eceb8babd091dd8f46528de0214d5e67b04a`.
- `npm ci`, runtime audit (high), 93/93 frontend tests and build passed.
  `rl_stage_package` produced 57 regular files in `/www`, 422,033 bytes
  (sum of file lengths, not disk blocks), matching the published package.
  The original strict 400 KiB check missed by 12,434 bytes. It has been
  superseded by the inclusive 640 KiB v7 staged web budget, leaving 233,327 bytes.
  Strict qualification exited 1 on web size; the separate CI checks
  passed, with a v6 warning. No staged source maps were detected.
- Eight synthetic scenarios, 12 frames. The negative test rejects a stale
  generation on NAT to passthrough. The initial missing manifest failed.
  Version consistency and stale-name checks passed.
- Locked Rust checks: 2/2 focused tests passed on two runs; workspace
  1,105 passed, 0 failed, 7 existing ignores (LAN DHCP/RA, IP passthrough
  offload, live eSIM and M-Lab, two SSH helpers). No required case skipped.
  Clippy, all workspace targets with warnings denied, passed. Cached reads
  counted zero additional AT commands and zero mock tool invocations.
- Release tests 93/93, install 92/92, flash/bootstrap 56/56, feed tools 9/9.
  The first release fixture run could not use the global Git signer; the
  successful fixture-only retry used `GIT_CONFIG_GLOBAL=/dev/null`. No
  signing configuration was changed. Shell syntax passed; ShellCheck was
  not installed.

Run `bash scripts/tests/test-v7-baseline.sh` after both builds for strict
qualification. In split CI jobs, `--daemon` checks the real executable and
manifest, and `--web` uses a placeholder executable only to stage
the real frontend. The revised gates fail above 12,582,912 daemon bytes
or 655,360 staged web bytes. Run `--limits` to check both inclusive
boundaries and the next byte. Both artifact modes validate
the manifest. The Rust job exercises the cached contracts in the workspace suite.

## What the fixtures mean

`offset_ms` is monotonic within a synthetic scenario. Generation changes
discard old probes. `legacy` is v6 native IPv4 usability, shared by the
router and Prometheus. Connected with no probe still returns 1. This is
not evidence of usable service. `service` describes a separate expectation
at the stated vantage, not a measured v7 result. For example, a passing IP
probe coexists with failed DNS; the old NAT probe says nothing about
the downstream client after passthrough. No customer traces were captured.

The cached checks use the test modem, sandbox command shims, CLI parsing
and daemon IPC, and in-process API routes. They do not trace arbitrary
system calls or run an installed CLI. Paused time checks initial delivery
and idle SSE keep-alive, not end-to-end change latency on hardware.

## Hardware worksheet: staging memory in progress; controlled load pending

Production reference: mgateway1 via stored VictoriaMetrics data. Passive mgateway0 memory sampling is staging-only. No radio trials or deployments.
After authorization, verify staging first; mgateway0 has a SIM but no active plan. Its results are not carrier
evidence. Before any subsequent live-SIM work verify primary fiber, rescue
and configuration backups. Preserve USB/ADB and pending restorations,
follow [radio safety](../../SAFETY.md), and verify bearer and Route10
failover at exit. Stay within 40 speed tests per day. No radio changes are
required for this worksheet.

### Partial staging observation, not qualification

Existing local passive samples for mgateway0, 6.2.1-1, 2026-12-27
17:27:12–21:42:12 UTC: 52 consecutive five-minute slots (0–51),
104 successful rows. Two distinct, stable process identities matched
the name cellcored in every slot. Do not pool those rows as 104 time
samples or assume a constant thread count identifies a process.
The larger process had RssAnon min/median/nearest-rank p95/max of
3,740/3,788/3,820/3,824 KiB, first 3,764 and last 3,820 KiB. The other
was 4 KiB throughout. Group by boot, PID and start ticks before computing
trends. No conclusion on leaks, a full day, live service or v7 follows
from this partial staging window. No new collection was started.

| 24-hour window | Idle | Controlled load |
| --- | --- | --- |
| Authorization, revision, UTC start/end, workload, vantage | pending | pending |
| Steady and peak RssAnon (KiB), trend | pending | pending |
| Flash bytes written, start/end and delta | pending | pending |
| Network RX/TX bytes by interface, start/end and delta | pending | pending |
| Daemon restarts, modem resets, host reboots | pending | pending |
| Cached API, CLI and PHY change latency (ms), n, p50/p95 | pending | pending |
| Additional AT commands and children per cached read | pending | pending |

Sample `/proc/<pid>/status` RssAnon, not VmRSS; steady state must stay
at or below 6,144 KiB without sustained growth. Record counter sources,
sample cadence, resets and gaps; split deltas at resets. Compare matched
idle/load windows and preserve missing measurements as pending, never zero.

Reversal: remove only this baseline's test additions, fixture, script,
workflow steps and evidence. There is no runtime switch or device rollback.
