# mgateway0 | CellCore v7 hardware preflight

27 December 2026, 17:37–17:38 EST. One-time owner-directed read-only
comparison on the staging unit. This is not an installation, runtime
qualification or new permission for unattended gateway access.

## Observed platform

| Check | Evidence | Interpretation |
| --- | --- | --- |
| Platform | OpenWrt 23.05.4; target RM551E-GL; Linux 5.15.170-perf aarch64 | Live platform differs from older staging inventory. The target string is not independent confirmation of the physical SKU. |
| CPU | Four ARM implementer 0x41, part 0xd05 cores; all report aes, sha2, crc32 and atomics | Matches the explicit Cortex-A55 build feature requirements, including LSE. |
| Package | Distribution reports aarch64_cortex-a53; installed sdxpinn-cellcore 6.2.1-1 uses sdxpinn | Do not infer CPU capability from the distribution label. Retain package architecture and verify the eventual signed package independently. |
| Transport | QIPCRTR registered; CONFIG_QRTR, QRTR_SMD, QRTR_MHI and QCOM_QMI_HELPERS built in; /dev/smd11 present | Missing /sys/bus/qrtr is not proof of missing protocol support. No QMI transaction exercised. |
| Data plane | rmnet_ipa0 plus rmnet_data1, rmnet_data15 and rmnet_data16; no rmnet_data0 | Native path resolves links by configuration and mux and can create a link. No mux binding, new link or bearer tested. Do not assume a hard-coded interface. |
| Resources | Kernel page 4 KiB; 610,960 KiB total, 365,856 KiB available; overlay 171,468 KiB free, tmpfs 304,944 KiB free | Instantaneous capacity, not peak upgrade or runtime use. No change to release budgets. |

## Artifact and limits

Local intermediate static stripped ELF64 AArch64 little-endian binary
100c450466f1b882ebdf6b300cee0730adcfc3bdc835e04380b71c270e466bd7
was 10,913,960 bytes. No dynamic loader or dynamic segment, four load
segments with matching virtual address and file offset modulo 4096.
The installed daemon is 10,882,552 bytes. The compared artifact predates
mode fencing and SIM parsing changes. Repeat against the immutable candidate.

Existing passive baseline through 22:37 UTC: 63 sample slots, no recorded
errors, two process identities, maximum per-process RssAnon 3,836 KiB on
6.2.1-1. Neither this measurement nor memory available is a v7 RSS result.

## Remaining evidence

Separate authorization is required before transferring or executing a
candidate. Verify signed package acceptance, startup, resource peaks, cached
API parity, QRTR service discovery, actual mux selection, USB/ADB retention,
recovery and rollback. This SIM has no active plan: live service and failover
belong on mgateway1 after staging passes and production prerequisites are met.
No gateway writes, user traffic tests, radio commands or restarts were made.
