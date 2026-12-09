# AGENTS.md — CellCore

Load skills on demand: **`alta-route10`** (`mgateway0`/`mgateway1`, Alta Control, Route10 failover), **`1password-cli`** (`usign` feed key & credentials). Reference `docs/SAFETY.md` for radio trials and `docs/RELEASING.md` for signed `opkg` feeds. Execute assigned builds, CI checks, staging verification, and signed feed releases end-to-end without stopping early.

## Build & Verify
```bash
export PATH="$HOME/.cargo/bin:$HOME/.local/share/mise/shims:$PATH"
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo build --release --target aarch64-unknown-linux-musl --locked -p cellcored
cargo deny check advisories licenses bans sources
npm audit --omit=dev --audit-level=high && npm test && npm run build
scripts/ci/check-shell.sh && scripts/ci/check-versions.sh && scripts/ci/check-stale-names.sh
python3 scripts/tests/test_feed_tools.py && bash scripts/tests/test-release.sh && bash scripts/tests/test-install.sh && bash scripts/tests/test-flash-and-bootstrap.sh
```

## Embedded `SDX75` (`RM551E-GL`) & Architecture Invariants
- **UBIFS NAND & `~110 MB` RAM Profile**: Static `aarch64-unknown-linux-musl` (`clang` + `llvm-ar`, `--locked` mandatory) running directly on the modem's Cortex-A55. Keep global `[profile.release]` `opt-level = "s"`, `lto = true`, `codegen-units = 1`, `strip = true`, `panic = "abort"` with surgical `opt-level = 3` crate overrides only; never set global `opt-level = 3` (`+2.1 MB` bloat) or swap allocators without on-device flash, RSS, and latency measurements.
- **Zero-AT-Overhead Telemetry & Hygiene**: `/api/v1/metrics` must read cached daemon state and `cellcore_at_latency_seconds_*` histograms without issuing live serial AT commands; `/api/v1/ws` requires matching `Origin: https://<host>`. Never add legacy product names outside `scripts/ci/stale-names.allow`.
- **Keep-or-Revert Radio Safety & Modem Firmware Quirks**: Persist `/etc/cellcore/pending-revert.json` (`partial: true`) **before** any band, RAT, PCI/ARFCN cell-lock, MBN, or radio tuning write inside a daemon keep-or-revert trial (`docs/SAFETY.md`). On `RM551E-GL`: QMI DMS `offline -> reset` (MBN switch) reboots the full SDX75 Linux OS (`boot_id` changes, ~75s to API + ~15s to bearer — empty bearer list right after boot is not link-up); WCDMA is unsupported (`LTE:NR5G` only); `AT+QNWCFG="event_a3_offset"` disable syntax is bare `,0`; persistent NR cell-lock (`save_ctrl=1`) must survive tmpfs LinkWatch bypass across reboot.
- **USB / ADB Recovery**: Never disable USB gadget/UDC or ADB on `mgateway0` or `mgateway1`, and never penalize intentional USB/ADB enablement in `usb_lockdown` audits.
- **Supply Chain & Version Lock**: Keep `<version>-<revision>` identical across all 6 files checked by `scripts/ci/check-versions.sh`, update `README.md` if `install.sh` changes, keep `cloudflared` and GitHub Action SHAs pinned, never reuse a published `<version>-<revision>`, and build/sign feeds exclusively via `scripts/release.sh` (`usign` pubkey `14647e6bee9674ba`, private key via `op read` into shredded tmpfs).
- **Web UI (`Orbital Glass Studio v2`, Flash-Lean)**: `Obsidian Glass` (`#05070D`) Dark + `Ceramic Quartz Glass` (`#EBF0F7`) Light, `Inter` (`tabular-nums`) + `JetBrains Mono`, Floating Top Omnibar + Right Inspector Sheet + Translucent Amber `Keep-or-Revert` Banner (zero centered modals), `<= 500 LOC` per `.tsx`, zero `.map` files, zero external CDN dependencies (offline-capable), lean `.br`/`.gz` precompression.

## Fleet Staging & Live-SIM Guardrails
- **Stage on `mgateway0` (`192.168.228.1`, `staging` feed) First**: `mgateway0` has no active SIM (`CME 906`); verify all system, auth, TLS, and UI changes there first.
- **Live-SIM & Production `mgateway1` (`192.168.224.1`, `main` feed)**: Run carrier-dependent verification (5G bearers, Route10 failover, radio/MBN keep-or-revert, built-in M-Lab NDT7/Cloudflare speedtests within the 40/day cap) and `main` upgrades on `mgateway1` after `mgateway0` passes: confirm primary UXG fiber WAN is UP first, stage `/etc/cellcore-rescue/` + `/etc/cellcore` backup, and leave `mgateway1` with a verified active data bearer and healthy Route10 failover.
