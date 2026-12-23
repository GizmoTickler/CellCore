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
cargo build --locked -p cellcored && CELLCORE_BIN=$PWD/target/debug/cellcored scripts/tests/test-ssh.sh
python3 scripts/tests/test_feed_tools.py && bash scripts/tests/test-release.sh && bash scripts/tests/test-install.sh && bash scripts/tests/test-flash-and-bootstrap.sh
```

## Embedded `SDX75` (`RM551E-GL`) & Architecture Invariants
- **UBIFS NAND & `~110 MB` RAM Profile**: Static `aarch64-unknown-linux-musl` (`clang` + `llvm-ar`, `-mcpu=cortex-a55+crypto -O3` for `ring` C/asm, `--locked` mandatory) running directly on the modem's Cortex-A55. Keep global `[profile.release]` `opt-level = "s"`, `lto = true`, `codegen-units = 1`, `strip = true`, `panic = "abort"` with surgical `opt-level = 3` crate overrides only; never set global `opt-level = 3` (`+2.1 MB` bloat) or swap allocators without on-device flash, RSS, and latency measurements. Keep steady-state working memory `RssAnon <= 6 MiB` (`/proc/<pid>/status`) and look for a leak when it keeps growing over days. `VmRSS` is not a limit: about 9 MiB of it is the binary's own pages, which the kernel can drop, and the binary has its own size budget in CI.
- **Decomposed `v4.0.0` Rust Module Tree**: `crates/cellcored/src/` separates core subsystems into cohesive module directories: `telemetry/`, `dataplane/` (including `dataplane/phy_capacity.rs`), `handlers/`, `firmware_ab/`, `smd/`, `http/`, `qmi/`, `acme/`, `obs/`, `admin/`, `speedtest/`, and `vpn/`. Keep new code in the matching submodule rather than regrowing monoliths.
- **AF_QIPCRTR-First, Zero-AT-Overhead Telemetry & PHY Capacity Contract**: Prefer native binary `AF_QIPCRTR` QMI (`NAS`/`WDS`/`DMS`/`WDA`/`UIM`) and indication push over `/dev/smd11` AT polling (`~0` unwatched idle AT/min). `/api/v1/metrics` and `r10-modem-ctl status` (19 legacy keys + 6 appended PHY/offload keys) must synthesize directly from cached daemon state without issuing live serial AT commands or subprocess forks. Expose real-time PHY ceilings and pre-congestion signals via `GET /api/v1/dataplane/phy-capacity` (JSON) and `GET /api/v1/dataplane/phy-capacity/stream` (SSE). `/api/v1/ws` requires exact scheme + host matching `Origin`. Never add legacy product names outside `scripts/ci/stale-names.allow`.
- **Standalone `.br`-Only `/www` Packaging**: `scripts/precompress-dist.mjs` and `rl_stage_package` ship `.br`-only static assets in `/www` (omitting redundant raw `.js`/`.css`/`.svg`/`.json`/`.webmanifest` originals and `.gz` duplicates when a `.br` sibling exists; `login.html` and `< 256 B` files stay uncompressed). `StaticCache` serves `.br` zero-copy and lazily decompresses with a bounded cap for non-`br` clients.
- **Keep-or-Revert Radio Safety & Modem Firmware Quirks**: Persist `/etc/cellcore/pending-revert.json` (`partial: true`) **before** any band, RAT, PCI/ARFCN cell-lock, MBN, or radio tuning write inside a daemon keep-or-revert trial (`docs/SAFETY.md`). On `RM551E-GL`: QMI DMS `offline -> reset` (MBN switch) reboots the full SDX75 Linux OS (`boot_id` changes, ~75s to API + ~15s to bearer — empty bearer list right after boot is not link-up); WCDMA is unsupported (`LTE:NR5G` only); `AT+QNWCFG="event_a3_offset"` disable syntax is bare `,0`; persistent NR cell-lock (`save_ctrl=1`) must survive tmpfs LinkWatch bypass across reboot.
- **USB / ADB Recovery**: Never disable USB gadget/UDC or ADB on `mgateway0` or `mgateway1`, and never penalize intentional USB/ADB enablement in `usb_lockdown` audits.
- **Supply Chain & Version Lock**: Keep `<version>-<revision>` identical across all 6 files checked by `scripts/ci/check-versions.sh`, update `README.md` if `install.sh` changes, keep `cloudflared` and GitHub Action SHAs pinned, never reuse a published `<version>-<revision>`, and build/sign feeds exclusively via `scripts/release.sh` (`usign` pubkey `14647e6bee9674ba`, private key via `op read` into shredded tmpfs).
- **Web UI (`Orbital Glass Studio v2`, Flash-Lean)**: `Obsidian Glass` (`#05070D`) Dark + `Ceramic Quartz Glass` (`#EBF0F7`) Light, `Inter` (`tabular-nums`) + `JetBrains Mono`, Floating Top Omnibar + Right Inspector Sheet + Translucent Amber `Keep-or-Revert` Banner (zero centered modals), `<= 500 LOC` per `.tsx`, zero `.map` files, zero external CDN dependencies (offline-capable), standalone `.br`-only precompression.

## Fleet Staging & Live-SIM Guardrails
- **Stage on `mgateway0` (`192.168.228.1`, `staging` feed) First**: `mgateway0` has no active SIM (`CME 906`); verify all system, auth, TLS, and UI changes there first.
- **Live-SIM & Production `mgateway1` (`192.168.224.1`, `main` feed)**: Run carrier-dependent verification (5G bearers, Route10 failover, radio/MBN keep-or-revert, built-in M-Lab NDT7/Cloudflare speedtests within the 40/day cap) and `main` upgrades on `mgateway1` after `mgateway0` passes: confirm primary UXG fiber WAN is UP first, stage `/etc/cellcore-rescue/` + `/etc/cellcore` backup, and leave `mgateway1` with a verified active data bearer and healthy Route10 failover.
