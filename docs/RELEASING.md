# Releasing CellCore

Each CellCore release builds and Ed25519-signs **two distribution artifacts** from the exact same cross-compiled `aarch64-unknown-linux-musl` binary and `.br`-only frontend assets, stages them through the **QA staging channel** first, and promotes them to **production** only after on-device verification passes:

1. **OpenWrt / `opkg` package (`sdxpinn-cellcore_<version>_sdxpinn.ipk`):** Built by `scripts/feed/build_ipk.py` and indexed in `feed/Packages` + `feed/Packages.sig`.
2. **Universal standalone bundle (`cellcore-<version>-aarch64-musl.tar.gz`):** Built by `scripts/feed/build_bundle.py` in deterministic POSIX USTAR format containing `usr/sbin/cellcored`, multi-call CLI symlinks, `.br`-only `www/` assets, multi-init templates (`etc/init.d/cellcored` for OpenWrt `procd`, `etc/systemd/system/cellcored.service` for `systemd`, `etc/init.d/S99cellcored` for Yocto `SysVinit`), `manifest.json`, and its detached `usign` Ed25519 signature `manifest.json.sig`.

| Channel | Branch | Feed URL | Who reads it |
|---|---|---|---|
| `staging` | `staging` | `https://raw.githubusercontent.com/GizmoTickler/CellCore/staging/feed` | QA staging modem only |
| `production` | `main` | `https://raw.githubusercontent.com/GizmoTickler/CellCore/main/feed` | All production devices, `install.sh`, `bootstrap.sh` |

To point a QA modem at the staging channel once:

```sh
sed -i 's|^src/gz CellCore-repo .*|src/gz CellCore-repo https://raw.githubusercontent.com/GizmoTickler/CellCore/staging/feed|' /etc/opkg/customfeeds.conf
```

Both channels are signed with the same Ed25519 key (`14647e6bee9674ba`) compiled into `cellcored`.

---

## Before You Start

1. Bump the version in one commit on `main`:
   - `crates/cellcored/Cargo.toml` and `Cargo.lock` (`7.0.0`)
   - `package.json` and `package-lock.json` (`7.0.0`)
   - `packaging/sdxpinn-cellcore/CONTROL/control` (`7.0.0-1`, `<version>-<revision>`)
   - `## 7.0.0` section in `CHANGELOG.md`
   `scripts/ci/check-versions.sh` fails if any of these disagree.
2. If `install.sh` changed, update its SHA-256 line in `README.md` (`check-versions.sh` enforces an exact match).
3. If the pinned `cloudflared` binary should move, follow `feed/PROVENANCE.md` and update `PINNED_VERSION` / `PINNED_SHA256` in `crates/cellcored/src/vpn/cloudflared.rs`.
4. Ensure your workstation has: the Rust toolchain in `rust-toolchain.toml` (`aarch64-unknown-linux-musl` target) + `clang`/`llvm`, Node 22, `python3`, `cargo-deny`, `gh`, `op` (1Password CLI signed in), `usign` (or the SHA-256-pinned `scripts/feed/usign_x64`), and SSH `known_hosts` entries for your `CELLCORE_STAGING_SSH` and `CELLCORE_PRODUCTION_SSH` targets.

---

## Build, Stage, Verify & Promote

```sh
scripts/release.sh build   7.0.0-1
scripts/release.sh publish staging 7.0.0-1
scripts/release.sh deploy  staging 7.0.0-1
scripts/release.sh publish production 7.0.0-1
scripts/release.sh deploy  production 7.0.0-1
```

- **`build <ver>`:** Refuses unless `HEAD` is clean on `main` and all version declarations match. Runs `cargo deny`, `npm audit`, `cargo test --workspace --locked`, `cargo clippy -- -D warnings`, static `aarch64-unknown-linux-musl` release build, binary version-marker verification, shell/feed/installer/bootstrap tests, `npm test`, and `npm run build` (plus parity gate). Assembles both `sdxpinn-cellcore_<ver>_sdxpinn.ipk` and `cellcore-<ver>-aarch64-musl.tar.gz`, retains the previous **`N-1`** release (`build_feed.py --prune-missing --keep-previous sdxpinn-cellcore --bundle ...`) for verified rollback, signs `Packages.sig` and `manifest.json.sig` using the key streamed from 1Password into an immediately shredded temp file, verifies both signatures against `feed/usign.pub`, swaps `feed/` atomically, and creates one local commit (`release: sdxpinn-cellcore 7.0.0-1`). Nothing is pushed.
- **`publish staging <ver>`:** Pushes the release commit to `staging` and polls the staging feed URL until GitHub raw CDN serves the exact new `Packages` and `Packages.sig`.
- **`deploy staging <ver>`:** Verifies the QA modem subscribes to the staging feed, executes `cellctl upgrade --check && cellctl upgrade --yes`, and waits for `cellctl verify --expect-version 7.0.0-1`. Since 6.0.0 the restart closes the SSH connection the upgrade was started from; the script then also waits for the final record in `/tmp/cellcore/ota-upgrade.json` (backed by the on-device 5-probe health gate).
- **`publish production <ver>`:** Queries the QA modem first and refuses unless it is healthy on `7.0.0-1`, then pushes to `main` and waits for the production feed URL to serve the new signed index.
- **`deploy production <ver>`:** Re-verifies the QA modem, upgrades the production modem, and waits for `cellctl verify --expect-version 7.0.0-1 --expect-wan 1`.

---

## Tagging & Publishing the GitHub Release

Once `main` serves the verified feed and production is healthy, create a signed tag and publish the GitHub Release carrying the complete signed artifact set (`install.sh`, `Packages`, `Packages.sig`, `.ipk`, and universal `.tar.gz`):

```sh
git tag -s v7.0.0-1 -m "CellCore v7.0.0-1"
git push origin v7.0.0-1

gh release create v7.0.0-1 \
  install.sh \
  feed/Packages \
  feed/Packages.sig \
  feed/sdxpinn-cellcore_7.0.0-1_sdxpinn.ipk \
  feed/cellcore-7.0.0-1-aarch64-musl.tar.gz \
  --title "CellCore v7.0.0 (7.0.0-1)" \
  --notes-file /tmp/release-notes-7.0.0-1.md
```

Include the exact `install.sh` SHA-256 printed by `scripts/release.sh build` in the release notes.

---

## Failure Recovery & `N-1` Rollback

- **`build` fails before step 8:** Checkout is untouched; fix the issue and re-run `scripts/release.sh build`.
- **`deploy staging` fails:** Inspect `/tmp/cellcore/ota-upgrade.json` and `/tmp/cellcore/ota-upgrade.log` on the QA modem (`rollback: ok` indicates the 5-probe health gate automatically restored the rescue package/bundle). Never reuse a published version string — fix forward with a new revision (`7.0.0-2`).
- **Verified `N-1` downgrade:** Because `feed/` retains the `N-1` `.ipk` and universal `.tar.gz` alongside the current release, any unit can downgrade cleanly with full Ed25519 + SHA-256 verification:
  ```sh
  cellctl upgrade --yes --allow-downgrade --version <N-1>
  ```
  See **[`docs/ROLLBACK.md`](ROLLBACK.md)** for full feed and standalone `--bundle` rollback procedures.

---

## CI Gates (`.github/workflows/ci-release.yml`)

Every push and pull request runs:
- `cargo test --workspace --locked`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, and `cargo build --release --target aarch64-unknown-linux-musl --locked -p cellcored`
- `cargo deny --locked check advisories licenses bans sources` (`deny.toml`)
- `npm ci`, `npm audit`, `npm test`, `npm run build`, and `node scripts/audit-parity.mjs` (100% API↔UI parity, `wire-contracts.json`, `<= 500 LOC`, `0` centered modals, `<= 640 KiB` `.br`-only flash budget, `<= 12 MiB` daemon binary budget via `scripts/tests/test-v7-baseline.sh --strict`)
- `scripts/ci/check-shell.sh`, `scripts/ci/check-versions.sh`, `scripts/ci/check-stale-names.sh`, `python3 scripts/tests/test_feed_tools.py`, `test-release.sh`, `test-install.sh`, `test-flash-and-bootstrap.sh`, `cargo run --locked -p cellcore-replay -- check tests/fixtures/v7`, and `bash scripts/tests/test-v7-release.sh --self-test`.
