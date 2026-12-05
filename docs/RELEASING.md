# Releasing CellCore

A release is one signed feed that reaches the QA modem first and production second, through two
different feed URLs. `scripts/release.sh` does the work; this page explains what it checks and
what you do by hand.

| Channel | Branch | Feed URL | Who reads it |
|---|---|---|---|
| staging | `staging` | `https://raw.githubusercontent.com/GizmoTickler/CellCore/staging/feed` | the QA modem only |
| production | `main` | `https://raw.githubusercontent.com/GizmoTickler/CellCore/main/feed` | every installed device, `install.sh`, `bootstrap.sh` |

The QA modem is put on the staging channel once, by changing its feed line (the Software page's
feed editor, or on the device):

```sh
sed -i 's|^src/gz CellCore-repo .*|src/gz CellCore-repo https://raw.githubusercontent.com/GizmoTickler/CellCore/staging/feed|' /etc/opkg/customfeeds.conf
```

Both channels are signed with the same key. A device accepts an index only when it is signed by
the key compiled into its daemon, whichever URL it came from.

## Before you start

1. Bump the version in one ordinary commit on `main`: `crates/cellcored/Cargo.toml`, `Cargo.lock`
   (`cargo check` updates it), `package.json` (and `package-lock.json`),
   `packaging/sdxpinn-cellcore/CONTROL/control` (`<version>-<revision>`), and a `## <version>`
   section in `CHANGELOG.md`. `scripts/ci/check-versions.sh` fails when they disagree.
2. If `install.sh` changed, update its SHA-256 in `README.md` (the same check fails otherwise).
3. If the pinned `cloudflared` should move, follow `feed/PROVENANCE.md` and change
   `PINNED_VERSION` / `PINNED_SHA256` in `crates/cellcored/src/vpn/cloudflared.rs`.
4. Have on the build machine: the Rust toolchain from `rust-toolchain.toml` with the
   `aarch64-unknown-linux-musl` target, Node 22, `python3`, `cargo-deny`, the 1Password CLI signed
   in, and a `usign` you can account for (`feed/PROVENANCE.md`). Both modems' SSH host keys must
   already be in `~/.ssh/known_hosts`; the script never accepts a new host key.

## Steps

```sh
scripts/release.sh build   2.1.2-1
scripts/release.sh publish staging 2.1.2-1
scripts/release.sh deploy  staging 2.1.2-1
scripts/release.sh publish production 2.1.2-1
scripts/release.sh deploy  production 2.1.2-1
```

**`build`** refuses to run unless the tree is clean, the branch is `main`, and all version
statements agree. It then runs `cargo deny` and `npm audit`, the Rust tests and clippy with
`--locked`, the cross build, the shell and feed-tool tests, and the frontend build from
`npm ci`. It reads the version marker out of the cross-compiled binary and stops if that is not
the version being released. `--skip-rust` reuses an existing binary only when it is newer than
every file under `crates/`, `Cargo.lock` and the toolchain files. The package is assembled and the
feed index rebuilt and signed in a scratch directory; `feed/` in the checkout is replaced only
after the new signature verifies, then committed as `release: sdxpinn-cellcore <version>`. Nothing
is pushed. The private key is read from 1Password into a temporary file that is shredded right
after signing.

**`publish staging`** pushes that commit to the `staging` branch and polls the staging URL until
it serves exactly the signed `Packages` and `Packages.sig` (raw.githubusercontent.com caches for
minutes; the wait has a 15 minute deadline).

**`deploy staging`** checks that the QA modem is subscribed to the staging URL, runs
`cellctl upgrade --check && cellctl upgrade --yes` on it and waits until
`cellctl verify --expect-version <version>` passes. The on-device installer has its own health
gate and rolls back by itself; when it does, this step fails.

**`publish production`** first asks the QA modem whether it is healthy on the new version and
refuses if not, then pushes the commit to `main` and waits for the production URL. From this
moment "Check for updates" on any device finds the release.

**`deploy production`** repeats the QA check, then upgrades the production modem and waits for
`cellctl verify --expect-version <version> --expect-wan 1`.

After production is healthy, tag the commit (`git tag -s v<version> && git push origin
v<version>`) and put the `install.sh` SHA-256 that `build` printed into the release notes.

## If something fails

- `build` fails before step 8: nothing in the checkout changed. Fix and run it again.
- `publish` times out: the branch was not pushed or GitHub has not refreshed yet; run it again.
- `deploy staging` fails: the QA modem either refused the upgrade (`cellctl upgrade --check`
  prints why) or rolled back (the OTA card and `/tmp/cellcore/ota-upgrade.json` say `rollback: ok`
  or `rollback: failed`; `rollback: none` means nothing was changed, for example the download
  failed or opkg was busy). "An upgrade is already running" means another upgrade holds
  `/tmp/cellcore/ota.lock` (started from the UI, or an earlier `deploy` still in its health gate);
  wait for it to finish. Production has not seen the release. Fix forward with a new package
  revision (`2.1.2-2`); do not reuse a version that was published.
- To withdraw a release from staging, push the previous release commit to `staging` again.
- To take a unit back to the previous release: the signed index keeps it (N-1) beside the current
  one, so `cellctl upgrade --yes --allow-downgrade --version <N-1>` (or DOWNGRADE in the console)
  installs it verified. The manual abort to 2.1.1 with a staged, hash-checked ipk, and what to clean
  up afterwards, is in [ROLLBACK.md](ROLLBACK.md).
- Signing uses the system `usign`. The checked-in `scripts/feed/usign_x64` is run only when no
  system `usign` is installed, and only if its SHA-256 equals the value pinned in
  `feed/PROVENANCE.md`. Anything else stops the build.

## What CI checks on every push

`.github/workflows/ci-release.yml`: clippy, tests and the aarch64-musl build with `--locked`;
`cargo deny` (advisories, licences, bans, sources; `deny.toml`); `npm ci`, `npm audit` and the
frontend build; shell syntax; version consistency; the stale-name check; the feed-tool,
release-library, installer and flasher/bootstrap tests. The feed signature itself is verified by a
Rust unit test against the pinned key.
