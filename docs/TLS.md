# TLS, certificates and the crypto provider

## What the daemon serves

| | |
|---|---|
| Protocols | TLS 1.3 and TLS 1.2 (rustls 0.23) |
| Key exchange | X25519 first, then P-256, then P-384 (the ring provider's default order) |
| Resumption | TLS 1.3 session tickets (rustls `Ticketer`, keys rotated in memory) |
| Certificate key | ECDSA **P-384** by default, ECDSA P-256 on request |
| Self-signed fallback | ECDSA P-384, SHA-384 signature, generated at first start |
| Default ACME issuer | Google Trust Services, with External Account Binding |

X25519 is preferred because it is the cheapest key exchange on the modem's
Cortex-A55 and every current browser offers it first. The certificate key only
signs the handshake once per full handshake; resumed connections do not use it.

## Certificate key type

`keyType` in the ACME configuration selects the key the daemon generates for
the certificate (and for its CSR):

| `keyType` | Key | CSR digest |
|---|---|---|
| `p384` (default) | ECDSA secp384r1 | SHA-384 |
| `p256` | ECDSA prime256v1 | SHA-256 |

```
PUT /api/v1/system/acme     { "keyType": "p256", ... }
cellctl acme config --key-type p256 ...
```

`GET /api/v1/system/acme` returns `keyType` and `requiresEab`; the active
certificate block reports the key type actually installed (`activeCert.keyType`,
for example `ECDSA P-384` or `RSA-2048`). A key type change takes effect at
the next issuance or renewal; the installed certificate is not replaced by
changing the setting alone.

The **ACME account key** is always P-256 (ES256 is the one JWS algorithm every
ACME CA accepts). External Account Binding signs that account key, so EAB is
the same whichever certificate key is chosen.

A configuration file written by an earlier build has no `keyType`; it reads as
`p384`, so the next renewal moves that gateway to P-384. Its issuer is kept as
stored.

### What P-384 costs

Measured on the staging FM551E-GL (Cortex-A55), from a LAN host, 30 full and
30 resumed TLS 1.3 handshakes each, self-signed certificate, ring provider:

| Certificate key | Full handshake (median) | Resumed (median) |
|---|---|---|
| P-256 | 6.4 ms | 5.4 ms |
| P-384 | 10.2 ms | 5.6 ms |

A full handshake happens once per browser session (HTTP/2 keeps one
connection; reconnects resume with a ticket), so the difference is a few
milliseconds at login. Choose `p256` where that matters more than the larger
key.

## Issuers and EAB

| `issuer` | Directory | EAB |
|---|---|---|
| `google` (default) | `https://dv.acme-v02.api.pki.goog/directory` | required |
| `google-staging` | `https://dv.acme-v02.test-api.pki.goog/directory` | required |
| `zerossl` | ZeroSSL | required |
| `letsencrypt`, `letsencrypt-staging` | Let's Encrypt | not used |
| `custom` | `directoryUrl` | optional |

For an issuer that requires EAB, issuance is refused before any request to the
CA when `eabKid` or `eabHmacKey` is missing. A Google EAB key is created with
`gcloud publicca external-account-keys create`; it can register **one** ACME
account and expires seven days after creation if unused. The daemon stores the
account key it registered, so the EAB key is needed only for the first
issuance. The HMAC key is never returned by the API (`hasEabHmacKey` says
whether one is stored).

## Security audit

`GET /api/v1/security/audit` (and `cellctl security audit`) includes:

| Check id | Pass | Warn | Fail |
|---|---|---|---|
| `tls_key` | ECDSA or Ed25519 certificate key | RSA key (slow to sign on this CPU; re-issue with `p384` or `p256`), or a key that cannot be read | |
| `root_hash` | root's `/etc/shadow` hash is `$6$` (SHA-512 crypt), or the account is locked | `$1$` (MD5), `$5$`, another scheme, or no entry | empty password |

A `$1$` hash is upgraded to `$6$` the next time root signs in to the web UI
with the correct password.

## Crypto provider: ring

The daemon uses rustls with the **ring** provider.

aws-lc-rs was the alternative. It is the rustls default and its P-384 is
generally faster than ring's on aarch64. It was not adopted in this release
because it could not be built and measured for this target in the
development environment: `aws-lc-sys` compiles a large C library and needs C
library headers for `aarch64-unknown-linux-musl` (a musl cross toolchain or a
musl sysroot), which ring does not. Without a build there is no measurement on
the modem, and a provider change without one would be a guess. The numbers
above are therefore ring only.

To revisit: install an aarch64 musl cross toolchain (for example
`musl.cc`'s `aarch64-linux-musl-cross`, or a sysroot built from the musl
source), point `CC_aarch64_unknown_linux_musl` / `AR_aarch64_unknown_linux_musl`
at it, switch the `ring` feature of `rustls` and `tokio-rustls` to
`aws_lc_rs` (and the provider in `http.rs`), and repeat the handshake
measurement on staging. Adopt it only if the full handshake with a P-384
certificate is measurably faster and the binary still builds on the CI
runner.

## Building

ring compiles C and assembly for the target. clang cross-compiles it; no musl
gcc toolchain and no libc headers are needed.

| Where | Packages | Environment |
|---|---|---|
| Developer machine | `clang`, `llvm` (for `llvm-ar`), the Rust toolchain in `rust-toolchain.toml` with the `aarch64-unknown-linux-musl` target | none: `.cargo/config.toml` sets `CC_aarch64_unknown_linux_musl=clang`, `AR_aarch64_unknown_linux_musl=llvm-ar`, `CFLAGS_aarch64_unknown_linux_musl=--target=aarch64-unknown-linux-musl` |
| GitHub Actions `ubuntu-latest` | `sudo apt-get install -y --no-install-recommends clang llvm` (the "Install the C toolchain for ring" step in `.github/workflows/ci-release.yml`) | same, from `.cargo/config.toml` |

```
cargo build --release --target aarch64-unknown-linux-musl -p cellcored
```

The link step uses the self-contained `rust-lld`; nothing else from the host
is linked in.

PEM files are parsed with `rustls_pki_types::pem::PemObject`; the unmaintained
`rustls-pemfile` crate is no longer a dependency.
