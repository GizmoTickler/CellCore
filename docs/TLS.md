# TLS, ACME Certificates & Crypto Provider

`cellcored` terminates HTTPS directly on `:443` (with `:80` serving HTTP-01 ACME challenges and redirecting all other requests to `https://`) in-process with zero external reverse proxy.

## Transport & Certificate Defaults

| Property | Configuration |
|---|---|
| Protocols | HTTP/2 + HTTP/1.1 over TLS 1.3 and TLS 1.2 (`rustls` 0.23, `ring` provider) |
| Key exchange | X25519 preferred, then secp256r1 (P-256), then secp384r1 (P-384) |
| Session resumption | TLS 1.3 stateless session tickets (`rustls::crypto::ring::Ticketer`, in-memory key rotation) |
| Default ACME certificate key | ECDSA **P-384** (`p384`, SHA-384 CSR); ECDSA P-256 (`p256`) optional |
| Self-signed bootstrap fallback | ECDSA P-384, SHA-384 signature, generated atomically at first start (`/etc/cellcore/tls/{cert,key}.pem`) |
| Active ACME certificate store | `/etc/ssl/acme/fullchain.pem` (`0644`) + `/etc/ssl/acme/privkey.pem` (`0600`), hot-reloaded in-process with zero daemon restart |
| Default ACME issuer | Google Trust Services (`google`), with External Account Binding (EAB) |

X25519 handles ephemeral key agreement on the Cortex-A55 cores, while the ECDSA certificate key signs once per full handshake.

### Certificate Key Type (`p384` vs `p256`)

`keyType` in `/etc/cellcore/acme.json` selects the private key generated for the certificate CSR:

| `keyType` | Curve | CSR Digest | Median Full TLS 1.3 Handshake (Cortex-A55) | Median Resumed Handshake |
|---|---|---|---|---|
| `p384` (default) | `secp384r1` | SHA-384 | `10.2 ms` | `5.6 ms` |
| `p256` | `prime256v1` | SHA-256 | `6.4 ms` | `5.4 ms` |

```sh
PUT /api/v1/system/acme     { "keyType": "p384", ... }
cellctl acme config --key-type p384 ...
```

The **ACME account key** is always ECDSA P-256 (`ES256`, accepted universally across RFC 8555 CAs), so EAB account registration works identically regardless of certificate `keyType`.

---

## Supported ACME Issuers & EAB

| `issuer` | ACME v2 Directory | EAB |
|---|---|---|
| `google` (default) | `https://dv.acme-v02.api.pki.goog/directory` | Required |
| `google_staging` | `https://dv.acme-v02.test-api.pki.goog/directory` | Required |
| `letsencrypt` | `https://acme-v02.api.letsencrypt.org/directory` | Not used |
| `letsencrypt_staging` | `https://acme-staging-v02.api.letsencrypt.org/directory` | Not used |
| `zerossl` | `https://acme.zerossl.com/v2/DV90` | Required |
| `custom` | User-supplied `https://` `directoryUrl` (`<= 256` chars) | Optional |

When an issuer requires EAB, `cellcored` fails closed before contacting the CA if `eabKid` or `eabHmacKey` is missing. Once the ACME account key is registered and stored under `/etc/cellcore/acme/` (`0600`), renewals use that account key directly. `eabHmacKey` is write-only (`GET /api/v1/system/acme` exposes only `hasEabHmacKey: bool`).

---

## Validation Modes: 10 Native DNS-01 Providers & SSRF-Guarded HTTP-01

### Native DNS-01 Providers (`crates/cellcored/src/acme/dns.rs`)

DNS-01 challenges work behind carrier CGNAT, private APN slices, and `wan-mgmt-lock` default-deny firewalls without opening port `:80` on the cellular WAN. All 10 providers run natively with zero external shell scripts:

| `--dns-provider` / JSON `dnsProvider` | Backend Mechanism |
|---|---|
| `zonecore` | **ZoneCore** authoritative DDI appliance REST API (`_acme-challenge.<fqdn>` TXT present & deterministic cleanup) |
| `cloudflare` | Cloudflare Zones DNS v4 API (scoped Zone DNS Edit token) |
| `route53` | AWS Route 53 signed SigV4 XML REST API |
| `digitalocean` | DigitalOcean Domains v2 API |
| `hetzner` | Hetzner DNS / Cloud DNS API |
| `porkbun` | Porkbun v3 DNS JSON API |
| `duckdns` | DuckDNS TXT token endpoint |
| `desec` | deSEC RRset v1 REST API |
| `rfc2136` | Pure-Rust UDP/TCP DNS UPDATE wire framing + HMAC-SHA256 TSIG (Knot DNS, BIND, PowerDNS) |
| `webhook` | Authenticated HTTPS `POST` / `DELETE` JSON webhook |

DNS provider credentials are persisted `0600` in `/etc/cellcore/acme.json` and redacted on every `GET` response. Through the API, changing where a self-hosted provider's credential is sent (address, TLS name, or CA) requires sending the credential again ([`API.md`](API.md)).

```sh
cellctl acme config \
  --issuer google \
  --eab-kid "<kid>" --eab-hmac "<hmac>" \
  --domains modem.example.net \
  --validation dns-01 \
  --dns-provider zonecore \
  --dns-cred ZONECORE_URL=https://ddi.example.net \
  --dns-cred ZONECORE_TOKEN="<scoped-token>"
cellctl acme issue
```

### HTTP-01 & Anti-SSRF Preflight Guard

When `validation: "http-01"` is selected, `:80` answers `/.well-known/acme-challenge/<token>` from an in-memory challenge map (`^[A-Za-z0-9_-]{1,128}$`). Before running any HTTP-01 preflight self-check, `is_forbidden_http01_ip` resolves the target hostname and **rejects non-public addresses** to prevent internal SSRF probing:

- Loopback (`127.0.0.0/8`, `::1`), unspecified, broadcast, and multicast
- RFC 1918 private IPv4 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`)
- Carrier-grade NAT (`100.64.0.0/10`) and link-local (`169.254.0.0/16`, `fe80::/10`)
- IPv6 Unique Local Addresses (`fc00::/7`) and IPv4-mapped IPv6 equivalents (`::ffff:...`)

Split-horizon domains that resolve to any private/CGNAT address alongside a public IP are also rejected for HTTP-01; use DNS-01 (e.g. `zonecore`, `cloudflare`, or `rfc2136`) instead.

---

## Security Audit Checks

`GET /api/v1/security/audit` (`cellctl security audit`) verifies:

| Check ID | Pass | Warn | Fail |
|---|---|---|---|
| `tls_key` | ECDSA (`P-384` / `P-256`) or Ed25519 certificate key | RSA certificate key (re-issue with `p384` or `p256`) | — |
| `root_hash` | `/etc/shadow` root hash uses `$6$` (SHA-512 crypt) or account is locked | Legacy `$1$` (MD5) or `$5$` hash (upgraded automatically to `$6$` on next root web login) | Empty root password |

---

## Crypto Provider (`ring`) & Static Musl Build

`cellcored` uses `rustls` with `ring` rather than `aws-lc-rs`: on Cortex-A55 hardware (`aarch64-unknown-linux-musl`), interleaved A/B benchmarks showed `ring` completing full P-384 TLS 1.3 handshakes ~1 ms faster (`11.6 ms` vs `12.7 ms` median) in a ~0.5 MB smaller static binary while cross-compiling cleanly with `clang` + `llvm-ar` + `rust-lld` and zero external musl C sysroot headers.

```sh
cargo build --release --target aarch64-unknown-linux-musl --locked -p cellcored
```

PEM parsing uses `rustls_pki_types::pem::PemObject` directly (no `rustls-pemfile` dependency).
