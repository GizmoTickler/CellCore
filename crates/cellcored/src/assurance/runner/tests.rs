use super::super::budget::FileJournal;
use super::*;
use crate::paths::TestSandbox;
use cellcore_model::{Family, Generation};
use std::{cell::Cell, net::SocketAddr};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

const DAY: u64 = 86_400_000;

#[tokio::test]
async fn v7_03_closed_issuer_or_changed_quote_never_debits_ledger() {
    let sb = TestSandbox::new("permit_rejected");
    let mut owner = ledger(&sb, 32768);
    let roots = rustls::RootCertStore::empty();
    let p = profile("192.0.2.1:53".parse().unwrap(), Check::Dns);
    let mut schedule = Schedule::default();
    schedule.configure(0, 1, &[p.approval]).unwrap();
    for (i, bytes) in [None, Some(32767), Some(32769)].into_iter().enumerate() {
        let (issuer, revoked) = tokio::sync::watch::channel(());
        let _live = bytes.map(|_| issuer);
        let result = scheduled(
            &mut schedule,
            &mut owner,
            |_| Some(p),
            |_| Some(32768),
            |_| {
                Some(WirePermit {
                    profile: p,
                    bytes: bytes.unwrap_or(32768),
                    revoked,
                })
            },
            || DAY + i as u64,
            &roots,
        )
        .await;
        assert_eq!(result, Ok(Verdict::Unverified));
        assert!(owner.is_some());
        assert!(!sb.root.join("assurance-budget.v1").exists());
    }
}

// Private namespace only. A committed checkpoint is a deterministic barrier
// between the first quote and pre-send revalidation. No external traffic.
async fn changed_bound_after_commit(addr: &str) {
    let udp = UdpSocket::bind(addr).await.unwrap();
    let mut p = profile(udp.local_addr().unwrap(), Check::Dns);
    p.approval.deadline_ms = 100;
    let roots = rustls::RootCertStore::empty();
    for after in [None, Some(32769), Some(32767)] {
        let sb = TestSandbox::new("repriced");
        let file = sb.root.join("assurance-budget.v1");
        let mut owner = ledger(&sb, 32768);
        let mut schedule = Schedule::default();
        schedule.configure(0, 1, &[p.approval]).unwrap();
        let (_issuer, revoked) = tokio::sync::watch::channel(());
        let result = scheduled(
            &mut schedule,
            &mut owner,
            |_| Some(p),
            |_| if file.exists() { after } else { Some(32768) },
            |_| {
                Some(WirePermit {
                    profile: p,
                    bytes: 32768,
                    revoked,
                })
            },
            || DAY,
            &roots,
        )
        .await;
        assert!(file.exists());
        assert_eq!(result, Ok(Verdict::Unverified));
        assert!(
            tokio::time::timeout(Duration::from_millis(30), udp.recv_from(&mut [0; 512]))
                .await
                .is_err(),
            "stale cost permitted a datagram after durable admission"
        );
        assert_eq!(
            owner
                .as_mut()
                .unwrap()
                .admit(DAY, Some(p.approval), p.approval.target, Some(p.path)),
            Err(Denied::Budget)
        );
    }
}

#[tokio::test]
async fn v7_03_scheduled_requires_current_profile_and_live_reservation() {
    let sb = TestSandbox::new("scheduled_refusal");
    let mut l = ledger(&sb, 65536);
    let roots = rustls::RootCertStore::empty();
    let p = profile("192.0.2.1:53".parse().unwrap(), Check::Dns);
    let mut schedule = Schedule::default();
    schedule.configure(0, 1, &[p.approval]).unwrap();
    let mut stale = p;
    stale.path.generation.bearer += 1;
    let mut changed = p;
    changed.approval.deadline_ms -= 1;
    for (i, candidate) in [
        stale,
        changed,
        Profile {
            name: "other.example",
            ..p
        },
        p,
    ]
    .into_iter()
    .enumerate()
    {
        let (tx, rx) = tokio::sync::watch::channel(());
        if candidate == p {
            tx.send(()).unwrap();
        }
        let mut permit = Some(WirePermit {
            profile: candidate,
            bytes: p.approval.wire_bytes,
            revoked: rx,
        });
        let outcome = scheduled(
            &mut schedule,
            &mut l,
            |_| Some(p),
            |_| Some(p.approval.wire_bytes),
            |_| permit.take(),
            || DAY + i as u64,
            &roots,
        )
        .await;
        assert_eq!(outcome, Ok(Verdict::Unverified));
        assert!(l.is_some());
        assert!(!sb.root.join("assurance-budget.v1").exists());
    }
    schedule.configure(2 * DAY, 1, &[p.approval]).unwrap();
    for (i, cost) in [None, Some(0), Some(p.approval.wire_bytes + 1)]
        .into_iter()
        .enumerate()
    {
        assert_eq!(
            scheduled(
                &mut schedule,
                &mut l,
                |_| Some(p),
                |_| cost,
                |_| panic!("no reservation without a bound"),
                || 2 * DAY + 1 + i as u64,
                &roots
            )
            .await,
            Ok(Verdict::Unverified)
        );
    }
}

fn profile(peer: SocketAddr, check: Check) -> Profile<'static> {
    let path = Path {
        generation: Generation {
            boot_epoch: 1,
            sim: 1,
            bearer: 1,
            mode: 1,
        },
        family: if peer.is_ipv4() {
            Family::V4
        } else {
            Family::V6
        },
        interface: 1,
    };
    let target = Target {
        profile: 1,
        peer,
        interface: 1,
        check,
    };
    Profile {
        approval: Approval {
            target,
            deadline_ms: 3000,
            response_bytes: 512,
            wire_bytes: 32768,
        },
        path,
        name: "check.example",
        device: "lo",
    }
}

fn ledger(sb: &TestSandbox, limit: u64) -> Option<Ledger<FileJournal>> {
    Some(
        Ledger::restore(
            0,
            limit,
            FileJournal::lock_budget_directory(&sb.root).unwrap(),
        )
        .unwrap(),
    )
}

#[tokio::test]
async fn v7_03_runner_declines_before_io_if_profile_or_clock_changes() {
    let sb = TestSandbox::new("runner_refusal");
    let mut l = ledger(&sb, 65536);
    let roots = rustls::RootCertStore::empty();
    let p = profile("192.0.2.1:443".parse().unwrap(), Check::HttpsHead);
    let target = p.approval.target;
    assert_eq!(
        run(&mut l, target, || None, || DAY, &roots).await,
        Err(Denied::Disabled)
    );
    for bad in [
        "check.example:443",
        "user@check.example",
        "check.example/path",
        "bad\r\nX: y",
        "127.0.0.1",
        "a..b",
    ] {
        assert_eq!(
            run(
                &mut l,
                target,
                || Some(Profile { name: bad, ..p }),
                || DAY,
                &roots
            )
            .await,
            Err(Denied::NoPath)
        );
    }
    assert_eq!(
        run(
            &mut l,
            Target {
                profile: 9,
                ..target
            },
            || Some(p),
            || DAY,
            &roots
        )
        .await,
        Err(Denied::NotApproved)
    );
    assert_eq!(
        run(&mut l, target, || Some(p), || DAY, &roots).await,
        Err(Denied::Disabled)
    );
    assert!(!sb.root.join("assurance-budget.v1").exists());
    let p = profile("192.0.2.1:53".parse().unwrap(), Check::Dns);
    let target = p.approval.target;
    let first = Cell::new(true);
    let lookup = || first.replace(false).then_some(p);
    assert_eq!(
        run(&mut l, target, lookup, || DAY, &roots).await,
        Ok(Verdict::Unverified)
    );
    let clock = Cell::new(DAY);
    assert_eq!(
        run(
            &mut l,
            target,
            || Some(p),
            || clock.replace(DAY + 3000),
            &roots
        )
        .await,
        Ok(Verdict::Unverified)
    );
    assert_eq!(
        run(&mut l, target, || Some(p), || DAY + 3001, &roots).await,
        Err(Denied::Budget)
    );
}

#[tokio::test]
async fn v7_03_duplex_cap_counts_both_directions() {
    let (stream, mut peer) = tokio::io::duplex(32);
    let mut io = Capped { stream, left: 5 };
    io.write_all(b"abc").await.unwrap();
    peer.write_all(b"abcdef").await.unwrap();
    let mut data = [0; 8];
    assert_eq!(io.read(&mut data).await.unwrap(), 2);
    assert_eq!(&data[..2], b"ab");
    assert!(io.read(&mut data).await.is_err());
    assert!(io.write_all(b"x").await.is_err());
}

async fn head_response(response: &[u8], limit: u32) -> Option<bool> {
    let (client, mut peer) = tokio::io::duplex(2048);
    let mut p = profile("192.0.2.1:443".parse().unwrap(), Check::HttpsHead);
    p.approval.response_bytes = limit;
    let server = async {
        let mut bytes = Vec::new();
        while !bytes.ends_with(b"\r\n\r\n") {
            bytes.push(peer.read_u8().await.unwrap());
            assert!(bytes.len() < 512);
        }
        let text = String::from_utf8(bytes).unwrap().to_lowercase();
        assert!(text.starts_with("head / http/1.1\r\n"));
        assert!(text.contains("host: check.example\r\n"));
        assert!(!text.contains("authorization") && !text.contains("cookie"));
        peer.write_all(response).await.unwrap();
        peer.shutdown().await.unwrap();
    };
    tokio::join!(head(client, p), server).0
}

#[tokio::test]
async fn v7_03_https_head_never_follows_redirects_or_reads_a_body() {
    let success = b"HTTP/1.1 200 OK\r\nContent-Length: 9000000\r\n\r\n";
    assert_eq!(
        head_response(success, success.len() as u32).await,
        Some(true)
    );
    assert_eq!(head_response(success, success.len() as u32 - 1).await, None);
    assert_eq!(
        head_response(
            b"HTTP/1.1 302 Found\r\nLocation: https://other.example/\r\n\r\n",
            512
        )
        .await,
        Some(false)
    );
    assert_eq!(
        head_response(b"HTTP/1.1 503 Unavailable\r\n\r\n", 512).await,
        Some(false)
    );
    assert_eq!(head_response(b"not HTTP\r\n\r\n", 512).await, None);
}

#[tokio::test]
async fn v7_03_impossible_tls_quote_never_reaches_reserve_or_ledger() {
    for peer in ["192.0.2.1:443", "[2001:db8::1]:443"] {
        let sb = TestSandbox::new("tls_quote_min");
        let mut owner = ledger(&sb, 65536);
        let roots = rustls::RootCertStore::empty();
        let p = profile(peer.parse().unwrap(), Check::Tls);
        let mut schedule = Schedule::default();
        schedule.configure(0, 1, &[p.approval]).unwrap();
        let min = tcp_open_min(p.approval.target.peer);
        for (i, quote) in [1, min - 1, min].into_iter().enumerate() {
            let result = scheduled(
                &mut schedule,
                &mut owner,
                |_| Some(p),
                |_| Some(quote),
                |_| panic!("impossible TLS quote {quote} must not reach reserve"),
                || DAY + i as u64,
                &roots,
            )
            .await;
            assert_eq!(result, Ok(Verdict::Unverified));
            assert!(owner.is_some());
            assert!(!sb.root.join("assurance-budget.v1").exists());
        }
    }
}

fn certificates(sb: &TestSandbox) -> (TlsAcceptor, rustls::RootCertStore) {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
    let cert = sb.root.join("test-cert.pem");
    let key = sb.root.join("test-key.pem");
    let generated = std::process::Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=check.example",
            "-addext",
            "subjectAltName=DNS:check.example",
            "-addext",
            "basicConstraints=critical,CA:FALSE",
            "-keyout",
        ])
        .arg(&key)
        .arg("-out")
        .arg(&cert)
        .output()
        .unwrap();
    assert!(generated.status.success());
    let der = CertificateDer::from_pem_file(cert).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(der.clone()).unwrap();
    let server = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![der], PrivateKeyDer::from_pem_file(key).unwrap())
    .unwrap();
    (TlsAcceptor::from(Arc::new(server)), roots)
}

// Only run inside a fresh, loopback-only network namespace. Both fixture
// addresses must already be assigned locally before the runner is called.
#[tokio::test]
#[ignore = "private loopback network namespace with documentation addresses"]
async fn v7_03_isolated_service_round_trip() {
    assert_eq!(
        std::fs::read_to_string("/proc/net/dev")
            .unwrap()
            .lines()
            .skip(2)
            .filter_map(|line| line.split_once(':').map(|(name, _)| name.trim()))
            .collect::<Vec<_>>(),
        ["lo"]
    );
    let sb = TestSandbox::new("assurance_netns");
    let mut l = ledger(&sb, 32768 * 16);
    let (acceptor, roots) = certificates(&sb);
    let clock = || DAY + crate::state::mono_ms();
    for addr in ["192.0.2.15:0", "[2001:db8::15]:0"] {
        changed_bound_after_commit(addr).await;
        let udp = UdpSocket::bind(addr).await.unwrap();
        let p = profile(udp.local_addr().unwrap(), Check::Dns);
        let dns = async {
            let mut bytes = [0; 512];
            let (n, from) = udp.recv_from(&mut bytes).await.unwrap();
            let mut reply = bytes[..n].to_vec();
            reply[2] = 0x81;
            reply[3] = 0x80;
            reply[7] = 1;
            reply.extend_from_slice(&[0xc0, 12]);
            reply.extend_from_slice(&bytes[n - 4..n]);
            let size = if from.is_ipv4() { 4 } else { 16 };
            reply.extend_from_slice(&[0, 0, 0, 1, 0, size]);
            reply.extend_from_slice(&[1; 16][..size as usize]);
            udp.send_to(&reply, from).await.unwrap();
        };
        let mut schedule = Schedule::default();
        schedule.configure(0, 1, &[p.approval]).unwrap();
        let (_issuer, revoked) = tokio::sync::watch::channel(());
        let (outcome, ()) = tokio::time::timeout(Duration::from_secs(6), async {
            tokio::join!(
                scheduled(
                    &mut schedule,
                    &mut l,
                    |_| Some(p),
                    |_| Some(p.approval.wire_bytes),
                    |_| Some(WirePermit {
                        profile: p,
                        bytes: p.approval.wire_bytes,
                        revoked
                    }),
                    clock,
                    &roots
                ),
                dns
            )
        })
        .await
        .unwrap();
        assert_eq!(outcome, Ok(Verdict::Verified));

        for (kind, wrong_name) in [
            (Check::Tcp, false),
            (Check::Tls, false),
            (Check::Tls, true),
            (Check::HttpsHead, false),
        ] {
            let listener = TcpListener::bind(addr).await.unwrap();
            let mut p = profile(listener.local_addr().unwrap(), kind);
            if wrong_name {
                p.name = "wrong.example";
            }
            let server = async {
                let (stream, _) = listener.accept().await.unwrap();
                if kind == Check::Tcp {
                    return;
                }
                let handshake = acceptor.accept(stream).await;
                if wrong_name {
                    assert!(handshake.is_err());
                    return;
                }
                let mut tls = handshake.unwrap();
                if kind == Check::HttpsHead {
                    let mut request = Vec::new();
                    while !request.ends_with(b"\r\n\r\n") {
                        request.push(tls.read_u8().await.unwrap());
                        assert!(request.len() < 512);
                    }
                    assert!(request.starts_with(b"HEAD / HTTP/1.1\r\n"));
                    tls.write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
                        .await
                        .unwrap();
                    tls.flush().await.unwrap();
                }
            };
            let (outcome, ()) = tokio::join!(
                run(&mut l, p.approval.target, || Some(p), clock, &roots),
                server
            );
            assert_eq!(
                outcome,
                Ok(if wrong_name {
                    Verdict::Failed
                } else {
                    Verdict::Verified
                }),
                "{kind:?}"
            );
        }
        let listener = TcpListener::bind(addr).await.unwrap();
        let p = profile(listener.local_addr().unwrap(), Check::Tcp);
        let reads = Cell::new(0);
        let revoke = || {
            reads.set(reads.get() + 1);
            (reads.get() < 3).then_some(p)
        };
        let (result, accepted) = tokio::join!(
            run(&mut l, p.approval.target, revoke, clock, &roots),
            listener.accept()
        );
        assert!(accepted.is_ok());
        assert_eq!(result, Ok(Verdict::Unverified));
        // Revoke after the server receives a query, without responding.
        // The cancelled operation cannot reuse the prepaid block.
        {
            let cancel_sb = TestSandbox::new(if addr.starts_with('[') {
                "cancel6"
            } else {
                "cancel4"
            });
            let mut owner = ledger(&cancel_sb, 32768);
            let (issuer, revoked) = tokio::sync::watch::channel(());
            let query = profile(udp.local_addr().unwrap(), Check::Dns);
            schedule.configure(0, 1, &[query.approval]).unwrap_err();
            schedule.configure(clock(), 1, &[query.approval]).unwrap();
            let now = clock() + 2;
            let (cancelled, ()) = tokio::time::timeout(Duration::from_secs(6), async {
                tokio::join!(
                    scheduled(
                        &mut schedule,
                        &mut owner,
                        |_| Some(query),
                        |_| Some(query.approval.wire_bytes),
                        |_| Some(WirePermit {
                            profile: query,
                            bytes: query.approval.wire_bytes,
                            revoked
                        }),
                        || now,
                        &roots
                    ),
                    async {
                        let mut buf = [0; 512];
                        udp.recv_from(&mut buf).await.unwrap();
                        issuer.send(()).unwrap();
                    }
                )
            })
            .await
            .unwrap();
            assert_eq!(cancelled, Ok(Verdict::Unverified));
            assert!(owner.is_none());
            let mut reopened = Ledger::restore(
                now,
                32768,
                FileJournal::lock_budget_directory(&cancel_sb.root).unwrap(),
            )
            .unwrap();
            assert_eq!(
                reopened.admit(
                    now,
                    Some(query.approval),
                    query.approval.target,
                    Some(query.path)
                ),
                Err(Denied::Budget)
            );
        }
        let mut slow = profile(udp.local_addr().unwrap(), Check::Dns);
        slow.approval.deadline_ms = 30;
        assert_eq!(
            run(&mut l, slow.approval.target, || Some(slow), clock, &roots).await,
            Ok(Verdict::Unverified)
        );

        // Smaller TLS lease quote: enforces (quote - tcp_open_min) on the TLS stream.
        let small_sb = TestSandbox::new(if addr.starts_with('[') {
            "small_tls6"
        } else {
            "small_tls4"
        });
        let mut small_ledger = ledger(&small_sb, 65536);
        let listener = TcpListener::bind(addr).await.unwrap();
        let p = profile(listener.local_addr().unwrap(), Check::Tls);
        let lease_tls_cap = 100u32;
        let small_quote = tcp_open_min(p.approval.target.peer) + lease_tls_cap;
        let mut small_sched = Schedule::default();
        small_sched.configure(0, 1, &[p.approval]).unwrap();
        let (_issuer, revoked) = tokio::sync::watch::channel(());
        let peer_task = async {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = Vec::new();
            let _ = tokio::time::timeout(Duration::from_secs(2), sock.read_to_end(&mut buf)).await;
            buf.len()
        };
        let (outcome, received) = tokio::time::timeout(Duration::from_secs(6), async {
            tokio::join!(
                scheduled(
                    &mut small_sched,
                    &mut small_ledger,
                    |_| Some(p),
                    |_| Some(small_quote),
                    |_| Some(WirePermit {
                        profile: p,
                        bytes: small_quote,
                        revoked,
                    }),
                    clock,
                    &roots,
                ),
                peer_task
            )
        })
        .await
        .unwrap();
        assert_eq!(outcome, Ok(Verdict::Unverified));
        assert!(received <= lease_tls_cap as usize, "peer received {received} bytes > {lease_tls_cap}");
    }
}
