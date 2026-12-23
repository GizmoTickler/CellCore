use super::*;
use crate::parsers::{parse_mpdn_rules, parse_qmap_lan_ip};
use std::sync::Arc;

#[test]
fn sim_row_never_calls_a_missing_answer_a_missing_card() {
    use crate::{handlers::diagnostics::sim_row, qmi::uim::{UimCardStatus, UimSlotStatus}};
    let card = |card_state, app_state| UimCardStatus {
        num_slots: 1,
        slots: vec![UimSlotStatus { slot: 1, card_state, pin1_state: "unknown", app_type: "usim", app_state }],
    };
    assert_eq!(sim_row(None, true), (true, "In use (registered)"));
    assert_eq!(sim_row(None, false), (false, "Unknown (no SIM answer from the modem)"));
    assert_eq!(sim_row(Some(&card("present", "ready")), false), (true, "CPIN READY"));
    assert_eq!(sim_row(Some(&card("present", "pin1-req")), false), (false, "PIN required"));
    assert_eq!(sim_row(Some(&card("present", "detected")), false), (false, "SIM not ready"));
    assert_eq!(sim_row(Some(&card("absent", "unknown")), false), (false, "No SIM detected"));
}

#[test]
fn registration_row_fails_while_the_modem_has_no_serving_cell() {
    use crate::parsers::parse_reg_state;
    let home5g = || parse_reg_state("+C5GREG: 2,1,\"1A2B\",\"0123ABCD\",11");
    let home4g = || parse_reg_state("+CEREG: 2,1,\"1A2B\",\"0123ABCD\",7");
    let none = || parse_reg_state("");

    // The production case: the band trial left the modem with no serving
    // cell, but +C5GREG still answered "registered (home)".
    let mut snap = crate::state::ModemSnapshot { answering: Some(true), ..Default::default() };
    let no_cell = crate::revert::no_serving_cell(&snap);
    assert!(no_cell);
    assert_eq!(crate::revert::link_down_reason(&snap), Some("no serving cell"), "same verdict as the keep guard");
    assert_eq!(registration_row(home5g(), home4g(), no_cell), (false, "Searching (no serving cell)".into()));
    assert_eq!(registration_row(none(), home4g(), no_cell), (false, "Searching (no serving cell)".into()));
    // A serving cell with no band (e.g. "-") is still no serving cell.
    snap.serving = Some(crate::parsers::ServingCellInfo { rat: "NR5G-SA".into(), band: "-".into(), ..Default::default() });
    assert!(crate::revert::no_serving_cell(&snap));

    // With a serving cell the modem's own stat stands.
    snap.serving = Some(crate::parsers::ServingCellInfo { rat: "NR5G-SA".into(), band: "n41".into(), ..Default::default() });
    let no_cell = crate::revert::no_serving_cell(&snap);
    assert!(!no_cell);
    assert_eq!(registration_row(home5g(), none(), no_cell), (true, "Registered (Home)".into()));
    assert_eq!(registration_row(none(), home4g(), no_cell), (true, "Registered (Home)".into()));
    assert_eq!(
        registration_row(parse_reg_state("+C5GREG: 2,2"), none(), no_cell),
        (false, "Searching".into())
    );

    // A silent modem says nothing about the radio: the stat stands.
    let silent = crate::state::ModemSnapshot { answering: Some(false), ..Default::default() };
    assert!(!crate::revert::no_serving_cell(&silent));
    assert_eq!(registration_row(home5g(), none(), false), (true, "Registered (Home)".into()));

    // Not registered stays not registered, with the modem's own label.
    assert_eq!(
        registration_row(parse_reg_state("+C5GREG: 2,0"), none(), true),
        (false, "Not Registered".into())
    );
}

#[test]
fn setup_required_is_answered_from_memory_once_settled() {
    let no_file = || -> SetupState { panic!("the marker file must not be read on the request path") };
    assert!(setup_required_from(SETUP_CACHE_REQUIRED, no_file));
    assert!(!setup_required_from(SETUP_CACHE_COMPLETE, no_file));
    // before the daemon has settled the marker the file decides
    assert!(setup_required_from(0, || SetupState::Unknown));
    assert!(setup_required_from(0, || SetupState::Pending));
    assert!(!setup_required_from(0, || SetupState::Complete));
}

#[test]
fn data_usage_post_without_quota_keeps_it() {
    let keep: DataUsageConfigReq = serde_json::from_str(r#"{"billingCycleDay":5}"#).unwrap();
    assert_eq!(keep.quota_bytes, None);
    let clear: DataUsageConfigReq = serde_json::from_str(r#"{"quotaBytes":null}"#).unwrap();
    assert_eq!(clear.quota_bytes, Some(None));
    let set: DataUsageConfigReq = serde_json::from_str(r#"{"quotaBytes":1073741824}"#).unwrap();
    assert_eq!(set.quota_bytes, Some(Some(1_073_741_824)));
}

#[test]
fn msmtprc_rejects_injection() {
    let ok = build_msmtprc("me@gmail.com", "app pass word").unwrap();
    assert!(ok.contains("user me@gmail.com\npassword app pass word\n"));
    assert!(build_msmtprc("me@gmail.com\nhost evil.example", "x").is_err());
    assert!(build_msmtprc("me@gmail.com", "x\nhost evil.example").is_err());
    assert!(build_msmtprc("me@gmail.com", "x\rtls off").is_err());
    assert!(build_msmtprc("me @gmail.com", "x").is_err());
    assert!(!is_plain_email("a@b\nc"));
    assert!(is_plain_email("alerts@example.com"));
}

#[test]
fn band_checks_follow_the_active_mode() {
    let v = |x: &[&str]| x.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    let (l, n, sa, e) = (v(&["2"]), v(&["41"]), v(&["41"]), v(&[]));
    assert!(check_bands_cover_mode(&e, &e, &e, "AUTO", 0).is_err());
    assert!(check_bands_cover_mode(&l, &n, &sa, "AUTO", 0).is_ok());
    assert!(check_bands_cover_mode(&l, &n, &e, "AUTO", 0).is_err(), "SA active in AUTO");
    assert!(check_bands_cover_mode(&l, &n, &e, "AUTO", 1).is_ok(), "SA disabled");
    assert!(check_bands_cover_mode(&l, &e, &sa, "LTE:NR5G", 2).is_ok(), "NSA disabled");
    assert!(check_bands_cover_mode(&l, &e, &e, "LTE", 0).is_ok());
    assert!(check_bands_cover_mode(&e, &n, &sa, "LTE", 0).is_err());
    assert!(check_bands_cover_mode(&e, &e, &sa, "NR5G", 0).is_ok());
    assert!(check_bands_cover_mode(&l, &n, &e, "NR5G", 0).is_err());
    assert!(check_bands_cover_mode(&e, &e, &e, "bogus", 0).is_err(), "unknown mode is strictest");

    let policy = vec!["2".to_string(), "66".to_string()];
    assert_eq!(clean_band_list(BandRat::Lte, &v(&[" 66", "02", "66"]), Some(&policy)).unwrap(), v(&["66", "2"]));
    assert!(clean_band_list(BandRat::Lte, &v(&["7"]), Some(&policy)).is_err(), "not reported by the modem");
    assert!(clean_band_list(BandRat::Lte, &v(&["7"]), None).is_ok(), "3GPP band without a modem list");
    for bad in ["0", "109", "999", "-1", "1.5", "", "2;AT"] {
        assert!(clean_band_list(BandRat::Lte, &v(&[bad]), None).is_err(), "{bad:?}");
    }
    assert!(clean_band_list(BandRat::SaNr5g, &v(&["258"]), None).is_ok());
    // live RM551E: NSA n25 is configured but only listed under nr5g_band
    let rep = "+QNWPREFCFG: \"lte_band\",1:2:66\n+QNWPREFCFG: \"nsa_nr5g_band\",41:71\n+QNWPREFCFG: \"nr5g_band\",25:41\n+QNWPREFCFG: \"nsa_nr5g_band\",25:41";
    let nsa = modem_band_set(rep, BandRat::NsaNr5g);
    assert!(clean_band_list(BandRat::NsaNr5g, &v(&["25", "71"]), Some(&nsa)).is_ok());
    assert!(clean_band_list(BandRat::NsaNr5g, &v(&["79"]), Some(&nsa)).is_err());
    assert_eq!(modem_band_set(rep, BandRat::Lte), v(&["1", "2", "66"]));
    assert!(clean_band_list(BandRat::SaNr5g, &v(&["200"]), None).is_err());
}

/// Exhaustive: from every valid configuration to every requested change
/// (mode x nr5g_disable_mode x band lists, mode / disable given or not),
/// a change the checks accept is planned so that every intermediate state
/// is valid too, and writing it lands exactly on the target.
#[test]
fn every_prefix_of_a_planned_radio_change_is_valid() {
    let modes = ["AUTO", "LTE", "NR5G", "LTE:NR5G"];
    let lists = |p: u8| -> [Vec<String>; 3] {
        [
            if p & 1 != 0 { vec!["2".into()] } else { vec![] },
            if p & 2 != 0 { vec!["41".into()] } else { vec![] },
            if p & 4 != 0 { vec!["71".into()] } else { vec![] },
        ]
    };
    let cfg = |l: &[Vec<String>; 3], m: &str, d: i32| RadioConfig { lte: l[0].clone(), nsa: l[1].clone(), sa: l[2].clone(), mode: m.into(), disable: d };
    let (mut plans, mut refused) = (0, 0);
    for sm in modes {
        for sd in 0..=2 {
            for sp in 0..8u8 {
                let start = cfg(&lists(sp), sm, sd);
                if start.check().is_err() {
                    continue;
                }
                for tm in [None, Some("AUTO"), Some("LTE"), Some("NR5G"), Some("LTE:NR5G")] {
                    for td in [None, Some(0), Some(1), Some(2)] {
                        for tp in 0..8u8 {
                            let want = lists(tp);
                            let target = cfg(&want, tm.unwrap_or(sm), td.unwrap_or(sd));
                            if target.check().is_err() {
                                refused += 1;
                                continue;
                            }
                            let steps = plan_radio_steps(&start, Some(&want), tm, td);
                            let mut s = start.clone();
                            for step in &steps {
                                s.apply(step);
                                assert!(s.check().is_ok(), "{start:?} -> {target:?}: after {step:?} {s:?} via {steps:?}");
                            }
                            assert_eq!(s, target, "{steps:?}");
                            plans += 1;
                        }
                    }
                }
            }
        }
    }
    assert!(plans > 1000 && refused > 1000, "{plans} planned, {refused} refused");
    // NR5G with SA disabled has no RAT at all, whatever the bands
    let all = lists(7);
    assert!(cfg(&all, "NR5G", 1).check().is_err());
    assert!(check_bands_cover_mode(&[], &[], &[], "NR5G", 1).is_err());
}

#[test]
fn cell_lock_ranges() {
    assert!(validate_lte_lock(503, 262_143).is_ok());
    assert!(validate_lte_lock(504, 1).is_err());
    assert!(validate_lte_lock(0, 262_144).is_err());
    assert!(validate_nr5g_lock(1007, 3_279_165, 240, 41).is_ok());
    assert!(validate_nr5g_lock(1008, 1, 30, 41).is_err());
    assert!(validate_nr5g_lock(1, -1, 30, 41).is_err());
    assert!(validate_nr5g_lock(1, 1, 45, 41).is_err());
    assert!(validate_nr5g_lock(1, 1, 30, 0).is_err());
    assert!(validate_nr5g_lock(1, 1, 30, 70_000).is_err());
}

#[test]
fn ping_targets_and_reboot_days() {
    assert!(clean_ping_target("-f 8.8.8.8").is_err());
    assert!(clean_ping_target("--help").is_err());
    assert_eq!(clean_ping_target(" dns.google ").unwrap(), "dns.google");
    assert!(clean_ping_target("2001:4860:4860::8888").is_ok());
    assert_eq!(clean_reboot_days(&["Sunday".into(), "sunday".into()]).unwrap(), vec!["sunday".to_string()]);
    assert!(clean_reboot_days(&["someday".into()]).is_err());
    assert_eq!(crate::telemetry::ping_argv("8.8.8.8"), ["-c", "1", "-W", "2", "--", "8.8.8.8"]);
}

#[test]
fn band_lock_reports_modem_errors() {
    let ok = |c: &str| crate::smd::AtResponse { command: c.into(), raw: String::new(), body: String::new(), ok: true, latency_ms: 1 };
    let mut bad = ok("AT+QNWPREFCFG=\"nr5g_band\",99999");
    bad.ok = false;
    bad.body = "ERROR".into();
    assert_eq!(band_batch_failure(&[Ok(ok("a")), Ok(ok("b"))]), None);
    assert!(band_batch_failure(&[Ok(ok("a")), Ok(bad)]).unwrap().contains("nr5g_band"));
    assert!(band_batch_failure(&[Err("AT command timed out".into())]).is_some());
}

const SC01_ETHTOOL: &str = "\
Settings for eth0:
\tSupported ports: [ TP MII ]
\tSupported link modes:   100baseT/Full
\t                        1000baseT/Full
\t                        2500baseT/Full
\tAdvertised link modes:  100baseT/Full
\t                        1000baseT/Full
\t                        2500baseT/Full
\tLink partner advertised link modes:  100baseT/Full
\t                                     1000baseT/Full
\t                                     10000baseT/Full
\t                                     2500baseT/Full
\t                                     5000baseT/Full
\tLink partner advertised pause frame use: Symmetric Receive-only
\tLink partner advertised auto-negotiation: Yes
\tSpeed: 2500Mb/s
";

#[test]
fn parses_partner_advertised_speeds_real_sc01_and_edge_cases() {
    assert_eq!(parse_partner_advertised_speeds(""), None);
    assert_eq!(
        parse_partner_advertised_speeds(SC01_ETHTOOL),
        Some(vec!["100", "1000", "2500", "5000", "10000"])
    );
    assert!(check_partner_speed_limit(SC01_ETHTOOL, "10").is_err());
    assert!(check_partner_speed_limit(SC01_ETHTOOL, "100").is_ok());
    assert!(check_partner_speed_limit(SC01_ETHTOOL, "1000").is_ok());

    let not_rep = "Settings for eth0:\n\tLink partner advertised link modes:  Not reported\n\tSpeed: Unknown!\n";
    assert_eq!(parse_partner_advertised_speeds(not_rep), Some(vec![]));
    assert!(check_partner_speed_limit(not_rep, "100").is_ok());
}

fn spawn_fake_modem_ctx(
    dir: &Path,
    mut responder: impl FnMut(&str) -> String + Send + 'static,
) -> (HttpCtx, Arc<std::sync::Mutex<Vec<String>>>) {
    use std::io::{Read, Write};
    use std::os::unix::io::IntoRawFd;
    use std::os::unix::net::UnixStream;

    let (a, mut b) = UnixStream::pair().unwrap();
    let fd_a = Some(a.into_raw_fd());
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen2 = Arc::clone(&seen);
    std::thread::spawn(move || {
        let mut acc = Vec::new();
        let mut buf = [0u8; 1024];
        while let Ok(n) = b.read(&mut buf) {
            if n == 0 {
                break;
            }
            acc.extend_from_slice(&buf[..n]);
            while let Some(pos) = acc.iter().position(|&c| c == b'\r') {
                let line: Vec<u8> = acc.drain(..=pos).collect();
                let cmd = String::from_utf8_lossy(&line).trim().to_string();
                if acc.first() == Some(&b'\n') {
                    acc.remove(0);
                }
                if cmd.is_empty() {
                    continue;
                }
                seen2.lock().unwrap().push(cmd.clone());
                let reply = responder(&cmd);
                let _ = b.write_all(reply.as_bytes());
            }
        }
    });
    let fd_slot = std::sync::Mutex::new(fd_a);
    let smd = crate::smd::SmdClient::spawn_with_opener(Box::new(move || {
        fd_slot.lock().unwrap().take().ok_or_else(|| "closed".into())
    }));
    let mut ctx = HttpCtx::for_tests(dir);
    ctx.app.smd = smd;
    (ctx, seen)
}

#[tokio::test]
async fn eth_limit_refuses_unadvertised_speed_and_auto_falls_back() {
    let env = crate::paths::TestSandbox::new("eth-limit");
    let calls = env.root.join("calls.log");
    env.write("/sc01.txt", SC01_ETHTOOL);
    env.write_exec(
        "/bin/ethtool",
        &format!(
            "#!/bin/sh\n\
             echo \"ethtool $*\" >> {log}\n\
             if [ \"$1\" = \"eth0\" ]; then\n\
               cat {sc01}\n\
               exit 0\n\
             fi\n\
             if [ \"$1\" = \"-s\" ] && [ \"$5\" = \"advertise\" ] && [ \"$6\" = \"0x80000000002f\" ]; then\n\
               exit 1\n\
             fi\n\
             exit 0\n",
            log = calls.display(),
            sc01 = env.root.join("sc01.txt").display(),
        ),
    );
    env.write_exec(
        "/bin/uci",
        &format!("#!/bin/sh\necho \"uci $*\" >> {}\nexit 0\n", calls.display()),
    );
    let ctx = HttpCtx::for_tests(&env.root);

    crate::paths::TEST_ENV
        .scope(env.env(), async {
            // 1. Disallowed 10 Mb/s -> 400 Bad Request, no ethtool -s or uci calls
            let resp10 = post_network_lan(
                State(ctx.clone()),
                Json(NetworkMutateReq::EthLimit { limit: "10".into() }),
            )
            .await;
            assert_eq!(resp10.status(), StatusCode::BAD_REQUEST);
            let body10 = axum::body::to_bytes(resp10.into_body(), 4096).await.unwrap();
            let v10: serde_json::Value = serde_json::from_slice(&body10).unwrap();
            assert!(v10["error"].as_str().unwrap().contains("100, 1000"), "{v10}");
            let log10 = std::fs::read_to_string(&calls).unwrap();
            assert_eq!(log10.lines().collect::<Vec<_>>(), vec!["ethtool eth0"]);

            // 2. Allowed 100 Mb/s -> succeeds, persisted in /etc/cellcore/settings.json (zero uci)
            std::fs::write(&calls, "").unwrap();
            let resp100 = post_network_lan(
                State(ctx.clone()),
                Json(NetworkMutateReq::EthLimit { limit: "100".into() }),
            )
            .await;
            assert_eq!(resp100.status(), StatusCode::OK);
            let log100 = std::fs::read_to_string(&calls).unwrap();
            assert!(log100.contains("ethtool -s eth0 advertise 0x00f autoneg on"), "{log100}");
            assert!(!log100.contains("uci "), "zero uci calls expected: {log100}");
            let saved = std::fs::read_to_string(env.root.join("etc/cellcore/settings.json")).unwrap();
            let saved_v: serde_json::Value = serde_json::from_str(&saved).unwrap();
            assert_eq!(saved_v["ethLinkSpeed"], "100", "{saved}");

            // 3. Auto tries 0x80000000002f first and falls back to `autoneg on`
            std::fs::write(&calls, "").unwrap();
            let resp_auto = post_network_lan(
                State(ctx),
                Json(NetworkMutateReq::EthLimit { limit: "auto".into() }),
            )
            .await;
            assert_eq!(resp_auto.status(), StatusCode::OK);
            let log_auto = std::fs::read_to_string(&calls).unwrap();
            assert!(log_auto.contains("ethtool -s eth0 autoneg on advertise 0x80000000002f"), "{log_auto}");
            assert!(log_auto.contains("ethtool -s eth0 autoneg on\n"), "{log_auto}");
            assert!(!log_auto.contains("uci "), "zero uci calls expected: {log_auto}");
            let saved_auto = std::fs::read_to_string(env.root.join("etc/cellcore/settings.json")).unwrap();
            let saved_auto_v: serde_json::Value = serde_json::from_str(&saved_auto).unwrap();
            assert_eq!(saved_auto_v["ethLinkSpeed"], "auto", "{saved_auto}");
        })
        .await;
}

#[tokio::test]
async fn qscan_poll_skips_at_while_running_and_records_error_status() {
    let env = crate::paths::TestSandbox::new("qscan");
    let (ctx, seen) = spawn_fake_modem_ctx(&env.root, |cmd| {
        if cmd == "AT+QSCAN=3,1" {
            "\r\n+CME ERROR: 30\r\n".into()
        } else {
            "\r\nOK\r\n".into()
        }
    });

    crate::paths::TEST_ENV
        .scope(env.env(), async {
            // While scan is running, get_cell_scan must NOT send AT+QENG="neighbourcell"
            *ctx.app.qscan_running.lock().await = Some(serde_json::json!({ "startedAt": 1 }));
            let resp = get_cell_scan(State(ctx.clone())).await;
            assert_eq!(resp.status(), StatusCode::OK);
            let body = axum::body::to_bytes(resp.into_body(), 4096).await.unwrap();
            let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(v["scanRunning"], true);
            assert_eq!(v["neighbors"].as_array().unwrap().len(), 0);
            assert!(!seen.lock().unwrap().iter().any(|c| c.contains("neighbourcell")));
            *ctx.app.qscan_running.lock().await = None;

            // post_cell_scan when AT+QSCAN=3,1 returns !ok records status="error"
            let start = post_cell_scan(State(ctx.clone()), axum::body::Bytes::new()).await;
            assert_eq!(start.status(), StatusCode::OK);
            for _ in 0..50 {
                if ctx.app.qscan_running.lock().await.is_none()
                    && ctx.app.qscan_last.read().await.is_some()
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            let last = ctx.app.qscan_last.read().await.clone().unwrap();
            assert_eq!(last["status"], "error", "{last}");
            assert!(last["error"].as_str().unwrap().contains("CME ERROR"), "{last}");
        })
        .await;
}

#[tokio::test]
async fn mbn_deactivate_mpdn_clear_ttl_loop_and_mtu_fallback() {
    let env = crate::paths::TestSandbox::new("lan-triage");
    let (ctx, seen) = spawn_fake_modem_ctx(&env.root, |_| "\r\nOK\r\n".into());

    // TTL cleanup loops until read_live_mangle_val returns None
    let ipt_count = env.root.join("ipt_count");
    std::fs::write(&ipt_count, "2\n").unwrap();
    let ipt_script = format!(
        "#!/bin/sh\n\
         n=$(cat {cf})\n\
         if [ \"$3\" = \"-S\" ]; then\n\
           if [ \"$n\" -gt 0 ]; then\n\
             echo \"-A POSTROUTING -o rmnet+ -j TTL --ttl-set 65\"\n\
           fi\n\
           exit 0\n\
         fi\n\
         if [ \"$3\" = \"-D\" ]; then\n\
           n=$((n - 1))\n\
           echo \"$n\" > {cf}\n\
         fi\n\
         exit 0\n",
        cf = ipt_count.display()
    );
    env.write_exec("/bin/iptables", &ipt_script);
    env.write_exec("/bin/ip6tables", "#!/bin/sh\nexit 0\n");
    env.write_exec("/bin/uci", "#!/bin/sh\nexit 0\n");
    env.write_exec("/bin/ip", "#!/bin/sh\nexit 0\n");

    crate::paths::TEST_ENV
        .scope(env.env(), async {
            // MBN deactivate uses 0-arg AT+QMBNCFG="Deactivate"
            let r_mbn = post_mbn(
                State(ctx.clone()),
                Json(MbnActionReq {
                    action: "deactivate".into(),
                    profile_name: None,
                    enabled: None,
                    confirm_seconds: None,
                    commit_confirm: None,
                }),
            )
            .await;
            assert_eq!(r_mbn.status(), StatusCode::OK);

            // MPDN_rule mode 0 uses 1-arg AT+QMAP="MPDN_rule",<slot>
            let r_mpdn = post_network_lan(
                State(ctx.clone()),
                Json(NetworkMutateReq::MpdnRule { slot: 0, mode: 0, mac: None }),
            )
            .await;
            assert_eq!(r_mpdn.status(), StatusCode::OK);
            let cmds = seen.lock().unwrap().clone();
            assert!(cmds.contains(&"AT+QMBNCFG=\"Deactivate\"".to_string()), "{cmds:?}");
            assert!(cmds.contains(&"AT+QMAP=\"MPDN_rule\",0".to_string()), "{cmds:?}");

            let r_ttl = post_network_lan(
                State(ctx.clone()),
                Json(NetworkMutateReq::Ttl { enabled: false, ttl: 0, hl: 0 }),
            )
            .await;
            assert_eq!(r_ttl.status(), StatusCode::OK);
            assert_eq!(std::fs::read_to_string(&ipt_count).unwrap().trim(), "0");

            // get_network_lan uses settings.mtu_value when /etc/firewall.user.mtu exists without active rmnet_data0
            env.write("/etc/firewall.user.mtu", "ip link set rmnet_data0 mtu 1420\n");
            ctx.app.settings.write().await.mtu_value = Some(1420);
            let r_lan = get_network_lan(State(ctx.clone()), None).await;
            assert_eq!(r_lan.status(), StatusCode::OK);
            let lan_body = axum::body::to_bytes(r_lan.into_body(), 8192).await.unwrap();
            let lan_v: serde_json::Value = serde_json::from_slice(&lan_body).unwrap();
            assert_eq!(lan_v["mtu"]["enabled"], true);
            assert_eq!(lan_v["mtu"]["value"], 1420);

            // get_bootstrap emits disconnected sessionUptime while keeping deviceUptime unchanged
            let r_boot = get_bootstrap(State(ctx), None).await;
            assert_eq!(r_boot.status(), StatusCode::OK);
            let boot_body = axum::body::to_bytes(r_boot.into_body(), 16384).await.unwrap();
            let boot_v: serde_json::Value = serde_json::from_slice(&boot_body).unwrap();
            assert_eq!(boot_v["sessionUptime"]["isConnected"], false);
            assert_eq!(boot_v["sessionUptime"]["disconnectCount"], 0);
            assert_eq!(boot_v["sessionUptime"]["uptimeSeconds"], 0);
            assert_eq!(boot_v["sessionUptime"]["uptimeFormatted"], "0s");
            assert!(boot_v["deviceUptime"].get("isConnected").is_none());
            assert!(boot_v["deviceUptime"].get("disconnectCount").is_none());
        })
        .await;
}

#[tokio::test]
async fn delete_cell_lock_is_idempotent_when_already_unlocked() {
    assert!(qnwlock_is_unlocked("+QNWLOCK: \"common/4g\",0", "common/4g"));
    assert!(qnwlock_is_unlocked("+QNWLOCK: \"common/5g\",0", "common/5g"));
    assert!(!qnwlock_is_unlocked("+QNWLOCK: \"common/4g\",1,66786,371", "common/4g"));

    let env = crate::paths::TestSandbox::new("cell-lock-idempotent");
    let (ctx, seen) = spawn_fake_modem_ctx(&env.root, |cmd| match cmd {
        "AT+QNWLOCK=\"common/4g\"" => "\r\n+QNWLOCK: \"common/4g\",0\r\n\r\nOK\r\n".into(),
        "AT+QNWLOCK=\"common/5g\"" => "\r\n+QNWLOCK: \"common/5g\",0\r\n\r\nOK\r\n".into(),
        "AT+QNWLOCK=\"common/4g\",0" | "AT+QNWLOCK=\"common/5g\",0" => "\r\nERROR\r\n".into(),
        _ => "\r\nOK\r\n".into(),
    });

    crate::paths::TEST_ENV
        .scope(env.env(), async {
            let mut s = ctx.app.settings.write().await;
            s.cell_lock_lte = "1,66786,371".into();
            s.cell_lock_nr5g = "589,521310,30,41".into();
            drop(s);

            let resp = delete_cell_lock(State(ctx.clone()), Query(RatQuery { rat: None, confirm_seconds: None, commit_confirm: None })).await;
            assert_eq!(resp.status(), StatusCode::OK);
            let cmds = seen.lock().unwrap().clone();
            assert!(!cmds.iter().any(|c| c.ends_with(",0")), "should skip redundant unlock writes: {cmds:?}");
            let s = ctx.app.settings.read().await;
            assert!(s.cell_lock_lte.is_empty());
            assert!(s.cell_lock_nr5g.is_empty());
        })
        .await;
}

#[tokio::test]
async fn mpdn_rule_bootstraps_qcmap_policies_and_idempotent_disable() {
    let env = crate::paths::TestSandbox::new("mpdn-qcmap-bootstrap");
    let xml_path = env.root.join("etc/data/mobileap_cfg.xml");
    fs::create_dir_all(xml_path.parent().unwrap()).unwrap();
    fs::write(
        &xml_path,
        "<system><MobileAPCfg><MobileAPWanCfg><Profile>1</Profile><V4_UMTS_PROFILE_INDEX>1</V4_UMTS_PROFILE_INDEX></MobileAPWanCfg></MobileAPCfg>\
<ConcurrentMobileAPCfg><Config><MobileAPWanCfg><Profile>2</Profile><V4_UMTS_PROFILE_INDEX>22</V4_UMTS_PROFILE_INDEX></MobileAPWanCfg></Config>\
<Config><MobileAPWanCfg><Profile>3</Profile><V4_UMTS_PROFILE_INDEX>24</V4_UMTS_PROFILE_INDEX></MobileAPWanCfg></Config></ConcurrentMobileAPCfg></system>",
    )
    .unwrap();

    let cli_path = env.root.join("usr/bin/QCMAP_CLI");
    let stdin_log = env.root.join("qcmap_stdin.txt");
    let calls_log = env.root.join("qcmap_calls.txt");
    fs::create_dir_all(cli_path.parent().unwrap()).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        let script = format!(
            "#!/bin/sh\n\
             echo call >> {calls}\n\
             : > {slog}\n\
             echo 'QCMAP_Server status update on MDM: UP'\n\
             i=0\n\
             while [ \"$i\" -lt 3 ] && IFS= read -r line; do\n\
               printf '%s\\n' \"$line\" >> {slog}\n\
               i=$((i + 1))\n\
             done\n\
             echo 'MobileAP Enable succeeds.'\n\
             i=0\n\
             while [ \"$i\" -lt 9 ] && IFS= read -r line; do\n\
               printf '%s\\n' \"$line\" >> {slog}\n\
               i=$((i + 1))\n\
             done\n\
             cat <<'EOF' > {xml}\n\
<system><MobileAPCfg><MobileAPWanCfg><Profile>1</Profile><V4_UMTS_PROFILE_INDEX>1</V4_UMTS_PROFILE_INDEX></MobileAPWanCfg></MobileAPCfg>\
<ConcurrentMobileAPCfg><Config><MobileAPWanCfg><Profile>2</Profile><V4_UMTS_PROFILE_INDEX>22</V4_UMTS_PROFILE_INDEX></MobileAPWanCfg></Config>\
<Config><MobileAPWanCfg><Profile>3</Profile><V4_UMTS_PROFILE_INDEX>24</V4_UMTS_PROFILE_INDEX></MobileAPWanCfg></Config>\
<Config><MobileAPWanCfg><Profile>4</Profile><V4_UMTS_PROFILE_INDEX>23</V4_UMTS_PROFILE_INDEX></MobileAPWanCfg></Config></ConcurrentMobileAPCfg></system>\n\
EOF\n\
             echo 'Create WWAN policy succeeds, profile_handle=4'\n\
             sleep 5\n",
            calls = calls_log.display(),
            slog = stdin_log.display(),
            xml = xml_path.display(),
        );
        fs::write(&cli_path, script).unwrap();
        let mut perm = fs::metadata(&cli_path).unwrap().permissions();
        perm.set_mode(0o755);
        fs::set_permissions(&cli_path, perm).unwrap();
    }

    let (ctx, seen) = spawn_fake_modem_ctx(&env.root, move |cmd| {
        if cmd == "AT+QMAP=\"MPDN_rule\"" {
            "\r\n+QMAP: \"MPDN_rule\",0,0,0,0,0\r\n+QMAP: \"MPDN_rule\",3,0,0,0,0\r\n\r\nOK\r\n".into()
        } else if cmd == "AT+QMAP=\"VLAN\"" {
            "\r\n+QMAP: \"VLAN\",0\r\n\r\nOK\r\n".into()
        } else {
            "\r\nOK\r\n".into()
        }
    });

    crate::paths::TEST_ENV
        .scope(env.env(), async {
            // First mode=1 on slot=3 bootstraps Profile 4 (UMTS=23) via QCMAP_CLI, enables VLAN 4, then writes MPDN_rule
            let on = post_network_lan(
                State(ctx.clone()),
                Json(NetworkMutateReq::MpdnRule {
                    slot: 3,
                    mode: 1,
                    mac: Some("02:00:5e:10:00:01".into()),
                }),
            )
            .await;
            assert_eq!(on.status(), StatusCode::OK);
            let captured = fs::read_to_string(&stdin_log).unwrap();
            assert_eq!(captured, "1\n2\n1\n6\n2\n25\n0\n0\n23\n0\n\n10\n");
            let cmds = seen.lock().unwrap().clone();
            let vlan_idx = cmds.iter().position(|c| c == "AT+QMAP=\"VLAN\",4,\"enable\"");
            let mpdn_idx = cmds
                .iter()
                .position(|c| c == "AT+QMAP=\"MPDN_rule\",3,1,4,1,1,\"02:00:5e:10:00:01\"");
            assert!(vlan_idx.is_some() && mpdn_idx.is_some() && vlan_idx < mpdn_idx, "{cmds:?}");

            // slot=0 mode=1 uses VLAN 0 directly without enabling extra VLANs or re-invoking QCMAP_CLI
            let on0 = post_network_lan(
                State(ctx.clone()),
                Json(NetworkMutateReq::MpdnRule {
                    slot: 0,
                    mode: 1,
                    mac: Some("02:00:5e:10:00:02".into()),
                }),
            )
            .await;
            assert_eq!(on0.status(), StatusCode::OK);
            assert_eq!(fs::read_to_string(&calls_log).unwrap().lines().count(), 1);
            let cmds = seen.lock().unwrap().clone();
            assert!(
                cmds.contains(&"AT+QMAP=\"MPDN_rule\",0,1,0,1,1,\"02:00:5e:10:00:02\"".to_string()),
                "{cmds:?}"
            );
            assert!(!cmds.iter().any(|c| c.starts_with("AT+QMAP=\"VLAN\",0,")));

            // mode=0 on already-empty slot 3 skips AT+QMAP="MPDN_rule",3 write
            let off = post_network_lan(
                State(ctx.clone()),
                Json(NetworkMutateReq::MpdnRule { slot: 3, mode: 0, mac: None }),
            )
            .await;
            assert_eq!(off.status(), StatusCode::OK);
            assert!(!seen.lock().unwrap().iter().any(|c| c == "AT+QMAP=\"MPDN_rule\",3"));
        })
        .await;

    // Refuses MPDN_rule write when QCMAP_CLI fails to create Profile 4
    let env2 = crate::paths::TestSandbox::new("mpdn-qcmap-refuse");
    let xml2 = env2.root.join("etc/data/mobileap_cfg.xml");
    fs::create_dir_all(xml2.parent().unwrap()).unwrap();
    fs::write(
        &xml2,
        "<system><MobileAPCfg><MobileAPWanCfg><Profile>1</Profile><V4_UMTS_PROFILE_INDEX>1</V4_UMTS_PROFILE_INDEX></MobileAPWanCfg></MobileAPCfg></system>",
    )
    .unwrap();
    let cli2 = env2.root.join("usr/bin/QCMAP_CLI");
    fs::create_dir_all(cli2.parent().unwrap()).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        fs::write(
            &cli2,
            "#!/bin/sh\n\
             echo 'QCMAP_Server status update on MDM: UP'\n\
             echo 'MobileAP Enable succeeds.'\n\
             echo '  Failed to Create WWAN policy. Error 0x1a'\n",
        )
        .unwrap();
        let mut perm = fs::metadata(&cli2).unwrap().permissions();
        perm.set_mode(0o755);
        fs::set_permissions(&cli2, perm).unwrap();
    }
    let (ctx2, seen2) = spawn_fake_modem_ctx(&env2.root, |_| "\r\nOK\r\n".into());
    crate::paths::TEST_ENV
        .scope(env2.env(), async {
            let refused = post_network_lan(
                State(ctx2),
                Json(NetworkMutateReq::MpdnRule {
                    slot: 3,
                    mode: 1,
                    mac: Some("02:00:5e:10:00:01".into()),
                }),
            )
            .await;
            assert_eq!(refused.status(), StatusCode::BAD_GATEWAY);
        })
        .await;
    assert!(!seen2.lock().unwrap().iter().any(|c| c.contains("MPDN_rule")));
}

#[test]
fn enrich_mpdn_rules_reads_active_qcmap_lan_mac_only() {
    let mut rules = parse_mpdn_rules(
        "+QMAP: \"MPDN_rule\",0,0,0,0,0\r\n\
         +QMAP: \"MPDN_rule\",3,1,4,1,1\r\n",
    );
    let qcmap_show = "\
qcmap_lan.@profile[0]=profile\n\
qcmap_lan.@profile[0].profile_id='1'\n\
qcmap_lan.@profile[0].ippt_enable='0'\n\
qcmap_lan.@profile[0].ippt_bridge_context='0'\n\
qcmap_lan.@profile[0].ippt_mac_addr='02:00:5e:10:00:06'\n\
qcmap_lan.@profile[3]=profile\n\
qcmap_lan.@profile[3].profile_id='4'\n\
qcmap_lan.@profile[3].ippt_enable='1'\n\
qcmap_lan.@profile[3].ippt_bridge_context='4'\n\
qcmap_lan.@profile[3].ippt_mac_addr='02:00:5e:10:00:01'\n";
    enrich_mpdn_rules_from_qcmap_lan(&mut rules, qcmap_show);
    assert_eq!(rules[0].mac, "");
    assert_eq!(rules[1].mac, "02:00:5e:10:00:01");
}

#[tokio::test]
async fn mpdn_rule_repairs_uci_guards_eth_vlan_count_overwrites_and_rolls_back_vlan() {
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicBool, Ordering};

    let env = crate::paths::TestSandbox::new("mpdn-uci-vlan-guard");
    let xml_path = env.root.join("etc/data/mobileap_cfg.xml");
    fs::create_dir_all(xml_path.parent().unwrap()).unwrap();
    fs::write(
        &xml_path,
        "<system><MobileAPCfg><MobileAPWanCfg><Profile>1</Profile></MobileAPWanCfg></MobileAPCfg>\
<ConcurrentMobileAPCfg><Config><MobileAPWanCfg><Profile>2</Profile></MobileAPWanCfg></Config>\
<Config><MobileAPWanCfg><Profile>3</Profile></MobileAPWanCfg></Config>\
<Config><MobileAPWanCfg><Profile>4</Profile></MobileAPWanCfg></Config></ConcurrentMobileAPCfg></system>",
    )
    .unwrap();
    let qcmap_cfg = env.root.join("etc/config/qcmap_lan");
    fs::create_dir_all(qcmap_cfg.parent().unwrap()).unwrap();
    fs::write(&qcmap_cfg, "").unwrap();

    let uci_kv = env.root.join("uci_kv.txt");
    let uci_log = env.root.join("uci_calls.log");
    fs::write(
        &uci_kv,
        "ql_cust_config.@qcmap_configs[0].bind_when_create_wwan=1\n\
         qcmap_lan.@ipa_vlan_phy_config[0].eth_vlan_count=0\n\
         qcmap_lan.@no_of_configs[0].no_of_profiles=1\n",
    )
    .unwrap();
    let fake_uci = env.root.join("bin/uci");
    let script = format!(
        "#!/bin/sh\n\
         kv={kv}\n\
         log={log}\n\
         echo \"$*\" >> \"$log\"\n\
         [ \"$1\" = \"-q\" ] && shift\n\
         case \"$1\" in\n\
           get)\n\
             val=$(grep -F \"$2=\" \"$kv\" | tail -n1 | cut -d= -f2-)\n\
             [ -n \"$val\" ] || exit 1\n\
             printf '%s\\n' \"$val\"\n\
             ;;\n\
           set)\n\
             k=\"${{2%%=*}}\"\n\
             v=\"${{2#*=}}\"\n\
             grep -v -F \"$k=\" \"$kv\" > \"$kv.tmp\" || true\n\
             printf '%s=%s\\n' \"$k\" \"$v\" >> \"$kv.tmp\"\n\
             mv \"$kv.tmp\" \"$kv\"\n\
             ;;\n\
           add)\n\
             idx=$(grep -c '=zone\\|=forwarding\\|=profile' \"$kv\" || true)\n\
             sec=\"cfg$idx\"\n\
             printf '%s.%s=%s\\n' \"$2\" \"$sec\" \"$3\" >> \"$kv\"\n\
             printf '%s\\n' \"$sec\"\n\
             ;;\n\
           show)\n\
             grep -E \"^$2\\.\" \"$kv\" || true\n\
             ;;\n\
           commit)\n\
             ;;\n\
         esac\n",
        kv = uci_kv.display(),
        log = uci_log.display(),
    );
    fs::write(&fake_uci, script).unwrap();
    let mut perm = fs::metadata(&fake_uci).unwrap().permissions();
    perm.set_mode(0o755);
    fs::set_permissions(&fake_uci, perm).unwrap();

    let slot3_active = std::sync::Arc::new(AtomicBool::new(false));
    let vlan4_active = std::sync::Arc::new(AtomicBool::new(false));
    let fail_mpdn_write = std::sync::Arc::new(AtomicBool::new(false));
    let s3 = slot3_active.clone();
    let v4 = vlan4_active.clone();
    let fail_w = fail_mpdn_write.clone();

    let (ctx, seen) = spawn_fake_modem_ctx(&env.root, move |cmd| {
        if cmd == "AT+QMAP=\"MPDN_rule\"" {
            if s3.load(Ordering::SeqCst) {
                "\r\n+QMAP: \"MPDN_rule\",3,1,4,1,1\r\n\r\nOK\r\n".into()
            } else {
                "\r\n+QMAP: \"MPDN_rule\",3,0,0,0,0\r\n\r\nOK\r\n".into()
            }
        } else if cmd == "AT+QMAP=\"VLAN\"" {
            if v4.load(Ordering::SeqCst) {
                "\r\n+QMAP: \"VLAN\",4,\"enable\",1\r\n\r\nOK\r\n".into()
            } else {
                "\r\n+QMAP: \"VLAN\",0\r\n\r\nOK\r\n".into()
            }
        } else if cmd == "AT+QMAP=\"VLAN\",4,\"enable\"" {
            v4.store(true, Ordering::SeqCst);
            "\r\nOK\r\n".into()
        } else if cmd == "AT+QMAP=\"VLAN\",4,\"disable\"" {
            v4.store(false, Ordering::SeqCst);
            "\r\nOK\r\n".into()
        } else if cmd == "AT+QMAP=\"MPDN_rule\",3" {
            s3.store(false, Ordering::SeqCst);
            "\r\nOK\r\n".into()
        } else if cmd.starts_with("AT+QMAP=\"MPDN_rule\",3,1,") {
            if fail_w.load(Ordering::SeqCst) {
                "\r\nERROR\r\n".into()
            } else {
                s3.store(true, Ordering::SeqCst);
                "\r\nOK\r\n".into()
            }
        } else {
            "\r\nOK\r\n".into()
        }
    });

    crate::paths::TEST_ENV
        .scope(env.env(), async {
            // 1. Boot repair is a zero-UCI no-op returning Ok(false)
            let repaired = repair_qcmap_wwan_uci_for_existing_xml_profiles().await.unwrap();
            assert!(!repaired);
            assert!(!uci_log.exists(), "repair must not invoke uci");

            // 2. Failed MPDN_rule rolls back newly enabled VLAN 4
            fail_mpdn_write.store(true, Ordering::SeqCst);
            let err_res = post_network_lan(
                State(ctx.clone()),
                Json(NetworkMutateReq::MpdnRule {
                    slot: 3,
                    mode: 1,
                    mac: Some("02:00:5e:10:00:01".into()),
                }),
            )
            .await;
            assert_eq!(err_res.status(), StatusCode::BAD_REQUEST);
            assert!(!vlan4_active.load(Ordering::SeqCst));
            let cmds = seen.lock().unwrap().clone();
            assert!(cmds.contains(&"AT+QMAP=\"VLAN\",4,\"disable\"".to_string()), "{cmds:?}");

            // 3. Successful enable, then overwrite active slot clears first, then disable disables VLAN 4
            fail_mpdn_write.store(false, Ordering::SeqCst);
            let ok1 = post_network_lan(
                State(ctx.clone()),
                Json(NetworkMutateReq::MpdnRule {
                    slot: 3,
                    mode: 1,
                    mac: Some("02:00:5e:10:00:01".into()),
                }),
            )
            .await;
            assert_eq!(ok1.status(), StatusCode::OK);
            assert!(vlan4_active.load(Ordering::SeqCst));

            seen.lock().unwrap().clear();
            let ok2 = post_network_lan(
                State(ctx.clone()),
                Json(NetworkMutateReq::MpdnRule {
                    slot: 3,
                    mode: 1,
                    mac: Some("02:00:5e:10:00:02".into()),
                }),
            )
            .await;
            assert_eq!(ok2.status(), StatusCode::OK);
            let overwrite_cmds = seen.lock().unwrap().clone();
            let clr_i = overwrite_cmds.iter().position(|c| c == "AT+QMAP=\"MPDN_rule\",3");
            let set_i = overwrite_cmds
                .iter()
                .position(|c| c == "AT+QMAP=\"MPDN_rule\",3,1,4,1,1,\"02:00:5e:10:00:02\"");
            assert!(clr_i.is_some() && set_i.is_some() && clr_i < set_i, "{overwrite_cmds:?}");

            let off = post_network_lan(
                State(ctx),
                Json(NetworkMutateReq::MpdnRule { slot: 3, mode: 0, mac: None }),
            )
            .await;
            assert_eq!(off.status(), StatusCode::OK);
            assert!(!vlan4_active.load(Ordering::SeqCst));
            assert!(!uci_log.exists(), "mpdn_rule must not invoke uci");
            assert!(fs::read_to_string(&uci_kv).unwrap().contains("eth_vlan_count=0"));
        })
        .await;
}

#[tokio::test]
async fn resolve_live_lan_ip_prefers_ubus_and_dnsmasq_over_stale_qmap() {
    use std::os::unix::fs::PermissionsExt;

    let env = crate::paths::TestSandbox::new("lan-live-ubus-dnsmasq");
    fs::create_dir_all(env.root.join("etc/config")).unwrap();
    fs::write(env.root.join("etc/config/network"), "config interface 'lan'\n").unwrap();
    fs::create_dir_all(env.root.join("var/etc")).unwrap();
    fs::write(
        env.root.join("var/etc/dnsmasq.conf.lan_dns"),
        "domain-needed\ndhcp-range=set:lan,192.168.228.2,192.168.228.3,255.255.252.0,12h\n",
    )
    .unwrap();

    let fake_ubus = env.root.join("bin/ubus");
    fs::write(
        &fake_ubus,
        "#!/bin/sh\nprintf '{\"ipv4-address\":[{\"address\":\"192.168.228.1\",\"mask\":22}]}'\n",
    )
    .unwrap();
    fs::set_permissions(&fake_ubus, fs::Permissions::from_mode(0o755)).unwrap();

    let stale = parse_qmap_lan_ip("+QMAP: \"LANIP\",192.168.224.100,192.168.227.99,192.168.224.1");
    crate::paths::TEST_ENV
        .scope(env.env(), async {
            let got = resolve_live_lan_ip(stale).await.unwrap();
            assert_eq!(got.gateway_ip, "192.168.228.1");
            assert_eq!(got.pool_start, "192.168.228.2");
            assert_eq!(got.pool_end, "192.168.228.3");
            assert_eq!(got.netmask, "255.255.252.0 (/22)");
        })
        .await;
}

#[tokio::test]
async fn resolve_live_lan_ip_falls_back_to_uci_network_and_dhcp_lan() {
    let env = crate::paths::TestSandbox::new("lan-live-native-fallback");
    let stale = parse_qmap_lan_ip("+QMAP: \"LANIP\",192.168.99.100,192.168.99.200,192.168.99.1");
    crate::paths::TEST_ENV
        .scope(env.env(), async {
            let mut cfg = crate::dataplane::dhcp_lan::NetworkConfig {
                lan_ip: "192.168.50.1".into(),
                lan_prefix: 24,
                ..Default::default()
            };
            cfg.dhcp.enabled = true;
            cfg.dhcp.start_ip = "192.168.50.10".into();
            cfg.dhcp.end_ip = "192.168.50.50".into();
            crate::dataplane::dhcp_lan::save_network_config(&cfg).unwrap();

            let got = resolve_live_lan_ip(stale).await.unwrap();
            assert_eq!(got.gateway_ip, "192.168.50.1");
            assert_eq!(got.pool_start, "192.168.50.10");
            assert_eq!(got.pool_end, "192.168.50.50");
            assert_eq!(got.netmask, "255.255.255.0 (/24)");
        })
        .await;
}

#[tokio::test]
async fn resolve_live_lan_ip_keeps_qmap_fallback_without_openwrt_network_cfg() {
    let env = crate::paths::TestSandbox::new("lan-live-no-openwrt");
    let stale = parse_qmap_lan_ip("+QMAP: \"LANIP\",192.168.224.100,192.168.227.99,192.168.224.1");
    crate::paths::TEST_ENV
        .scope(env.env(), async {
            let got = resolve_live_lan_ip(stale.clone()).await.unwrap();
            assert_eq!(got.gateway_ip, "192.168.224.1");
            assert_eq!(got.pool_start, "192.168.224.100");
            assert_eq!(got.pool_end, "192.168.227.99");
            assert_eq!(got.netmask, "255.255.252.0 (/22)");
        })
        .await;
}

#[tokio::test]
async fn post_modem_at_reopens_and_retries_once_when_idle_stream_broke_before_send() {
    use std::collections::VecDeque;
    use std::io::{Read, Write};
    use std::net::Shutdown;
    use std::os::unix::io::IntoRawFd;
    use std::os::unix::net::UnixStream;

    let env = crate::paths::TestSandbox::new("at-retry-broken-smd");
    let (a1, mut b1) = UnixStream::pair().unwrap();
    let (a2, mut b2) = UnixStream::pair().unwrap();

    let t1 = std::thread::spawn(move || {
        let mut acc = Vec::new();
        let mut buf = [0u8; 256];
        while let Ok(n) = b1.read(&mut buf) {
            if n == 0 {
                break;
            }
            acc.extend_from_slice(&buf[..n]);
            if acc.contains(&b'\r') {
                acc.clear();
                let _ = b1.write_all(b"\r\nOK\r\n");
                let _ = b1.shutdown(Shutdown::Both);
                break;
            }
        }
    });
    let t2 = std::thread::spawn(move || {
        let mut acc = Vec::new();
        let mut buf = [0u8; 512];
        while let Ok(n) = b2.read(&mut buf) {
            if n == 0 {
                break;
            }
            acc.extend_from_slice(&buf[..n]);
            while let Some(pos) = acc.iter().position(|&c| c == b'\r') {
                let line: Vec<u8> = acc.drain(..=pos).collect();
                let cmd = String::from_utf8_lossy(&line).trim().to_string();
                if acc.first() == Some(&b'\n') {
                    acc.remove(0);
                }
                if cmd.is_empty() {
                    continue;
                }
                let reply = if cmd == "ATI" {
                    "\r\nQuectel\r\nRM551E-GL\r\n\r\nOK\r\n"
                } else {
                    "\r\nOK\r\n"
                };
                let _ = b2.write_all(reply.as_bytes());
            }
        }
    });

    let fds = std::sync::Mutex::new(VecDeque::from([a1.into_raw_fd(), a2.into_raw_fd()]));
    let mut ctx = HttpCtx::for_tests(&env.root);
    ctx.app.smd = crate::smd::SmdClient::spawn_with_opener(Box::new(move || {
        fds.lock().unwrap().pop_front().ok_or_else(|| "closed".into())
    }));

    // Warm open port 1, then wait for its peer shutdown to reach the reader as an idle EOF.
    let _ = ctx.app.smd.exec("AT", Priority::Interactive, Duration::from_secs(2)).await.unwrap();
    let _ = t1.join();
    tokio::time::sleep(Duration::from_millis(50)).await;

    let resp = post_modem_at(
        State(ctx),
        None,
        Json(AtExecReq {
            command: "ATI".into(),
            timeout_secs: Some(4),
            confirm: false,
        }),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = axum::body::to_bytes(resp.into_body(), 4096).await.unwrap();
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert!(v["response"].as_str().unwrap_or("").contains("Quectel"), "{v}");
    drop(t2);
}

#[tokio::test]
async fn cell_lock_api_exposes_deadman_and_scan_supports_nr5g_fast_mode() {
    let env = crate::paths::TestSandbox::new("cell-lock-deadman-scan");
    std::fs::create_dir_all(env.root.join("etc/cellcore")).unwrap();
    let (ctx, seen) = spawn_fake_modem_ctx(&env.root, |cmd| {
        if cmd.starts_with("AT+QSCAN=") {
            "\r\n+QSCAN: \"NR5G\",310,260,521310,589,-82,-11,22,41\r\nOK\r\n".into()
        } else {
            "\r\nOK\r\n".into()
        }
    });

    crate::paths::TEST_ENV
        .scope(env.env(), async {
            ctx.app
                .cell_lock_bypassed
                .store(true, std::sync::atomic::Ordering::Release);
            let get1 = get_cell_lock(State(ctx.clone())).await;
            assert_eq!(get1.status(), StatusCode::OK);
            let b1 = axum::body::to_bytes(get1.into_body(), 4096).await.unwrap();
            let v1: serde_json::Value = serde_json::from_slice(&b1).unwrap();
            assert_eq!(v1["cellLockDeadmanEnabled"], true);
            assert_eq!(v1["cellLockDeadmanSecs"], 180);
            assert_eq!(v1["bypassed"], true);
            assert!(v1.get("lteRaw").is_some() && v1.get("schedule").is_some());

            // Update deadman config via POST /api/v1/cellular/cell-lock without touching radio
            let req: CellLockReq = serde_json::from_value(serde_json::json!({
                "cellLockDeadmanEnabled": false,
                "cellLockDeadmanSecs": 240,
            }))
            .unwrap();
            let post_dm = post_cell_lock(State(ctx.clone()), Json(req)).await;
            assert_eq!(post_dm.status(), StatusCode::OK);
            assert!(!ctx.app.settings.read().await.cell_lock_deadman_enabled);
            assert_eq!(ctx.app.settings.read().await.cell_lock_deadman_secs, 240);

            // Fast 5G-only scan uses AT+QSCAN=2,1
            seen.lock().unwrap().clear();
            let scan_nr = post_cell_scan(
                State(ctx.clone()),
                axum::body::Bytes::from_static(br#"{"mode":"nr5g"}"#),
            )
            .await;
            assert_eq!(scan_nr.status(), StatusCode::OK);
            for _ in 0..50 {
                if ctx.app.qscan_running.lock().await.is_none() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
            assert!(
                seen.lock().unwrap().iter().any(|c| c == "AT+QSCAN=2,1"),
                "expected AT+QSCAN=2,1 in {:?}",
                *seen.lock().unwrap()
            );

            // LTE-only scan uses AT+QSCAN=1,1
            seen.lock().unwrap().clear();
            let scan_lte = post_cell_scan(
                State(ctx.clone()),
                axum::body::Bytes::from_static(br#"{"mode":"lte"}"#),
            )
            .await;
            assert_eq!(scan_lte.status(), StatusCode::OK);
            for _ in 0..50 {
                if ctx.app.qscan_running.lock().await.is_none() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
            assert!(seen.lock().unwrap().iter().any(|c| c == "AT+QSCAN=1,1"));

            // Invalid mode -> 400
            let bad = post_cell_scan(
                State(ctx.clone()),
                axum::body::Bytes::from_static(br#"{"mode":"gsm"}"#),
            )
            .await;
            assert_eq!(bad.status(), StatusCode::BAD_REQUEST);
        })
        .await;
}

#[tokio::test]
async fn post_modem_at_blocks_egmr_cmgs_qprtpara_qfotadl_andf_and_requires_confirm_for_scans() {
    let env = crate::paths::TestSandbox::new("at-console-guard");
    let (ctx, seen) = spawn_fake_modem_ctx(&env.root, |_| "\r\nOK\r\n".into());
    let auth_ext = Some(axum::Extension(crate::http::AuthCtx {
        token: Some(crate::tokens::TokenAuth {
            id: "0123456789abcdef".into(),
            name: "ops".into(),
            kind: crate::tokens::TokenKind::Rw,
        }),
        peer: None,
    }));

    // Even with confirm=true and an rw token, blocked commands are 403 and NEVER reach SMD.
    for cmd in [
        "AT+EGMR=1,7,\"356938035643809\"",
        "AT+QPRTPARA=1",
        "AT+QFOTADL=\"http://example.com/fw.zip\"",
        "AT&F",
        "AT&F0",
        "AT+CMGS=20",
        "AT+CMGW=20",
    ] {
        let resp = post_modem_at(
            State(ctx.clone()),
            auth_ext.clone(),
            Json(AtExecReq {
                command: cmd.into(),
                timeout_secs: Some(10),
                confirm: true,
            }),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "expected 403 for {cmd}");
    }

    // Long-blocking scan commands require confirm=true (428 without confirm).
    for scan in ["AT+COPS=?", "AT+QSCAN=3,1"] {
        let resp = post_modem_at(
            State(ctx.clone()),
            auth_ext.clone(),
            Json(AtExecReq {
                command: scan.into(),
                timeout_secs: Some(180),
                confirm: false,
            }),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::PRECONDITION_REQUIRED, "expected 428 for {scan}");
    }

    // Non-ASCII AT input returns 400 Bad Request cleanly without panicking.
    let non_ascii = post_modem_at(
        State(ctx.clone()),
        auth_ext.clone(),
        Json(AtExecReq {
            command: "ATé".into(),
            timeout_secs: Some(5),
            confirm: true,
        }),
    )
    .await;
    assert_eq!(non_ascii.status(), StatusCode::BAD_REQUEST);
    assert!(seen.lock().unwrap().is_empty(), "blocked/unconfirmed/non-ASCII commands must never reach SMD");

    // Confirmed AT+COPS=? executes cleanly and clears console_at_window on completion.
    let confirmed_scan = post_modem_at(
        State(ctx.clone()),
        auth_ext,
        Json(AtExecReq {
            command: "AT+COPS=?".into(),
            timeout_secs: Some(180),
            confirm: true,
        }),
    )
    .await;
    assert_eq!(confirmed_scan.status(), StatusCode::OK);
    assert_eq!(ctx.app.console_at_window(), (0, 0));
}

#[tokio::test]
async fn post_change_password_revokes_all_api_tokens_and_other_sessions() {
    let env = crate::paths::TestSandbox::new("pw-revoke-tokens");
    let old_pw = "OldPassword!23";
    let new_pw = "NewPassword!45";
    let old_hash = crate::auth::sha512_crypt(old_pw.as_bytes(), "saltsalt12345678", Some(1000));
    env.write("/etc/shadow", format!("root:{old_hash}:20000:0:99999:7:::\n"));

    let ctx = HttpCtx::for_tests(&env.root);
    let sess_keep = ctx.app.auth.create_session().await.unwrap();
    let sess_other = ctx.app.auth.create_session().await.unwrap();
    let (_, rw_tok) = ctx.app.tokens.create("ops", crate::tokens::TokenKind::Rw, None).unwrap();
    let (_, rd_tok) = ctx.app.tokens.create("mon", crate::tokens::TokenKind::Read, None).unwrap();

    let peer = SocketAddr::from(([192, 168, 224, 50], 40000));
    let mut headers = HeaderMap::new();
    headers.insert(
        header::COOKIE,
        HeaderValue::from_str(&format!("qm_session={}", sess_keep.token)).unwrap(),
    );

    crate::paths::TEST_ENV
        .scope(env.env(), async {
            let resp = post_change_password(
                State(ctx.clone()),
                ConnectInfo(peer),
                headers,
                Json(PasswordChangeReq {
                    current_password: old_pw.into(),
                    new_password: new_pw.into(),
                }),
            )
            .await;
            assert_eq!(resp.status(), StatusCode::OK);
            let body = axum::body::to_bytes(resp.into_body(), 4096).await.unwrap();
            let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(v["revokedTokens"], 2);

            // All API tokens are revoked immediately.
            assert!(ctx.app.tokens.list().is_empty());
            assert_eq!(
                ctx.app.tokens.authenticate(&rw_tok, peer.ip()),
                Err(crate::tokens::TokenError::Invalid)
            );
            assert_eq!(
                ctx.app.tokens.authenticate(&rd_tok, peer.ip()),
                Err(crate::tokens::TokenError::Invalid)
            );
            // Other sessions are revoked while the caller's session remains valid.
            assert!(ctx.app.auth.validate_token(&sess_other.token, false).await.is_none());
            assert!(ctx.app.auth.validate_token(&sess_keep.token, false).await.is_some());
        })
        .await;
}

#[tokio::test]
async fn password_change_reports_token_revocation_that_did_not_reach_disk() {
    let env = crate::paths::TestSandbox::new("pw-revoke-fail");
    let old_hash = crate::auth::sha512_crypt(b"OldPassword!23", "saltsalt12345678", Some(1000));
    env.write("/etc/shadow", format!("root:{old_hash}:20000:0:99999:7:::\n"));
    let store = env.root.join("api_tokens.json");
    let mut ctx = HttpCtx::for_tests(&env.root);
    ctx.app.tokens = crate::tokens::TokenStore::new(Some(store.clone()));
    let (_, tok) = ctx.app.tokens.create("ops", crate::tokens::TokenKind::Rw, None).unwrap();
    // A non-empty directory in its place can be neither replaced nor removed.
    fs::remove_file(&store).unwrap();
    fs::create_dir_all(store.join("x")).unwrap();
    let peer = SocketAddr::from(([192, 168, 224, 50], 40000));
    crate::paths::TEST_ENV
        .scope(env.env(), async {
            let change = async |from: &str, to: &str| {
                let resp = post_change_password(
                    State(ctx.clone()),
                    ConnectInfo(peer),
                    HeaderMap::new(),
                    Json(PasswordChangeReq { current_password: from.into(), new_password: to.into() }),
                )
                .await;
                assert_eq!(resp.status(), StatusCode::OK);
                let body = axum::body::to_bytes(resp.into_body(), 4096).await.unwrap();
                serde_json::from_slice::<serde_json::Value>(&body).unwrap()
            };
            let v = change("OldPassword!23", "NewPassword!45").await;
            assert_eq!(v["status"], "success");
            assert_eq!(v["revokedTokens"], 1);
            assert_eq!(v["tokenRevocationPersisted"], false);
            assert!(v["warning"].as_str().unwrap().contains("restart"));
            assert!(ctx.app.tokens.authenticate(&tok, peer.ip()).is_err(), "revoked in memory regardless");
            // Doing it again once storage works settles the debt, without a warning.
            fs::remove_dir_all(&store).unwrap();
            let v = change("NewPassword!45", "NewPassword!67").await;
            assert_eq!(v["tokenRevocationPersisted"], true);
            assert!(v.get("warning").is_none());
        })
        .await;
}

#[tokio::test]
async fn diagnostics_snapshot_is_structured_and_redacts_all_secrets() {
    let env = crate::paths::TestSandbox::new("diag-snapshot-redact");
    let ctx = HttpCtx::for_tests(&env.root);

    let fake_imei = "356938035643809";
    let fake_iccid = "8901260123456789012";
    let fake_imsi = "310260123456789";
    let fake_phone = "+15551234567";
    let fake_pw = "SuperSecretPass!99";

    {
        let mut sec = ctx.app.secrets.write().await;
        sec.imei = fake_imei.into();
        sec.iccid = fake_iccid.into();
        sec.imsi = fake_imsi.into();
        sec.previous_imei = Some("356938035643800".into());
        sec.phone_number = fake_phone.into();
    }
    {
        let mut m = ctx.app.modem.write().await;
        m.identity.masked_imei = "356938...3809".into();
        m.identity.phone_number = crate::parsers::mask_secret_id(fake_phone);
        m.serving = Some(crate::parsers::ServingCellInfo {
            state: "NOCONN".into(),
            rat: "NR5G-SA".into(),
            band: "n41".into(),
            pci: Some(258),
            rsrp: Some(-95.0),
            sinr: Some(18.0),
            ..Default::default()
        });
        m.thermals.push(crate::parsers::TempSensor {
            sensor: "pa1".into(),
            celsius: 42.5,
            domain: String::new(),
        });
    }
    {
        let mut intr = ctx.app.internals.write().await;
        intr.boot_slot = "_a".into();
    }
    let (_, api_tok) = ctx
        .app
        .tokens
        .create("diag-test", crate::tokens::TokenKind::Rw, None)
        .unwrap();

    // Inject an event carrying secret-looking fields to ensure recursive redaction strips them.
    crate::obs::emit(
        crate::obs::EventKind::BearerChange,
        crate::obs::Severity::Info,
        format!("Test event with {fake_imei}"),
        serde_json::json!({
            "imei": fake_imei,
            "iccid": fake_iccid,
            "imsi": fake_imsi,
            "phoneNumber": fake_phone,
            "password": fake_pw,
            "apiToken": api_tok,
            "safeField": "ok",
        }),
    );

    let snap = build_diagnostics_snapshot(&ctx.app).await;
    assert_eq!(snap["version"], "test");
    assert!(snap["generatedAt"].as_u64().unwrap_or(0) > 0);
    assert_eq!(snap["bootSlot"], "_a");
    assert_eq!(snap["serving"]["band"], "n41");
    assert!(snap["carriers"].is_array());
    assert!(snap["mimo"].is_object());
    assert!(snap["thermals"].is_array());
    assert!(snap["dataplane"].is_object());
    assert!(snap["failover"].is_object());
    assert!(snap["linkWatch"].is_object());
    assert!(snap["recentEvents"].is_array());

    let text = serde_json::to_string(&snap).unwrap();
    for forbidden in [
        fake_imei,
        fake_iccid,
        fake_imsi,
        fake_phone,
        fake_pw,
        &api_tok,
        "356938035643800",
    ] {
        assert!(
            !text.contains(forbidden),
            "secret value {forbidden} leaked into diagnostics snapshot: {text}"
        );
    }
    // Also ensure secret field names do not appear inside snapshot JSON
    let lower = text.to_ascii_lowercase();
    for forbidden_key in ["\"imei\"", "\"iccid\"", "\"imsi\"", "\"phonenumber\"", "\"password\"", "\"apitoken\""] {
        assert!(
            !lower.contains(forbidden_key),
            "secret field {forbidden_key} leaked into diagnostics snapshot: {text}"
        );
    }
}

fn assert_wire_contract(endpoint: &str, actual: &serde_json::Value, contracts: &serde_json::Value) {
    let spec = &contracts["responses"][endpoint];
    assert!(spec.is_object(), "missing response contract for {endpoint}");
    let obj = actual
        .as_object()
        .unwrap_or_else(|| panic!("{endpoint} response must be a JSON object, got: {actual}"));

    for key in spec["keys"].as_array().expect("contract keys array") {
        let k = key.as_str().expect("key string");
        assert!(
            obj.contains_key(k),
            "wire-contract drift on {endpoint}: missing top-level key {k:?} in {actual}"
        );
    }

    if let Some(nested) = spec.get("nestedKeys").and_then(|v| v.as_object()) {
        for (path, req_keys) in nested {
            let keys = req_keys.as_array().expect("nested keys array");
            if let Some(arr_field) = path.strip_suffix("[]") {
                let arr = obj
                    .get(arr_field)
                    .and_then(|v| v.as_array())
                    .unwrap_or_else(|| panic!("{endpoint}: expected array field {arr_field:?}"));
                if let Some(first) = arr.first() {
                    let elem = first
                        .as_object()
                        .unwrap_or_else(|| panic!("{endpoint}: expected object in {arr_field}[0]"));
                    for k in keys {
                        let ks = k.as_str().unwrap();
                        assert!(
                            elem.contains_key(ks),
                            "wire-contract drift on {endpoint} ({path}): missing key {ks:?} in {first}"
                        );
                    }
                }
            } else {
                let child = obj
                    .get(path)
                    .and_then(|v| v.as_object())
                    .unwrap_or_else(|| panic!("{endpoint}: expected object field {path:?} in {actual}"));
                for k in keys {
                    let ks = k.as_str().unwrap();
                    assert!(
                        child.contains_key(ks),
                        "wire-contract drift on {endpoint} ({path}): missing key {ks:?} in {actual}"
                    );
                }
            }
        }
    }
}

async fn resp_json(resp: axum::response::Response) -> serde_json::Value {
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20).await.unwrap();
    serde_json::from_slice(&bytes).unwrap_or_else(|e| {
        panic!("invalid JSON body ({e}): {}", String::from_utf8_lossy(&bytes))
    })
}

#[tokio::test]
async fn wire_contracts_match_rust_handlers_and_request_structs() {
    let contracts: serde_json::Value =
        serde_json::from_str(include_str!("../../../../tests/fixtures/wire-contracts.json"))
            .expect("valid tests/fixtures/wire-contracts.json");
    let env = crate::paths::TestSandbox::new("wire-contracts");
    let ctx = crate::http::HttpCtx::for_tests(&env.root);

    crate::paths::TEST_ENV
        .scope(env.env(), async {
            // 1. GET /api/v1/system/ota
            let ota_resp = super::system::get_ota(axum::extract::State(ctx.clone())).await;
            assert_eq!(ota_resp.status(), axum::http::StatusCode::OK);
            let ota_json = resp_json(ota_resp).await;
            assert_wire_contract("GET /api/v1/system/ota", &ota_json, &contracts);

            // 2. POST /api/v1/system/ota confirmation flow (UPGRADE & DOWNGRADE)
            let ota_up: super::system::OtaReq =
                serde_json::from_value(serde_json::json!({ "action": "upgrade" })).unwrap();
            let resp_up = super::system::post_ota(axum::extract::State(ctx.clone()), axum::Json(ota_up)).await;
            assert_eq!(resp_up.status(), axum::http::StatusCode::PRECONDITION_REQUIRED);
            let up_json = resp_json(resp_up).await;
            assert_wire_contract("POST /api/v1/system/ota#confirm_required", &up_json, &contracts);
            assert_eq!(up_json["confirm"], "UPGRADE");
            assert_eq!(up_json["requiredConfirm"], "UPGRADE");

            let ota_down: super::system::OtaReq = serde_json::from_value(
                serde_json::json!({ "action": "upgrade", "allowDowngrade": true }),
            )
            .unwrap();
            let resp_down =
                super::system::post_ota(axum::extract::State(ctx.clone()), axum::Json(ota_down)).await;
            assert_eq!(resp_down.status(), axum::http::StatusCode::PRECONDITION_REQUIRED);
            let down_json = resp_json(resp_down).await;
            assert_wire_contract("POST /api/v1/system/ota#confirm_required", &down_json, &contracts);
            assert_eq!(down_json["confirm"], "DOWNGRADE");
            assert_eq!(down_json["requiredConfirm"], "DOWNGRADE");

            // 3. GET /api/v1/admin/system & /api/v1/admin/system/timezones
            let sys_json = resp_json(crate::admin::system::get_system().await).await;
            assert_wire_contract("GET /api/v1/admin/system", &sys_json, &contracts);

            let tz_json = resp_json(crate::admin::system::get_timezones().await).await;
            assert_wire_contract("GET /api/v1/admin/system/timezones", &tz_json, &contracts);
            assert!(tz_json["zones"].as_array().unwrap().len() > 400);

            // 4. GET /api/v1/admin/access
            let acc_json = resp_json(crate::admin::access::get_access().await).await;
            assert_wire_contract("GET /api/v1/admin/access", &acc_json, &contracts);

            // 5. GET /api/v1/admin/network/{interfaces,routes,static-routes} via admin router
            let admin_router = crate::admin::routes().with_state(ctx.clone());
            for endpoint in [
                "/api/v1/admin/network/interfaces",
                "/api/v1/admin/network/routes",
                "/api/v1/admin/network/static-routes",
            ] {
                let req = axum::http::Request::builder()
                    .method(axum::http::Method::GET)
                    .uri(endpoint)
                    .body(axum::body::Body::empty())
                    .unwrap();
                let resp = tower::ServiceExt::oneshot(admin_router.clone(), req).await.unwrap();
                assert_eq!(resp.status(), axum::http::StatusCode::OK, "{endpoint} failed");
                let body = resp_json(resp).await;
                assert_wire_contract(&format!("GET {endpoint}"), &body, &contracts);
            }

            // 6. GET /api/v1/dataplane/lan & /api/v1/dataplane/firewall
            let lan_json = resp_json(crate::dataplane::dhcp_lan::get_lan().await).await;
            assert_wire_contract("GET /api/v1/dataplane/lan", &lan_json, &contracts);

            let fw_json = resp_json(crate::dataplane::firewall_nft::get_firewall(State(ctx.clone())).await).await;
            assert_wire_contract("GET /api/v1/dataplane/firewall", &fw_json, &contracts);

            // 7. GET /api/v1/security/audit & /api/v1/cellular/capabilities
            let sec_json =
                resp_json(crate::hardening::get_security_audit(axum::extract::State(ctx.clone())).await)
                    .await;
            assert_wire_contract("GET /api/v1/security/audit", &sec_json, &contracts);

            let cap_json =
                resp_json(super::cellular::get_capabilities(axum::extract::State(ctx.clone()), None).await)
                    .await;
            assert_wire_contract("GET /api/v1/cellular/capabilities", &cap_json, &contracts);

            // 8. Request payload deserialization + validation checks
            for sample in contracts["requests"]["POST /api/v1/system/ota"]["samples"]
                .as_array()
                .unwrap()
            {
                let _: super::system::OtaReq = serde_json::from_value(sample.clone())
                    .unwrap_or_else(|e| panic!("OtaReq failed on {sample}: {e}"));
            }
            for sample in contracts["requests"]["POST /api/v1/admin/system"]["samples"]
                .as_array()
                .unwrap()
            {
                let req: crate::admin::system::SystemReq = serde_json::from_value(sample.clone())
                    .unwrap_or_else(|e| panic!("SystemReq failed on {sample}: {e}"));
                crate::admin::system::validate_system(&req)
                    .unwrap_or_else(|e| panic!("validate_system failed on {sample}: {e}"));
            }
            for sample in contracts["requests"]["POST /api/v1/admin/access/dropbear"]["samples"]
                .as_array()
                .unwrap()
            {
                let req: crate::admin::access::DropbearReq = serde_json::from_value(sample.clone())
                    .unwrap_or_else(|e| panic!("DropbearReq failed on {sample}: {e}"));
                assert!(
                    crate::admin::validate::parse_port(req.port.trim()).is_some(),
                    "DropbearReq port invalid on {sample}"
                );
            }
            for sample in contracts["requests"]["POST /api/v1/dataplane/lan/static-routes"]["samples"]
                .as_array()
                .unwrap()
            {
                let route: crate::dataplane::dhcp_lan::StaticRoute =
                    serde_json::from_value(sample.clone())
                        .unwrap_or_else(|e| panic!("lan StaticRoute failed on {sample}: {e}"));
                assert!(!route.id.is_empty() && !route.target.is_empty());
            }
        })
        .await;
}

/// Sorted keys of an object, or of the first element of an array.
fn wire_keys(v: &serde_json::Value) -> Option<Vec<String>> {
    let obj = v.as_object().or_else(|| v.as_array()?.first()?.as_object())?;
    let mut keys: Vec<String> = obj.keys().cloned().collect();
    keys.sort();
    Some(keys)
}

/// `strictResponses` holds the exact key sets the web UI is written against.
/// Unlike [`assert_wire_contract`], an extra or renamed key fails too: the dev
/// mock is held to the same sets, so the UI cannot be tested against fields the
/// daemon does not send.
#[tokio::test]
async fn strict_wire_contracts_match_the_mounted_router() {
    let contracts: serde_json::Value =
        serde_json::from_str(include_str!("../../../../tests/fixtures/wire-contracts.json")).unwrap();
    let env = crate::paths::TestSandbox::new("wire-strict");
    env.write_exec("/bin/ping", "#!/bin/sh\necho pong\n");
    crate::paths::TEST_ENV
        .scope(env.env(), async {
            let ctx = crate::http::HttpCtx::for_tests(&env.root);
            ctx.app.daemon_logs.write().await.push_back("cellcored: started".into());
            ctx.app.ping_realtime.write().await.push_back(crate::state::PingPoint {
                timestamp: "2026-01-01T00:00:00Z".into(),
                ts: 1,
                host: "1.1.1.1".into(),
                latency: 1.0,
                packet_loss: 0.0,
                ok: true,
            });
            ctx.app.speedtest_history.write().await.push(crate::state::SpeedtestRun::default());
            crate::obs::events::emit(
                crate::obs::EventKind::DaemonStart,
                crate::obs::Severity::Info,
                "contract",
                serde_json::json!({}),
            );
            let sess = ctx.app.auth.create_session().await.unwrap();
            let router = crate::http::build_router(ctx);
            let call = async |method: &str, uri: &str, body: &str| {
                let req = axum::http::Request::builder()
                    .method(method)
                    .uri(uri)
                    .header("cookie", format!("qm_session={}", sess.token))
                    .header("x-qm-csrf", &sess.csrf_token)
                    .header("content-type", "application/json")
                    .extension(axum::extract::ConnectInfo(std::net::SocketAddr::from(([127, 0, 0, 1], 4000))))
                    .body(axum::body::Body::from(body.to_string()))
                    .unwrap();
                let resp = tower::ServiceExt::oneshot(router.clone(), req).await.unwrap();
                assert_eq!(resp.status(), axum::http::StatusCode::OK, "{method} {uri}");
                resp_json(resp).await
            };
            let job = call("POST", "/api/v1/admin/diag/run", r#"{"tool":"ping","host":"1.1.1.1"}"#).await;

            let mut drift = Vec::new();
            for (endpoint, spec) in contracts["strictResponses"].as_object().unwrap() {
                let path = endpoint.strip_prefix("GET ").unwrap().replace("{id}", &job["id"].to_string());
                let body = call("GET", &path, "").await;
                for (at, want) in spec.as_object().unwrap() {
                    let got = if at.is_empty() { wire_keys(&body) } else { wire_keys(&body[at.as_str()]) };
                    let want: Vec<String> = serde_json::from_value(want.clone()).unwrap();
                    if got.as_ref() != Some(&want) {
                        drift.push(format!("{endpoint} [{at}]: {}", serde_json::to_string(&got).unwrap()));
                    }
                }
            }
            assert!(drift.is_empty(), "tests/fixtures/wire-contracts.json strictResponses differ:\n{}", drift.join("\n"));
        })
        .await;
}
