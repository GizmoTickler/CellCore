use std::{collections::BTreeMap, sync::atomic::AtomicBool};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::{
    parsers::{MimoSignalData, ServingCellInfo},
    smd::AtResponse,
    state::{
        CellLockBypassReason, DailyUsageEntry, DataUsageState, MemoryTelemetry, MonthlyUsageEntry,
        TrafficDirectionStats, TrafficInterfaceStats, UptimeTelemetry, load_json_or_default,
        save_json_compact_atomic,
    },
};

    use super::*;
    use crate::state::redact_sensitive;

    #[test]
    fn icmp_checksum_rfc_validates() {
        let mut pkt = [0u8; 16];
        pkt[0] = 8;
        pkt[4..6].copy_from_slice(&0x1234u16.to_be_bytes());
        pkt[6..8].copy_from_slice(&1u16.to_be_bytes());
        pkt[8..16].copy_from_slice(b"QUECMGR4");
        let c = icmp_checksum(&pkt);
        pkt[2..4].copy_from_slice(&c.to_be_bytes());
        assert_eq!(icmp_checksum(&pkt), 0);
    }

    #[test]
    fn redacts_imei_and_iccid_numbers() {
        assert_eq!(
            redact_sensitive("Profile ICCID 89012600001234567890 ok"),
            "Profile ICCID [REDACTED_ID] ok"
        );
        assert_eq!(redact_sensitive("ARFCN 521310 PCI 589"), "ARFCN 521310 PCI 589");
    }

    #[test]
    fn ping_without_reply_is_an_error() {
        let ok = "PING 8.8.8.8 (8.8.8.8): 56 data bytes\n64 bytes from 8.8.8.8: seq=0 ttl=117 time=31.452 ms\n";
        assert_eq!(parse_ping_rtt(ok), Some(31.452));
        let lost = "PING 8.8.8.8 (8.8.8.8): 56 data bytes\n\n--- 8.8.8.8 ping statistics ---\n1 packets transmitted, 0 packets received, 100% packet loss\n";
        assert_eq!(parse_ping_rtt(lost), None);
    }

    #[test]
    fn disconnects_are_counted() {
        let mut d = DisconnectTracker::default();
        assert_eq!(d.observe(None), 0, "down at start is not a disconnect");
        assert_eq!(d.observe(Some(10)), 0);
        assert_eq!(d.observe(Some(22)), 0);
        assert_eq!(d.observe(None), 1, "up -> down");
        assert_eq!(d.observe(None), 1);
        assert_eq!(d.observe(Some(3)), 1);
        assert_eq!(d.observe(Some(1)), 2, "uptime went backwards: reconnected between polls");
    }

    #[tokio::test]
    async fn poll_system_vitals_resets_session_uptime_when_wan_drops() {
        let env = crate::paths::TestSandbox::new("vitals-wan-drop");
        crate::paths::TEST_ENV
            .scope(env.env(), async {
                let auth = crate::auth::AuthStore::new(env.root.join("sessions"));
                let state = AppState::for_tests(env.root.clone(), auth);
                {
                    let s = state.session_uptime.read().await.clone();
                    assert_eq!(s.is_connected, Some(false));
                    assert_eq!(s.disconnect_count, Some(0));
                    assert_eq!(s.uptime_seconds, 0);
                    assert_eq!(s.uptime_formatted, "0s");
                    let d = state.device_uptime.read().await.clone();
                    assert_eq!(d.is_connected, None);
                    assert_eq!(d.disconnect_count, None);
                }

                let up = UptimeTelemetry {
                    uptime_seconds: 120,
                    uptime_formatted: "2m 0s".into(),
                    is_connected: Some(true),
                    disconnect_count: Some(1),
                    timestamp: "2026-11-18 00:00:00".into(),
                };
                let mut slow_cache = SlowVitalsCache::default();
                let mut eth_deg = None;
                let mut eth_ren = None;
                let mut vitals_diff = VitalsBroadcastDiff::default();
                poll_system_vitals(&state, "_a", Some(up), true, &mut slow_cache, &mut eth_deg, &mut eth_ren, &mut vitals_diff).await;
                assert_eq!(state.session_uptime.read().await.is_connected, Some(true));
                assert_eq!(state.session_uptime.read().await.uptime_seconds, 120);

                poll_system_vitals(&state, "_a", None, false, &mut slow_cache, &mut eth_deg, &mut eth_ren, &mut vitals_diff).await;
                let dropped = state.session_uptime.read().await.clone();
                assert_eq!(dropped.is_connected, Some(false));
                assert_eq!(dropped.uptime_seconds, 0);
                assert_eq!(dropped.uptime_formatted, "0s");
                assert!(dropped.disconnect_count.is_some());
            })
            .await;
    }

    #[tokio::test]
    async fn zero_byte_tick_after_clear_does_not_recreate_daily_row() {
        let env = crate::paths::TestSandbox::new("zero-usage-tick");
        std::fs::create_dir_all(env.root.join("etc/cellcore")).unwrap();
        std::fs::create_dir_all(env.root.join("tmp/cellcore")).unwrap();

        crate::paths::TEST_ENV
            .scope(env.env(), async {
                let auth = crate::auth::AuthStore::new(env.root.join("sessions"));
                let app = AppState::for_tests(env.root.clone(), auth);
                {
                    let mut u = app.data_usage.write().await;
                    u.last_iface = "rmnet_data0".into();
                    u.last_raw_rx = 500;
                    u.last_raw_tx = 200;
                    u.daily.clear();
                    u.monthly.clear();
                    save_json_compact_atomic(DATA_USAGE_PATH, &*u, 0o600).unwrap();
                }

                let mut tracker = UsageFlushTracker::default();
                let valid_wall = crate::state::MIN_VALID_WALL_CLOCK_SECS + 3600;
                let ymd = ("2026-11-21".to_string(), "2026-11".to_string(), 21u8);
                update_persistent_usage_with_clock(
                    &app,
                    "rmnet_data0",
                    500,
                    200,
                    &mut tracker,
                    valid_wall,
                    ymd.clone(),
                    Instant::now(),
                )
                .await;
                {
                    let u = app.data_usage.read().await;
                    assert!(u.daily.is_empty());
                    assert!(u.monthly.is_empty());
                }
                let on_disk_idle: serde_json::Value =
                    serde_json::from_str(&std::fs::read_to_string(env.root.join("etc/cellcore/data_usage.json")).unwrap())
                        .unwrap();
                assert_eq!(on_disk_idle["daily"], serde_json::json!([]));

                update_persistent_usage_with_clock(
                    &app,
                    "rmnet_data0",
                    1524,
                    200,
                    &mut tracker,
                    valid_wall,
                    ymd,
                    Instant::now(),
                )
                .await;
                {
                    let u = app.data_usage.read().await;
                    assert_eq!(u.daily.len(), 1);
                    assert_eq!(u.daily[0].rx_bytes, 1024);
                    assert_eq!(u.monthly.len(), 1);
                }
                let on_disk_active: serde_json::Value =
                    serde_json::from_str(&std::fs::read_to_string(env.root.join("etc/cellcore/data_usage.json")).unwrap())
                        .unwrap();
                assert_eq!(on_disk_active["daily"][0]["rxBytes"], serde_json::json!(1024));
            })
            .await;
    }

    #[test]
    fn should_poll_atfwd_throttles_background_ticks_for_60s() {
        assert!(should_poll_atfwd(Priority::Interactive, false, false, 100, 95));
        assert!(should_poll_atfwd(Priority::Telemetry, true, false, 100, 95));
        assert!(should_poll_atfwd(Priority::Telemetry, false, true, 100, 95));
        assert!(should_poll_atfwd(Priority::Telemetry, false, false, 100, 0));
        assert!(should_poll_atfwd(Priority::Telemetry, false, false, 160, 100));
        assert!(!should_poll_atfwd(Priority::Telemetry, false, false, 159, 100));
    }

    #[test]
    fn telemetry_command_order_keeps_atfwd_mid_batch() {
        let with_atfwd: Vec<String> = build_telemetry_commands(
            "AT+QCAINFO",
            "AT+QNWCFG=\"nr5g_time_advance\"",
            "AT+QNWCFG=\"lte_time_advance\"",
            true,
            false,
        )
        .into_iter()
        .map(|(c, _)| c)
        .collect();
        let qrsrp_i = with_atfwd
            .iter()
            .position(|c| c == "AT+QRSRP;+QRSRQ;+QSINR")
            .unwrap();
        let qmap_i = with_atfwd.iter().position(|c| c == "AT+QMAP=\"WWAN\"").unwrap();
        let cgcont_i = with_atfwd.iter().position(|c| c == "AT+CGCONTRDP").unwrap();
        let qtemp_i = with_atfwd.iter().position(|c| c == "AT+QTEMP").unwrap();
        let qspn_i = with_atfwd.iter().position(|c| c == "AT+QSPN").unwrap();
        assert!(!with_atfwd.iter().any(|c| c == "AT+C5GREG?"));
        assert!(qrsrp_i < qmap_i && qmap_i < cgcont_i && cgcont_i < qtemp_i && qtemp_i < qspn_i);
        // Four fast baseband commands always trail AT+QTEMP so /dev/smd11 recovers cleanly.
        assert_eq!(with_atfwd.len() - qtemp_i - 1, 4);

        let fast_only: Vec<String> = build_telemetry_commands(
            "AT+QCAINFO",
            "AT+QNWCFG=\"nr5g_time_advance\"",
            "AT+QNWCFG=\"lte_time_advance\"",
            false,
            false,
        )
        .into_iter()
        .map(|(c, _)| c)
        .collect();
        assert!(!fast_only.iter().any(|c| c == "AT+QMAP=\"WWAN\"" || c == "AT+QTEMP"));
    }

    #[test]
    fn telemetry_command_order_omits_qmap_in_native_mode_while_keeping_qtemp_and_trailing_baseband() {
        let native_cmds: Vec<String> = build_telemetry_commands_with_qmap(
            "AT+QCAINFO",
            "AT+QNWCFG=\"nr5g_time_advance\"",
            "AT+QNWCFG=\"lte_time_advance\"",
            true,
            false,
            false,
        )
        .into_iter()
        .map(|(c, _)| c)
        .collect();
        assert!(!native_cmds.iter().any(|c| c == "AT+QMAP=\"WWAN\""));
        let cgcont_i = native_cmds.iter().position(|c| c == "AT+CGCONTRDP").unwrap();
        let qtemp_i = native_cmds.iter().position(|c| c == "AT+QTEMP").unwrap();
        assert!(cgcont_i < qtemp_i);
        assert_eq!(native_cmds.len() - qtemp_i - 1, 4);

        // Native mode + NR5G-SA + cached QSPN omits QMAP, CGCONTRDP, QSPN, and lte_time_advance (6 cmds total!)
        let lean_sa: Vec<String> = build_telemetry_commands_full(
            "AT+QCAINFO",
            "AT+QNWCFG=\"nr5g_time_advance\"",
            None,
            false,
            false,
            false,
            false,
            false,
            false,
            false,
            true,
        )
        .into_iter()
        .map(|(c, _)| c)
        .collect();
        assert_eq!(
            lean_sa,
            vec![
                "AT+CFUN?",
                "AT+QENG=\"servingcell\"",
                "AT+QCAINFO",
                "AT+QRSRP;+QRSRQ;+QSINR",
                "AT+QNWCFG=\"nr5g_mimo_info\"",
                "AT+QNWCFG=\"nr5g_time_advance\"",
                "AT+QUIMSLOT?",
            ]
        );
    }

    #[test]
    fn eth0_sysfs_speed_reports_down_on_carrier_zero_or_negative_speed() {
        assert_eq!(
            parse_eth_sysfs_speed(Some("0\n"), Some("2500\n"), Some("full\n")),
            ("down".into(), "down".into())
        );
        assert_eq!(
            parse_eth_sysfs_speed(Some("1\n"), Some("-1\n"), Some("unknown\n")),
            ("down".into(), "down".into())
        );
        assert_eq!(
            parse_eth_sysfs_speed(None, None, None),
            ("down".into(), "down".into())
        );
        assert_eq!(
            parse_eth_sysfs_speed(Some("1\n"), Some("2500\n"), Some("full\n")),
            ("2500Mb/s".into(), "full".into())
        );
        assert!(is_eth0_degraded_auto("auto", "100Mb/s", "full"));
        assert!(is_eth0_degraded_auto("auto", "2500Mb/s", "half"));
        assert!(!is_eth0_degraded_auto("auto", "2500Mb/s", "full"));
        assert!(!is_eth0_degraded_auto("auto", "down", "down"));
        assert!(!is_eth0_degraded_auto("100", "100Mb/s", "full"));
    }

    #[tokio::test]
    async fn usage_flush_cuts_etc_wear_to_6h_or_50mib_and_blocks_1970_pre_ntp_buckets() {
        let sbx = crate::paths::TestSandbox::new("usage-wear-cut");
        std::fs::create_dir_all(sbx.root.join("etc/cellcore")).unwrap();
        std::fs::create_dir_all(sbx.root.join("tmp/cellcore")).unwrap();

        crate::paths::TEST_ENV
            .scope(sbx.env(), async {
                let auth = crate::auth::AuthStore::new(sbx.root.join("sessions"));
                let app = AppState::for_tests(sbx.root.clone(), auth);
                {
                    let mut u = app.data_usage.write().await;
                    u.last_iface = "rmnet_data0".into();
                    u.last_raw_rx = 0;
                    u.last_raw_tx = 0;
                }

                let mut tracker = UsageFlushTracker::default();
                let t0 = Instant::now();

                // 1. Pre-NTP wall clock (e.g. 42s in 1970): holds delta in memory, NO 1970-01-01 bucket!
                update_persistent_usage_with_clock(
                    &app,
                    "rmnet_data0",
                    4096,
                    1024,
                    &mut tracker,
                    42,
                    ("1970-01-01".into(), "1970-01".into(), 1),
                    t0,
                )
                .await;
                assert!(app.data_usage.read().await.daily.is_empty());
                assert!(!sbx.root.join("etc/cellcore/data_usage.json").exists());

                // 2. NTP syncs -> first post-NTP tick folds held 4096+1024 + new 1000 into 2026-11-21
                // and flushes initial daily bucket to /etc and /tmp (0600).
                let valid_wall = crate::state::MIN_VALID_WALL_CLOCK_SECS + 100;
                let ymd = ("2026-11-21".to_string(), "2026-11".to_string(), 21u8);
                update_persistent_usage_with_clock(
                    &app,
                    "rmnet_data0",
                    5096,
                    1024,
                    &mut tracker,
                    valid_wall,
                    ymd.clone(),
                    t0,
                )
                .await;
                assert_eq!(app.data_usage.read().await.daily[0].rx_bytes, 5096);
                let etc_file = sbx.root.join("etc/cellcore/data_usage.json");
                let tmp_file = sbx.root.join("tmp/cellcore/data_usage.json");
                assert!(etc_file.exists() && tmp_file.exists());
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    assert_eq!(
                        std::fs::metadata(&tmp_file).unwrap().permissions().mode() & 0o777,
                        0o600
                    );
                }

                // 3. 10 minutes later (+1 MiB): writes /tmp snapshot (5m), does NOT touch /etc (<6h & <50MiB)!
                let t_10m = t0 + Duration::from_secs(600);
                update_persistent_usage_with_clock(
                    &app,
                    "rmnet_data0",
                    5096 + 1024 * 1024,
                    1024,
                    &mut tracker,
                    valid_wall + 600,
                    ymd.clone(),
                    t_10m,
                )
                .await;
                let etc_v: serde_json::Value =
                    serde_json::from_str(&std::fs::read_to_string(&etc_file).unwrap()).unwrap();
                let tmp_v: serde_json::Value =
                    serde_json::from_str(&std::fs::read_to_string(&tmp_file).unwrap()).unwrap();
                assert_eq!(etc_v["daily"][0]["rxBytes"], 5096, "/etc must not be rewritten at 10m");
                assert_eq!(tmp_v["daily"][0]["rxBytes"], 5096 + 1024 * 1024, "/tmp updated at 5m");

                // 4. Startup load_initial_data_usage prefers fresher /tmp snapshot over stale /etc.
                let loaded = load_initial_data_usage();
                assert_eq!(loaded.daily[0].rx_bytes, 5096 + 1024 * 1024);

                // 5. >= 512 MiB accumulated delta triggers /etc flush once past the 3600s debounce even before 6h.
                let big_rx = 5096 + 520 * 1024 * 1024;
                update_persistent_usage_with_clock(
                    &app,
                    "rmnet_data0",
                    big_rx,
                    1024,
                    &mut tracker,
                    valid_wall + 3605,
                    ymd.clone(),
                    t0 + Duration::from_secs(3605),
                )
                .await;
                let etc_after_512m: serde_json::Value =
                    serde_json::from_str(&std::fs::read_to_string(&etc_file).unwrap()).unwrap();
                assert_eq!(etc_after_512m["daily"][0]["rxBytes"], big_rx);

                // 6. Small delta after 6 hours also flushes /etc.
                update_persistent_usage_with_clock(
                    &app,
                    "rmnet_data0",
                    big_rx + 2048,
                    1024,
                    &mut tracker,
                    valid_wall + 3605 + DATA_USAGE_ETC_FLUSH_SECS + 10,
                    ymd,
                    t0 + Duration::from_secs(3605 + DATA_USAGE_ETC_FLUSH_SECS + 10),
                )
                .await;
                let etc_after_6h: serde_json::Value =
                    serde_json::from_str(&std::fs::read_to_string(&etc_file).unwrap()).unwrap();
                assert_eq!(etc_after_6h["daily"][0]["rxBytes"], big_rx + 2048);
            })
            .await;
    }

    #[tokio::test]
    async fn cell_lock_deadman_clears_live_lock_preserves_settings_and_reprobes() {
        let sbx = crate::paths::TestSandbox::new("deadman-reprobe");
        let modem = crate::fakeat::FakeModem::new(crate::fakeat::Radio::new("2:66", "41", "41", "AUTO", 0));
        modem.with(|s| {
            s.lock5g = Some("589,521310,30,41".into());
        });

        crate::paths::TEST_ENV
            .scope(sbx.env(), async {
                let auth = crate::auth::AuthStore::new(sbx.root.join("sessions"));
                let app = AppState::for_tests_with_smd(sbx.root.clone(), auth, modem.client());
                {
                    let mut s = app.settings.write().await;
                    s.cell_lock_deadman_enabled = true;
                    s.cell_lock_deadman_secs = 180;
                    s.cell_lock_nr5g = "589,521310,30,41".into();
                    s.cell_lock_nr5g_persist = true;
                }
                {
                    // Simulate unregistered SEARCH state on modem.
                    let mut m = app.modem.write().await;
                    m.identity.cfun = 1;
                    m.serving = None;
                }

                let mut tracker = CellLockDeadmanTracker::default();
                let t0 = Instant::now();

                // At t=0 and t=179s: still within 180s grace window.
                tick_cell_lock_deadman(&app, &mut tracker, t0, Duration::ZERO).await;
                tick_cell_lock_deadman(&app, &mut tracker, t0 + Duration::from_secs(179), Duration::ZERO).await;
                assert!(!app.cell_lock_bypassed.load(Ordering::Acquire));
                assert_eq!(modem.with(|s| s.lock5g.as_deref().unwrap_or("0").to_string()), "589,521310,30,41");

                // At t=180s: deadman fires -> clears live modem lock + save_ctrl=0,0 while keeping settings!
                tick_cell_lock_deadman(&app, &mut tracker, t0 + Duration::from_secs(180), Duration::ZERO).await;
                assert!(app.cell_lock_bypassed.load(Ordering::Acquire));
                assert_eq!(modem.with(|s| s.lock5g.as_deref().unwrap_or("0").to_string()), "0");
                assert_eq!(modem.with(|s| s.save_ctrl.as_deref().unwrap_or("0,0").to_string()), "0,0");
                assert_eq!(app.settings.read().await.cell_lock_nr5g, "589,521310,30,41");

                // Re-probe at +15m when target PCI 589 is NOT visible -> stays bypassed and escalates stage to 30m.
                let t_15m = t0 + Duration::from_secs(180 + 15 * 60);
                tick_cell_lock_deadman(&app, &mut tracker, t_15m, Duration::ZERO).await;
                assert!(app.cell_lock_bypassed.load(Ordering::Acquire));
                assert_eq!(tracker.reprobe_stage, 1);

                // Re-probe at +45m (15m + 30m) when modem sees target PCI 589 -> restores QNWLOCK + save_ctrl!
                {
                    let mut m = app.modem.write().await;
                    m.serving = Some(ServingCellInfo {
                        state: "NOCONN".into(),
                        rat: "NR5G-SA".into(),
                        pci: Some(589),
                        ..Default::default()
                    });
                }
                let t_45m = t_15m + Duration::from_secs(30 * 60);
                tick_cell_lock_deadman(&app, &mut tracker, t_45m, Duration::ZERO).await;
                assert!(!app.cell_lock_bypassed.load(Ordering::Acquire));
                assert_eq!(modem.with(|s| s.lock5g.as_deref().unwrap_or("0").to_string()), "589,521310,30,41");
                assert_eq!(modem.with(|s| s.save_ctrl.as_deref().unwrap_or("0,0").to_string()), "0,1");
            })
            .await;
    }

    /// Startup: a saved persistent lock the modem no longer holds (a reboot
    /// lost the tmpfs bypass record) is restored once the target cell is seen.
    async fn lost_lock_app(
        sbx: &crate::paths::TestSandbox,
        modem: &crate::fakeat::FakeModem,
        sched: bool,
    ) -> AppState {
        let auth = crate::auth::AuthStore::new(sbx.root.join("sessions"));
        let app = AppState::for_tests_with_smd(sbx.root.clone(), auth, modem.client());
        {
            let mut s = app.settings.write().await;
            s.cell_lock_deadman_enabled = true;
            s.cell_lock_deadman_secs = 180;
            s.cell_lock_nr5g = "589,501390,30,41".into();
            s.cell_lock_nr5g_persist = true;
            s.cell_lock_sched_enabled = sched;
        }
        {
            let mut m = app.modem.write().await;
            m.answering = Some(true);
            m.identity.cfun = 1;
            m.serving = Some(ServingCellInfo {
                state: "NOCONN".into(),
                rat: "NR5G-SA".into(),
                pci: Some(589),
                ..Default::default()
            });
        }
        app
    }

    #[tokio::test]
    async fn saved_lock_missing_on_modem_at_startup_is_restored() {
        let sbx = crate::paths::TestSandbox::new("lost-lock-restore");
        let modem = crate::fakeat::FakeModem::new(crate::fakeat::Radio::new("2:66", "41", "41", "AUTO", 0));
        modem.with(|s| s.report_locks = true);
        crate::paths::TEST_ENV
            .scope(sbx.env(), async {
                let app = lost_lock_app(&sbx, &modem, false).await;
                let mut tracker = CellLockDeadmanTracker::default();
                let t0 = Instant::now();
                tick_cell_lock_deadman(&app, &mut tracker, t0, Duration::ZERO).await;
                assert!(app.cell_lock_bypassed.load(Ordering::Acquire));
                assert_eq!(
                    CellLockBypassReason::from_u8(app.cell_lock_bypass_reason.load(Ordering::Acquire)),
                    CellLockBypassReason::Lost
                );
                // Next tick re-probes at once (no 15 min wait): PCI 589 is serving.
                tick_cell_lock_deadman(&app, &mut tracker, t0 + Duration::from_secs(5), Duration::ZERO).await;
                assert!(!app.cell_lock_bypassed.load(Ordering::Acquire));
                assert_eq!(modem.with(|s| s.lock5g.clone()).as_deref(), Some("589,501390,30,41"));
                assert_eq!(modem.with(|s| s.save_ctrl.clone()).as_deref(), Some("0,1"));
                // Checked once only.
                let reads = modem.with(|s| s.log.iter().filter(|c| c.as_str() == "AT+QNWLOCK=\"common/5g\"").count());
                tick_cell_lock_deadman(&app, &mut tracker, t0 + Duration::from_secs(10), Duration::ZERO).await;
                assert_eq!(modem.with(|s| s.log.iter().filter(|c| c.as_str() == "AT+QNWLOCK=\"common/5g\"").count()), reads);
            })
            .await;
    }

    #[tokio::test]
    async fn saved_lock_present_on_modem_at_startup_is_left_alone() {
        let sbx = crate::paths::TestSandbox::new("lost-lock-present");
        let modem = crate::fakeat::FakeModem::new(crate::fakeat::Radio::new("2:66", "41", "41", "AUTO", 0));
        modem.with(|s| {
            s.report_locks = true;
            s.lock5g = Some("589,501390,30,41".into());
        });
        crate::paths::TEST_ENV
            .scope(sbx.env(), async {
                let app = lost_lock_app(&sbx, &modem, false).await;
                let mut tracker = CellLockDeadmanTracker::default();
                tick_cell_lock_deadman(&app, &mut tracker, Instant::now(), Duration::ZERO).await;
                assert!(tracker.startup_checked);
                assert!(!app.cell_lock_bypassed.load(Ordering::Acquire));
                assert!(modem.with(|s| s.writes.is_empty()), "{:?}", modem.with(|s| s.writes.clone()));
            })
            .await;
    }

    #[tokio::test]
    async fn unreadable_lock_at_startup_is_never_taken_as_unlocked() {
        let sbx = crate::paths::TestSandbox::new("lost-lock-unreadable");
        let modem = crate::fakeat::FakeModem::new(crate::fakeat::Radio::new("2:66", "41", "41", "AUTO", 0));
        modem.with(|s| s.report_locks = true);
        modem.fail_exact("AT+QNWLOCK=\"common/5g\"", crate::fakeat::Fail::Cme(906), None);
        crate::paths::TEST_ENV
            .scope(sbx.env(), async {
                let app = lost_lock_app(&sbx, &modem, false).await;
                let mut tracker = CellLockDeadmanTracker::default();
                let t0 = Instant::now();
                for i in 0..u64::from(STARTUP_LOCK_CHECK_ATTEMPTS) + 3 {
                    tick_cell_lock_deadman(&app, &mut tracker, t0 + Duration::from_secs(5 * i), Duration::ZERO).await;
                }
                assert!(tracker.startup_checked, "gives up after the bounded attempts");
                assert!(!app.cell_lock_bypassed.load(Ordering::Acquire));
                assert!(modem.with(|s| s.writes.is_empty()), "{:?}", modem.with(|s| s.writes.clone()));
                let reads = modem.with(|s| s.log.iter().filter(|c| c.as_str() == "AT+QNWLOCK=\"common/5g\"").count());
                assert_eq!(reads, usize::from(STARTUP_LOCK_CHECK_ATTEMPTS));
            })
            .await;
    }

    #[tokio::test]
    async fn lock_schedule_skips_the_startup_lock_check() {
        let sbx = crate::paths::TestSandbox::new("lost-lock-sched");
        let modem = crate::fakeat::FakeModem::new(crate::fakeat::Radio::new("2:66", "41", "41", "AUTO", 0));
        modem.with(|s| s.report_locks = true);
        crate::paths::TEST_ENV
            .scope(sbx.env(), async {
                let app = lost_lock_app(&sbx, &modem, true).await;
                let mut tracker = CellLockDeadmanTracker::default();
                tick_cell_lock_deadman(&app, &mut tracker, Instant::now(), Duration::ZERO).await;
                assert!(tracker.startup_checked);
                assert!(!app.cell_lock_bypassed.load(Ordering::Acquire));
                assert!(modem.with(|s| s.log.iter().all(|c| !c.starts_with("AT+QNWLOCK"))));
            })
            .await;
    }

    #[tokio::test]
    async fn sim_slot_change_immediately_requeries_iccid_and_imsi_without_waiting_for_need_static() {
        let sbx = crate::paths::TestSandbox::new("sim-swap-iccid");
        let sim_iccid = Arc::new(std::sync::Mutex::new("89012601111111111111".to_string()));
        let sim_imsi = Arc::new(std::sync::Mutex::new("310260111111111".to_string()));
        let sim_slot = Arc::new(std::sync::Mutex::new(1i32));

        let iccid_c = sim_iccid.clone();
        let imsi_c = sim_imsi.clone();
        let slot_c = sim_slot.clone();

        let (a, mut b) = std::os::unix::net::UnixStream::pair().unwrap();
        std::thread::spawn(move || {
            use std::io::{Read, Write};
            let mut acc = Vec::new();
            let mut buf = [0u8; 512];
            while let Ok(n) = b.read(&mut buf) {
                if n == 0 {
                    break;
                }
                acc.extend_from_slice(&buf[..n]);
                while let Some(pos) = acc.iter().position(|&c| c == b'\r') {
                    let line: Vec<u8> = acc.drain(..=pos).collect();
                    if acc.first() == Some(&b'\n') {
                        acc.remove(0);
                    }
                    let cmd = String::from_utf8_lossy(&line).trim().to_string();
                    if cmd.is_empty() {
                        continue;
                    }
                    let body = match cmd.as_str() {
                        "AT+CGMI" => "+CGMI: Quectel".to_string(),
                        "AT+CGMM" => "+CGMM: RM551E-GL".to_string(),
                        "AT+QGMR" => "RM551EGL00AAR01A02M8G".to_string(),
                        "AT+ICCID" => format!("+ICCID: {}", *iccid_c.lock().unwrap()),
                        "AT+CIMI" => imsi_c.lock().unwrap().clone(),
                        "AT+QUIMSLOT?" => format!("+QUIMSLOT: {}", *slot_c.lock().unwrap()),
                        "AT+CFUN?" => "+CFUN: 1".to_string(),
                        _ => String::new(),
                    };
                    let reply = if body.is_empty() {
                        format!("{cmd}\r\r\nOK\r\n")
                    } else {
                        format!("{cmd}\r\r\n{body}\r\nOK\r\n")
                    };
                    let _ = b.write_all(reply.as_bytes());
                }
            }
        });

        use std::os::unix::io::IntoRawFd;
        let fd_opt = std::sync::Mutex::new(Some(a.into_raw_fd()));
        let smd = crate::smd::SmdClient::spawn_with_opener(Box::new(move || {
            fd_opt.lock().unwrap().take().ok_or_else(|| "closed".into())
        }));

        crate::paths::TEST_ENV
            .scope(sbx.env(), async {
                let auth = crate::auth::AuthStore::new(sbx.root.join("sessions"));
                let app = AppState::for_tests_with_smd(sbx.root.clone(), auth, smd);

                // Poll 1: populates static revision/model + SIM1 ICCID/IMSI.
                refresh_modem_snapshot(&app, Priority::Telemetry, true).await;
                assert_eq!(app.secrets.read().await.iccid, "89012601111111111111");
                assert_eq!(app.secrets.read().await.imsi, "310260111111111");
                assert!(!app.modem.read().await.identity.revision.is_empty());

                // Switch SIM slot to 2 with brand-new ICCID/IMSI (need_static is now FALSE!).
                *sim_slot.lock().unwrap() = 2;
                *sim_iccid.lock().unwrap() = "89014102222222222222".into();
                *sim_imsi.lock().unwrap() = "310410222222222".into();

                // Poll 2: detects sim_slot 1 -> 2 and immediately refreshes ICCID & IMSI!
                refresh_modem_snapshot(&app, Priority::Telemetry, false).await;
                assert_eq!(app.modem.read().await.identity.sim_slot, 2);
                assert_eq!(app.secrets.read().await.iccid, "89014102222222222222");
                assert_eq!(app.secrets.read().await.imsi, "310410222222222");
                assert!(app.modem.read().await.identity.masked_iccid.ends_with("2222"));
            })
            .await;
    }

    #[tokio::test]
    async fn cfun_one_guard_retries_on_failure_and_linkwatch_stage3_bypasses_cell_lock() {
        let sbx = crate::paths::TestSandbox::new("cfun-guard-stage3");
        let cfun_tries = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let tries_c = cfun_tries.clone();

        let (a, mut b) = std::os::unix::net::UnixStream::pair().unwrap();
        std::thread::spawn(move || {
            use std::io::{Read, Write};
            let mut acc = Vec::new();
            let mut buf = [0u8; 512];
            while let Ok(n) = b.read(&mut buf) {
                if n == 0 {
                    break;
                }
                acc.extend_from_slice(&buf[..n]);
                while let Some(pos) = acc.iter().position(|&c| c == b'\r') {
                    let line: Vec<u8> = acc.drain(..=pos).collect();
                    if acc.first() == Some(&b'\n') {
                        acc.remove(0);
                    }
                    let cmd = String::from_utf8_lossy(&line).trim().to_string();
                    if cmd.is_empty() {
                        continue;
                    }
                    let reply = if cmd == "AT+CFUN=1" {
                        let k = tries_c.fetch_add(1, Ordering::SeqCst) + 1;
                        if k == 1 {
                            format!("{cmd}\r\r\nERROR\r\n")
                        } else {
                            format!("{cmd}\r\r\nOK\r\n")
                        }
                    } else if cmd == "AT+QSIMSTAT?" {
                        format!("{cmd}\r\r\n+QSIMSTAT: 1,0\r\nOK\r\n")
                    } else if cmd == "AT+QUIMSLOT?" {
                        format!("{cmd}\r\r\n+QUIMSLOT: 1\r\nOK\r\n")
                    } else {
                        format!("{cmd}\r\r\nOK\r\n")
                    };
                    let _ = b.write_all(reply.as_bytes());
                }
            }
        });

        use std::os::unix::io::IntoRawFd;
        let fd_opt = std::sync::Mutex::new(Some(a.into_raw_fd()));
        let smd = crate::smd::SmdClient::spawn_with_opener(Box::new(move || {
            fd_opt.lock().unwrap().take().ok_or_else(|| "closed".into())
        }));

        crate::paths::TEST_ENV
            .scope(sbx.env(), async {
                let auth = crate::auth::AuthStore::new(sbx.root.join("sessions"));
                let app = AppState::for_tests_with_smd(sbx.root.clone(), auth, smd);

                // 1. CFUN=1 fails once, succeeds on retry 2.
                assert!(ensure_cfun_one_with_retries(&app, Duration::from_secs(2)).await);
                assert_eq!(cfun_tries.load(Ordering::SeqCst), 2);

                // 2. LinkWatch Stage 3 temporarily bypasses configured cell lock.
                let cfg = crate::state::DaemonSettings {
                    quecwatch_connection_refresh: true,
                    cell_lock_nr5g: "589,521310,30,41".into(),
                    ..Default::default()
                };
                assert!(trigger_quecwatch_recovery(&app, &cfg, 3).await);
                assert!(app.cell_lock_bypassed.load(Ordering::Acquire));

                // 3. SIM presence check rejects switch when +QSIMSTAT reports absent (0).
                assert!(!try_verified_sim_switch(&app, 2, "test").await);
            })
            .await;
    }

    #[tokio::test]
    async fn http_keepalive_dl_burst_reuses_socket_and_reconnects_on_eof() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let accepts = Arc::new(AtomicU64::new(0));
        let reqs = Arc::new(AtomicU64::new(0));
        let accepts_srv = accepts.clone();
        let reqs_srv = reqs.clone();

        let server = tokio::spawn(async move {
            // Connection 1 serves 2 keep-alive requests then closes; connection 2 serves 1.
            for max_reqs in [2usize, 1usize] {
                let (mut sock, _) = listener.accept().await.unwrap();
                accepts_srv.fetch_add(1, Ordering::SeqCst);
                let payload = vec![b'X'; 65536];
                for _ in 0..max_reqs {
                    let mut req_buf = Vec::new();
                    let mut tmp = [0u8; 512];
                    loop {
                        let n = sock.read(&mut tmp).await.unwrap();
                        assert!(n > 0);
                        req_buf.extend_from_slice(&tmp[..n]);
                        if req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                    reqs_srv.fetch_add(1, Ordering::SeqCst);
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                        payload.len()
                    );
                    sock.write_all(hdr.as_bytes()).await.unwrap();
                    sock.write_all(&payload).await.unwrap();
                }
            }
        });

        let mut conn: Option<TcpStream> = None;
        let b1 = http_keepalive_dl_burst(&mut conn, "127.0.0.1", port, "/__down?bytes=65536", Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(b1, 65536);
        assert!(conn.is_some());

        let b2 = http_keepalive_dl_burst(&mut conn, "127.0.0.1", port, "/__down?bytes=65536", Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(b2, 65536);
        assert_eq!(accepts.load(Ordering::SeqCst), 1, "second burst must reuse keep-alive socket");
        assert_eq!(reqs.load(Ordering::SeqCst), 2);

        // Give server a moment to close connection 1 after its 2nd response, then burst 3 reconnects.
        tokio::time::sleep(Duration::from_millis(30)).await;
        let b3 = http_keepalive_dl_burst(&mut conn, "127.0.0.1", port, "/__down?bytes=65536", Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(b3, 65536);
        assert_eq!(accepts.load(Ordering::SeqCst), 2, "third burst should transparently reconnect");
        assert_eq!(reqs.load(Ordering::SeqCst), 3);

        server.await.unwrap();
    }

    #[test]
    fn sim_slot_presence_fails_closed_for_inactive_slot_without_uim() {
        // QMI UIM is authoritative for both active and inactive slots.
        assert!(decide_sim_slot_presence(2, Some(1), Some("present"), None));
        assert!(!decide_sim_slot_presence(2, Some(1), Some("absent"), Some(true)));
        // Without QMI UIM, an inactive slot MUST fail closed even if AT+QSIMSTAT? says inserted (active slot)!
        assert!(!decide_sim_slot_presence(2, Some(1), None, Some(true)));
        assert!(!decide_sim_slot_presence(2, None, None, Some(true)));
        // Active slot can still use AT+QSIMSTAT?
        assert!(decide_sim_slot_presence(1, Some(1), None, Some(true)));
        assert!(!decide_sim_slot_presence(1, Some(1), None, Some(false)));
    }

    #[test]
    fn fail_closed_bind_socket_rejects_missing_wan_and_allows_loopback() {
        assert_eq!(
            bind_socket_to_cellular_wan_with(-1, true, || None),
            Ok(None),
            "loopback targets do not require a cellular WAN interface"
        );
        let err = bind_socket_to_cellular_wan_with(-1, false, || None)
            .expect_err("non-loopback target must fail closed when no cellular WAN exists");
        assert!(err.contains("fail-closed"));
    }

    #[test]
    fn passthrough_leaves_the_gateway_only_ipv6_to_test_with() {
        use super::linkwatch::own_link;
        assert_eq!(own_link(true, true, false), OwnLink::Any);
        assert_eq!(own_link(false, true, false), OwnLink::Ipv6Only);
        assert_eq!(own_link(true, true, true), OwnLink::Ipv6Only);
        assert_eq!(own_link(true, false, true), OwnLink::Nothing);
        let both: Vec<std::net::SocketAddr> = vec!["[2606:4700::1]:443".parse().unwrap(), "1.1.1.1:443".parse().unwrap()];
        assert!(pick_family(&both, false).unwrap().is_ipv4());
        assert!(pick_family(&both, true).unwrap().is_ipv6());
        assert!(pick_family(&both[1..], true).unwrap().is_ipv4(), "the only address there is");
        // No session at all is a fault, passthrough or not.
        assert_eq!(own_link(false, false, true), OwnLink::Any);
    }

    #[test]
    fn linkwatch_targets_support_secondary_fallback_and_ipv6_only() {
        assert_eq!(
            linkwatch_probe_targets("8.8.8.8", false),
            vec!["8.8.8.8".to_string(), "1.1.1.1".to_string()]
        );
        assert_eq!(
            linkwatch_probe_targets("1.1.1.1", false),
            vec!["1.1.1.1".to_string(), "8.8.8.8".to_string()]
        );
        assert_eq!(
            linkwatch_probe_targets("8.8.8.8", true),
            vec![
                "2606:4700:4700::1111".to_string(),
                "2001:4860:4860::8888".to_string()
            ]
        );
        assert_eq!(
            linkwatch_probe_targets("2606:4700:4700::1111", true),
            vec![
                "2606:4700:4700::1111".to_string(),
                "2001:4860:4860::8888".to_string()
            ]
        );
    }

    #[test]
    fn parses_cloudflared_ha_connections_and_statm_and_partner_speed() {
        let body = "# HELP cloudflared_tunnel_ha_connections Count of active HA connections\n\
                    # TYPE cloudflared_tunnel_ha_connections gauge\n\
                    cloudflared_tunnel_ha_connections 4\n\
                    cloudflared_tunnel_ha_connections_total 99\n";
        assert_eq!(parse_cloudflared_metrics(body), Some(4));
        assert_eq!(parse_cloudflared_metrics("unrelated_metric 1\n"), None);

        assert_eq!(parse_proc_statm_rss_bytes("10240 2048 512 10 0 1500 0\n", 4096), Some(8_388_608));
        assert_eq!(parse_proc_statm_rss_bytes("invalid", 4096), None);

        let ethtool_gig = "Settings for eth0:\n\tLink partner advertised link modes: 100baseT/Full 1000baseT/Full 2500baseT/Full\n";
        let ethtool_fast = "Settings for eth0:\n\tLink partner advertised link modes: 10baseT/Full 100baseT/Full\n";
        assert!(partner_supports_gigabit(ethtool_gig));
        assert!(!partner_supports_gigabit(ethtool_fast));
    }

    #[tokio::test]
    async fn linkwatch_stage3_bypass_not_undone_when_deadman_disabled_and_noop_recovery_skips_alert() {
        let sbx = crate::paths::TestSandbox::new("stage3-deadman-coord");
        let modem = crate::fakeat::FakeModem::new(crate::fakeat::Radio::new("2:66", "41", "41", "AUTO", 0));
        modem.with(|s| {
            s.lock5g = Some("589,521310,30,41".into());
        });

        crate::paths::TEST_ENV
            .scope(sbx.env(), async {
                let auth = crate::auth::AuthStore::new(sbx.root.join("sessions"));
                let app = AppState::for_tests_with_smd(sbx.root.clone(), auth, modem.client());

                // Both connection_refresh and auto_sim_failover disabled -> skips alert!
                let noop_cfg = crate::state::DaemonSettings {
                    quecwatch_connection_refresh: false,
                    quecwatch_auto_sim_failover: false,
                    ..Default::default()
                };
                assert!(trigger_quecwatch_recovery(&app, &noop_cfg, 1).await);
                assert!(app.alerts.read().await.is_empty());

                // Stage 3 bypass with deadman DISABLED must persist and must NOT be undone by deadman tick!
                {
                    let mut s = app.settings.write().await;
                    s.cell_lock_deadman_enabled = false;
                    s.cell_lock_nr5g = "589,521310,30,41".into();
                }
                let s3_cfg = crate::state::DaemonSettings {
                    quecwatch_connection_refresh: true,
                    cell_lock_nr5g: "589,521310,30,41".into(),
                    ..Default::default()
                };
                assert!(trigger_quecwatch_recovery(&app, &s3_cfg, 3).await);
                assert!(app.cell_lock_bypassed.load(Ordering::Acquire));
                assert_eq!(
                    CellLockBypassReason::from_u8(app.cell_lock_bypass_reason.load(Ordering::Acquire)),
                    CellLockBypassReason::LinkWatch
                );
                assert_eq!(load_initial_cell_lock_bypass(), (true, CellLockBypassReason::LinkWatch));

                let mut tracker = CellLockDeadmanTracker::default();
                tick_cell_lock_deadman(&app, &mut tracker, Instant::now(), Duration::ZERO).await;
                assert!(
                    app.cell_lock_bypassed.load(Ordering::Acquire),
                    "disabled deadman must not undo LinkWatch Stage 3 bypass"
                );
            })
            .await;
    }

    #[tokio::test]
    async fn data_usage_etc_512mib_flush_obeys_3600s_debounce_and_flushes_on_zero_delta() {
        let sbx = crate::paths::TestSandbox::new("usage-debounce-3600s");
        std::fs::create_dir_all(sbx.root.join("etc/cellcore")).unwrap();
        std::fs::create_dir_all(sbx.root.join("tmp/cellcore")).unwrap();

        crate::paths::TEST_ENV
            .scope(sbx.env(), async {
                let auth = crate::auth::AuthStore::new(sbx.root.join("sessions"));
                let app = AppState::for_tests(sbx.root.clone(), auth);
                let t0 = Instant::now();
                let mut tracker = UsageFlushTracker::new_at_boot(t0);
                let valid_wall = crate::state::MIN_VALID_WALL_CLOCK_SECS + 100;
                let ymd = ("2026-11-22".to_string(), "2026-11".to_string(), 22u8);

                {
                    let mut u = app.data_usage.write().await;
                    u.last_iface = "rmnet_data0".into();
                    u.daily.push(DailyUsageEntry {
                        date: ymd.0.clone(),
                        rx_bytes: 1000,
                        tx_bytes: 0,
                    });
                    u.monthly.push(MonthlyUsageEntry {
                        month: ymd.1.clone(),
                        rx_bytes: 1000,
                        tx_bytes: 0,
                    });
                    save_json_compact_atomic(DATA_USAGE_PATH, &*u, 0o600).unwrap();
                }

                // +520 MiB at t0 + 600s (< 3600s debounce): must NOT rewrite /etc yet!
                let over_threshold = 520 * 1024 * 1024;
                update_persistent_usage_with_clock(
                    &app,
                    "rmnet_data0",
                    over_threshold,
                    0,
                    &mut tracker,
                    valid_wall + 600,
                    ymd.clone(),
                    t0 + Duration::from_secs(600),
                )
                .await;
                let etc_early: DataUsageState = load_json_or_default(DATA_USAGE_PATH);
                assert_eq!(etc_early.daily[0].rx_bytes, 1000, "/etc flush must debounce for 3600s");

                // Zero-delta tick at t0 + 3605s (>= 3600s debounce): buffered 520 MiB flushes to /etc!
                update_persistent_usage_with_clock(
                    &app,
                    "rmnet_data0",
                    over_threshold,
                    0,
                    &mut tracker,
                    valid_wall + 3605,
                    ymd,
                    t0 + Duration::from_secs(3605),
                )
                .await;
                let etc_after: DataUsageState = load_json_or_default(DATA_USAGE_PATH);
                assert_eq!(etc_after.daily[0].rx_bytes, 1000 + over_threshold);
            })
            .await;
    }

    #[test]
    fn watchdog_rf_grace_covers_console_at_and_bounds_ceiling() {
        // Idle -> no grace
        assert!(!watchdog_rf_in_grace(100_000, 0, 0, 0));
        // Active 60s console AT (e.g. AT+COPS=?) -> grace for 60s + 20s overhead = 80s
        assert!(watchdog_rf_in_grace(100_000 + 60_000, 0, 100_000, 60_000));
        assert!(watchdog_rf_in_grace(100_000 + 80_000, 0, 100_000, 60_000));
        assert!(!watchdog_rf_in_grace(100_000 + 80_001, 0, 100_000, 60_000));
        // Even if a huge timeout is passed, grace is hard-capped at CONSOLE_AT_WATCHDOG_MAX_GRACE_MS (90s)
        assert!(watchdog_rf_in_grace(
            100_000 + CONSOLE_AT_WATCHDOG_MAX_GRACE_MS,
            0,
            100_000,
            300_000
        ));
        assert!(!watchdog_rf_in_grace(
            100_000 + CONSOLE_AT_WATCHDOG_MAX_GRACE_MS + 1,
            0,
            100_000,
            300_000
        ));
        // QSCAN grace still works up to QSCAN_WATCHDOG_GRACE_MS
        assert!(watchdog_rf_in_grace(100_000 + QSCAN_WATCHDOG_GRACE_MS, 100_000, 0, 0));
        assert!(!watchdog_rf_in_grace(100_000 + QSCAN_WATCHDOG_GRACE_MS + 1, 100_000, 0, 0));
    }

    #[tokio::test]
    async fn failed_quimslot_preserves_last_known_slot_without_churn() {
        assert_eq!(parse_quimslot_reply("+QUIMSLOT: 1"), Some(1));
        assert_eq!(parse_quimslot_reply("+QUIMSLOT: 2"), Some(2));
        assert_eq!(parse_quimslot_reply(""), None);
        assert_eq!(parse_quimslot_reply("ERROR"), None);
        assert_eq!(parse_quimslot_reply("+QUIMSLOT: 0"), None);
        assert_eq!(parse_quimslot_reply("+QUIMSLOT: 9"), None);

        let sbx = crate::paths::TestSandbox::new("quimslot-fail-preserve");
        let fail_slot = Arc::new(AtomicBool::new(false));
        let fail_c = fail_slot.clone();

        let (a, mut b) = std::os::unix::net::UnixStream::pair().unwrap();
        std::thread::spawn(move || {
            use std::io::{Read, Write};
            let mut acc = Vec::new();
            let mut buf = [0u8; 512];
            while let Ok(n) = b.read(&mut buf) {
                if n == 0 {
                    break;
                }
                acc.extend_from_slice(&buf[..n]);
                while let Some(pos) = acc.iter().position(|&c| c == b'\r') {
                    let line: Vec<u8> = acc.drain(..=pos).collect();
                    if acc.first() == Some(&b'\n') {
                        acc.remove(0);
                    }
                    let cmd = String::from_utf8_lossy(&line).trim().to_string();
                    if cmd.is_empty() {
                        continue;
                    }
                    let reply = match cmd.as_str() {
                        "AT+CGMI" => format!("{cmd}\r\r\n+CGMI: Quectel\r\nOK\r\n"),
                        "AT+CGMM" => format!("{cmd}\r\r\n+CGMM: RM551E-GL\r\nOK\r\n"),
                        "AT+QGMR" => format!("{cmd}\r\r\nRM551EGL00AAR01A02M8G\r\nOK\r\n"),
                        "AT+ICCID" => format!("{cmd}\r\r\n+ICCID: 89014102222222222222\r\nOK\r\n"),
                        "AT+CIMI" => format!("{cmd}\r\r\n310410222222222\r\nOK\r\n"),
                        "AT+CFUN?" => format!("{cmd}\r\r\n+CFUN: 1\r\nOK\r\n"),
                        "AT+QUIMSLOT?" => {
                            if fail_c.load(Ordering::SeqCst) {
                                format!("{cmd}\r\r\nERROR\r\n")
                            } else {
                                format!("{cmd}\r\r\n+QUIMSLOT: 2\r\nOK\r\n")
                            }
                        }
                        _ => format!("{cmd}\r\r\nOK\r\n"),
                    };
                    let _ = b.write_all(reply.as_bytes());
                }
            }
        });

        use std::os::unix::io::IntoRawFd;
        let fd_opt = std::sync::Mutex::new(Some(a.into_raw_fd()));
        let smd = crate::smd::SmdClient::spawn_with_opener(Box::new(move || {
            fd_opt.lock().unwrap().take().ok_or_else(|| "closed".into())
        }));

        crate::paths::TEST_ENV
            .scope(sbx.env(), async {
                let auth = crate::auth::AuthStore::new(sbx.root.join("sessions"));
                let app = AppState::for_tests_with_smd(sbx.root.clone(), auth, smd);

                // Poll 1: establishes SIM slot 2 and caches ICCID/IMSI.
                refresh_modem_snapshot(&app, Priority::Telemetry, true).await;
                assert_eq!(app.modem.read().await.identity.sim_slot, 2);
                assert_eq!(app.last_sim_slot.load(Ordering::Acquire), 2);
                assert_eq!(app.secrets.read().await.iccid, "89014102222222222222");
                assert_eq!(app.sim_switched_at_ms.load(Ordering::Acquire), 0);

                // Poll 2: AT+QUIMSLOT? fails with ERROR -> must preserve slot 2 and NOT wipe ICCID or set sim_switched_at_ms!
                fail_slot.store(true, Ordering::SeqCst);
                refresh_modem_snapshot(&app, Priority::Telemetry, false).await;
                assert_eq!(app.modem.read().await.identity.sim_slot, 2);
                assert_eq!(app.last_sim_slot.load(Ordering::Acquire), 2);
                assert_eq!(app.secrets.read().await.iccid, "89014102222222222222");
                assert_eq!(app.sim_switched_at_ms.load(Ordering::Acquire), 0);
            })
            .await;
    }

    #[test]
    fn idle_mimo_stabilization_retains_rx2_rx3_only_during_same_cell_noconn() {
        let prev_cell = ServingCellInfo {
            state: "CONNECT".into(),
            rat: "NR5G-SA".into(),
            band: "n41".into(),
            pci: Some(42),
            arfcn: Some(521310),
            ..Default::default()
        };
        let prev_mimo = MimoSignalData {
            rsrp: vec![Some(-90.0), Some(-92.0), Some(-94.0), Some(-96.0)],
            rsrq: vec![Some(-10.0), Some(-11.0), Some(-12.0), Some(-13.0)],
            sinr: vec![Some(18.0), Some(17.0), Some(16.0), Some(15.0)],
            rat: Some("NR5G".into()),
        };

        // RRC Idle (NOCONN) on same cell with RX2/RX3 powered down (-140 -> None) retains chains 2 & 3.
        let mut idle_same = ServingCellInfo { state: "NOCONN".into(), ..prev_cell.clone() };
        let mut cur = MimoSignalData {
            rsrp: vec![Some(-91.0), Some(-93.0), None, None],
            rsrq: vec![Some(-10.0), Some(-11.0), None, None],
            sinr: vec![Some(17.0), Some(16.0), None, None],
            rat: Some("NR5G".into()),
        };
        stabilize_idle_mimo_chains(&mut cur, &prev_mimo, Some(&idle_same), Some(&prev_cell));
        assert_eq!(cur.rsrp, vec![Some(-91.0), Some(-93.0), Some(-94.0), Some(-96.0)]);
        assert_eq!(cur.sinr, vec![Some(17.0), Some(16.0), Some(16.0), Some(15.0)]);

        // Real chain drop while RRC CONNECT must NOT be masked.
        let mut cur_conn = MimoSignalData {
            rsrp: vec![Some(-91.0), Some(-93.0), None, None],
            rsrq: vec![Some(-10.0), Some(-11.0), None, None],
            sinr: vec![Some(17.0), Some(16.0), None, None],
            rat: Some("NR5G".into()),
        };
        stabilize_idle_mimo_chains(&mut cur_conn, &prev_mimo, Some(&prev_cell), Some(&prev_cell));
        assert_eq!(cur_conn.rsrp[2], None);
        assert_eq!(cur_conn.rsrp[3], None);

        // Handover to a different PCI in NOCONN must NOT carry over old cell's chains.
        idle_same.pci = Some(99);
        let mut cur_ho = MimoSignalData {
            rsrp: vec![Some(-91.0), Some(-93.0), None, None],
            rsrq: vec![None; 4],
            sinr: vec![None; 4],
            rat: Some("NR5G".into()),
        };
        stabilize_idle_mimo_chains(&mut cur_ho, &prev_mimo, Some(&idle_same), Some(&prev_cell));
        assert_eq!(cur_ho.rsrp[2], None);
        assert_eq!(cur_ho.rsrp[3], None);
    }

    #[test]
    fn failover_band_lock_escape_hatch_policy_and_timers() {
        // Pure restrictiveness predicate
        assert!(is_restrictive_band_or_mode("NR5G", &["41".into(), "71".into()]));
        assert!(is_restrictive_band_or_mode("LTE:NR5G", &["41".into(), "25".into()]));
        assert!(!is_restrictive_band_or_mode("AUTO", &["41".into(), "71".into()]));
        assert!(!is_restrictive_band_or_mode("LTE:NR5G", &[]));

        let t0 = Instant::now();
        let mut tr = BandLockEscapeTracker::default();

        // Standby unregistered must NEVER trigger escape
        assert_eq!(evaluate_band_escape(&mut tr, false, 1, false, t0), BandEscapeAction::None);
        assert_eq!(
            evaluate_band_escape(&mut tr, false, 1, false, t0 + Duration::from_secs(120)),
            BandEscapeAction::None
        );

        // Failover active + unregistered for < 45 s -> wait
        assert_eq!(evaluate_band_escape(&mut tr, true, 1, false, t0), BandEscapeAction::None);
        assert_eq!(
            evaluate_band_escape(&mut tr, true, 1, false, t0 + Duration::from_secs(44)),
            BandEscapeAction::None
        );
        // At 45 s -> ProbeAndEscape
        assert_eq!(
            evaluate_band_escape(&mut tr, true, 1, false, t0 + Duration::from_secs(45)),
            BandEscapeAction::ProbeAndEscape
        );

        // Simulate escape committed
        tr.saved = Some(BandEscape { active: true, mode_pref: "NR5G".into(), ..Default::default() });
        tr.unregistered_since = None;

        // Still in failover -> never restore yet
        let t1 = t0 + Duration::from_secs(50);
        assert_eq!(evaluate_band_escape(&mut tr, true, 1, true, t1), BandEscapeAction::None);
        assert_eq!(
            evaluate_band_escape(&mut tr, true, 1, true, t1 + Duration::from_secs(120)),
            BandEscapeAction::None
        );

        // Failover ended & registered healthy -> wait 60 s then Restore
        let t2 = t1 + Duration::from_secs(125);
        assert_eq!(evaluate_band_escape(&mut tr, false, 1, true, t2), BandEscapeAction::None);
        assert_eq!(
            evaluate_band_escape(&mut tr, false, 1, true, t2 + Duration::from_secs(59)),
            BandEscapeAction::None
        );
        assert_eq!(
            evaluate_band_escape(&mut tr, false, 1, true, t2 + Duration::from_secs(60)),
            BandEscapeAction::Restore
        );
    }

    // -----------------------------------------------------------------
    // Tiered RF polling, WebSocket frames, idle-work policies
    // -----------------------------------------------------------------

    /// Scriptable modem for the telemetry batch.
    struct TelemetryModem {
        log: Vec<String>,
        pci: i32,
        rsrp: i32,
        sim_slot: i32,
        /// Answer the one-line fast query (false: final result ERROR).
        one_line_ok: bool,
        /// No cell: `AT+QENG` reports a search and the signal queries (and
        /// any line containing one) end in ERROR.
        searching: bool,
        /// `AT+CGMI` / `AT+CGMM` answer with the bare value, as real
        /// Quectel firmware does.
        bare_identity: bool,
        /// `AT+CGMM` answers OK with nothing.
        no_model: bool,
        /// CFUN value reported by `AT+CFUN?`.
        cfun: i32,
        /// Commands that get no reply at all (the caller times out).
        silent: Vec<&'static str>,
        /// One-shot gate on the one-line fast query: the modem reports that
        /// the query arrived, then holds its reply until released.
        hold_fast: Option<(std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>)>,
    }

    impl TelemetryModem {
        fn qeng(&self) -> String {
            if self.searching {
                return "+QENG: \"servingcell\",\"SEARCH\"".into();
            }
            format!(
                "+QENG: \"servingcell\",\"NOCONN\",\"NR5G-SA\",\"TDD\",310,260,10250D138,{},B0FB00,521310,41,14,{},-10,14,1,42",
                self.pci, self.rsrp
            )
        }
        fn qcainfo(&self) -> String {
            if self.searching {
                return String::new();
            }
            format!("+QCAINFO: \"PCC\",521310,11,\"NR5G BAND 41\",{}", self.pci)
        }
        fn signal(&self) -> String {
            format!(
                "+QRSRP: {r},{r},{r},{r},NR5G\r\n+QRSRQ: -10,-11,-10,-11,NR5G\r\n+QSINR: 18,16,19,21,NR5G",
                r = self.rsrp
            )
        }
        /// `None` = final result ERROR.
        fn answer(&mut self, cmd: &str) -> Option<String> {
            self.log.push(cmd.to_string());
            Some(match cmd {
                CMD_FAST_COMPOUND | CMD_RF_COMPOUND | "AT+QRSRP" | "AT+QRSRQ" | "AT+QSINR" if self.searching => {
                    return None;
                }
                CMD_FAST_NOSIG => {
                    if !self.one_line_ok {
                        return None;
                    }
                    format!("{}\r\n{}", self.qeng(), self.qcainfo())
                }
                "AT+CGMM" if self.no_model => String::new(),
                "AT+CGMI" if self.bare_identity => "Quectel".into(),
                "AT+CGMM" if self.bare_identity => "RM551E-GL".into(),
                CMD_FAST_COMPOUND => {
                    if !self.one_line_ok {
                        return None;
                    }
                    if let Some((arrived, release)) = self.hold_fast.take() {
                        let _ = arrived.send(());
                        let _ = release.recv();
                    }
                    format!("{}\r\n{}\r\n{}", self.qeng(), self.qcainfo(), self.signal())
                }
                CMD_QENG_SERVING => self.qeng(),
                CMD_QCAINFO | "AT+QCAINFO=1;+QCAINFO;+QCAINFO=0" => self.qcainfo(),
                CMD_RF_COMPOUND => self.signal(),
                CMD_CFUN => format!("+CFUN: {}", self.cfun),
                CMD_QUIMSLOT => format!("+QUIMSLOT: {}", self.sim_slot),
                CMD_CGCONTRDP => "+CGCONTRDP: 1,5,\"fast.t-mobile.com\",\"10.20.30.40\"".into(),
                "AT+QSPN" => "+QSPN: \"T-Mobile\",\"T-Mobile\",\"\",0,\"310260\"".into(),
                "AT+CGMI" => "+CGMI: Quectel".into(),
                "AT+CGMM" => "+CGMM: RM551E-GL".into(),
                "AT+QGMR" => "RM551EGL00AAR01A02M8G".into(),
                "AT+ICCID" => "+ICCID: 89012601111111111111".into(),
                "AT+CIMI" => "310260111111111".into(),
                c if c.contains("nr5g_time_advance") => "+QNWCFG: \"nr5g_time_advance\",1,1024,0".into(),
                _ => String::new(),
            })
        }
    }

    fn telemetry_modem() -> (Arc<std::sync::Mutex<TelemetryModem>>, crate::smd::SmdClient) {
        let modem = Arc::new(std::sync::Mutex::new(TelemetryModem {
            log: Vec::new(),
            pci: 589,
            rsrp: -95,
            sim_slot: 1,
            one_line_ok: true,
            searching: false,
            bare_identity: false,
            no_model: false,
            cfun: 1,
            silent: Vec::new(),
            hold_fast: None,
        }));
        let m = modem.clone();
        let (a, mut b) = std::os::unix::net::UnixStream::pair().unwrap();
        std::thread::spawn(move || {
            use std::io::{Read, Write};
            let mut acc = Vec::new();
            let mut buf = [0u8; 512];
            while let Ok(n) = b.read(&mut buf) {
                if n == 0 {
                    break;
                }
                acc.extend_from_slice(&buf[..n]);
                while let Some(pos) = acc.iter().position(|&c| c == b'\r') {
                    let line: Vec<u8> = acc.drain(..=pos).collect();
                    if acc.first() == Some(&b'\n') {
                        acc.remove(0);
                    }
                    let cmd = String::from_utf8_lossy(&line).trim().to_string();
                    if cmd.is_empty() {
                        continue;
                    }
                    {
                        let mut modem = m.lock().unwrap();
                        if modem.silent.iter().any(|c| *c == cmd) {
                            modem.log.push(cmd);
                            continue;
                        }
                    }
                    let reply = match m.lock().unwrap().answer(&cmd) {
                        None => format!("{cmd}\r\r\nERROR\r\n"),
                        Some(body) if body.is_empty() => format!("{cmd}\r\r\nOK\r\n"),
                        Some(body) => format!("{cmd}\r\r\n{body}\r\nOK\r\n"),
                    };
                    let _ = b.write_all(reply.as_bytes());
                }
            }
        });
        use std::os::unix::io::IntoRawFd;
        let fd_opt = std::sync::Mutex::new(Some(a.into_raw_fd()));
        let smd = crate::smd::SmdClient::spawn_with_opener(Box::new(move || {
            fd_opt.lock().unwrap().take().ok_or_else(|| "closed".into())
        }));
        (modem, smd)
    }

    fn take_log(m: &Arc<std::sync::Mutex<TelemetryModem>>) -> Vec<String> {
        std::mem::take(&mut m.lock().unwrap().log)
    }

    #[tokio::test]
    async fn fast_tier_is_one_round_trip_and_keeps_slow_fields_from_the_last_full_poll() {
        let sbx = crate::paths::TestSandbox::new("rf-tier-fast");
        let (modem, smd) = telemetry_modem();
        crate::paths::TEST_ENV
            .scope(sbx.env(), async {
                let auth = crate::auth::AuthStore::new(sbx.root.join("sessions"));
                let app = AppState::for_tests_with_smd(sbx.root.clone(), auth, smd);

                // A fast tick before any full poll has nothing to reuse: it runs full.
                let out = refresh_modem_snapshot_tiered(&app, Priority::Telemetry, true, RfTier::Fast).await;
                assert_eq!(out.tier, Some(RfTier::Full));
                let full_log = take_log(&modem);
                for needed in [CMD_CFUN, CMD_MIMO_INFO, CMD_CGCONTRDP, CMD_QUIMSLOT, "AT+CGMM"] {
                    assert!(full_log.iter().any(|c| c == needed), "{needed} missing from {full_log:?}");
                }
                assert!(!full_log.iter().any(|c| c == CMD_FAST_COMPOUND));
                {
                    let m = app.modem.read().await;
                    assert_eq!(m.serving.as_ref().and_then(|s| s.pci), Some(589));
                    assert_eq!(m.identity.sim_slot, 1);
                    assert_eq!(m.time_advance.nr5g_raw, Some(1024));
                    assert_eq!(m.bearers.first().and_then(|b| b.ipv4.clone()).as_deref(), Some("10.20.30.40"));
                    // URC-arming variants are stored under the plain command.
                    assert!(m.raw_commands.contains_key(CMD_QCAINFO));
                    assert!(m.raw_commands.contains_key(CMD_TA_NR));
                    assert!(!m.raw_commands.keys().any(|k| k.contains(",1;")));
                }

                // Fast tick: one AT round trip. Signal follows the modem; the
                // slow fields come from the full poll's replies.
                modem.lock().unwrap().rsrp = -88;
                let out = refresh_modem_snapshot_tiered(&app, Priority::Telemetry, false, RfTier::Fast).await;
                assert_eq!(out, RfRefreshOutcome { tier: Some(RfTier::Fast), radio_changed: false });
                assert_eq!(take_log(&modem), vec![CMD_FAST_COMPOUND.to_string()]);
                {
                    let m = app.modem.read().await;
                    assert_eq!(m.mimo.rsrp.first().copied().flatten(), Some(-88.0));
                    assert_eq!(m.serving.as_ref().and_then(|s| s.rsrp), Some(-88.0));
                    assert_eq!(m.carriers.len(), 1);
                    assert_eq!(m.identity.cfun, 1);
                    assert_eq!(m.identity.sim_slot, 1);
                    assert_eq!(m.time_advance.nr5g_raw, Some(1024));
                    assert_eq!(m.bearers.first().and_then(|b| b.ipv4.clone()).as_deref(), Some("10.20.30.40"));
                    assert_eq!(m.operator, "T-Mobile");
                }

                // A SIM swap is invisible to the fast tier, but the cell change
                // that comes with it is reported so the loop polls everything.
                {
                    let mut m = modem.lock().unwrap();
                    m.pci = 77;
                    m.sim_slot = 2;
                }
                let out = refresh_modem_snapshot_tiered(&app, Priority::Telemetry, false, RfTier::Fast).await;
                assert_eq!(out, RfRefreshOutcome { tier: Some(RfTier::Fast), radio_changed: true });
                assert_eq!(app.modem.read().await.identity.sim_slot, 1);
                take_log(&modem);
                let out = refresh_modem_snapshot_tiered(&app, Priority::Telemetry, false, RfTier::Full).await;
                assert_eq!(out.tier, Some(RfTier::Full));
                assert_eq!(app.modem.read().await.identity.sim_slot, 2);
                assert!(take_log(&modem).iter().any(|c| c == CMD_QUIMSLOT));

                // Interactive refreshes always poll everything, whatever was asked.
                let out = refresh_modem_snapshot_tiered(&app, Priority::Interactive, false, RfTier::Fast).await;
                assert_eq!(out.tier, Some(RfTier::Full));
            })
            .await;
    }

    #[tokio::test]
    async fn one_line_fast_query_failure_falls_back_to_separate_commands_and_is_remembered() {
        let sbx = crate::paths::TestSandbox::new("rf-tier-fallback");
        let (modem, smd) = telemetry_modem();
        modem.lock().unwrap().one_line_ok = false;
        crate::paths::TEST_ENV
            .scope(sbx.env(), async {
                let auth = crate::auth::AuthStore::new(sbx.root.join("sessions"));
                let app = AppState::for_tests_with_smd(sbx.root.clone(), auth, smd);
                refresh_modem_snapshot(&app, Priority::Telemetry, true).await;
                take_log(&modem);
                assert!(fast_compound_allowed(&app));

                // First fast tick: the one-line query errors, the separate
                // commands run in the same tick and the snapshot is complete.
                modem.lock().unwrap().rsrp = -91;
                let out = refresh_modem_snapshot_tiered(&app, Priority::Telemetry, false, RfTier::Fast).await;
                assert_eq!(out.tier, Some(RfTier::Fast));
                assert_eq!(
                    take_log(&modem),
                    vec![
                        CMD_FAST_COMPOUND.to_string(),
                        CMD_QENG_SERVING.to_string(),
                        CMD_QCAINFO.to_string(),
                        CMD_RF_COMPOUND.to_string(),
                    ]
                );
                {
                    let m = app.modem.read().await;
                    assert_eq!(m.mimo.rsrp.first().copied().flatten(), Some(-91.0));
                    assert_eq!(m.serving.as_ref().and_then(|s| s.pci), Some(589));
                    assert_eq!(m.carriers.len(), 1);
                }
                assert!(!fast_compound_allowed(&app));

                // Later fast ticks go straight to the separate commands.
                let out = refresh_modem_snapshot_tiered(&app, Priority::Telemetry, false, RfTier::Fast).await;
                assert_eq!(out.tier, Some(RfTier::Fast));
                assert_eq!(
                    take_log(&modem),
                    vec![CMD_QENG_SERVING.to_string(), CMD_QCAINFO.to_string(), CMD_RF_COMPOUND.to_string()]
                );

                // A reopened AT channel (modem restart, firmware change) is probed again.
                app.smd.stats().port_opens.fetch_add(1, Ordering::Relaxed);
                assert!(fast_compound_allowed(&app));
            })
            .await;
    }

    #[tokio::test]
    async fn v7_02_sim_authority_lost_during_discovery_prevents_write() {
        let sb = crate::paths::TestSandbox::new("failback_discovery");
        let (modem, smd) = telemetry_modem();
        crate::paths::TEST_ENV.scope(sb.env(), async {
            let auth = crate::auth::AuthStore::new(sb.root.join("sessions"));
            let app = AppState::for_tests_with_smd(sb.root.clone(), auth, smd);
            let first = std::cell::Cell::new(true);
            assert!(!linkwatch::switch_if_current(&app, 2, "test", || first.replace(false)).await);
            assert_eq!(take_log(&modem), ["AT+QSIMSTAT?"]);
        }).await;
    }

    #[tokio::test(start_paused = true)]
    async fn v7_02_preferred_sim_timeout_does_not_touch_the_modem() {
        let sb = crate::paths::TestSandbox::new("failback_contention");
        let (modem, smd) = telemetry_modem();
        crate::paths::TEST_ENV.scope(sb.env(), async {
            let auth = crate::auth::AuthStore::new(sb.root.join("sessions"));
            let app = AppState::for_tests_with_smd(sb.root.clone(), auth, smd);
            app.modem.write().await.identity.sim_slot = 1;
            app.last_sim_slot.store(1, Ordering::Release);
            {
                let mut s = app.settings.write().await;
                s.quecwatch_enabled = true;
                s.quecwatch_auto_sim_failover = true;
                s.preferred_sim_slot = 2;
                s.sim_failback_mins = 1;
            }
            let mut fb = linkwatch::Failback::default();
            let start = Instant::now();
            let guard = app.radio_lock.lock().await;
            tick_preferred_sim_failback(&app, 2, 1, &mut fb, start).await;
            tick_preferred_sim_failback(&app, 2, 1, &mut fb, start + Duration::from_secs(61)).await;
            assert!(app.radio_lock.try_lock().is_err());
            assert_eq!(take_log(&modem), Vec::<String>::new());
            drop(guard);
            // A stale tick must not override a newer user preference.
            app.settings.write().await.preferred_sim_slot = 1;
            tick_preferred_sim_failback(&app, 2, 1, &mut fb, start + Duration::from_secs(122)).await;
            assert!(take_log(&modem).is_empty());
            app.settings.write().await.preferred_sim_slot = 2;
            let guard = app.radio_lock.lock().await;
            let tick = tick_preferred_sim_failback(&app, 2, 1, &mut fb, start + Duration::from_secs(183));
            let change = async {
                tokio::task::yield_now().await;
                app.sim_switched_at_ms.store(1, Ordering::Release);
                drop(guard);
            };
            tokio::join!(biased; tick, change);
            assert!(take_log(&modem).is_empty());
        }).await;
    }

    /// An interactive full refresh runs ahead of a queued telemetry batch.
    /// A fast tick that was already under way must not put back the CFUN,
    /// SIM slot, bearer or timing-advance values it saw before its batch.
    #[tokio::test]
    async fn fast_tick_does_not_undo_a_full_refresh_that_completed_during_its_batch() {
        let sbx = crate::paths::TestSandbox::new("rf-tier-race");
        let (modem, smd) = telemetry_modem();
        crate::paths::TEST_ENV
            .scope(sbx.env(), async {
                let auth = crate::auth::AuthStore::new(sbx.root.join("sessions"));
                let app = AppState::for_tests_with_smd(sbx.root.clone(), auth, smd);
                refresh_modem_snapshot(&app, Priority::Telemetry, true).await;
                assert_eq!(app.modem.read().await.identity.cfun, 1);
                assert_eq!(app.last_sim_slot.load(Ordering::Acquire), 1);
                let iccid_before = app.secrets.read().await.iccid.clone();
                assert!(!iccid_before.is_empty());

                let (arrived_tx, arrived_rx) = std::sync::mpsc::channel();
                let (release_tx, release_rx) = std::sync::mpsc::channel();
                {
                    let mut m = modem.lock().unwrap();
                    m.hold_fast = Some((arrived_tx, release_rx));
                    m.rsrp = -80;
                }
                take_log(&modem);

                let fast_tick = refresh_modem_snapshot_tiered(&app, Priority::Telemetry, false, RfTier::Fast);
                let full_refresh_lands = async {
                    while arrived_rx.try_recv().is_err() {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                    // What a full refresh after "radio off" + SIM switch
                    // leaves behind, while the fast batch is still out.
                    {
                        let mut m = app.modem.write().await;
                        m.identity.cfun = 0;
                        m.identity.sim_slot = 2;
                        m.bearers.clear();
                        m.time_advance = Default::default();
                        m.raw_commands.insert(CMD_CFUN.into(), "+CFUN: 0".into());
                        m.raw_commands.insert(CMD_QUIMSLOT.into(), "+QUIMSLOT: 2".into());
                        m.raw_commands.remove(CMD_CGCONTRDP);
                        m.raw_commands.remove(CMD_TA_NR);
                    }
                    app.last_sim_slot.store(2, Ordering::Release);
                    release_tx.send(()).unwrap();
                };
                let (out, ()) = tokio::join!(fast_tick, full_refresh_lands);
                assert_eq!(out.tier, Some(RfTier::Fast));
                assert_eq!(take_log(&modem), vec![CMD_FAST_COMPOUND.to_string()]);

                let m = app.modem.read().await;
                // The fast fields are from this tick...
                assert_eq!(m.mimo.rsrp.first().copied().flatten(), Some(-80.0));
                assert_eq!(m.serving.as_ref().and_then(|s| s.rsrp), Some(-80.0));
                // ...and everything the full refresh wrote is still there.
                assert_eq!(m.identity.cfun, 0);
                assert_eq!(m.identity.sim_slot, 2);
                assert!(m.bearers.is_empty());
                assert_eq!(m.time_advance.nr5g_raw, None);
                assert_eq!(m.raw_commands.get(CMD_CFUN).map(String::as_str), Some("+CFUN: 0"));
                assert_eq!(m.raw_commands.get(CMD_QUIMSLOT).map(String::as_str), Some("+QUIMSLOT: 2"));
                assert!(!m.raw_commands.contains_key(CMD_CGCONTRDP));
                assert!(!m.raw_commands.contains_key(CMD_TA_NR));
                drop(m);
                // No SIM-slot change was "detected" back to the old slot.
                assert_eq!(app.last_sim_slot.load(Ordering::Acquire), 2);
                assert_eq!(app.sim_switched_at_ms.load(Ordering::Acquire), 0);
                assert_eq!(app.secrets.read().await.iccid, iccid_before);
            })
            .await;
    }

    /// A full poll whose `AT+CFUN?` got no reply must not leave the older
    /// reply behind as if it were current: the key goes, and the next tick
    /// polls everything again instead of running the fast tier on it.
    #[tokio::test]
    async fn full_poll_drops_the_old_reply_of_an_unanswered_slow_command() {
        let sbx = crate::paths::TestSandbox::new("rf-tier-unanswered");
        let (modem, smd) = telemetry_modem();
        crate::paths::TEST_ENV
            .scope(sbx.env(), async {
                let auth = crate::auth::AuthStore::new(sbx.root.join("sessions"));
                let app = AppState::for_tests_with_smd(sbx.root.clone(), auth, smd);
                refresh_modem_snapshot(&app, Priority::Telemetry, true).await;
                assert_eq!(
                    app.modem.read().await.raw_commands.get(CMD_CFUN).map(String::as_str),
                    Some("+CFUN: 1")
                );

                modem.lock().unwrap().silent = vec![CMD_CFUN];
                let out = refresh_modem_snapshot_tiered(&app, Priority::Telemetry, false, RfTier::Full).await;
                assert_eq!(out.tier, Some(RfTier::Full));
                assert!(!app.modem.read().await.raw_commands.contains_key(CMD_CFUN));
                // The SIM slot is kept, not reset, and no switch is reported.
                assert_eq!(app.modem.read().await.identity.sim_slot, 1);
                assert_eq!(app.sim_switched_at_ms.load(Ordering::Acquire), 0);

                // The modem answers again: a requested fast tick runs full.
                {
                    let mut m = modem.lock().unwrap();
                    m.silent.clear();
                    m.cfun = 0;
                }
                take_log(&modem);
                let out = refresh_modem_snapshot_tiered(&app, Priority::Telemetry, false, RfTier::Fast).await;
                assert_eq!(out.tier, Some(RfTier::Full));
                assert!(take_log(&modem).iter().any(|c| c == CMD_CFUN));
                let m = app.modem.read().await;
                assert_eq!(m.identity.cfun, 0);
                assert_eq!(m.raw_commands.get(CMD_CFUN).map(String::as_str), Some("+CFUN: 0"));
            })
            .await;
    }

    #[test]
    fn one_line_query_is_judged_unsupported_only_on_an_answer_from_the_modem() {
        let reply = |ok: bool, body: &str| -> Result<AtResponse, String> {
            Ok(AtResponse {
                command: CMD_FAST_COMPOUND.into(),
                raw: body.into(),
                body: body.into(),
                ok,
                latency_ms: 1,
            })
        };
        assert_eq!(
            classify_one_line_reply(&reply(true, "+QENG: \"servingcell\",\"NOCONN\"")),
            OneLineOutcome::Answered
        );
        // ERROR, or OK without a serving-cell report: the firmware's answer.
        assert_eq!(classify_one_line_reply(&reply(false, "")), OneLineOutcome::Refused);
        assert_eq!(classify_one_line_reply(&reply(false, "+CME ERROR: 3")), OneLineOutcome::Refused);
        assert_eq!(classify_one_line_reply(&reply(true, "+QRSRP: -90,-91,-92,-93,NR5G")), OneLineOutcome::Refused);
        // Timeout, Emergency pre-emption, an item skipped on an unresponsive
        // channel: no evidence about the firmware.
        for e in [
            "AT command timed out",
            "AT command preempted by emergency request",
            "AT command skipped (AT+QENG): AT channel unresponsive",
        ] {
            assert_eq!(classify_one_line_reply(&Err(e.to_string())), OneLineOutcome::NoAnswer);
        }
    }

    /// A one-line query that times out (busy modem) is retried with the
    /// separate commands in the same tick, but the one-line form stays
    /// eligible: one slow reply must not triple the per-tick command count
    /// until the port reopens.
    #[tokio::test]
    async fn one_line_query_timeout_falls_back_without_being_remembered() {
        let sbx = crate::paths::TestSandbox::new("rf-tier-timeout");
        let (modem, smd) = telemetry_modem();
        crate::paths::TEST_ENV
            .scope(sbx.env(), async {
                let auth = crate::auth::AuthStore::new(sbx.root.join("sessions"));
                let app = AppState::for_tests_with_smd(sbx.root.clone(), auth, smd);
                refresh_modem_snapshot(&app, Priority::Telemetry, true).await;
                take_log(&modem);

                {
                    let mut m = modem.lock().unwrap();
                    m.silent = vec![CMD_FAST_COMPOUND];
                    m.rsrp = -91;
                }
                let out = refresh_modem_snapshot_tiered(&app, Priority::Telemetry, false, RfTier::Fast).await;
                assert_eq!(out.tier, Some(RfTier::Fast));
                let log = take_log(&modem);
                assert_eq!(log.first().map(String::as_str), Some(CMD_FAST_COMPOUND));
                for needed in [CMD_QENG_SERVING, CMD_QCAINFO, CMD_RF_COMPOUND] {
                    assert!(log.iter().any(|c| c == needed), "{needed} missing from {log:?}");
                }
                assert_eq!(app.modem.read().await.mimo.rsrp.first().copied().flatten(), Some(-91.0));
                assert!(fast_compound_allowed(&app), "a timeout is not remembered");
                assert!(
                    !app.daemon_logs.read().await.iter().any(|l| l.contains("not supported by this firmware")),
                    "a timeout must not be logged as missing firmware support"
                );

                // The next tick tries the one-line form again.
                modem.lock().unwrap().silent.clear();
                let out = refresh_modem_snapshot_tiered(&app, Priority::Telemetry, false, RfTier::Fast).await;
                assert_eq!(out.tier, Some(RfTier::Fast));
                assert_eq!(take_log(&modem), vec![CMD_FAST_COMPOUND.to_string()]);
            })
            .await;
    }

    #[test]
    fn fast_compound_reply_is_split_by_report_prefix() {
        let body = "+QENG: \"servingcell\",\"NOCONN\",\"NR5G-SA\",\"TDD\",310,260,10250D138,589,B0FB00,521310,41,14,-95,-10,14,1,42\r\n+QCAINFO: \"PCC\",521310,11,\"NR5G BAND 41\",589\r\n+QCAINFO: \"SCC\",396970,3,\"NR5G BAND 25\",1,112,0,-,-\r\n+QRSRP: -95,-96,-97,-98,NR5G\r\n+QRSRQ: -10,-11,-10,-11,NR5G\r\n+QSINR: 18,16,19,21,NR5G\r\n";
        let (qeng, qca, sig) = split_fast_compound(body);
        assert_eq!(qeng.lines().count(), 1);
        assert_eq!(qca.lines().count(), 2);
        assert_eq!(sig.lines().count(), 3);
        let carriers = parse_carrier_aggregation(&qca);
        assert_eq!(carriers.len(), 2);
        let serving = parse_serving_cell(&qeng, &carriers).expect("serving");
        assert_eq!(serving.pci, Some(589));
        let mimo = parse_mimo_signal(&sig, &sig, &sig);
        assert_eq!(mimo.rsrp, vec![Some(-95.0), Some(-96.0), Some(-97.0), Some(-98.0)]);
        // Unsolicited lines and anything unrecognised are dropped.
        let (q, c, s) = split_fast_compound("+CREG: 1\r\nrandom\r\n");
        assert!(q.is_empty() && c.is_empty() && s.is_empty());

        assert_eq!(canonical_telemetry_key("AT+QCAINFO=1;+QCAINFO;+QCAINFO=0"), CMD_QCAINFO);
        assert_eq!(
            canonical_telemetry_key("AT+QNWCFG=\"nr5g_time_advance\",1;+QNWCFG=\"nr5g_time_advance\""),
            CMD_TA_NR
        );
        assert_eq!(
            canonical_telemetry_key("AT+QNWCFG=\"lte_time_advance\",1;+QNWCFG=\"lte_time_advance\""),
            CMD_TA_LTE
        );
        assert_eq!(canonical_telemetry_key(CMD_CFUN), CMD_CFUN);
    }

    #[test]
    fn rf_loop_tier_and_spacing_rules() {
        let t0 = Instant::now();
        let at = |s: u64| t0 + Duration::from_secs(s);
        // First poll, pending full poll, or no full poll yet: full.
        assert_eq!(next_rf_tier(true, false, Some(at(0)), at(1), true), RfTier::Full);
        assert_eq!(next_rf_tier(false, true, Some(at(0)), at(1), true), RfTier::Full);
        assert_eq!(next_rf_tier(false, false, None, at(1), true), RfTier::Full);
        // With a viewer: fast every tick, slow tier every 30 s.
        assert_eq!(next_rf_tier(false, false, Some(at(0)), at(1), true), RfTier::Fast);
        assert_eq!(next_rf_tier(false, false, Some(at(0)), at(15), true), RfTier::Fast);
        assert_eq!(next_rf_tier(false, false, Some(at(0)), at(29), true), RfTier::Fast);
        assert_eq!(next_rf_tier(false, false, Some(at(0)), at(30), true), RfTier::Full);
        // Idle (15 s ticks): every other tick is full.
        assert_eq!(next_rf_tier(false, false, Some(at(0)), at(15), false), RfTier::Fast);
        assert_eq!(next_rf_tier(false, false, Some(at(0)), at(30), false), RfTier::Full);

        assert!(!rf_refresh_is_recent(0, 5_000), "no refresh yet");
        assert!(rf_refresh_is_recent(4_500, 5_000));
        assert!(!rf_refresh_is_recent(4_000, 5_000));

        // With a viewer the fast tier runs at 1 s and costs one round trip
        // (or three where the one-line form is unsupported): fewer AT
        // commands per second than the old 8 every 3 s, and 3x fresher.
        assert_eq!(RF_PERIOD_WATCHED, Duration::from_secs(1));
        assert_eq!(build_fast_tier_commands(true, false).len(), 1);
        assert_eq!(build_fast_tier_commands(false, false).len(), 3);
        assert_eq!(build_fast_tier_commands(false, true).len(), 4);
    }

    #[tokio::test]
    async fn websocket_subscribe_wakes_the_rf_loop_out_of_its_idle_sleep() {
        let sbx = crate::paths::TestSandbox::new("rf-wake");
        let (modem, smd) = telemetry_modem();
        crate::paths::TEST_ENV
            .scope(sbx.env(), async {
                let auth = crate::auth::AuthStore::new(sbx.root.join("sessions"));
                let mut app = AppState::for_tests_with_smd(sbx.root.clone(), auth, smd);
                let (tx, rx) = mpsc::channel(4);
                app.rf_refresh_tx = tx;
                let rf = rf_loop(app.clone(), rx);
                tokio::pin!(rf);

                // Let the loop do its first poll and settle into the 15 s
                // no-client sleep.
                let first_poll = async {
                    while app.modem.read().await.updated_at == 0 {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                    tokio::time::sleep(Duration::from_millis(300)).await;
                };
                tokio::select! {
                    _ = &mut rf => unreachable!("rf loop never returns"),
                    _ = first_poll => {}
                }
                take_log(&modem);
                modem.lock().unwrap().rsrp = -77;

                // A browser connects: cached frames at once, and a live
                // rf_snapshot within the minimum spacing plus one batch.
                let mut ws = app.ws_tx.subscribe();
                let burst = ws_initial_frames(&app).await;
                assert!(
                    burst.iter().any(|f| f.as_str().contains("\"channel\":\"rf_snapshot\"")),
                    "cached snapshot in the initial burst"
                );
                let t0 = Instant::now();
                let live = async {
                    loop {
                        let frame = ws.recv().await.expect("frame");
                        if frame.as_str().contains("\"channel\":\"rf_snapshot\"") {
                            return frame;
                        }
                    }
                };
                let frame = tokio::select! {
                    _ = &mut rf => unreachable!("rf loop never returns"),
                    f = tokio::time::timeout(Duration::from_secs(5), live) => {
                        f.expect("live rf_snapshot must not wait for the 15 s idle sleep")
                    }
                };
                assert!(t0.elapsed() < Duration::from_secs(4), "took {:?}", t0.elapsed());
                let v: serde_json::Value = serde_json::from_str(frame.as_str()).unwrap();
                assert_eq!(v["modem"]["mimo"]["rsrp"][0], serde_json::json!(-77.0));
                // The viewer gets a complete (full-tier) poll.
                assert!(take_log(&modem).iter().any(|c| c == CMD_QUIMSLOT));
            })
            .await;
    }

    #[tokio::test]
    async fn ws_frames_keep_their_wire_shape_and_drop_raw_commands() {
        let sbx = crate::paths::TestSandbox::new("ws-frames");
        let auth = crate::auth::AuthStore::new(sbx.root.join("sessions"));
        let app = AppState::for_tests(sbx.root.clone(), auth);
        let parse = |f: &axum::extract::ws::Utf8Bytes| -> serde_json::Value {
            serde_json::from_str(f.as_str()).unwrap()
        };
        let keys = |v: &serde_json::Value| -> Vec<String> {
            let mut k: Vec<String> = v.as_object().unwrap().keys().cloned().collect();
            k.sort();
            k
        };

        // Nothing cached yet: nothing to send (and no placeholder frames).
        assert!(ws_initial_frames(&app).await.is_empty());

        {
            let mut m = app.modem.write().await;
            m.updated_at = 1_800_000_000;
            m.operator = "T-Mobile".into();
            m.raw_commands.insert("AT+QENG=\"servingcell\"".into(), "+QENG: secret-ish raw text".into());
        }
        {
            let mut tr = app.traffic.write().await;
            let row = |name: &str| TrafficInterfaceStats {
                name: name.into(),
                state: "up".into(),
                rx: TrafficDirectionStats { bytes_total: 10, bps: 80, packets_per_sec: 1, errors: 0, drops: 0 },
                tx: TrafficDirectionStats { bytes_total: 5, bps: 40, packets_per_sec: 1, errors: 0, drops: 0 },
            };
            tr.interfaces =
                vec![row("lo"), row("rmnet_data1"), row("bridge0"), row("eth0"), row("dummy0"), row("rmnet_ipa0")];
        }
        let (today, month, _) = format_today_ymd();
        {
            let mut u = app.data_usage.write().await;
            u.daily.push(DailyUsageEntry { date: today, rx_bytes: 111, tx_bytes: 22 });
            u.monthly.push(MonthlyUsageEntry { month, rx_bytes: 3333, tx_bytes: 444 });
        }
        *app.memory.write().await =
            MemoryTelemetry { total: 600, used: 400, available: 200, percent: 66.7, timestamp: "t".into() };
        *app.device_uptime.write().await = UptimeTelemetry {
            uptime_seconds: 90,
            uptime_formatted: "1m 30s".into(),
            is_connected: None,
            disconnect_count: None,
            timestamp: "t".into(),
        };
        *app.session_uptime.write().await = UptimeTelemetry {
            uptime_seconds: 30,
            uptime_formatted: "30s".into(),
            is_connected: Some(true),
            disconnect_count: Some(2),
            timestamp: "t".into(),
        };
        app.ping_realtime.write().await.push_back(PingPoint {
            timestamp: "t".into(),
            ts: 1,
            host: "1.1.1.1".into(),
            latency: 23.5,
            packet_loss: 0.0,
            ok: true,
        });

        let frames: Vec<serde_json::Value> = ws_initial_frames(&app).await.iter().map(parse).collect();
        let by = |ch: &str| frames.iter().find(|f| f["channel"] == ch).unwrap_or_else(|| panic!("{ch} frame"));

        let rf = by("rf_snapshot");
        assert_eq!(keys(rf), ["channel", "modem"]);
        assert_eq!(rf["modem"]["operator"], "T-Mobile");
        assert_eq!(rf["modem"]["updatedAt"], 1_800_000_000u64);
        assert!(rf["modem"].get("rawCommands").is_none(), "raw AT replies are not sent");
        for k in ["serving", "carriers", "mimo", "bearers", "timeAdvance", "thermals", "identity", "publicIp"] {
            assert!(rf["modem"].get(k).is_some(), "modem.{k}");
        }
        // The in-memory cache the tiered poller relies on is untouched.
        assert_eq!(app.modem.read().await.raw_commands.len(), 1);

        let net = by("network-monitor");
        assert_eq!(keys(net), ["channel", "interfaces", "usageSummary"]);
        assert_eq!(net["interfaces"][0]["name"], "rmnet_data1");
        assert_eq!(net["interfaces"][0]["rx"]["bytesTotal"], 10);
        // Only the rows the live traffic view picks from are sent each second.
        let names: Vec<&str> =
            net["interfaces"].as_array().unwrap().iter().filter_map(|i| i["name"].as_str()).collect();
        assert_eq!(names, ["rmnet_data1", "eth0", "rmnet_ipa0"]);
        assert_eq!(app.traffic.read().await.interfaces.len(), 6, "the full table stays in state");
        assert_eq!(
            net["usageSummary"],
            serde_json::json!({ "todayRx": 111, "todayTx": 22, "monthRx": 3333, "monthTx": 444 })
        );

        assert_eq!(
            *by("memory"),
            serde_json::json!({ "channel": "memory", "total": 600, "used": 400, "available": 200, "percent": 66.7, "timestamp": "t" })
        );
        assert_eq!(
            *by("device_uptime"),
            serde_json::json!({ "channel": "device_uptime", "uptime_seconds": 90, "uptime_formatted": "1m 30s", "timestamp": "t" })
        );
        assert_eq!(
            *by("uptime"),
            serde_json::json!({
                "channel": "uptime", "uptime_seconds": 30, "uptime_formatted": "30s",
                "is_connected": true, "disconnect_count": 2, "timestamp": "t"
            })
        );
        assert_eq!(
            *by("ping"),
            serde_json::json!({
                "channel": "ping", "timestamp": "t", "host": "1.1.1.1",
                "latency": 23.5, "packet_loss": 0.0, "ok": true
            })
        );
        assert!(frames.iter().all(|f| f["channel"] != "antenna_align"), "only while alignment is active");

        app.antenna_align.write().await.active = true;
        let frames = ws_initial_frames(&app).await;
        let align = frames.iter().map(parse).find(|f| f["channel"] == "antenna_align").expect("align frame");
        assert_eq!(keys(&align), ["align", "channel"]);
        assert_eq!(align["align"]["active"], true);

        // One serialisation per broadcast, the same bytes for every subscriber.
        let mut a = app.ws_tx.subscribe();
        let mut b = app.ws_tx.subscribe();
        app.broadcast_frame(&memory_frame(&*app.memory.read().await));
        let (fa, fb) = (a.recv().await.unwrap(), b.recv().await.unwrap());
        assert_eq!(fa.as_str().as_ptr(), fb.as_str().as_ptr(), "subscribers share one buffer");
    }

    #[test]
    fn public_ip_lookup_is_event_driven_not_periodic() {
        let key = "10.20.30.40,310-260";
        let never = PublicIpPolicy::default();
        // Nothing to look up without a bearer or service.
        assert!(!public_ip_refresh_due(&never, 10_000, 0, "", true, false));
        // First sight of an attachment.
        assert!(public_ip_refresh_due(&never, 10_000, 0, key, false, false));

        let done = PublicIpPolicy { last_attempt_ms: 100_000, key: key.into() };
        let ok_at = 101_000;
        // The old 5-minute timer is gone: an hour later, idle, still nothing.
        assert!(!public_ip_refresh_due(&done, 100_000 + 3_600_000, ok_at, key, false, false));
        // 6 h idle refresh; 30 min while someone is watching.
        assert!(public_ip_refresh_due(&done, ok_at + PUBLIC_IP_REFRESH_IDLE_MS, ok_at, key, false, false));
        assert!(!public_ip_refresh_due(&done, ok_at + PUBLIC_IP_REFRESH_WATCHED_MS - 1, ok_at, key, true, false));
        assert!(public_ip_refresh_due(&done, ok_at + PUBLIC_IP_REFRESH_WATCHED_MS, ok_at, key, true, false));
        // Bearer address or PLMN changed: now, but never more than once a minute.
        let moved = "10.99.0.7,310-260";
        assert!(!public_ip_refresh_due(&done, 100_000 + PUBLIC_IP_MIN_SPACING_MS - 1, ok_at, moved, false, false));
        assert!(public_ip_refresh_due(&done, 100_000 + PUBLIC_IP_MIN_SPACING_MS, ok_at, moved, false, false));
        // A failed lookup is retried after 5 minutes.
        assert!(!public_ip_refresh_due(&done, 100_000 + PUBLIC_IP_RETRY_MS - 1, 0, key, false, false));
        assert!(public_ip_refresh_due(&done, 100_000 + PUBLIC_IP_RETRY_MS, 0, key, false, false));
        // Carrying failover traffic with nobody watching: no extra requests.
        assert!(!public_ip_refresh_due(&done, 100_000 + PUBLIC_IP_MIN_SPACING_MS, ok_at, moved, false, true));
        assert!(public_ip_refresh_due(&done, 100_000 + PUBLIC_IP_MIN_SPACING_MS, ok_at, moved, true, true));

        let mut m = crate::state::ModemSnapshot::default();
        assert_eq!(public_ip_key(&m), "");
        m.serving = Some(ServingCellInfo { mcc: "310".into(), mnc: "260".into(), ..Default::default() });
        assert_eq!(public_ip_key(&m), "310-260");
        m.bearers.push(crate::parsers::WwanBearerInfo {
            ipv4: Some("10.20.30.40".into()),
            ipv6: Some("2607:fb91::2".into()),
            ..Default::default()
        });
        assert_eq!(public_ip_key(&m), "10.20.30.40,2607:fb91::2,310-260");
    }

    #[test]
    fn idle_cadences_back_off_when_nobody_is_watching() {
        assert_eq!(wan_uptime_check_period(true), Duration::from_secs(6));
        assert_eq!(wan_uptime_check_period(false), Duration::from_secs(30));
        assert_eq!(dashboard_poll_period(true), Duration::from_secs(30));
        assert_eq!(dashboard_poll_period(false), DASHBOARD_POLL_IDLE);
        // PHY counters: the dashboard period whenever a cell is served or
        // someone is watching, a slow one otherwise.
        assert_eq!(phy_poll_period(false, true), DASHBOARD_POLL_IDLE);
        assert_eq!(phy_poll_period(true, false), Duration::from_secs(30));
        assert_eq!(phy_poll_period(true, true), Duration::from_secs(30));
        assert_eq!(phy_poll_period(false, false), PHY_POLL_NO_CELL);
        // Idle PHY/DSP data must not age out between two polls: the poll
        // task checks what is due every 10 s and a poll takes a few seconds.
        assert!(
            (DASHBOARD_POLL_IDLE + Duration::from_secs(20)).as_millis()
                < u128::from(crate::obs::metrics::PHY_DSP_STALE_MS)
        );
        // Three schedule checks per minute, in a task of their own.
        assert_eq!(SCHEDULE_TICK, Duration::from_secs(20));
    }

    #[test]
    fn process_lookup_reuses_the_cached_pid() {
        let sbx = crate::paths::TestSandbox::new("proc-pid-cache");
        sbx.write("/proc/100/cmdline", "/sbin/procd\0");
        sbx.write("/proc/4242/cmdline", "/usr/bin/cloudflared\0tunnel\0run\0");
        sbx.write("/proc/meminfo", "MemTotal: 1 kB\n");
        let now = Instant::now();
        let mut watch = ProcWatch::new();
        assert!(watch.running("cloudflared", now));
        assert_eq!(watch.pid, Some(4242));

        // While that PID still matches, /proc is not walked: a second
        // matching process added now is not picked over the cached one.
        sbx.write("/proc/7/cmdline", "/usr/bin/cloudflared\0");
        assert!(watch.running("cloudflared", now));
        assert_eq!(watch.pid, Some(4242));

        // Process gone (or PID reused by something else): rescan.
        sbx.write("/proc/4242/cmdline", "/bin/sh\0");
        assert!(watch.running("cloudflared", now));
        assert_eq!(watch.pid, Some(7));
        std::fs::remove_dir_all(sbx.root.join("proc/7")).unwrap();
        assert!(!watch.running("cloudflared", now));
        assert_eq!(watch.pid, None);
        assert!(find_proc_pid("cloudflared").is_none());
    }

    #[test]
    fn absent_process_is_looked_for_among_new_pids_only() {
        let sbx = crate::paths::TestSandbox::new("proc-watch-window");
        sbx.write("/proc/100/cmdline", "/sbin/procd\0");
        sbx.write("/proc/loadavg", "0.10 0.20 0.30 1/250 5000\n");
        let t0 = Instant::now();
        let mut watch = ProcWatch::new();
        // First look: a full walk, nothing there.
        assert!(!watch.running("cloudflared", t0));
        assert_eq!(watch.scanned_to, Some(5000));

        // No process was created since: nothing is read but loadavg. (A
        // matching entry at an old PID proves the walk did not happen.)
        sbx.write("/proc/200/cmdline", "/usr/bin/cloudflared\0");
        assert!(!watch.running("cloudflared", t0 + Duration::from_secs(30)));

        // A process created since is found at once ...
        sbx.write("/proc/5003/cmdline", "/usr/bin/cloudflared\0tunnel\0");
        sbx.write("/proc/loadavg", "0.10 0.20 0.30 1/251 5003\n");
        assert!(watch.running("cloudflared", t0 + Duration::from_secs(60)));
        assert_eq!(watch.pid, Some(5003));

        // ... and one that was mid-exec at the last look (its PID is just
        // below the last one examined) is caught by the overlap.
        let mut watch = ProcWatch::new();
        std::fs::remove_dir_all(sbx.root.join("proc/5003")).unwrap();
        std::fs::remove_dir_all(sbx.root.join("proc/200")).unwrap();
        sbx.write("/proc/4990/cmdline", "/sbin/procd\0");
        assert!(!watch.running("cloudflared", t0));
        sbx.write("/proc/4990/cmdline", "/usr/bin/cloudflared\0");
        sbx.write("/proc/loadavg", "0.10 0.20 0.30 1/251 5004\n");
        assert!(watch.running("cloudflared", t0 + Duration::from_secs(30)));

        // The full walk comes back on its period: the old-PID process that
        // the windowed looks could not see is found then.
        let mut watch = ProcWatch::new();
        std::fs::remove_dir_all(sbx.root.join("proc/4990")).unwrap();
        assert!(!watch.running("cloudflared", t0));
        sbx.write("/proc/300/cmdline", "/usr/bin/cloudflared\0");
        assert!(!watch.running("cloudflared", t0 + PROC_FULL_RESCAN - Duration::from_secs(1)));
        assert!(watch.running("cloudflared", t0 + PROC_FULL_RESCAN));

        // Without /proc/loadavg every look is a full walk, as before.
        std::fs::remove_file(sbx.root.join("proc/loadavg")).unwrap();
        let mut watch = ProcWatch::new();
        assert!(watch.running("cloudflared", t0));
    }

    #[test]
    fn pid_window_follows_allocation_order_across_the_wrap() {
        assert!(pid_in_window(101, 100, 200));
        assert!(pid_in_window(200, 100, 200));
        assert!(!pid_in_window(100, 100, 200));
        assert!(!pid_in_window(201, 100, 200));
        // Wrapped: allocated after 32000 or up to 350.
        assert!(pid_in_window(32500, 32000, 350));
        assert!(pid_in_window(300, 32000, 350));
        assert!(!pid_in_window(400, 32000, 350));
        assert!(!pid_in_window(32000, 32000, 350));
    }

    #[test]
    fn identity_values_are_read_with_or_without_a_prefix() {
        // Quectel answers AT+CGMM / AT+CGMI with the bare value.
        assert_eq!(parse_identity_value("AT+CGMM\r\r\nRM551E-GL\r\n\r\nOK\r\n", "+CGMM:"), "RM551E-GL");
        assert_eq!(parse_identity_value("Quectel", "+CGMI:"), "Quectel");
        assert_eq!(parse_identity_value("+CGMM: RM551E-GL", "+CGMM:"), "RM551E-GL");
        assert_eq!(parse_identity_value("\"FM551E-GL\"", "+CGMM:"), "FM551E-GL");
        // An error or an unrelated report is not a value.
        assert_eq!(parse_identity_value("+CME ERROR: 3", "+CGMM:"), "");
        assert_eq!(parse_identity_value("+QIND: \"csq\",31,99", "+CGMM:"), "");
        assert_eq!(parse_identity_value("", "+CGMM:"), "");
    }

    #[test]
    fn static_identity_is_not_asked_for_on_every_poll() {
        // Complete: never. Incomplete and never answered: now.
        assert!(!static_identity_due(false, 0, 1_000));
        assert!(static_identity_due(true, 0, 1_000));
        // Answered but unusable: again after the retry period only.
        assert!(!static_identity_due(true, 5_000, 6_000));
        assert!(!static_identity_due(true, 5_000, 5_000 + STATIC_IDENTITY_RETRY_MS - 1));
        assert!(static_identity_due(true, 5_000, 5_000 + STATIC_IDENTITY_RETRY_MS));
    }

    #[tokio::test]
    async fn the_phone_number_is_masked_in_the_snapshot_and_kept_with_the_sim_secrets() {
        let dir = std::env::temp_dir().join(format!("qm-phone-{}", std::process::id()));
        let auth = crate::auth::AuthStore::new(dir.join("sessions"));
        let app = AppState::for_tests(dir.clone(), auth);
        let shown = store_phone_number(&app, "+15551234567".into()).await;
        assert_eq!(shown, "••••••••4567");
        assert_eq!(app.secrets.read().await.phone_number, "+15551234567");
        let mut m = crate::state::ModemSnapshot::default();
        m.identity.phone_number = shown;
        let ws = serde_json::to_string(&rf_snapshot_frame(&m)).unwrap();
        assert!(!ws.contains("5551234567") && ws.contains("4567"), "{ws}");
        assert_eq!(store_phone_number(&app, String::new()).await, "", "no number: nothing shown");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_poll_with_no_reply_at_all_means_the_modem_is_not_answering() {
        // The errors a dead channel produces (smd.rs), against those that are not silence.
        for e in [
            "AT command timed out (AT+CGMM)",
            "AT command timed out (AT+QENG=\"servingcell\"): AT channel did not resync; command not sent",
            "AT command timed out (ATI) waiting for the AT channel",
            "Broken SMD stream: EOF",
            "Failed to open /dev/smd11: No such device",
        ] {
            assert!(at_error_means_silent(e), "{e}");
        }
        assert!(!at_error_means_silent("AT command preempted by priority request (AT+QSCAN)"));

        let mut raw = BTreeMap::new();
        assert!(!modem_answered(&raw, true), "nothing came back and the channel timed out");
        assert!(modem_answered(&raw, false), "a fully pre-empted poll is not silence");
        // An ERROR is an answer (no SIM, no cell): the modem is talking.
        raw.insert("AT+QENG=\"servingcell\"".to_string(), "+CME ERROR: 10".to_string());
        assert!(modem_answered(&raw, true));
    }

    #[test]
    fn the_snapshot_says_whether_the_modem_answered() {
        let mut m = crate::state::ModemSnapshot::default();
        let v = serde_json::to_value(rf_snapshot_frame(&m)).unwrap();
        assert_eq!(v["modem"]["answering"], serde_json::Value::Null, "unknown before the first poll");
        m.answering = Some(false);
        let v = serde_json::to_value(rf_snapshot_frame(&m)).unwrap();
        assert_eq!(v["modem"]["answering"], false);
    }

    #[test]
    fn signal_queries_are_recognised_and_stripped() {
        assert!(qeng_reports_cell("+QENG: \"servingcell\",\"NOCONN\",\"NR5G-SA\",\"TDD\",310,260"));
        assert!(qeng_reports_cell("+QENG: \"servingcell\",\"LIMSRV\",\"LTE\",\"FDD\",310,260"));
        assert!(!qeng_reports_cell("+QENG: \"servingcell\",\"SEARCH\""));
        assert!(!qeng_reports_cell(""));
        let mut cmds = build_fast_tier_commands(true, true);
        strip_signal_queries(&mut cmds);
        let names: Vec<&str> = cmds.iter().map(|(c, _)| c.as_str()).collect();
        assert_eq!(names, [CMD_FAST_NOSIG, "AT+QSPN"]);
        let mut cmds = build_fast_tier_commands(false, false);
        strip_signal_queries(&mut cmds);
        let names: Vec<&str> = cmds.iter().map(|(c, _)| c.as_str()).collect();
        assert_eq!(names, [CMD_QENG_SERVING, CMD_QCAINFO]);
        let mut cmds =
            build_telemetry_commands_full("AT+QCAINFO", CMD_TA_NR, None, false, false, false, false, false, false, false, true);
        let before = cmds.len();
        strip_signal_queries(&mut cmds);
        assert_eq!(cmds.len(), before - 1);
        assert!(!cmds.iter().any(|(c, _)| c.contains("QRSRP")));
        // The full tier takes the one-line query when it is allowed, and the
        // no-signal variant when no cell is served.
        let mut cmds =
            build_telemetry_commands_full("AT+QCAINFO", CMD_TA_NR, None, false, false, false, false, false, false, true, false);
        let names: Vec<&str> = cmds.iter().map(|(c, _)| c.as_str()).collect();
        assert_eq!(names, ["AT+CFUN?", CMD_FAST_COMPOUND, CMD_TA_NR, CMD_QUIMSLOT]);
        strip_signal_queries(&mut cmds);
        assert_eq!(cmds[1].0, CMD_FAST_NOSIG);
        // ... but never with the URC-arming QCAINFO of the first poll.
        let names: Vec<String> = build_telemetry_commands_full(
            "AT+QCAINFO=1;+QCAINFO;+QCAINFO=0", CMD_TA_NR, None, false, false, false, false, false, false, true, true,
        )
        .into_iter()
        .map(|(c, _)| c)
        .collect();
        assert_eq!(names[1], CMD_QENG_SERVING);
        assert!(names.iter().any(|c| c == CMD_MIMO_INFO));
    }

    #[tokio::test]
    async fn searching_modem_is_polled_without_the_failing_signal_queries() {
        let sbx = crate::paths::TestSandbox::new("rf-tier-searching");
        let (modem, smd) = telemetry_modem();
        modem.lock().unwrap().searching = true;
        crate::paths::TEST_ENV
            .scope(sbx.env(), async {
                let auth = crate::auth::AuthStore::new(sbx.root.join("sessions"));
                let app = AppState::for_tests_with_smd(sbx.root.clone(), auth, smd);
                let sig = |log: &[String]| log.iter().filter(|c| c.contains("QRSRP") || *c == "AT+QRSRQ" || *c == "AT+QSINR").count();

                // First poll: the signal queries are tried, combined and
                // then one by one, and all answer ERROR.
                let out = refresh_modem_snapshot_tiered(&app, Priority::Telemetry, true, RfTier::Full).await;
                assert_eq!(out.tier, Some(RfTier::Full));
                assert_eq!(sig(&take_log(&modem)), 4);
                assert!(app.smd.stats().signal_queries_down.load(Ordering::Relaxed));
                assert!(!has_serving_cell(app.modem.read().await.serving.as_ref()));

                // From then on they are left out of full polls ...
                let out = refresh_modem_snapshot_tiered(&app, Priority::Telemetry, false, RfTier::Full).await;
                assert_eq!(out.tier, Some(RfTier::Full));
                assert_eq!(sig(&take_log(&modem)), 0);

                // ... and a fast tick is one line, which is not held against
                // the firmware's one-line support.
                let out = refresh_modem_snapshot_tiered(&app, Priority::Telemetry, false, RfTier::Fast).await;
                assert_eq!(out.tier, Some(RfTier::Fast));
                assert_eq!(take_log(&modem), vec![CMD_FAST_NOSIG.to_string()]);
                assert!(fast_compound_allowed(&app));
                let st = app.smd.stats();
                assert_eq!(st.rf_full_polls.load(Ordering::Relaxed), 2);
                assert_eq!(st.rf_fast_polls.load(Ordering::Relaxed), 1);

                // A cell appears: the same tick fetches the signal and the
                // operator name (left out of polls while there was no cell) ...
                modem.lock().unwrap().searching = false;
                let out = refresh_modem_snapshot_tiered(&app, Priority::Telemetry, false, RfTier::Fast).await;
                assert_eq!(out.tier, Some(RfTier::Fast));
                assert_eq!(
                    take_log(&modem),
                    vec![CMD_FAST_NOSIG.to_string(), CMD_RF_COMPOUND.to_string(), "AT+QSPN".to_string()]
                );
                assert_eq!(app.modem.read().await.mimo.rsrp.first().copied().flatten(), Some(-95.0));
                assert!(!app.smd.stats().signal_queries_down.load(Ordering::Relaxed));

                // ... and the next one is the ordinary one-line query.
                let out = refresh_modem_snapshot_tiered(&app, Priority::Telemetry, false, RfTier::Fast).await;
                assert_eq!(out.tier, Some(RfTier::Fast));
                let log = take_log(&modem);
                assert_eq!(log.first().map(String::as_str), Some(CMD_FAST_COMPOUND), "{log:?}");
                assert_eq!(sig(&log), 1);
            })
            .await;
    }

    #[tokio::test]
    async fn losing_the_cell_does_not_mark_the_one_line_query_unsupported() {
        let sbx = crate::paths::TestSandbox::new("rf-tier-cell-lost");
        let (modem, smd) = telemetry_modem();
        crate::paths::TEST_ENV
            .scope(sbx.env(), async {
                let auth = crate::auth::AuthStore::new(sbx.root.join("sessions"));
                let app = AppState::for_tests_with_smd(sbx.root.clone(), auth, smd);
                refresh_modem_snapshot(&app, Priority::Telemetry, true).await;
                let out = refresh_modem_snapshot_tiered(&app, Priority::Telemetry, false, RfTier::Fast).await;
                assert_eq!(out.tier, Some(RfTier::Fast));
                take_log(&modem);

                // The modem drops to searching: the one-line query fails
                // because its signal part does.
                modem.lock().unwrap().searching = true;
                let out = refresh_modem_snapshot_tiered(&app, Priority::Telemetry, false, RfTier::Fast).await;
                assert_eq!(out, RfRefreshOutcome { tier: Some(RfTier::Fast), radio_changed: true });
                let log = take_log(&modem);
                assert_eq!(log.first().map(String::as_str), Some(CMD_FAST_COMPOUND));
                assert!(log.iter().any(|c| c == CMD_QENG_SERVING), "{log:?}");
                assert!(fast_compound_allowed(&app), "a signal ERROR is not evidence about the one-line form");
                assert!(app.smd.stats().signal_queries_down.load(Ordering::Relaxed));

                // Searching: one line, no signal part.
                let out = refresh_modem_snapshot_tiered(&app, Priority::Telemetry, false, RfTier::Fast).await;
                assert_eq!(out.tier, Some(RfTier::Fast));
                assert_eq!(take_log(&modem), vec![CMD_FAST_NOSIG.to_string()]);
            })
            .await;
    }

    #[tokio::test]
    async fn bare_or_unusable_identity_replies_do_not_pin_the_full_tier() {
        for unusable in [false, true] {
            let sbx = crate::paths::TestSandbox::new("rf-tier-identity");
            let (modem, smd) = telemetry_modem();
            {
                let mut m = modem.lock().unwrap();
                m.bare_identity = true;
                m.no_model = unusable;
            }
            crate::paths::TEST_ENV
                .scope(sbx.env(), async {
                    let auth = crate::auth::AuthStore::new(sbx.root.join("sessions"));
                    let app = AppState::for_tests_with_smd(sbx.root.clone(), auth, smd);
                    refresh_modem_snapshot(&app, Priority::Telemetry, true).await;
                    assert!(take_log(&modem).iter().any(|c| c == "AT+CGMM"));
                    {
                        let m = app.modem.read().await;
                        assert_eq!(m.identity.model, if unusable { "" } else { "RM551E-GL" });
                        assert_eq!(m.identity.manufacturer, "Quectel");
                    }
                    // The next tick is a fast one either way, and the full
                    // poll after it does not repeat the identity queries.
                    let out = refresh_modem_snapshot_tiered(&app, Priority::Telemetry, false, RfTier::Fast).await;
                    assert_eq!(out.tier, Some(RfTier::Fast), "unusable={unusable}");
                    assert_eq!(take_log(&modem), vec![CMD_FAST_COMPOUND.to_string()]);
                    refresh_modem_snapshot_tiered(&app, Priority::Telemetry, false, RfTier::Full).await;
                    assert!(!take_log(&modem).iter().any(|c| c == "AT+CGMM" || c == "AT+CIMI"));
                })
                .await;
        }
    }

    #[test]
    fn operstate_is_read_on_link_events_not_on_every_tick() {
        let s = Duration::from_secs;
        // Never read: always due.
        assert!(operstate_refresh_due(None, Some(3), Some(3)));
        assert!(operstate_refresh_due(None, None, None));
        // Event subscription live and nothing happened: not read again ...
        assert!(!operstate_refresh_due(Some(s(1)), Some(3), Some(3)));
        assert!(!operstate_refresh_due(Some(s(59)), Some(3), Some(3)));
        // ... except by the safety net, and at once after any kernel event.
        assert!(operstate_refresh_due(Some(s(60)), Some(3), Some(3)));
        assert!(operstate_refresh_due(Some(s(1)), Some(4), Some(3)));
        assert!(operstate_refresh_due(Some(s(1)), Some(4), None));
        // No subscription: plain polling at the short period.
        assert!(!operstate_refresh_due(Some(s(4)), None, Some(3)));
        assert!(operstate_refresh_due(Some(s(5)), None, Some(3)));
    }

    #[test]
    fn wan_uptime_is_requeried_only_after_a_kernel_event_or_when_stale() {
        let s = Duration::from_secs;
        assert!(wan_uptime_reusable(Some(s(30)), Some(7), Some(7)));
        // An address or route changed: ask again.
        assert!(!wan_uptime_reusable(Some(s(30)), Some(8), Some(7)));
        // Too old, never asked, or no event subscription to rely on.
        assert!(!wan_uptime_reusable(Some(s(300)), Some(7), Some(7)));
        assert!(!wan_uptime_reusable(None, Some(7), Some(7)));
        assert!(!wan_uptime_reusable(Some(s(1)), None, Some(7)));
        assert!(!wan_uptime_reusable(Some(s(1)), Some(7), None));
    }

    #[test]
    fn thermal_zones_are_never_waited_for_once_a_sample_exists() {
        assert_eq!(thermal_plan(0, 50_000, true), ThermalPlan::SampleAlongside);
        assert_eq!(thermal_plan(0, 50_000, false), ThermalPlan::SampleAlongside);
        assert_eq!(thermal_plan(45_000, 50_000, true), ThermalPlan::UseCache);
        assert_eq!(thermal_plan(40_000, 50_000, true), ThermalPlan::RefreshBehind);
        // Unwatched, the 35 zones are read three times less often.
        assert_eq!(thermal_plan(40_000, 50_000, false), ThermalPlan::UseCache);
        assert_eq!(thermal_plan(20_000, 50_000, false), ThermalPlan::RefreshBehind);
        // A clock that appears to run backwards never panics or resamples.
        assert_eq!(thermal_plan(60_000, 50_000, true), ThermalPlan::UseCache);
    }

    #[test]
    fn linkwatch_task_sleeps_until_work_is_due() {
        let s = Duration::from_secs;
        // Nothing enabled: idle cap, shorter with a viewer attached.
        assert_eq!(linkwatch_sleep(None, None, false), s(5));
        assert_eq!(linkwatch_sleep(None, None, true), s(1));
        // The nearer of ping and probe decides, within the cap.
        assert_eq!(linkwatch_sleep(Some(s(3)), Some(s(20)), false), s(3));
        assert_eq!(linkwatch_sleep(Some(s(30)), Some(s(2)), false), s(2));
        assert_eq!(linkwatch_sleep(Some(s(30)), None, false), s(5));
        assert_eq!(linkwatch_sleep(Some(s(3)), None, true), s(1));
        // Due but skipped this pass: the old one-second tick, never a spin.
        assert_eq!(linkwatch_sleep(Some(Duration::ZERO), None, false), s(1));
        assert_eq!(linkwatch_sleep(Some(Duration::from_millis(1)), None, false), Duration::from_millis(50));
    }

    #[test]
    fn process_start_is_parsed_past_a_comm_with_spaces_and_parens() {
        let stat = "1234 (cell (core) d) S 1 1234 1234 0 -1 4194560 100 0 0 0 5 6 0 0 20 0 10 0 987654 1000 200 18446744073709551615";
        assert_eq!(parse_stat_start_ticks(stat), Some(987_654));
        assert_eq!(parse_stat_start_ticks("1 (x) S 1 2"), None);
        assert_eq!(parse_stat_start_ticks("garbage"), None);
        // The running test process has a start time too.
        assert!(process_age_ms().is_some());
    }

    #[test]
    fn net_dev_reader_keeps_one_descriptor_and_rereads_from_the_start() {
        let sbx = crate::paths::TestSandbox::new("netdev-reader");
        let header = "Inter-|   Receive  |  Transmit\n face |bytes packets|bytes packets\n";
        sbx.write("/proc/net/dev", format!("{header}  eth0: 100 2 0 0 0 0 0 0 300 4 0 0 0 0 0 0\n"));
        let mut r = NetDevReader::default();
        assert!(r.read().unwrap().contains("eth0: 100"));
        // Rewritten in place (procfs regenerates on every read): the same
        // descriptor sees the new contents, with nothing left of a longer
        // previous read.
        let big: String = (0..400)
            .map(|i| format!("  veth{i}: {i} 1 0 0 0 0 0 0 {i} 1 0 0 0 0 0 0\n"))
            .collect();
        std::fs::write(crate::paths::p("/proc/net/dev"), format!("{header}{big}")).unwrap();
        let text = r.read().unwrap().to_string();
        assert!(text.len() > 16_384, "{}", text.len());
        assert!(text.ends_with("veth399: 399 1 0 0 0 0 0 0 399 1 0 0 0 0 0 0\n"));
        std::fs::write(crate::paths::p("/proc/net/dev"), format!("{header}  eth0: 7 1 0 0 0 0 0 0 9 1 0 0 0 0 0 0\n")).unwrap();
        let text = r.read().unwrap().to_string();
        assert!(text.ends_with("eth0: 7 1 0 0 0 0 0 0 9 1 0 0 0 0 0 0\n"), "{text}");
        assert!(!text.contains("veth"));
        let rows = read_net_dev_samples(&mut r, false).unwrap();
        assert_eq!(rows.len(), 1);
    }

    #[tokio::test]
    async fn serialisation_bench_reports_every_path_and_touches_nothing() {
        let sbx = crate::paths::TestSandbox::new("bench-serialisation");
        crate::paths::TEST_ENV
            .scope(sbx.env(), async {
                let auth = crate::auth::AuthStore::new(sbx.root.join("sessions"));
                let app = AppState::for_tests(sbx.root.clone(), auth);
                let before = app.smd.stats().commands_total.load(Ordering::Relaxed);
                let out = bench_serialisation(&app, 3).await;
                for name in [
                    "rf_snapshot_frame_live",
                    "fast_tier_parse_4cc",
                    "rf_snapshot_frame_4cc",
                    "modem_snapshot_clone",
                    "network_monitor_frame",
                    "ws_initial_frames",
                    "ipc_status_json",
                    "metrics_render",
                    "bootstrap_core_state",
                ] {
                    let line = out.lines().find(|l| l.starts_with(name)).unwrap_or_else(|| panic!("{name} missing in {out}"));
                    assert!(line.contains("iters=3 us_per_iter="), "{line}");
                }
                // The busy fixture is a real four-carrier attachment.
                let cc = out.lines().find(|l| l.starts_with("rf_snapshot_frame_4cc")).unwrap();
                let bytes: usize = cc.rsplit("bytes=").next().unwrap().parse().unwrap();
                assert!(bytes > 400, "{cc}");
                // No AT command and no viewer left registered.
                assert_eq!(app.smd.stats().commands_total.load(Ordering::Relaxed), before);
                assert_eq!(app.ws_tx.receiver_count(), 0);
                // Iterations are capped whatever a caller asks for.
                let capped = bench_serialisation(&app, u32::MAX).await;
                assert!(capped.contains(&format!("iters={BENCH_MAX_ITERS} ")), "{capped}");
            })
            .await;
    }

#[cfg(test)]
mod align_beam_tests {
    use super::*;

    #[test]
    fn align_beam_comes_from_the_serving_ssb_entry() {
        // Real RM551E-GL replies: on LTE every NR beam reads 0 dBm (no NR
        // beam to report); on NR the serving entry names the beam.
        assert_eq!(align_serving_beam_id("+QNWCFG: \"ssb_beam_id\",1,255,4,0,0,340"), None);
        let nr = "+QNWCFG: \"ssb_beam_id\",1,4,7,-97,-12,340\n+QNWCFG: \"ssb_beam_id\",1,4,4,-90,-11,340";
        assert_eq!(align_serving_beam_id(nr), Some(4));
        assert_eq!(align_serving_beam_id(""), None);
    }

    #[test]
    fn nr_rats_are_recognised() {
        for rat in ["NR5G-SA", "NR5G-NSA", "LTE (EN-DC)"] {
            assert!(serves_nr(rat), "{rat}");
        }
        for rat in ["LTE", "", "UNKNOWN"] {
            assert!(!serves_nr(rat), "{rat}");
        }
    }
}


    #[test]
    fn slow_parts_are_sent_only_when_changed_or_due() {
        let mut m = crate::state::ModemSnapshot {
            operator: "T-Mobile".into(),
            ..Default::default()
        };
        let mut last = None;
        let t0 = Instant::now();
        let parse = |raw: Option<axum::extract::ws::Utf8Bytes>| -> serde_json::Value {
            serde_json::from_str(raw.expect("frame").as_str()).expect("valid json")
        };

        let f = parse(build_broadcast_rf_frame(&m, &mut last, t0));
        // Full broadcast frame matches direct RfSnapshotFrame serialization.
        let direct = serde_json::to_value(rf_snapshot_frame(&m)).unwrap();
        assert_eq!(f, direct);
        for k in RF_SLOW_PARTS {
            assert!(f["modem"].get(k).is_some(), "first frame carries {k}");
        }

        let f = parse(build_broadcast_rf_frame(&m, &mut last, t0 + Duration::from_secs(1)));
        for k in RF_SLOW_PARTS {
            assert!(f["modem"].get(k).is_none(), "unchanged {k} left out");
        }
        assert_eq!(f["modem"]["operator"], "T-Mobile");
        assert!(f["modem"].get("serving").is_some() && f["modem"].get("carriers").is_some());

        // A change in any slow part sends them all again.
        m.identity.cfun = 1;
        let f = parse(build_broadcast_rf_frame(&m, &mut last, t0 + Duration::from_secs(2)));
        assert!(f["modem"].get("thermals").is_some() && f["modem"]["identity"]["cfun"] == 1);

        // Unchanged again -> omitted; periodic full frame -> included again.
        let f = parse(build_broadcast_rf_frame(&m, &mut last, t0 + Duration::from_secs(3)));
        assert!(f["modem"].get("identity").is_none());
        let f = parse(build_broadcast_rf_frame(
            &m,
            &mut last,
            t0 + Duration::from_secs(2) + RF_FULL_FRAME_EVERY,
        ));
        assert!(f["modem"].get("identity").is_some());
    }

    #[test]
    fn vitals_broadcast_diff_suppresses_unchanged_and_honors_heartbeat() {
        let mut diff = VitalsBroadcastDiff::default();
        let t0 = Instant::now();
        let mut mem = MemoryTelemetry {
            total: 100 * 1024 * 1024,
            used: 40 * 1024 * 1024,
            available: 60 * 1024 * 1024,
            percent: 40.0,
            timestamp: "00:00:00".into(),
        };
        assert!(diff.should_broadcast_memory(&mem, t0));
        // Small jitter below threshold is suppressed.
        mem.used += 64 * 1024;
        mem.percent = 40.1;
        assert!(!diff.should_broadcast_memory(&mem, t0 + Duration::from_secs(2)));
        // Heartbeat forces broadcast.
        assert!(diff.should_broadcast_memory(&mem, t0 + VITALS_WS_HEARTBEAT));
        // Meaningful jump broadcasts immediately.
        mem.used += 1024 * 1024;
        assert!(diff.should_broadcast_memory(
            &mem,
            t0 + VITALS_WS_HEARTBEAT + Duration::from_secs(2)
        ));

        let mut dev = UptimeTelemetry {
            uptime_seconds: 100,
            uptime_formatted: "1m 40s".into(),
            is_connected: None,
            disconnect_count: None,
            timestamp: "00:00:00".into(),
        };
        assert!(diff.should_broadcast_device_uptime(&dev, t0));
        dev.uptime_seconds = 102;
        assert!(!diff.should_broadcast_device_uptime(&dev, t0 + Duration::from_secs(2)));
        assert!(diff.should_broadcast_device_uptime(&dev, t0 + VITALS_WS_HEARTBEAT));
        // Reboot (uptime went backwards) broadcasts immediately.
        dev.uptime_seconds = 5;
        assert!(diff.should_broadcast_device_uptime(
            &dev,
            t0 + VITALS_WS_HEARTBEAT + Duration::from_secs(2)
        ));

        let mut sess = UptimeTelemetry {
            uptime_seconds: 50,
            uptime_formatted: "50s".into(),
            is_connected: Some(true),
            disconnect_count: Some(0),
            timestamp: "00:00:00".into(),
        };
        assert!(diff.should_broadcast_session_uptime(&sess, t0));
        sess.uptime_seconds = 52;
        assert!(!diff.should_broadcast_session_uptime(&sess, t0 + Duration::from_secs(2)));
        // Connection drop broadcasts immediately.
        sess.is_connected = Some(false);
        sess.disconnect_count = Some(1);
        sess.uptime_seconds = 0;
        assert!(diff.should_broadcast_session_uptime(&sess, t0 + Duration::from_secs(4)));
    }

    #[test]
    fn v7_02_no_fabricated_cfun_online_and_strict_quimslot() {
        assert_eq!(poller::cfun_from_qrtr_operating_mode(None, None), None);
        assert_eq!(poller::cfun_from_qrtr_operating_mode(Some("unknown"), None), None);
        assert_eq!(poller::cfun_from_qrtr_operating_mode(Some("online"), None), Some(1));
        assert_eq!(poller::cfun_from_qrtr_operating_mode(Some("low-power"), None), Some(0));
        assert_eq!(poller::cfun_from_qrtr_operating_mode(Some("offline"), None), Some(4));

        assert_eq!(poller::parse_cfun_reply("+CFUN: 1\r\nOK"), Some(1));
        assert_eq!(poller::parse_cfun_reply("+CFUN: 0\r\nOK"), Some(0));
        assert_eq!(poller::parse_cfun_reply("+CFUN: 1\r\nERROR"), None);
        assert_eq!(poller::parse_cfun_reply("+CFUN: 1\r\n+CFUN: 0"), None);
        assert_eq!(poller::parse_cfun_reply("ERROR"), None);

        // Unified strict QUIMSLOT parser in both telemetry and radio_tuning.
        for bad in [
            "+QUIMSLOT: 1\r\nERROR",
            "+QUIMSLOT: 1\r\n+CME ERROR: 10",
            "+QUIMSLOT: 1\r\n+QUIMSLOT: 2",
            "+QUIMSLOT: 1\r\n+QUIMSLOT: 1",
            "+QUIMSLOT: 0",
            "+QUIMSLOT: 3",
            "ERROR",
        ] {
            assert_eq!(parse_quimslot_reply(bad), None, "{bad:?}");
            assert_eq!(crate::radio_tuning::parse_quimslot(bad), None, "{bad:?}");
        }
        assert_eq!(parse_quimslot_reply("+QUIMSLOT: 2\r\nOK"), Some(2));
        assert_eq!(crate::radio_tuning::parse_quimslot("+QUIMSLOT: 2\r\nOK"), Some(2));
    }

    #[tokio::test]
    async fn v7_02_mbn_strict_evidence_and_partial_repair() {
        assert_eq!(crate::mbn_trial::parse_autosel("+QMBNCFG: \"AutoSel\",1\r\nERROR"), None);
        assert_eq!(
            crate::mbn_trial::parse_autosel("+QMBNCFG: \"AutoSel\",1\r\n+QMBNCFG: \"AutoSel\",0"),
            None
        );
        assert!(crate::mbn_trial::parse_mbn_list_strict(
            "+QMBNCFG: \"List\",0,1,0,\"A\",\"v1\",\"\"\r\n+QMBNCFG: \"List\",1,1,0,\"B\",\"v1\",\"\""
        ).is_err(), "conflicting selected MBNs must be rejected");
        assert!(crate::mbn_trial::parse_mbn_list_strict(
            "+QMBNCFG: \"List\",0,0,1,\"A\",\"v1\",\"\"\r\n+QMBNCFG: \"List\",1,0,1,\"B\",\"v1\",\"\""
        ).is_err(), "conflicting activated MBNs must be rejected");
        assert!(crate::mbn_trial::parse_mbn_list_strict(
            "+QMBNCFG: \"List\",0,x,0,\"A\",\"v1\",\"\""
        ).is_err(), "damaged flag must be rejected");
        assert!(crate::mbn_trial::parse_mbn_list_strict(
            "+QMBNCFG: \"List\",0,1,1,\"Dup\",\"v1\",\"\"\r\n+QMBNCFG: \"List\",1,0,0,\"dup\",\"v2\",\"\""
        ).is_err(), "duplicate profile names must be rejected");

        // Partial repair rereads state first, skips ALREADY restored AutoSel, and confirms before restart.
        let sbx = crate::paths::TestSandbox::new("v702-mbn-partial-repair");
        let sent_cmds = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let sent_srv = Arc::clone(&sent_cmds);
        let (a, mut b) = std::os::unix::net::UnixStream::pair().unwrap();
        let selected = Arc::new(std::sync::Mutex::new("B".to_string()));
        let sel_srv = Arc::clone(&selected);
        std::thread::spawn(move || {
            use std::io::{Read, Write};
            let mut acc = Vec::new();
            let mut buf = [0u8; 512];
            while let Ok(n) = b.read(&mut buf) {
                if n == 0 {
                    break;
                }
                acc.extend_from_slice(&buf[..n]);
                while let Some(pos) = acc.iter().position(|&c| c == b'\r') {
                    let line: Vec<u8> = acc.drain(..=pos).collect();
                    if acc.first() == Some(&b'\n') {
                        acc.remove(0);
                    }
                    let cmd = String::from_utf8_lossy(&line).trim().to_string();
                    if cmd.is_empty() {
                        continue;
                    }
                    sent_srv.lock().unwrap().push(cmd.clone());
                    let body = if cmd == r#"AT+QMBNCFG="List""# {
                        let s = sel_srv.lock().unwrap().clone();
                        format!(
                            "+QMBNCFG: \"List\",0,{},1,\"A\",\"1\",\"2026\"\r\n+QMBNCFG: \"List\",1,{},0,\"B\",\"1\",\"2026\"",
                            u8::from(s == "A"),
                            u8::from(s == "B")
                        )
                    } else if cmd == r#"AT+QMBNCFG="AutoSel""# {
                        "+QMBNCFG: \"AutoSel\",0".to_string()
                    } else if cmd == r#"AT+QMBNCFG="Select","A""# {
                        *sel_srv.lock().unwrap() = "A".to_string();
                        String::new()
                    } else {
                        String::new()
                    };
                    let reply = if body.is_empty() {
                        format!("{cmd}\r\r\nOK\r\n")
                    } else {
                        format!("{cmd}\r\r\n{body}\r\nOK\r\n")
                    };
                    let _ = b.write_all(reply.as_bytes());
                }
            }
        });
        let fd_opt = std::sync::Mutex::new(Some(std::os::unix::io::IntoRawFd::into_raw_fd(a)));
        let smd = crate::smd::SmdClient::spawn_with_opener(Box::new(move || {
            fd_opt.lock().unwrap().take().ok_or_else(|| "closed".into())
        }));
        crate::paths::TEST_ENV
            .scope(sbx.env(), async {
                let auth = crate::auth::AuthStore::new(sbx.root.join("sessions"));
                let app = AppState::for_tests_with_smd(sbx.root.clone(), auth, smd);
                let mut trial = crate::revert::Trial::new(
                    crate::mbn_trial::MbnSnapshot {
                        auto_sel: false,
                        selected: "A".into(),
                        activated: "A".into(),
                    },
                    crate::mbn_trial::MbnSnapshot {
                        auto_sel: false,
                        selected: "B".into(),
                        activated: "B".into(),
                    },
                );
                trial.partial = true;
                let res = crate::mbn_trial::revert_send(&app, &trial).await;
                assert!(matches!(res, crate::mbn_trial::MbnRevert::Done(_)), "{res:?}");
                let cmds = sent_cmds.lock().unwrap().clone();
                assert!(
                    !cmds.iter().any(|c| c.contains("AutoSel\",")),
                    "already-restored AutoSel must be skipped on partial repair: {cmds:?}"
                );
                assert!(cmds.iter().any(|c| c == r#"AT+QMBNCFG="Select","A""#), "{cmds:?}");
            })
            .await;
    }

    #[tokio::test]
    async fn v7_02_probe_results_and_streaks_require_the_measured_policy() {
        let sbx = crate::paths::TestSandbox::new("v702-probe-policy");
        let auth = crate::auth::AuthStore::new(sbx.root.join("sessions"));
        let app = AppState::for_tests(sbx.root.clone(), auth);
        {
            let mut s = app.settings.write().await;
            s.quecwatch_enabled = true;
            s.quecwatch_target = "1.1.1.1".into();
            s.quecwatch_failures = 2;
        }
        app.modem.write().await.identity.sim_slot = 1;
        let measured = linkwatch::ProbePolicySnapshot::capture(&app, linkwatch::OwnLink::Any).await;
        let mut tracker = linkwatch::ProbeStreakTracker::default();
        tracker.get_mut(&measured.key).fail_streak = 1;
        tracker.get_mut(&measured.key).retries = 1;

        // Changing target, SIM, or IP family creates a completely separate streak scope.
        app.settings.write().await.quecwatch_target = "8.8.8.8".into();
        let target_b = linkwatch::ProbePolicySnapshot::capture(&app, linkwatch::OwnLink::Any).await;
        assert_eq!(tracker.get_mut(&target_b.key).fail_streak, 0);

        let v6_scope = linkwatch::ProbePolicySnapshot::capture(&app, linkwatch::OwnLink::Ipv6Only).await;
        assert_ne!(v6_scope.key, target_b.key);
        assert_eq!(tracker.get_mut(&v6_scope.key).fail_streak, 0);

        // Policy contention on settings write lock discards probe publication without resetting retry budget.
        let cfg = app.settings.read().await.clone();
        let write_lock = app.settings.write().await;
        assert!(linkwatch::ProbePolicySnapshot::try_capture(&app, linkwatch::OwnLink::Any).is_none());
        assert_eq!(tracker.get_mut(&measured.key).retries, 1, "retry budget untouched");
        // Recovery admission also refuses under contention or policy mismatch without burning retry.
        assert!(!linkwatch::trigger_quecwatch_recovery_for_policy(&app, &cfg, 1, &measured).await);
        drop(write_lock);
    }

    #[tokio::test]
    async fn v7_02_role_change_defers_without_cfun_fallback_or_admission() {
        // Real UnixSocketPair fake modem + NO tokio::time::pause()!
        let _failover_guard = crate::obs::failover::test_active_lock().lock().await;
        struct StandbyReset;
        impl Drop for StandbyReset {
            fn drop(&mut self) {
                let _ = crate::obs::failover::set_hint(crate::obs::failover::Role::Standby);
            }
        }
        let _standby_reset = StandbyReset;
        let sbx = crate::paths::TestSandbox::new("v702-role-real-sock");
        let (modem, smd) = telemetry_modem();
        crate::paths::TEST_ENV
            .scope(sbx.env(), async {
                let auth = crate::auth::AuthStore::new(sbx.root.join("sessions"));
                let app = AppState::for_tests_with_smd(sbx.root.clone(), auth, smd);
                // Switching Router role to Active prevents Stage 2 CFUN admission cleanly.
                let _ = crate::obs::failover::set_hint(crate::obs::failover::Role::Active);
                linkwatch::run_stage2_cfun_cycle(&app).await;
                assert!(take_log(&modem).is_empty(), "Active failover role must defer Stage 2 without AT commands");
                let _ = crate::obs::failover::set_hint(crate::obs::failover::Role::Standby);
            })
            .await;
    }

    #[tokio::test]
    async fn v7_02_stage4_distinguishes_accepted_rejected_and_unconfirmed() {
        // Lost AT+QUIMSLOT=2 reply followed by ambiguous AT+QUIMSLOT? readback => Unconfirmed:
        // must retire stale identity WITHOUT CFUN=0 fallback or post_sim_slot reconnect!
        let sbx = crate::paths::TestSandbox::new("v702-stage4-unconfirmed");
        let (a, mut b) = std::os::unix::net::UnixStream::pair().unwrap();
        let seen_cfun_zero = Arc::new(AtomicBool::new(false));
        let cfun_srv = Arc::clone(&seen_cfun_zero);
        let slot_queries = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let q_srv = Arc::clone(&slot_queries);
        std::thread::spawn(move || {
            use std::io::{Read, Write};
            let mut acc = Vec::new();
            let mut buf = [0u8; 512];
            while let Ok(n) = b.read(&mut buf) {
                if n == 0 {
                    break;
                }
                acc.extend_from_slice(&buf[..n]);
                while let Some(pos) = acc.iter().position(|&c| c == b'\r') {
                    let line: Vec<u8> = acc.drain(..=pos).collect();
                    if acc.first() == Some(&b'\n') {
                        acc.remove(0);
                    }
                    let cmd = String::from_utf8_lossy(&line).trim().to_string();
                    if cmd.is_empty() {
                        continue;
                    }
                    if cmd == "AT+CFUN=0" {
                        cfun_srv.store(true, Ordering::Release);
                    }
                    if cmd == "AT+QUIMSLOT=2" {
                        // Drop reply / close channel or return ERROR? Returning unreadable reply simulates lost transport on timeout,
                        // or return malformed/empty on second QUIMSLOT? -> ERROR fails readback cleanly!
                        let _ = b.write_all(b"AT+QUIMSLOT=2\r\r\n+CME ERROR: transport lost\r\n");
                        continue;
                    }
                    if cmd == "AT+QUIMSLOT?" {
                        let n = q_srv.fetch_add(1, Ordering::AcqRel);
                        if n == 0 {
                            let _ = b.write_all(b"AT+QUIMSLOT?\r\r\n+QUIMSLOT: 1\r\nOK\r\n");
                        } else {
                            let _ = b.write_all(b"AT+QUIMSLOT?\r\r\nERROR\r\n");
                        }
                        continue;
                    }
                    if cmd == "AT+QSIMSTAT?" {
                        let _ = b.write_all(b"AT+QSIMSTAT?\r\r\n+QSIMSTAT: 0,1\r\nOK\r\n");
                        continue;
                    }
                    let _ = b.write_all(format!("{cmd}\r\r\nOK\r\n").as_bytes());
                }
            }
        });
        let fd_opt = std::sync::Mutex::new(Some(std::os::unix::io::IntoRawFd::into_raw_fd(a)));
        let smd = crate::smd::SmdClient::spawn_with_opener(Box::new(move || {
            fd_opt.lock().unwrap().take().ok_or_else(|| "closed".into())
        }));
        crate::paths::TEST_ENV
            .scope(sbx.env(), async {
                let auth = crate::auth::AuthStore::new(sbx.root.join("sessions"));
                let app = AppState::for_tests_with_smd(sbx.root.clone(), auth, smd);
                app.secrets.write().await.iccid = "89012600001234567890".into();
                let out = linkwatch::switch_if_current_outcome(&app, 1, 2, "test", || true).await;
                assert_eq!(out, linkwatch::SimSwitchOutcome::Rejected);
                assert!(!seen_cfun_zero.load(Ordering::Acquire));

                // Detached Stage 2 & nonblocking writer slot concurrency:
                assert!(linkwatch::LinkWatchWriterSlot::try_acquire(&app).is_some());
                let held = linkwatch::LinkWatchWriterSlot::try_acquire(&app).unwrap();
                assert!(linkwatch::LinkWatchWriterSlot::try_acquire(&app).is_none());
                drop(held);
                assert!(linkwatch::LinkWatchWriterSlot::try_acquire(&app).is_some());
            })
            .await;

        // Real lost-reply AT+QUIMSLOT=2 (closed/EOF transport -> Err(_)) followed by
        // ambiguous AT+QUIMSLOT? readback => SimSwitchOutcome::Unconfirmed & Stage4Outcome::Unconfirmed:
        // retires secrets/spn_cache/sim_slot, bumps sim_switched_at_ms, zero AT+CFUN=0, zero reconnect.
        let sbx2 = crate::paths::TestSandbox::new("v702-stage4-eof-unconfirmed");
        let seen_cfun_eof = Arc::new(AtomicBool::new(false));
        let cfun_eof_srv = Arc::clone(&seen_cfun_eof);
        let opens = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let opens_c = Arc::clone(&opens);
        let qcount_eof = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let smd_eof = crate::smd::SmdClient::spawn_with_opener(Box::new(move || {
            use std::io::{Read, Write};
            let (ours, mut theirs) =
                std::os::unix::net::UnixStream::pair().map_err(|e| e.to_string())?;
            let _n = opens_c.fetch_add(1, Ordering::AcqRel);
            let cfun_c = Arc::clone(&cfun_eof_srv);
            let qc = Arc::clone(&qcount_eof);
            std::thread::spawn(move || {
                let mut acc = Vec::new();
                let mut buf = [0u8; 512];
                while let Ok(n) = theirs.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    acc.extend_from_slice(&buf[..n]);
                    while let Some(pos) = acc.iter().position(|&c| c == b'\r') {
                        let line: Vec<u8> = acc.drain(..=pos).collect();
                        if acc.first() == Some(&b'\n') {
                            acc.remove(0);
                        }
                        let cmd = String::from_utf8_lossy(&line).trim().to_string();
                        if cmd.is_empty() {
                            continue;
                        }
                        if cmd == "AT+CFUN=0" {
                            cfun_c.store(true, Ordering::Release);
                        }
                        if cmd == "AT+QUIMSLOT=2" {
                            // Genuine lost-reply transport drop (EOF -> SmdClient returns Err(_)).
                            break;
                        }
                        if cmd == "AT+QUIMSLOT?" {
                            // First query (Stage 4 initial read) sees slot 1; post-drop readback returns ambiguous ERROR.
                            if qc.fetch_add(1, Ordering::AcqRel) == 0 {
                                let _ = theirs.write_all(b"AT+QUIMSLOT?\r\r\n+QUIMSLOT: 1\r\nOK\r\n");
                            } else {
                                let _ = theirs.write_all(b"AT+QUIMSLOT?\r\r\nERROR\r\n");
                            }
                            continue;
                        }
                        if cmd == "AT+QSIMSTAT?" {
                            let _ = theirs.write_all(b"AT+QSIMSTAT?\r\r\n+QSIMSTAT: 0,1\r\nOK\r\n");
                            continue;
                        }
                        let _ = theirs.write_all(format!("{cmd}\r\r\nOK\r\n").as_bytes());
                    }
                }
            });
            Ok(std::os::unix::io::IntoRawFd::into_raw_fd(ours))
        }));
        crate::paths::TEST_ENV
            .scope(sbx2.env(), async {
                let auth = crate::auth::AuthStore::new(sbx2.root.join("sessions"));
                let app = AppState::for_tests_with_smd(sbx2.root.clone(), auth, smd_eof);
                {
                    let mut m = app.modem.write().await;
                    m.identity.sim_slot = 1;
                    m.identity.masked_iccid = "****7890".into();
                }
                {
                    let mut sec = app.secrets.write().await;
                    sec.iccid = "89012600001234567890".into();
                    sec.imsi = "310260000000001".into();
                }
                *app.spn_cache.write().await = ("310".into(), "260".into(), "TMO".into());
                let before_sw = app.sim_switched_at_ms.load(Ordering::Acquire);
                let out = linkwatch::run_stage4_dual_sim_failover(&app).await;
                assert_eq!(out, linkwatch::Stage4Outcome::Unconfirmed);
                assert!(!seen_cfun_eof.load(Ordering::Acquire), "must NOT fall back to CFUN=0");
                assert_eq!(app.modem.read().await.identity.sim_slot, 0);
                assert!(app.secrets.read().await.iccid.is_empty());
                assert!(app.secrets.read().await.imsi.is_empty());
                assert_eq!(*app.spn_cache.read().await, (String::new(), String::new(), String::new()));
                assert!(app.sim_switched_at_ms.load(Ordering::Acquire) > before_sw);
                assert!(app.coordinator.active_owner().is_none());
                assert_eq!(
                    app.coordinator.last_terminal().map(|(_, t)| t),
                    Some(crate::safety::Terminal::Restored)
                );
            })
            .await;
    }

    #[tokio::test]
    async fn v7_02_nested_recovery_guard_keeps_maintenance_pause_active() {
        let sbx = crate::paths::TestSandbox::new("v702-nested-maint");
        let auth = crate::auth::AuthStore::new(sbx.root.join("sessions"));
        let app = AppState::for_tests(sbx.root.clone(), auth);

        assert!(!crate::ipc::is_maintenance_pause_active(&app).await);
        {
            let outer = cell_lock::RecoveryGuard::acquire(&app);
            assert!(crate::ipc::is_maintenance_pause_active(&app).await);
            {
                let inner = cell_lock::RecoveryGuard::acquire(&app);
                assert!(crate::ipc::is_maintenance_pause_active(&app).await);
                drop(inner);
            }
            assert!(
                crate::ipc::is_maintenance_pause_active(&app).await,
                "dropping inner guard must NOT clear maintenance pause while outer guard lives"
            );
            drop(outer);
        }
        assert!(!crate::ipc::is_maintenance_pause_active(&app).await);
    }

    #[tokio::test]
    async fn v7_02_stage2_cfun_failure_releases_coordinator_and_maintenance_pause() {
        // Real UnixSocketPair fake modem: AT+CFUN=0 succeeds, then AT+CFUN=1 (all 3 attempts)
        // and AT+CFUN? fail -> coordinator MUST NOT stay wedged in Phase::RadioMayBeOff!
        let _failover_guard = crate::obs::failover::test_active_lock().lock().await;
        let sbx = crate::paths::TestSandbox::new("v702-stage2-cfun-fail");
        let (a, mut b) = std::os::unix::net::UnixStream::pair().unwrap();
        let cfun_one_tries = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let tries_srv = Arc::clone(&cfun_one_tries);
        std::thread::spawn(move || {
            use std::io::{Read, Write};
            let mut acc = Vec::new();
            let mut buf = [0u8; 512];
            while let Ok(n) = b.read(&mut buf) {
                if n == 0 {
                    break;
                }
                acc.extend_from_slice(&buf[..n]);
                while let Some(pos) = acc.iter().position(|&c| c == b'\r') {
                    let line: Vec<u8> = acc.drain(..=pos).collect();
                    if acc.first() == Some(&b'\n') {
                        acc.remove(0);
                    }
                    let cmd = String::from_utf8_lossy(&line).trim().to_string();
                    if cmd.is_empty() {
                        continue;
                    }
                    if cmd == "AT+CFUN=1" {
                        tries_srv.fetch_add(1, Ordering::AcqRel);
                        let _ = b.write_all(b"AT+CFUN=1\r\r\nERROR\r\n");
                        continue;
                    }
                    if cmd == "AT+CFUN?" {
                        let _ = b.write_all(b"AT+CFUN?\r\r\nERROR\r\n");
                        continue;
                    }
                    let _ = b.write_all(format!("{cmd}\r\r\nOK\r\n").as_bytes());
                }
            }
        });
        let fd_opt = std::sync::Mutex::new(Some(std::os::unix::io::IntoRawFd::into_raw_fd(a)));
        let smd = crate::smd::SmdClient::spawn_with_opener(Box::new(move || {
            fd_opt.lock().unwrap().take().ok_or_else(|| "closed".into())
        }));
        crate::paths::TEST_ENV
            .scope(sbx.env(), async {
                let auth = crate::auth::AuthStore::new(sbx.root.join("sessions"));
                let app = AppState::for_tests_with_smd(sbx.root.clone(), auth, smd);
                linkwatch::run_stage2_cfun_cycle(&app).await;
                assert_eq!(cfun_one_tries.load(Ordering::Acquire), 3);
                assert!(
                    app.coordinator.active_owner().is_none(),
                    "failed Stage 2 CFUN recovery must release coordinator instead of wedging in RadioMayBeOff: {:?}",
                    app.coordinator.active_owner()
                );
                assert!(
                    !crate::ipc::is_maintenance_pause_active(&app).await,
                    "maintenance pause must clear after failed Stage 2 recovery"
                );
                assert_eq!(
                    app.coordinator.last_terminal().map(|(_, t)| t),
                    Some(crate::safety::Terminal::Failed)
                );
                let next = app
                    .coordinator
                    .try_acquire(crate::safety::Action::Route10, false, Duration::from_secs(5))
                    .expect("subsequent Route10 acquisition must succeed");
                assert!(next.finish(crate::safety::Terminal::Completed));
            })
            .await;
    }

    #[tokio::test]
    async fn v7_02_stage4_dual_sim_accepted_and_failback_clear_coordinator() {
        // Real UnixSocketPair fake modem: Accepted SIM switch via BOTH run_stage4_dual_sim_failover
        // and tick_preferred_sim_failback must complete cleanly with active_owner() == None
        // (never wedging in Phase::Draining).
        let _failover_guard = crate::obs::failover::test_active_lock().lock().await;
        let sbx = crate::paths::TestSandbox::new("v702-stage4-accepted");
        let (a, mut b) = std::os::unix::net::UnixStream::pair().unwrap();
        let active_slot = Arc::new(std::sync::atomic::AtomicI32::new(1));
        let slot_srv = Arc::clone(&active_slot);
        std::thread::spawn(move || {
            use std::io::{Read, Write};
            let mut acc = Vec::new();
            let mut buf = [0u8; 512];
            while let Ok(n) = b.read(&mut buf) {
                if n == 0 {
                    break;
                }
                acc.extend_from_slice(&buf[..n]);
                while let Some(pos) = acc.iter().position(|&c| c == b'\r') {
                    let line: Vec<u8> = acc.drain(..=pos).collect();
                    if acc.first() == Some(&b'\n') {
                        acc.remove(0);
                    }
                    let cmd = String::from_utf8_lossy(&line).trim().to_string();
                    if cmd.is_empty() {
                        continue;
                    }
                    if cmd == "AT+QUIMSLOT?" {
                        let s = slot_srv.load(Ordering::Acquire);
                        let _ = b.write_all(format!("AT+QUIMSLOT?\r\r\n+QUIMSLOT: {s}\r\nOK\r\n").as_bytes());
                        continue;
                    }
                    if let Some(target) = cmd.strip_prefix("AT+QUIMSLOT=") {
                        if let Ok(n) = target.trim().parse::<i32>() {
                            slot_srv.store(n, Ordering::Release);
                        }
                        let _ = b.write_all(format!("{cmd}\r\r\nOK\r\n").as_bytes());
                        continue;
                    }
                    if cmd == "AT+QSIMSTAT?" {
                        let _ = b.write_all(b"AT+QSIMSTAT?\r\r\n+QSIMSTAT: 0,1\r\nOK\r\n");
                        continue;
                    }
                    let _ = b.write_all(format!("{cmd}\r\r\nOK\r\n").as_bytes());
                }
            }
        });
        let fd_opt = std::sync::Mutex::new(Some(std::os::unix::io::IntoRawFd::into_raw_fd(a)));
        let smd = crate::smd::SmdClient::spawn_with_opener(Box::new(move || {
            fd_opt.lock().unwrap().take().ok_or_else(|| "closed".into())
        }));
        crate::paths::TEST_ENV
            .scope(sbx.env(), async {
                let auth = crate::auth::AuthStore::new(sbx.root.join("sessions"));
                let app = AppState::for_tests_with_smd(sbx.root.clone(), auth, smd);

                // 1. Stage 4 dual-SIM switch (1 -> 2):
                let gen0 = app.coordinator.generation();
                let out = linkwatch::run_stage4_dual_sim_failover(&app).await;
                assert_eq!(out, linkwatch::Stage4Outcome::Switched);
                assert_eq!(active_slot.load(Ordering::Acquire), 2);
                assert!(
                    app.coordinator.active_owner().is_none(),
                    "Stage 4 accepted switch must not wedge coordinator in Draining: {:?}",
                    app.coordinator.active_owner()
                );
                assert!(!crate::ipc::is_maintenance_pause_active(&app).await);
                assert_eq!(
                    app.coordinator.last_terminal().map(|(_, t)| t),
                    Some(crate::safety::Terminal::Completed)
                );
                assert!(app.coordinator.generation() > gen0);

                // 2. Preferred SIM failback (2 -> 1):
                let gen1 = app.coordinator.generation();
                {
                    let mut m = app.modem.write().await;
                    m.identity.sim_slot = 2;
                }
                app.last_sim_slot.store(2, Ordering::Release);
                {
                    let mut s = app.settings.write().await;
                    s.quecwatch_enabled = true;
                    s.quecwatch_auto_sim_failover = true;
                    s.preferred_sim_slot = 1;
                    s.sim_failback_mins = 1;
                }
                let mut fb = linkwatch::Failback::default();
                let t0 = Instant::now();
                linkwatch::tick_preferred_sim_failback(&app, 1, 1, &mut fb, t0).await;
                linkwatch::tick_preferred_sim_failback(&app, 1, 1, &mut fb, t0 + Duration::from_secs(61)).await;
                assert_eq!(active_slot.load(Ordering::Acquire), 1);
                assert!(
                    app.coordinator.active_owner().is_none(),
                    "Preferred SIM failback must not wedge coordinator: {:?}",
                    app.coordinator.active_owner()
                );
                assert_eq!(
                    app.coordinator.last_terminal().map(|(_, t)| t),
                    Some(crate::safety::Terminal::Completed)
                );
                assert!(app.coordinator.generation() > gen1);

                let next = app
                    .coordinator
                    .try_acquire(crate::safety::Action::Route10, false, Duration::from_secs(5))
                    .expect("subsequent Route10 acquisition must succeed");
                assert!(next.finish(crate::safety::Terminal::Completed));
            })
            .await;
    }

    #[tokio::test]
    async fn v7_02_stage2_and_stage4_never_execute_without_coordinator_lease() {
        let sbx = crate::paths::TestSandbox::new("v702-no-lease-bypass");
        let (modem, smd) = telemetry_modem();
        crate::paths::TEST_ENV
            .scope(sbx.env(), async {
                let auth = crate::auth::AuthStore::new(sbx.root.join("sessions"));
                let app = AppState::for_tests_with_smd(sbx.root.clone(), auth, smd);

                // 1. RestoreFirst refuses immediately with zero AT commands.
                app.coordinator.set_restore_pending(true);
                linkwatch::run_stage2_cfun_cycle(&app).await;
                assert_eq!(
                    linkwatch::run_stage4_dual_sim_failover(&app).await,
                    linkwatch::Stage4Outcome::Rejected
                );
                assert!(take_log(&modem).is_empty());
                app.coordinator.set_restore_pending(false);

                // 2. Held OperatorRadio lease causing cooperative wait timeout must refuse
                // rather than falling back to lease = None.
                let held = app
                    .coordinator
                    .try_acquire(crate::safety::Action::OperatorRadio, false, Duration::from_secs(10))
                    .expect("operator lease");
                assert_eq!(
                    linkwatch::run_stage4_dual_sim_failover(&app).await,
                    linkwatch::Stage4Outcome::Unconfirmed
                );
                assert!(take_log(&modem).is_empty(), "must not issue AT writes while coordinator held");
                assert!(app.coordinator.active_owner().is_some());
                assert!(held.finish(crate::safety::Terminal::Completed));
            })
            .await;
    }
