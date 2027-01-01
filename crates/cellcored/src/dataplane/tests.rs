use std::{
    fs,
    net::{Ipv4Addr, Ipv6Addr},
    sync::atomic::Ordering,
    time::{Duration, Instant},
};

use axum::{Router, http::StatusCode};
use tokio::sync::mpsc;

use crate::{
    netlink::{NetlinkAddr, NetlinkLink, NetlinkRoute},
    qmi::{
        QmiIndication, SVC_NAS, SVC_WDS, ServiceEndpoint, nas,
        qrtr::QrtrBusEvent,
        wds::WdsRuntimeSettings,
    },
    state::AppState,
};

use super::{
    qmi_loop::{IndicationStamps, forget_dropped_bearer, keep_newer_indications},
    *,
};
use crate::qmi::wds::WDS_PKT_SRVC_STATUS_IND;


    #[test]
    fn only_indications_of_a_family_being_started_wait_for_the_start() {
        let ind = |service, tag| QmiIndication { service, tag, client_port: 7, msg_id: 0x22, tlvs: vec![] };
        // v6 starting while v4 is up: a v4 PDN drop is applied at once.
        assert!(!indication_waits_for_start(&ind(SVC_WDS, "WDS_V4"), false, true));
        assert!(indication_waits_for_start(&ind(SVC_WDS, "WDS_V6"), false, true));
        // NAS registration changes never wait.
        assert!(!indication_waits_for_start(&ind(SVC_NAS, "NAS"), true, true));
        assert!(indication_waits_for_start(&ind(SVC_WDS, "WDS_V4"), true, true));
        assert!(!indication_waits_for_start(&ind(SVC_WDS, "WDS_V6"), true, false));
    }

    #[test]
    fn a_native_config_without_a_supervisor_is_not_native_mode() {
        // Safe mode: the hub is created by the first status read, with the
        // config file still saying native. The flag must stay off.
        assert!(!native_flag_at_init(true, true));
        assert!(native_flag_at_init(true, false));
        assert!(!native_flag_at_init(false, false));
        assert!(!native_is_driven(true, false));
        assert!(native_is_driven(true, true));
        assert!(!native_is_driven(false, true));
    }

    #[tokio::test]
    async fn reconnect_is_not_queued_when_no_supervisor_would_consume_it() {
        let h = new_hub(DataplaneConfig { mode: DataplaneMode::Native, ..Default::default() });
        // native on paper only (safe mode): the caller must take the ubus path
        assert!(!trigger_native_reconnect_on(&h).await);
        assert!(h.reconnect_queue.lock().unwrap().queued.is_none(), "nothing is left queued for nobody");
        // a running supervisor takes it
        h.supervisor_running.store(true, Ordering::Release);
        assert!(trigger_native_reconnect_on(&h).await);
        assert_eq!(
            h.reconnect_queue
                .lock()
                .unwrap()
                .queued
                .as_ref()
                .map(|b| b.families.as_str()),
            Some("all")
        );
        // a legacy configuration never does
        let legacy = new_hub(DataplaneConfig::default());
        legacy.supervisor_running.store(true, Ordering::Release);
        assert_eq!(legacy.config.read().await.mode == DataplaneMode::Native, trigger_native_reconnect_on(&legacy).await);
    }
    use axum::{body::Body, extract::ConnectInfo, http::{Method, Request, header}};
    use std::net::SocketAddr;
    use tower::ServiceExt;

    #[test]
    fn reconnect_backoff_follows_exact_schedule() {
        let mut b = ReconnectBackoff::new();
        // First retry is short but never zero; the tail keeps the 60 s cap.
        assert_eq!(b.next_delay(), Duration::from_secs(1));
        assert_eq!(b.next_delay(), Duration::from_secs(3));
        assert_eq!(b.next_delay(), Duration::from_secs(10));
        assert_eq!(b.next_delay(), Duration::from_secs(20));
        assert_eq!(b.next_delay(), Duration::from_secs(40));
        assert_eq!(b.next_delay(), Duration::from_secs(60));
        assert_eq!(b.next_delay(), Duration::from_secs(60));
        b.reset();
        assert_eq!(b.current_step(), 0);
        assert_eq!(b.next_delay(), Duration::from_secs(1));
    }

    #[test]
    fn parses_ipa_eth_driver_and_ioss_statistics() {
        let status = "       protocol|  instance|  pipe_hdl|                     pipe_enum|   pipe_id|     ch_id\n       RTK8125B|         0|         0|  IPA_CLIENT_RTK_ETHERNET_PROD|         8|        17\n";
        assert_eq!(parse_ipa_eth_driver(status).as_deref(), Some("RTK8125B"));
        assert_eq!(parse_ipa_eth_driver(""), None);

        let stats = "hwp_rx_packets: 1000\nhwp_tx_packets: 500\nexp_rx_packets: 50\nexp_tx_packets: 10\n";
        assert_eq!(parse_ioss_statistics(stats), (Some(1000), Some(50), Some(500), Some(10)));
    }

    #[test]
    fn kernel_tuning_is_reversible_in_sandbox() {
        let sbx = crate::paths::TestSandbox::new("dp_tuning");
        for (rel, baseline) in [
            ("/proc/sys/net/core/default_qdisc", "pfifo_fast\n"),
            ("/proc/sys/net/core/rmem_max", "229376\n"),
            ("/proc/sys/net/core/wmem_max", "229376\n"),
            ("/proc/sys/net/core/netdev_max_backlog", "1000\n"),
            ("/proc/sys/net/core/netdev_budget", "300\n"),
            ("/proc/sys/net/core/netdev_budget_usecs", "2000\n"),
            ("/proc/sys/net/ipv4/tcp_congestion_control", "cubic\n"),
            ("/proc/sys/net/ipv4/tcp_available_congestion_control", "reno cubic\n"),
            ("/proc/sys/net/ipv4/tcp_fastopen", "1\n"),
            ("/proc/sys/net/ipv4/tcp_notsent_lowat", "4294967295\n"),
            ("/proc/sys/net/netfilter/nf_conntrack_max", "32768\n"),
            ("/proc/sys/net/netfilter/nf_conntrack_count", "25\n"),
            ("/sys/module/nf_conntrack/parameters/hashsize", "8192\n"),
            ("/sys/class/net/eth0/queues/rx-0/rps_cpus", "0\n"),
            ("/sys/class/net/eth0/queues/tx-0/xps_cpus", "0\n"),
            ("/sys/class/net/rmnet_ipa0/gro_flush_timeout", "0\n"),
            ("/sys/class/net/rmnet_ipa0/napi_defer_hard_irqs", "0\n"),
            ("/sys/class/net/rmnet_ipa0/queues/rx-0/rps_cpus", "8\n"),
            ("/sys/class/net/rmnet_ipa0/queues/rx-0/rps_flow_cnt", "0\n"),
            ("/sys/class/net/rmnet_ipa0/queues/tx-0/xps_cpus", "0\n"),
            ("/sys/class/net/rmnet_ipa0/queues/tx-1/xps_cpus", "0\n"),
            ("/sys/class/net/rmnet_ipa0/queues/tx-2/xps_cpus", "0\n"),
            ("/sys/class/net/rmnet_ipa0/queues/tx-3/xps_cpus", "0\n"),
            ("/sys/class/net/rmnet_data1/queues/rx-0/rps_cpus", "0\n"),
            ("/sys/class/net/rmnet_data1/queues/rx-0/rps_flow_cnt", "0\n"),
            ("/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor", "schedutil\n"),
            ("/sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq", "1516800\n"),
            ("/sys/devices/system/cpu/cpu0/cpufreq/scaling_max_freq", "2208000\n"),
            ("/sys/kernel/debug/ipa/hw_type", "25\n"),
            ("/sys/kernel/debug/ipa/clk_rate", "120000000\n"),
            ("/sys/kernel/debug/ipa/enable_clock_scaling", "1\n"),
            ("/sys/kernel/debug/ipa/clock_scaling_bw_threshold_nominal_mbps", "600\n"),
            ("/sys/kernel/debug/ipa/clock_scaling_bw_threshold_turbo_mbps", "1000\n"),
            ("/sys/kernel/debug/ipa/enable_napi_chain", "1\n"),
            ("/sys/kernel/debug/ipa/eth/status", "protocol|instance\nRTK8125B|0\n"),
            ("/sys/kernel/debug/ioss/devices/eth0/statistics", "hwp_rx_packets: 1000\nexp_rx_packets: 50\nhwp_tx_packets: 500\nexp_tx_packets: 10\n"),
        ] {
            let p = sbx.root.join(rel.trim_start_matches('/'));
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, baseline).unwrap();
        }
        let dev_ipa = sbx.root.join("dev/ipa");
        fs::create_dir_all(dev_ipa.parent().unwrap()).unwrap();
        fs::write(&dev_ipa, b"").unwrap();

        let w = apply_kernel_tuning(KernelTuningProfile::HighThroughput, Some("rmnet_data1"));
        assert!(w.is_empty(), "{w:?}");
        let k = collect_kernel_telemetry(KernelTuningProfile::HighThroughput, Vec::new(), Some("rmnet_data1"));
        assert_eq!(k.default_qdisc, "fq_codel");
        assert_eq!(k.rmem_max, Some(16_777_216));
        assert_eq!(k.wmem_max, Some(16_777_216));
        assert_eq!(k.netdev_max_backlog, Some(16_384));
        assert_eq!(k.netdev_budget, Some(1_200));
        assert_eq!(k.netdev_budget_usecs, Some(8_000));
        assert_eq!(k.tcp_fastopen, Some(3));
        assert_eq!(k.tcp_notsent_lowat, Some(131_072));
        assert_eq!(k.conntrack_max, Some(65536));
        assert_eq!(k.conntrack_count, Some(25));
        assert_eq!(k.conntrack_hashsize, Some(16384));
        assert_eq!(k.cpu_governor.as_deref(), Some("performance"));
        assert_eq!(k.cpu_cur_freq_mhz, Some(1516));
        assert_eq!(k.cpu_max_freq_mhz, Some(2208));
        assert_eq!(k.rps_maps.get("eth0:rx-0/rps_cpus").map(String::as_str), Some("c"));
        assert_eq!(k.rps_maps.get("rmnet_data1:rx-0/rps_cpus").map(String::as_str), Some("c"));
        assert_eq!(k.rps_maps.get("rmnet_data1:rx-0/rps_flow_cnt").map(String::as_str), Some("4096"));
        assert_eq!(k.xps_maps.get("rmnet_ipa0:tx-0/xps_cpus").map(String::as_str), Some("4"));
        assert_eq!(k.xps_maps.get("rmnet_ipa0:tx-1/xps_cpus").map(String::as_str), Some("8"));
        assert_eq!(k.xps_maps.get("rmnet_ipa0:tx-2/xps_cpus").map(String::as_str), Some("4"));
        assert_eq!(k.xps_maps.get("rmnet_ipa0:tx-3/xps_cpus").map(String::as_str), Some("8"));
        assert_eq!(read_trimmed("/sys/class/net/rmnet_ipa0/gro_flush_timeout").as_deref(), Some("20000"));
        assert_eq!(read_trimmed("/sys/class/net/rmnet_ipa0/napi_defer_hard_irqs").as_deref(), Some("2"));
        assert_eq!(k.rps_maps.get("rmnet_ipa0:rx-0/rps_flow_cnt").map(String::as_str), Some("4096"));
        assert_eq!(k.ipa_offload.hw_type.as_deref(), Some("25"));
        assert_eq!(k.ipa_offload.clk_rate_mhz, Some(120));
        assert_eq!(k.ipa_offload.nominal_mbps, Some(100));
        assert_eq!(k.ipa_offload.turbo_mbps, Some(300));
        assert_eq!(k.ipa_offload.eth_offload_driver.as_deref(), Some("RTK8125B"));
        assert_eq!(k.ipa_offload.eth_hardware_offload_pct, Some(95.0));
        assert_eq!(k.ipa_offload.hw_offload_mode, "ipav5");
        assert!(k.ipa_dev_present);

        let w2 = apply_kernel_tuning(KernelTuningProfile::Default, Some("rmnet_data1"));
        assert!(w2.is_empty(), "{w2:?}");
        let k2 = collect_kernel_telemetry(KernelTuningProfile::Default, Vec::new(), Some("rmnet_data1"));
        assert_eq!(k2.default_qdisc, "pfifo_fast");
        assert_eq!(k2.rmem_max, Some(229_376));
        assert_eq!(k2.netdev_max_backlog, Some(1_000));
        assert_eq!(k2.netdev_budget, Some(300));
        assert_eq!(k2.netdev_budget_usecs, Some(2_000));
        assert_eq!(k2.tcp_fastopen, Some(1));
        assert_eq!(k2.conntrack_max, Some(32768));
        assert_eq!(k2.conntrack_hashsize, Some(8192));
        assert_eq!(k2.cpu_governor.as_deref(), Some("schedutil"));
        assert_eq!(k2.rps_maps.get("eth0:rx-0/rps_cpus").map(String::as_str), Some("0"));
        assert_eq!(k2.rps_maps.get("rmnet_data1:rx-0/rps_cpus").map(String::as_str), Some("0"));
        assert_eq!(k2.xps_maps.get("rmnet_ipa0:tx-0/xps_cpus").map(String::as_str), Some("0"));
        assert_eq!(k2.rps_maps.get("rmnet_ipa0:rx-0/rps_flow_cnt").map(String::as_str), Some("0"));
        assert_eq!(k2.ipa_offload.nominal_mbps, Some(600));
        assert_eq!(k2.ipa_offload.turbo_mbps, Some(1000));
    }

    async fn call_router(
        router: &Router,
        auth_hdr: &str,
        method: Method,
        path: &str,
        ct: Option<&str>,
        body: &str,
    ) -> (StatusCode, serde_json::Value) {
        let mut b = Request::builder()
            .method(method)
            .uri(path)
            .header(header::HOST, "192.168.228.1")
            .header("authorization", auth_hdr);
        if let Some(c) = ct {
            b = b.header(header::CONTENT_TYPE, c);
        }
        let mut req = b.body(Body::from(body.to_string())).unwrap();
        req.extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([192, 168, 228, 50], 40000))));
        let resp = router.clone().oneshot(req).await.unwrap();
        let st = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20).await.unwrap();
        let json = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
        (st, json)
    }

    #[tokio::test]
    async fn dataplane_routes_enforce_validation_confirm_and_rbac() {
        let _hub_guard = super::HUB_TEST_LOCK.lock().await;
        *super::hub().config.write().await = DataplaneConfig::default();
        let sbx = crate::paths::TestSandbox::new("dp_api");
        let www = sbx.root.join("www");
        fs::create_dir_all(&www).unwrap();
        let auth = crate::auth::AuthStore::new(sbx.root.join("sessions"));
        let app = AppState::for_tests(www, auth);
        let (_, rw_tok) = app.tokens.create("ops", crate::tokens::TokenKind::Rw, None).unwrap();
        let (_, rd_tok) = app.tokens.create("mon", crate::tokens::TokenKind::Read, None).unwrap();
        let rw = format!("Bearer {rw_tok}");
        let rd = format!("Bearer {rd_tok}");

        let router = crate::http::build_router(crate::http::HttpCtx {
            app,
            enforce_uhttpd_loopback: true,
        });

        crate::paths::TEST_ENV
            .scope(sbx.env(), async {
                let (s, v) = call_router(&router, &rd, Method::GET, "/api/v1/dataplane/status", None, "").await;
                assert_eq!(s, StatusCode::OK, "{v}");
                assert_eq!(v["config"]["mode"], "coexist");
                assert!(v["snapshot"]["ipaCliPresent"].is_boolean());
                assert!(v["snapshot"]["appliedDns"].is_array());

                // `/api/v1/dataplane/profiles` is in READ_DENY (exposes carrier APN profiles)
                let (s, _) = call_router(&router, &rd, Method::GET, "/api/v1/dataplane/profiles", None, "").await;
                assert_eq!(s, StatusCode::FORBIDDEN);
                let (s, _) = call_router(&router, &rw, Method::GET, "/api/v1/dataplane/profiles", None, "").await;
                assert_eq!(s, StatusCode::OK);

                // read token cannot mutate
                let (s, _) = call_router(&router, &rd, Method::POST, "/api/v1/dataplane/reconnect", Some("application/json"), "{}").await;
                assert_eq!(s, StatusCode::FORBIDDEN);

                // native requires confirm: "NATIVE" -> 428
                let (s, v) = call_router(&router, &rw, Method::POST, "/api/v1/dataplane/config", Some("application/json"), r#"{"mode":"native"}"#).await;
                assert_eq!(s, StatusCode::PRECONDITION_REQUIRED, "{v}");
                assert_eq!(v["confirm"], CONFIRM_NATIVE);

                // protected interfaces/tables refused with 400
                let (s, _) = call_router(&router, &rw, Method::POST, "/api/v1/dataplane/config", Some("application/json"), r#"{"iface":"br-lan"}"#).await;
                assert_eq!(s, StatusCode::BAD_REQUEST);
                let (s, _) = call_router(&router, &rw, Method::POST, "/api/v1/dataplane/config", Some("application/json"), r#"{"routeTable":51820}"#).await;
                assert_eq!(s, StatusCode::BAD_REQUEST);
                // unknown field refused with 422/400
                let (s, _) = call_router(&router, &rw, Method::POST, "/api/v1/dataplane/config", Some("application/json"), r#"{"bogus":1}"#).await;
                assert!(s.is_client_error(), "{s}");
                // invalid ipptMac / ipptDevType refused with 400
                for bad_json in [
                    r#"{"ipptMac":"not-a-mac"}"#,
                    r#"{"ipptMac":"ff:ff:ff:ff:ff:ff"}"#,
                    r#"{"ipptMac":"01:00:5e:00:00:01"}"#,
                    r#"{"ipptDevType":"wlan9"}"#,
                    r#"{"dmzIp":"not-an-ip"}"#,
                    r#"{"dmzIp":"127.0.0.1"}"#,
                    r#"{"mode":"native","confirm":"NATIVE","ippt":true}"#,
                ] {
                    let (s, _) = call_router(&router, &rw, Method::POST, "/api/v1/dataplane/config", Some("application/json"), bad_json).await;
                    assert_eq!(s, StatusCode::BAD_REQUEST, "{bad_json}");
                }
                let (s, v) = call_router(
                    &router,
                    &rw,
                    Method::POST,
                    "/api/v1/dataplane/config",
                    Some("application/json"),
                    r#"{"ipptMac":"AA:BB:CC:DD:EE:FF","ipptDevType":"ETH1","dmzIp":"192.168.224.2"}"#,
                )
                .await;
                assert_eq!(s, StatusCode::OK, "{v}");
                assert_eq!(v["config"]["ipptMac"], "aa:bb:cc:dd:ee:ff");
                assert_eq!(v["config"]["ipptDevType"], "eth1");
                assert_eq!(v["config"]["dmzIp"], "192.168.224.2");
                assert!(v["snapshot"]["ipaCliPresent"].is_boolean());
                assert!(v["snapshot"]["appliedDns"].is_array());

                // reconnect optional JSON probes: wrong CT -> 415, bad json -> 400, bad family -> 400, empty -> 200
                let (s, _) = call_router(&router, &rw, Method::POST, "/api/v1/dataplane/reconnect", Some("text/plain"), "{}").await;
                assert_eq!(s, StatusCode::UNSUPPORTED_MEDIA_TYPE);
                let (s, _) = call_router(&router, &rw, Method::POST, "/api/v1/dataplane/reconnect", Some("application/json"), "{").await;
                assert_eq!(s, StatusCode::BAD_REQUEST);
                let (s, _) = call_router(&router, &rw, Method::POST, "/api/v1/dataplane/reconnect", Some("application/json"), r#"{"family":"gre"}"#).await;
                assert_eq!(s, StatusCode::BAD_REQUEST);
                // the vendor's connection manager owns the session in coexist mode
                let (s, v) = call_router(&router, &rw, Method::POST, "/api/v1/dataplane/reconnect", None, "").await;
                assert_eq!(s, StatusCode::CONFLICT, "{v}");
                super::hub().config.write().await.mode = DataplaneMode::Native;
                let (s, v) = call_router(&router, &rw, Method::POST, "/api/v1/dataplane/reconnect", None, "").await;
                *super::hub().config.write().await = DataplaneConfig::default();
                assert_eq!(s, StatusCode::OK, "{v}");
                assert_eq!(v["triggered"], true);
            })
            .await;
    }

    fn nas_ind(msg_id: u16, tlvs: Vec<(u8, Vec<u8>)>) -> QmiIndication {
        QmiIndication { service: SVC_NAS, msg_id, tlvs, tag: "NAS", client_port: 7 }
    }

    /// A hub whose snapshot is what a full poll on a 5G SA cell leaves behind.
    fn polled_hub() -> DataplaneHub {
        let h = new_hub(DataplaneConfig::default());
        let mut snap = DataplaneSnapshot {
            mode: DataplaneMode::Native,
            supervisor_state: "native-connected".into(),
            nas_sys: Some(nas::SysInfoSnapshot {
                nr5g_ps_attached: true,
                registered: true,
                rat: "NR5G-SA",
                ..Default::default()
            }),
            nas_signal: Some(nas::SignalInfoSnapshot { nr5g_rsrp_dbm: Some(-90), ..Default::default() }),
            nas_bands: vec![nas::RfBandEntry { radio_if: nas::RADIO_IF_NR5G, band: 259, arfcn: 520_000, bandwidth_raw: None }],
            links: vec![NetlinkLink {
                ifindex: 8,
                name: "rmnet_data0".into(),
                up: true,
                lower_up: true,
                mtu: 1500,
                kind: Some("rmnet".into()),
                rmnet_mux_id: Some(1),
                master_index: None,
            }],
            addrs: vec![NetlinkAddr {
                ifindex: 8,
                family: libc::AF_INET as u8,
                address: "100.64.10.20".into(),
                prefix_len: 32,
                scope: 0,
            }],
            ..Default::default()
        };
        snap.qrtr.available = true;
        snap.wds_v4.state = "connected";
        snap.wds_v4.runtime = Some(WdsRuntimeSettings { ipv4_addr: Some("100.64.10.20".into()), ..Default::default() });
        snap.qrtr_radio = QrtrRadioSnapshot {
            updated_at_ms: 1,
            available: true,
            registered: true,
            rat: Some("NR5G-SA".into()),
            pci: Some(589),
            arfcn: Some(521_310),
            tac: Some(0x1234),
            cell_id: Some(42),
            tx_power_dbm: Some(18.5),
            rrc_state: Some("connected".into()),
            cqi: Some(12),
            nr5g_rsrp_dbm: Some(-90),
            rsrp_dbm: Some(-90),
            ..Default::default()
        };
        *h.snapshot.try_write().unwrap() = Arc::new(snap);
        h
    }

    fn quiet_app(sbx: &crate::paths::TestSandbox) -> AppState {
        let www = sbx.root.join("www");
        fs::create_dir_all(&www).unwrap();
        AppState::for_tests(www, crate::auth::AuthStore::new(sbx.root.join("sessions")))
    }

    #[tokio::test]
    async fn an_indication_changes_only_the_radio_fields_it_carries() {
        let sbx = crate::paths::TestSandbox::new("dp_ind_fields");
        let app = quiet_app(&sbx);
        let h = polled_hub();
        let mut nh = NativeHandles::new();
        let cfg = DataplaneConfig::default();
        let before = Arc::clone(&*h.snapshot.read().await);
        // TLV 0x17: NR5G RSRP -101 dBm, SNR 15.0 dB.
        let mut tlv = (-101i16).to_le_bytes().to_vec();
        tlv.extend(150i16.to_le_bytes());
        let ind = nas_ind(nas::NAS_SIG_INFO_IND, vec![(0x17, tlv.clone())]);
        let expected = nas::parse_sig_info_ind(&[(0x17, tlv)]);
        assert!(expected.nr5g_rsrp_dbm.is_some(), "the test indication must carry a level");
        assert!(!apply_qmi_indication(&app, &h, &mut nh, &cfg, ind).await);

        let r = h.snapshot.read().await.qrtr_radio.clone();
        assert_eq!(r.nr5g_rsrp_dbm, expected.nr5g_rsrp_dbm);
        assert_ne!(r.nr5g_rsrp_dbm, before.qrtr_radio.nr5g_rsrp_dbm);
        let kept = |r: &QrtrRadioSnapshot| (r.pci, r.arfcn, r.tac, r.cell_id, r.tx_power_dbm, r.rrc_state.clone(), r.cqi);
        assert_eq!(kept(&r), kept(&before.qrtr_radio));
        // A reader's snapshot is a value: writers never change it underneath.
        assert_eq!(before.nas_signal.as_ref().unwrap().nr5g_rsrp_dbm, Some(-90));

        // An indication for one RAT leaves the other one's levels alone.
        let mut lte = vec![(-60i8) as u8, (-11i8) as u8];
        lte.extend((-95i16).to_le_bytes());
        lte.extend(120i16.to_le_bytes());
        apply_qmi_indication(&app, &h, &mut nh, &cfg, nas_ind(nas::NAS_SIG_INFO_IND, vec![(0x14, lte)])).await;
        let sig = h.snapshot.read().await.nas_signal.clone().unwrap();
        assert_eq!((sig.lte_rsrp_dbm, sig.nr5g_rsrp_dbm), (Some(-95), Some(-101)));

        // A band report wakes a full pass and never empties the carrier list.
        assert!(apply_qmi_indication(&app, &h, &mut nh, &cfg, nas_ind(nas::NAS_RF_BAND_INFO_IND, vec![(0x01, vec![12, 3, 1, 0, 0])])).await);
        assert!(!h.snapshot.read().await.nas_bands.is_empty());

        // Losing the registration does clear the cell's identity.
        apply_qmi_indication(&app, &h, &mut nh, &cfg, nas_ind(nas::NAS_SYS_INFO_IND, vec![])).await;
        let r = h.snapshot.read().await.qrtr_radio.clone();
        assert!(!r.registered);
        assert_eq!((r.pci, r.cell_id, r.tx_power_dbm), (None, None, None));
    }

    #[test]
    fn a_taken_over_session_keeps_its_address_and_identity() {
        let mut nh = NativeHandles::new();
        let rt = |ip: &str| WdsRuntimeSettings {
            ipv6_addr: Some(ip.into()),
            ipv6_prefix_len: Some(64),
            ..Default::default()
        };
        nh.last_v6_ip = Some("2607:fb91:168f:cbd1::aa".into());
        nh.last_v6_key = ipv6_bearer_key(&rt("2607:fb91:168f:cbd1::aa"));
        // Another random host part in the same prefix: the address in use stays.
        let mut same = rt("2607:fb91:168f:cbd1::bb");
        super::qmi_loop::keep_applied_v6_address(&mut same, &nh);
        assert_eq!(same.ipv6_addr, nh.last_v6_ip);
        // Another prefix is another session.
        let mut other = rt("2607:fb91:168f:9999::bb");
        super::qmi_loop::keep_applied_v6_address(&mut other, &nh);
        assert_eq!(other.ipv6_addr.as_deref(), Some("2607:fb91:168f:9999::bb"));

        let id = super::config::bearer_id;
        let base = DataplaneConfig::default();
        assert_eq!(id(&base), id(&DataplaneConfig { manage_dns: !base.manage_dns, ..base.clone() }));
        assert_ne!(id(&base), id(&DataplaneConfig { profile_index: base.profile_index + 1, ..base.clone() }));
        assert_ne!(id(&base), id(&DataplaneConfig { mux_id: base.mux_id + 1, ..base.clone() }));
    }

    #[test]
    fn only_an_applied_prefix_is_announced_to_the_lan() {
        let mut nh = NativeHandles::new();
        let rt = WdsRuntimeSettings {
            ipv6_addr: Some("2607:fb91:1615:cf25:205e::1".into()),
            ipv6_prefix_len: Some(64),
            ..Default::default()
        };
        assert!(lan_announcement(Some(&rt), &nh).is_none(), "not configured in the kernel yet");
        nh.last_v6_ip = Some("2607:fb91:168f:cbd1::5".into());
        assert!(lan_announcement(Some(&rt), &nh).is_none(), "the previous session's prefix");
        nh.last_v6_ip = rt.ipv6_addr.clone();
        nh.last_link_mtu = 1472;
        let a = lan_announcement(Some(&rt), &nh).unwrap();
        assert_eq!((a.prefix.to_string().as_str(), a.mtu), ("2607:fb91:1615:cf25::", 1472));
        assert!(lan_announcement(None, &nh).is_none());
    }

    #[test]
    fn a_lasting_probe_failure_is_logged_once() {
        let (mut log, mut last) = (Vec::new(), None);
        for now in [None, Some("x"), Some("x"), Some("y"), None, None] {
            super::qmi_loop::note_probe_error(&mut log, "probe", &mut last, now.map(String::from));
        }
        assert_eq!(
            log,
            ["dataplane: probe failed: x", "dataplane: probe failed: y", "dataplane: probe works again"]
        );
    }

    #[test]
    fn a_newer_signal_does_not_drag_older_poll_data_along() {
        let stored = DataplaneSnapshot::clone(&polled_hub().snapshot.try_read().unwrap());
        let mut snap = stored.clone();
        snap.qrtr_radio.updated_at_ms = 100;
        snap.qrtr_radio.pci = Some(7);
        snap.nas_bands[0].arfcn = 530_000;
        snap.nas_sys.as_mut().unwrap().endc_available = Some(true);
        snap.nas_signal.as_mut().unwrap().nr5g_rsrp_dbm = Some(-80);

        let mut merged = snap.clone();
        keep_newer_indications(&mut merged, &stored, IndicationStamps { signal_ms: 200, sys_ms: 50, bands_ms: 50, ca_ms: 0 });
        assert_eq!(merged.nas_signal.as_ref().unwrap().nr5g_rsrp_dbm, Some(-90), "the indication is newer");
        assert_eq!(merged.nas_bands[0].arfcn, 530_000, "the poll is newer");
        assert_eq!(merged.nas_sys.as_ref().unwrap().endc_available, Some(true));
        assert_eq!((merged.qrtr_radio.pci, merged.qrtr_radio.tac), (Some(7), Some(0x1234)));
        assert_eq!(merged.qrtr_radio.nr5g_rsrp_dbm, Some(-90));

        // Bands that moved to another carrier: the polled PCI is another cell's.
        let mut merged = snap;
        keep_newer_indications(&mut merged, &stored, IndicationStamps { bands_ms: 200, ..Default::default() });
        assert_eq!(merged.nas_bands[0].arfcn, 520_000);
        assert_eq!((merged.qrtr_radio.pci, merged.qrtr_radio.arfcn), (None, Some(520_000)));
    }

    #[tokio::test]
    async fn a_dropped_bearer_is_gone_from_what_clients_get() {
        let sbx = crate::paths::TestSandbox::new("dp_ind_drop");
        let app = quiet_app(&sbx);
        app.modem.write().await.bearers = vec![crate::parsers::WwanBearerInfo {
            iface: "rmnet_data0".into(),
            status: "CONNECTED".into(),
            ipv4: Some("100.64.10.20".into()),
            ..Default::default()
        }];
        let h = polled_hub();
        let ind = QmiIndication {
            service: SVC_WDS,
            msg_id: WDS_PKT_SRVC_STATUS_IND,
            tlvs: vec![(0x01, vec![1, 0])],
            tag: "WDS_V4",
            client_port: 7,
        };
        let cfg = DataplaneConfig { iface: "rmnet_data0".into(), ..Default::default() };
        assert!(apply_qmi_indication(&app, &h, &mut NativeHandles::new(), &cfg, ind).await);
        let snap = Arc::clone(&*h.snapshot.read().await);
        assert_eq!(snap.wds_v4.state, "disconnected");
        assert!(snap.wds_v4.runtime.is_none() && snap.addrs.is_empty());
        assert!(app.modem.read().await.bearers.iter().all(|b| b.ipv4.is_none()));

        // Both families down: the list is empty, not left as it was.
        let mut down = DataplaneSnapshot::clone(&polled_hub().snapshot.try_read().unwrap());
        down.wds_v4.state = "disconnected";
        forget_dropped_bearer(&mut down, "rmnet_data0", false, true);
        app.modem.write().await.bearers = vec![crate::parsers::WwanBearerInfo {
            ipv4: Some("100.64.10.20".into()),
            ..Default::default()
        }];
        crate::telemetry::apply_indication_to_modem(&app, &down).await;
        assert!(app.modem.read().await.bearers.is_empty());
    }

    #[test]
    fn a_dropped_family_keeps_the_other_ones_address() {
        let mut s = DataplaneSnapshot::clone(&polled_hub().snapshot.try_read().unwrap());
        s.addrs.push(NetlinkAddr {
            ifindex: 8,
            family: libc::AF_INET6 as u8,
            address: "2607:fb90::1".into(),
            prefix_len: 64,
            scope: 0,
        });
        // Another PDN's interface is not touched.
        s.addrs.push(NetlinkAddr { ifindex: 9, ..s.addrs[0].clone() });
        forget_dropped_bearer(&mut s, "rmnet_data0", false, false);
        let left: Vec<(i32, u8)> = s.addrs.iter().map(|a| (a.ifindex, a.family)).collect();
        assert_eq!(left, vec![(8, libc::AF_INET6 as u8), (9, libc::AF_INET as u8)]);
        assert_eq!(s.supervisor_state, "native-connected");
    }

    #[tokio::test]
    async fn a_lost_registration_is_reported_at_once_as_a_warning() {
        let sbx = crate::paths::TestSandbox::new("dp_ind_reg");
        let app = quiet_app(&sbx);
        let h = polled_hub();
        let woke = apply_qmi_indication(
            &app,
            &h,
            &mut NativeHandles::new(),
            &DataplaneConfig::default(),
            nas_ind(nas::NAS_SYS_INFO_IND, vec![]),
        )
        .await;
        assert!(woke);
        let st = crate::obs::lock(&crate::obs::obs().events);
        let (events, _) = (st.query(None, &[], crate::obs::events::RING_CAP), ());
        let ev = events
            .iter()
            .find(|e| e.title == "Registration lost (QMI NAS indication)")
            .expect("the immediate event is still recorded");
        assert_eq!(ev.severity, crate::obs::Severity::Warning);
    }

    #[tokio::test(start_paused = true)]
    async fn stall_check_deadline_survives_frequent_wakeups() {
        let start = tokio::time::Instant::now();
        let mut at = None;
        let mut samples = 0;
        // The wait loop is re-entered every 300 ms by indications.
        for _ in 0..40 {
            let now = tokio::time::Instant::now();
            at = liveness::next_stall_check(at, true, now);
            if at.is_some_and(|t| t <= now) {
                samples += 1;
                at = None;
            }
            tokio::time::advance(Duration::from_millis(300)).await;
        }
        assert_eq!(start.elapsed(), Duration::from_secs(12));
        assert_eq!(samples, 2, "one sample per 5 s, however often the loop wakes");
        assert_eq!(liveness::next_stall_check(at, false, tokio::time::Instant::now()), None);
    }

    #[tokio::test]
    async fn native_ippt_with_automatic_mac_can_still_be_configured() {
        let _hub_guard = super::HUB_TEST_LOCK.lock().await;
        let prev_cfg = super::hub().config.read().await.clone();
        let sbx = crate::paths::TestSandbox::new("dp_ippt_auto");
        // What the LAN panel's "auto" leaves behind on a native gateway.
        *super::hub().config.write().await =
            DataplaneConfig { mode: DataplaneMode::Native, ippt: true, ippt_mac: None, ..Default::default() };
        assert!(validate_full_config(&*super::hub().config.read().await).is_ok(), "a backup of it restores");
        let app = quiet_app(&sbx);
        let (_, tok) = app.tokens.create("ops", crate::tokens::TokenKind::Rw, None).unwrap();
        let rw = format!("Bearer {tok}");
        let router = crate::http::build_router(crate::http::HttpCtx { app, enforce_uhttpd_loopback: true });
        sbx.write(super::firewall_nft::FIREWALL_CONFIG_PATH, r#"{"enabled":false}"#);
        crate::paths::TEST_ENV
            .scope(sbx.env(), async {
                let post = |body: &'static str| {
                    let (router, rw) = (&router, &rw);
                    async move {
                        call_router(router, rw, Method::POST, "/api/v1/dataplane/config", Some("application/json"), body).await
                    }
                };
                // Unrelated change, with and without the form's empty MAC field.
                let (s, v) = post(r#"{"flowOffload":false}"#).await;
                assert_eq!(s, StatusCode::OK, "{v}");
                let (s, v) = post(r#"{"ippt":true,"ipptMac":""}"#).await;
                assert_eq!(s, StatusCode::OK, "{v}");
                assert_eq!(v["config"]["ipptMac"], serde_json::Value::Null);
                // Pinned: leaving the MAC out is refused again, "auto" is a choice.
                let (s, v) = post(r#"{"ipptMac":"02:aa:bb:cc:dd:ee"}"#).await;
                assert_eq!(s, StatusCode::OK, "{v}");
                let (s, _) = post(r#"{"ipptMac":""}"#).await;
                assert_eq!(s, StatusCode::BAD_REQUEST);
                let (s, v) = post(r#"{"ipptMac":"auto"}"#).await;
                assert_eq!(s, StatusCode::OK, "{v}");
                assert_eq!(super::dhcp_lan::load_network_config().ippt.mac, "auto");
            })
            .await;
        *super::hub().config.write().await = prev_cfg;
    }

    #[test]
    fn bus_event_should_wake_gates_startup_services_and_forwards_ssr() {
        let added = QrtrBusEvent::ServiceAdded(ServiceEndpoint {
            service: SVC_WDS,
            name: "WDS".into(),
            version: 1,
            instance: 0,
            node: 0,
            port: 79,
        });
        let removed = QrtrBusEvent::ServiceRemoved {
            service: SVC_WDS,
            node: 0,
            port: 79,
        };
        let ssr = QrtrBusEvent::Ssr {
            node: 0,
            reason: "bye".into(),
        };
        assert!(bus_event_should_wake(&added, true));
        assert!(!bus_event_should_wake(&added, false));
        // Losing a core service invalidates its clients: the supervisor must re-poll.
        assert!(bus_event_should_wake(&removed, true));
        assert!(bus_event_should_wake(&removed, false));
        let removed_other = QrtrBusEvent::ServiceRemoved {
            service: 0xE3,
            node: 0,
            port: 80,
        };
        assert!(!bus_event_should_wake(&removed_other, false));
        assert!(bus_event_should_wake(&ssr, true));
        assert!(bus_event_should_wake(&ssr, false));
    }

    #[test]
    fn validates_mac_dev_type_prefix_and_ipa_argv() {
        assert_eq!(validate_unicast_mac("AA:BB:CC:DD:EE:FF").unwrap(), "aa:bb:cc:dd:ee:ff");
        for bad in ["", "aa:bb:cc", "00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff", "01:00:5e:00:00:01", "zz:00:00:00:00:01"] {
            assert!(validate_unicast_mac(bad).is_err(), "{bad}");
        }

        assert_eq!(validate_ippt_dev_type("ETH0").unwrap(), "eth0");
        assert!(validate_ippt_dev_type("wlan9").is_err());

        assert_eq!(
            ipv6_upper64_prefix("2607:fb90:1234:5678::1").as_deref(),
            Some("2607:fb90:1234:5678")
        );
        assert_eq!(ipv6_upper64_prefix("2001:db8:a:b:1::2").as_deref(), Some("2001:0db8:000a:000b"));
        assert_eq!(ipv6_upper64_prefix("fe80::1"), None);
        assert_eq!(ipv6_upper64_prefix("::1"), None);

        let cfg = DataplaneConfig {
            iface: "rmnet_data1".into(),
            ippt_dev_type: "eth0".into(),
            ippt_skip_nat: true,
            ippt_vlan: 0,
            ..Default::default()
        };
        assert_eq!(
            build_ipa_ippass_enable_args(&cfg, "aa:bb:cc:dd:ee:ff"),
            vec![
                "ippass", "enable", "dev_type", "eth0", "vlan", "0", "mac", "aa:bb:cc:dd:ee:ff",
                "skip_nat", "1", "default_pdn", "1", "dev_name", "rmnet_data1"
            ]
        );
        assert_eq!(
            build_ipa_ippass_disable_args(&cfg.ippt_dev_type, cfg.ippt_vlan, &cfg.iface),
            vec!["ippass", "disable", "dev_type", "eth0", "vlan", "0", "dev_name", "rmnet_data1"]
        );
        assert_eq!(
            build_ipa_v6_sharing_enable_args("2607:fb90:1234:5678", "rmnet_data1"),
            vec![
                "idu_ipv6_config", "sharing", "ipv6_prefix", "2607:fb90:1234:5678",
                "ipv6_mask", "ffff:ffff:ffff:ffff", "pdn_name", "rmnet_data1"
            ]
        );
        assert_eq!(
            build_ipa_v6_sharing_disable_args("rmnet_data1"),
            vec!["idu_ipv6_config", "disable", "ipv6_prefix", "0", "ipv6_mask", "0", "pdn_name", "rmnet_data1"]
        );
    }

    #[tokio::test]
    async fn native_dns_apply_and_restore_roundtrip_in_sandbox() {
        let sbx = crate::paths::TestSandbox::new("dp_dns");
        let auto = sbx.root.join("tmp/resolv.conf.d/resolv.conf.auto");
        fs::create_dir_all(auto.parent().unwrap()).unwrap();
        fs::write(&auto, b"nameserver 1.1.1.1\n").unwrap();

        let v4 = WdsRuntimeSettings {
            ipv4_dns1: Some("192.0.0.30".into()),
            ..Default::default()
        };
        let v6 = WdsRuntimeSettings {
            ipv6_dns1: Some("fd00:976a::9".into()),
            ipv6_dns2: Some("fd00:976a::10".into()),
            ..Default::default()
        };
        let dns = collect_runtime_dns(Some(&v4), Some(&v6));
        assert_eq!(dns, vec!["192.0.0.30", "fd00:976a::9", "fd00:976a::10"]);

        crate::paths::TEST_ENV
            .scope(sbx.env(), async {
                let mut saved = None;
                let applied = apply_native_dns(&mut saved, &dns).await.unwrap();
                assert!(applied);
                let lan = sbx.root.join("tmp/resolv.conf.d/resolv.conf.lan.auto");
                let text = fs::read_to_string(&auto).unwrap();
                assert!(text.contains("nameserver 192.0.0.30\n"));
                assert!(text.contains("nameserver fd00:976a::9\n"));
                assert!(text.contains("nameserver fd00:976a::10\n"));
                assert_eq!(fs::read_to_string(&lan).unwrap(), text);

                restore_native_dns(&mut saved).await.unwrap();
                assert_eq!(fs::read_to_string(&auto).unwrap(), "nameserver 1.1.1.1\n");
                assert!(!lan.exists());
            })
            .await;
    }

    #[test]
    fn native_nat_helpers_parse_fw4_iptables_and_build_valid_nft_script() {
        let fw4_single = "chain srcnat {\n\t\toifname \"rmnet_data1\" jump srcnat_wan\n\t}\n";
        let fw4_set = "chain srcnat {\n\t\toifname { \"rmnet_data0\", \"rmnet_data1\" } jump srcnat_wan\n\t}\n";
        assert!(fw4_chain_covers_iface(fw4_single, "rmnet_data1"));
        assert!(!fw4_chain_covers_iface(fw4_single, "rmnet_data0"));
        assert!(fw4_chain_covers_iface(fw4_set, "rmnet_data0"));
        assert!(fw4_chain_covers_iface(fw4_set, "rmnet_data1"));
        assert!(!fw4_chain_covers_iface("chain srcnat {\n\t}\n", "rmnet_data1"));

        let script = build_native_nat_nft_script_ext("rmnet_data1", true, 1500, false, NatTableMode::Flush).unwrap();
        assert!(script.contains("table inet qm_native_nat"));
        assert!(script.contains("oifname \"rmnet_data1\" meta nfproto ipv4 masquerade"));
        assert!(script.contains("oifname \"rmnet_data1\" tcp flags syn / syn,rst tcp option maxseg size set rt mtu"));
        assert!(script.contains("iifname \"rmnet_data1\" meta nfproto ipv4 tcp flags syn / syn,rst tcp option maxseg size > 1432 tcp option maxseg size set 1432"));
        assert!(script.contains("iifname \"rmnet_data1\" meta nfproto ipv6 tcp flags syn / syn,rst tcp option maxseg size > 1412 tcp option maxseg size set 1412"));

        // IPPT with skip_nat=true + T-Mobile 1428 MTU: keeps symmetric v4/v6 MSS clamping active with `> {mss}` guard so smaller VPN SYNs are never clamped upward!
        let ippt_mss = build_native_nat_nft_script_ext("rmnet_data1", false, 1428, false, NatTableMode::Flush).unwrap();
        assert!(!ippt_mss.contains("masquerade"));
        assert!(ippt_mss.contains("oifname \"rmnet_data1\" meta nfproto ipv4 tcp flags syn / syn,rst tcp option maxseg size > 1388 tcp option maxseg size set 1388"));
        assert!(ippt_mss.contains("iifname \"rmnet_data1\" meta nfproto ipv4 tcp flags syn / syn,rst tcp option maxseg size > 1388 tcp option maxseg size set 1388"));
        assert!(ippt_mss.contains("oifname \"rmnet_data1\" meta nfproto ipv6 tcp flags syn / syn,rst tcp option maxseg size > 1368 tcp option maxseg size set 1368"));
        assert!(ippt_mss.contains("iifname \"rmnet_data1\" meta nfproto ipv6 tcp flags syn / syn,rst tcp option maxseg size > 1368 tcp option maxseg size set 1368"));

        assert!(build_native_nat_nft_script_ext("eth0", true, 1500, false, NatTableMode::Flush).is_err());
        assert!(build_native_nat_nft_script_ext("br-lan", true, 1500, false, NatTableMode::Flush).is_err());
        assert!(build_native_nat_nft_script_ext("rmnet_data0\nflush ruleset", true, 1500, false, NatTableMode::Flush).is_err());

        // Dual-stack WDS MTU `.min()` across reported non-zero mtu4/mtu6
        assert_eq!(resolve_dual_stack_link_mtu(Some(1428), Some(1440)), 1428);
        assert_eq!(resolve_dual_stack_link_mtu(Some(1500), Some(1420)), 1420);
        assert_eq!(resolve_dual_stack_link_mtu(Some(0), Some(1430)), 1430);
        assert_eq!(resolve_dual_stack_link_mtu(None, Some(1428)), 1428);
        assert_eq!(resolve_dual_stack_link_mtu(None, None), 1500);
        assert_eq!(resolve_dual_stack_link_mtu(Some(0), Some(0)), 1500);

        let chain_with_handles = concat!(
            "table inet fw4 {\n",
            "\tchain accept_to_wan {\n",
            "\t\toifname \"rmnet_data0\" counter packets 10 bytes 1000 accept # handle 14\n",
            "\t\toifname \"rmnet_data1\" counter packets 0 bytes 0 accept comment \"qm_native\" # handle 77\n",
            "\t\toifname \"rmnet_data2\" counter accept comment \"qm_native\" # handle 88\n",
            "\t}\n",
            "}\n",
        );
        assert_eq!(extract_qm_native_nft_handles(chain_with_handles), vec![77, 88]);

        let ipt_nat = "-A POSTROUTING -o rmnet_data10 -j MASQUERADE\n-A POSTROUTING -o rmnet_data1 -m comment --comment qm_native -j MASQUERADE\n";
        assert!(ipt_oif_covers_iface(ipt_nat, "rmnet_data1"));
        assert!(!ipt_oif_covers_iface("-A POSTROUTING -o rmnet_data10 -j MASQUERADE\n", "rmnet_data1"));

        // ipt_rules_cover_iface must require `-j TCPMSS` on both `-o` and `-i` (ignoring TTL/HL rules).
        let ttl_only = "-A FORWARD -o rmnet_data1 -j TTL --ttl-set 65\n-A FORWARD -i rmnet_data1 -j TTL --ttl-set 65\n";
        assert!(!ipt_rules_cover_iface(ttl_only, "rmnet_data1"));
        let out_only = "-A FORWARD -o rmnet_data1 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1388\n";
        assert!(!ipt_rules_cover_iface(out_only, "rmnet_data1"));
        assert!(ipt_tcpmss_covers_dir(out_only, "-o", "rmnet_data1"));
        assert!(!ipt_tcpmss_covers_dir(out_only, "-i", "rmnet_data1"));
        let both_dirs = concat!(
            "-A FORWARD -o rmnet_data1 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1388\n",
            "-A FORWARD -i rmnet_data1 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1388\n",
        );
        assert!(ipt_rules_cover_iface(both_dirs, "rmnet_data1"));
        assert!(!ipt_rules_cover_iface(both_dirs, "rmnet_data0"));

        let mut nh = NativeHandles::new();
        assert!(!nh.has_native_state());
        nh.created_rmnet_iface = Some("rmnet_data0".into());
        assert!(nh.has_native_state());
    }

    #[test]
    fn cold_boot_vendor_cm_guard_re_stops_late_daemons_only() {
        assert_eq!(should_re_stop_vendor_cm(false, false, false), (true, false));
        assert_eq!(should_re_stop_vendor_cm(true, false, false), (false, false));
        assert_eq!(should_re_stop_vendor_cm(true, true, false), (true, true));
        assert_eq!(should_re_stop_vendor_cm(true, false, true), (true, true));
        assert_eq!(should_re_stop_vendor_cm(true, true, true), (true, true));
    }

    #[test]
    fn ipv6_bearer_key_ignores_privacy_iid_rotation_on_same_prefix() {
        let rt1 = WdsRuntimeSettings {
            ipv6_addr: Some("2607:fb91:1689:832:34d7:7469:3030:da95".into()),
            ipv6_prefix_len: Some(64),
            ..Default::default()
        };
        let rt2 = WdsRuntimeSettings {
            ipv6_addr: Some("2607:fb91:1689:832:f58d:380a:9b62:1366".into()),
            ipv6_prefix_len: Some(64),
            ..Default::default()
        };
        let k1 = ipv6_bearer_key(&rt1).unwrap();
        assert_eq!(Some(k1.clone()), ipv6_bearer_key(&rt2));
        assert!(!ipv6_bearer_changed(Some(&rt2), Some(&k1)));

        let diff_prefix = WdsRuntimeSettings {
            ipv6_addr: Some("2607:fb91:1689:999::1".into()),
            ipv6_prefix_len: Some(64),
            ..Default::default()
        };
        assert!(ipv6_bearer_changed(Some(&diff_prefix), Some(&k1)));

        let diff_plen = WdsRuntimeSettings {
            ipv6_addr: Some("2607:fb91:1689:832::1".into()),
            ipv6_prefix_len: Some(56),
            ..Default::default()
        };
        assert!(ipv6_bearer_changed(Some(&diff_plen), Some(&k1)));

        assert!(ipv6_bearer_changed(None, Some(&k1)));
        assert!(ipv6_bearer_changed(Some(&rt1), None));
        assert!(!ipv6_bearer_changed(None, None));
    }

    #[test]
    fn pins_eth0_msi_irqs_to_cpu2_3_and_gsi_to_cpu1_and_restores_on_default() {
        let sbx = crate::paths::TestSandbox::new("eth0_irqs");
        sbx.write(
            "/proc/interrupts",
            concat!(
                "           CPU0       CPU1       CPU2       CPU3\n",
                " 22:       1000          0          0          0   GICv3 102 Edge      ipcc_0\n",
                " 45:       9000          0          0          0   GICv3 210 Level     gsi\n",
                " 81:          0          0       5000          0   PCI-MSI 524288 Edge      eth0-0\n",
                " 82:          0          0       4000          0   PCI-MSI 524289 Edge      eth0-1\n",
            ),
        );
        let p45 = sbx.write("/proc/irq/45/smp_affinity_list", "0-3\n");
        let p81 = sbx.write("/proc/irq/81/smp_affinity_list", "0-3\n");
        let p82 = sbx.write("/proc/irq/82/smp_affinity_list", "0-3\n");

        let assigned = pin_eth0_irqs_to_cpu2_3();
        assert_eq!(
            assigned,
            vec![("45".into(), "1"), ("81".into(), "2"), ("82".into(), "3")]
        );
        assert_eq!(fs::read_to_string(&p45).unwrap().trim(), "1");
        assert_eq!(fs::read_to_string(&p81).unwrap().trim(), "2");
        assert_eq!(fs::read_to_string(&p82).unwrap().trim(), "3");
        assert!(!kernel_tuning_drifted("rmnet_data0"));

        // Drift detection catches IRQ affinity reset.
        fs::write(&p82, "0-3\n").unwrap();
        assert!(kernel_tuning_drifted("rmnet_data0"));

        // Restore on Default profile reverts saved IRQ affinities.
        let mut warns = Vec::new();
        restore_nic_offloads_and_irqs(&mut warns);
        assert!(warns.is_empty(), "{warns:?}");
        assert_eq!(fs::read_to_string(&p45).unwrap().trim(), "0-3");
        assert_eq!(fs::read_to_string(&p81).unwrap().trim(), "0-3");
        assert_eq!(fs::read_to_string(&p82).unwrap().trim(), "0-3");
    }

    #[tokio::test]
    async fn ssr_preserves_last_applied_ips_for_v4_and_v6_conntrack_eviction() {
        let sbx = crate::paths::TestSandbox::new("dp_ssr_ct");
        let www = sbx.root.join("www");
        fs::create_dir_all(&www).unwrap();
        let app = AppState::for_tests(www, crate::auth::AuthStore::new(sbx.root.join("sessions")));
        let mut ph = ProbeHandles::default();
        let mut nh = NativeHandles::new();
        nh.last_v4_ip = Some("100.64.10.20".into());
        nh.last_applied_v4_ip = Some("100.64.10.20".into());
        nh.last_v6_ip = Some("2607:fb90:1234:5678::1".into());
        nh.last_applied_v6_ip = Some("2607:fb90:1234:5678::1".into());
        nh.last_v6_key = Some(("2607:fb90:1234:5678".into(), 64));
        nh.last_applied_v6_key = Some(("2607:fb90:1234:5678".into(), 64));

        handle_modem_ssr(&app, &mut ph, &mut nh, 0, 1, "test-ssr");
        // Live pointers cleared so netlink re-applies on reconnect...
        assert!(nh.last_v4_ip.is_none());
        assert!(nh.last_v6_ip.is_none());
        assert!(nh.last_v6_key.is_none());
        // ...while last_applied_* remain intact for conntrack eviction!
        assert_eq!(nh.last_applied_v4_ip.as_deref(), Some("100.64.10.20"));
        assert_eq!(
            nh.last_applied_v6_key,
            Some(("2607:fb90:1234:5678".into(), 64))
        );

        let args = build_conntrack_eviction_args(
            nh.last_applied_v4_ip.as_deref(),
            true,
            nh.last_applied_v6_key.as_ref(),
            nh.last_applied_v6_ip.as_deref(),
            true,
        );
        assert_eq!(
            args,
            vec![
                vec!["-D", "-q", "100.64.10.20"],
                vec!["-D", "-s", "100.64.10.20"],
                vec!["-D", "-f", "ipv6", "-s", "2607:fb90:1234:5678::/64"],
                vec!["-D", "-f", "ipv6", "-q", "2607:fb90:1234:5678::/64"],
            ]
        );
    }

    #[test]
    fn ipv6_only_carrier_in_ipv4v6_mode_is_healthy_and_ram_caps_socket_bufs() {
        let (healthy, sleep, state_str) = evaluate_native_bearer_health(
            false,
            true,
            false,
            Some(Duration::from_secs(60)),
            None,
            None,
        );
        assert!(healthy);
        assert_eq!(sleep, Duration::from_secs(15));
        assert_eq!(state_str, "native-connected");

        let (healthy_none, sleep_none, state_none) = evaluate_native_bearer_health(
            false,
            false,
            false,
            Some(Duration::from_secs(10)),
            Some(Duration::from_secs(5)),
            None,
        );
        assert!(!healthy_none);
        assert_eq!(sleep_none, Duration::from_secs(5));
        assert_eq!(state_none, "native-backoff-5s");

        assert_eq!(parse_memtotal_mib("MemTotal:       491520 kB\n"), Some(480));
        assert_eq!(socket_buf_max_bytes_for_ram(Some(480)), 8_388_608);
        assert_eq!(socket_buf_max_bytes_for_ram(Some(512)), 8_388_608);
        assert_eq!(socket_buf_max_bytes_for_ram(Some(1024)), 16_777_216);
        assert_eq!(socket_buf_max_bytes_for_ram(None), 16_777_216);

        let ethtool_k = "rx-gro-list: on\nrx-udp-gro-forwarding: off [requested off]\n";
        assert_eq!(parse_ethtool_gro_features(ethtool_k), (Some(true), Some(false)));
    }

    #[tokio::test]
    async fn ippt_dnsmasq_conf_sfe_guard_corrupt_config_and_metrics_coexist() {
        let sbx = crate::paths::TestSandbox::new("dp_ippt_sfe");
        sbx.write(DATAPLANE_CONFIG_PATH, "{corrupt json");
        crate::paths::TEST_ENV
            .scope(sbx.env(), async {
                // Corrupt dataplane.json is quarantined and returns defaults.
                let cfg = load_config();
                assert_eq!(cfg, DataplaneConfig::default());

                // IPPT dnsmasq config write & clean removal.
                write_ippt_dnsmasq_conf(
                    "AA:BB:CC:DD:EE:FF",
                    Ipv4Addr::new(100, 64, 1, 2),
                    Some(Ipv4Addr::new(100, 64, 1, 1)),
                )
                .await
                .unwrap();
                let real = sbx.root.join(IPPT_DNSMASQ_CONF_PATH.trim_start_matches('/'));
                let body = fs::read_to_string(&real).unwrap();
                assert!(body.contains("dhcp-host=aa:bb:cc:dd:ee:ff,set:cellcore_ippt,100.64.1.2,120s"));
                assert!(body.contains("dhcp-option=tag:cellcore_ippt,option:router,100.64.1.1"));
                assert!(remove_ippt_dnsmasq_conf().await.unwrap());
                assert!(!real.exists());

                // SFE mutual exclusion guard blocks loading when IPA offload or IPPT is active.
                let w_ipa = reconcile_sfe_fastpath_with_guard(true, false, true, false).await;
                assert!(w_ipa.iter().any(|w| w.contains("mutually exclusive")));
                let w_ippt = reconcile_sfe_fastpath_with_guard(true, false, false, true).await;
                assert!(w_ippt.iter().any(|w| w.contains("IP Passthrough")));

                // Monotonic native WAN uptime.
                NATIVE_CONNECTED_SINCE.store(crate::state::mono_ms(), Ordering::Relaxed);
                // Hours from before this process count although its clock is younger.
                NATIVE_UPTIME_CARRIED_MS.store(7_200_000, Ordering::Relaxed);
                let up = native_wan_uptime_secs();
                NATIVE_UPTIME_CARRIED_MS.store(0, Ordering::Relaxed);
                assert!(up.is_some_and(|s| (7_200..7_260).contains(&s)), "{up:?}");
                assert!(native_wan_uptime_secs().is_some_and(|s| s >= 1));
                NATIVE_CONNECTED_SINCE.store(0, Ordering::Relaxed);
                assert!(native_wan_uptime_secs().is_none());

                // DataplaneMetricsView reports "coexist" (never "legacy") and expanded fields.
                let mv = metrics_view().await;
                assert_ne!(mv.mode, "legacy");
                assert!(matches!(mv.mode, "coexist" | "native"));
            })
            .await;
    }

    #[tokio::test]
    async fn persisted_native_baseline_survives_crash_restart_and_restores_cleanly() {
        let sbx = crate::paths::TestSandbox::new("dp_persist_restore");
        let rmem = sbx.write("/proc/sys/net/core/rmem_max", "229376\n");
        let qdisc = sbx.write("/proc/sys/net/core/default_qdisc", "pfifo_fast\n");
        let resolv = sbx.write("/tmp/resolv.conf.d/resolv.conf.auto", "nameserver 9.9.9.9\n");
        let call_log = sbx.root.join("restore_calls.log");
        sbx.write_exec(
            "/etc/init.d/netmgrd",
            &format!("#!/bin/sh\necho \"netmgrd $*\" >> {}\nexit 0\n", call_log.display()),
        );
        sbx.write_exec(
            "/etc/init.d/mwan3",
            &format!("#!/bin/sh\necho \"mwan3 $*\" >> {}\nexit 0\n", call_log.display()),
        );

        crate::paths::TEST_ENV
            .scope(sbx.env(), async {
                // 1. First tuning pass captures original pre-tuning baseline (229376, pfifo_fast) to disk.
                let _ = apply_kernel_tuning(KernelTuningProfile::HighThroughput, Some("rmnet_data0"));
                assert_eq!(fs::read_to_string(&rmem).unwrap().trim(), "16777216");
                assert_eq!(fs::read_to_string(&qdisc).unwrap().trim(), "fq_codel");

                // 2. Simulate crash-restart: clear in-memory baseline cache and call HighThroughput AGAIN
                //    while sysctls are ALREADY tuned. Must reuse persisted original baseline (229376)!
                if let Some(lock) = BASELINE_SYSCTLS.get() {
                    lock.lock().unwrap().clear();
                }
                let _ = apply_kernel_tuning(KernelTuningProfile::HighThroughput, Some("rmnet_data0"));
                let persisted = load_persisted_native_state().expect("persisted native state file");
                assert!(
                    persisted
                        .baseline_sysctls
                        .iter()
                        .any(|(k, v)| k == "/proc/sys/net/core/rmem_max" && v == "229376"),
                    "crash-restart must reuse pre-tuning baseline, got {:?}",
                    persisted.baseline_sysctls
                );

                // 3. Record native handoff state (vendor daemons + mwan3 stopped, resolv overwritten).
                let mut st = persisted;
                st.native_active = true;
                st.vendor_daemons_stopped = true;
                st.mwan3_stopped = true;
                st.saved_resolv = Some(vec![(
                    "/tmp/resolv.conf.d/resolv.conf.auto".into(),
                    Some(b"nameserver 9.9.9.9\n".to_vec()),
                )]);
                save_persisted_native_state(&st).unwrap();
                fs::write(&resolv, b"nameserver 192.0.0.30\n").unwrap();

                // 4. `restore_from_persisted_state()` restores sysctls, resolv.conf, netmgrd, mwan3, and removes state file.
                let actions = restore_from_persisted_state().await.unwrap();
                assert!(!actions.is_empty());
                assert_eq!(fs::read_to_string(&rmem).unwrap().trim(), "229376");
                assert_eq!(fs::read_to_string(&qdisc).unwrap().trim(), "pfifo_fast");
                assert_eq!(fs::read_to_string(&resolv).unwrap(), "nameserver 9.9.9.9\n");
                assert!(load_persisted_native_state().is_none());
                let calls = fs::read_to_string(&call_log).unwrap_or_default();
                assert!(calls.contains("netmgrd start"), "{calls}");
                assert!(calls.contains("mwan3 start"), "{calls}");
            })
            .await;
    }

    #[test]
    fn bearer_restart_detects_apn_profile_and_ip_family_and_parses_orphan_ipt_rules() {
        let base = DataplaneConfig::default();
        let sig_base = AppliedCfgSig::from(&base);

        let mut apn_changed = base.clone();
        apn_changed.profile_index = 2;
        assert!(bearer_restart_needed(Some(&sig_base), &AppliedCfgSig::from(&apn_changed)));

        let mut fam_changed = base.clone();
        fam_changed.ip_family = IpFamily::Ipv4;
        assert!(bearer_restart_needed(Some(&sig_base), &AppliedCfgSig::from(&fam_changed)));

        let mut dns_only = base.clone();
        dns_only.manage_dns = !base.manage_dns;
        assert!(!bearer_restart_needed(Some(&sig_base), &AppliedCfgSig::from(&dns_only)));
        assert_ne!(sig_base, AppliedCfgSig::from(&dns_only));

        let ipt_dump = concat!(
            "-P POSTROUTING ACCEPT\n",
            "-A POSTROUTING -o eth1 -j MASQUERADE\n",
            "-A POSTROUTING -o rmnet_data0 -m comment --comment \"qm_native\" -j MASQUERADE\n",
            "-A FORWARD -o rmnet_data0 -p tcp --tcp-flags SYN,RST SYN -m comment --comment qm_native -j TCPMSS --set-mss 1388\n",
        );
        let dels = extract_qm_native_ipt_delete_args(ipt_dump);
        assert_eq!(dels.len(), 2);
        assert_eq!(
            dels[0],
            vec!["-D", "POSTROUTING", "-o", "rmnet_data0", "-m", "comment", "--comment", "qm_native", "-j", "MASQUERADE"]
        );
        assert_eq!(dels[1][0], "-D");
        assert!(dels[1].contains(&"TCPMSS".to_string()));
    }

    #[tokio::test]
    async fn coalesces_qmi_indication_bursts_and_tracks_live_wds_connected_flag() {
        let (tx, mut rx) = mpsc::channel::<QmiIndication>(16);
        let wake = Notify::new();
        for i in 0..5u16 {
            tx.send(QmiIndication {
                service: SVC_NAS,
                msg_id: nas::NAS_SYS_INFO_IND,
                tlvs: vec![(0x01, vec![i as u8])],
                tag: "NAS",
                client_port: 7,
            })
            .await
            .unwrap();
        }
        let batch = drain_coalesced_indications(&mut rx, &wake, Duration::from_millis(80)).await;
        assert_eq!(batch.len(), 5, "burst indications must be coalesced into one pass");

        // WDS live state tracking for ipc.rs false-positive guard.
        set_native_wds_state_for_test(true, true, false);
        assert!(is_wds_connected());
        set_native_wds_state_for_test(true, false, true);
        assert!(is_wds_connected());
        set_native_wds_state_for_test(true, false, false);
        assert!(!is_wds_connected());
        set_native_wds_state_for_test(false, false, false);
    }

    #[test]
    fn rfc9096_deprecate_ra_has_exact_rfc4861_wire_layout() {
        let host_addr: Ipv6Addr = "2607:fb90:1234:5678::abcd:1234".parse().unwrap();
        let pkt = build_rfc9096_deprecate_ra(host_addr, 64);
        assert_eq!(pkt.len(), 48, "16-byte RA header + 32-byte PIO");
        // ICMPv6 RA header
        assert_eq!(pkt[0], 134, "ICMPv6 Type must be 134 (Router Advertisement)");
        assert_eq!(pkt[1], 0, "ICMPv6 Code must be 0");
        assert_eq!(&pkt[2..4], &[0, 0], "Checksum left zero for kernel");
        assert_eq!(pkt[4], 64, "Cur Hop Limit");
        assert_eq!(pkt[5], 0, "RA flags");
        assert_eq!(u16::from_be_bytes([pkt[6], pkt[7]]), 1800, "Router Lifetime = 1800 s");
        assert_eq!(u32::from_be_bytes([pkt[8], pkt[9], pkt[10], pkt[11]]), 0);
        assert_eq!(u32::from_be_bytes([pkt[12], pkt[13], pkt[14], pkt[15]]), 0);
        // Prefix Information Option (PIO)
        assert_eq!(pkt[16], 3, "PIO Type must be 3");
        assert_eq!(pkt[17], 4, "PIO Length must be 4 (32 bytes)");
        assert_eq!(pkt[18], 64, "Prefix Length must be 64");
        assert_eq!(pkt[19], 0xC0, "PIO Flags must have L=1, A=1 (0xC0)");
        assert_eq!(
            u32::from_be_bytes([pkt[20], pkt[21], pkt[22], pkt[23]]),
            300,
            "Valid Lifetime must be 300 s"
        );
        assert_eq!(
            u32::from_be_bytes([pkt[24], pkt[25], pkt[26], pkt[27]]),
            0,
            "Preferred Lifetime must be 0 s (RFC 9096 deprecated)"
        );
        assert_eq!(u32::from_be_bytes([pkt[28], pkt[29], pkt[30], pkt[31]]), 0);
        let expected_prefix: Ipv6Addr = "2607:fb90:1234:5678::".parse().unwrap();
        assert_eq!(&pkt[32..48], &expected_prefix.octets());
    }

    #[test]
    fn zombie_pdn_needs_three_consecutive_failures_and_a_minimum_streak() {
        assert_eq!(evaluate_liveness_probe_outcome(0, true, 0, 30_000), (Some(true), 0, false));
        assert_eq!(evaluate_liveness_probe_outcome(0, false, 0, 30_000), (Some(false), 1, false));
        assert_eq!(evaluate_liveness_probe_outcome(1, false, 5_000, 30_000), (Some(false), 2, false));
        // Three failures inside a short stall are not a zombie yet; the same count over a
        // long enough streak is.
        assert_eq!(evaluate_liveness_probe_outcome(2, false, 10_000, 30_000), (Some(false), 3, false));
        assert_eq!(evaluate_liveness_probe_outcome(6, false, 30_000, 30_000), (Some(false), 7, true));
        assert_eq!(evaluate_liveness_probe_outcome(2, false, 60_000, 30_000), (Some(false), 3, true));
        assert_eq!(evaluate_liveness_probe_outcome(254, false, 0, 30_000), (Some(false), 255, false));
        assert_eq!(evaluate_liveness_probe_outcome(255, false, 30_000, 30_000), (Some(false), 255, true));
        // A passing probe resets failure streak cleanly.
        assert_eq!(evaluate_liveness_probe_outcome(2, true, 10_000, 30_000), (Some(true), 0, false));
    }
    #[test]
    fn fw4_coverage_understands_wildcards_sets_and_negation() {
        assert!(nft_ifname_pattern_matches("rmnet_data*", "rmnet_data1"));
        assert!(nft_ifname_pattern_matches("rmnet*", "rmnet_data1"));
        assert!(!nft_ifname_pattern_matches("rmnet_data1*", "rmnet_data0"));
        assert!(!nft_ifname_pattern_matches("*", "rmnet_data1"));
        assert!(!nft_ifname_pattern_matches("rmnet_data1", "rmnet_data10"));

        let wildcard = "chain srcnat {\n\t\toifname \"rmnet_data*\" jump srcnat_wan\n\t}\n";
        assert!(fw4_chain_covers_iface(wildcard, "rmnet_data1"));
        assert!(!fw4_chain_covers_iface(wildcard, "wwan0"));
        let wrapped_set = "chain srcnat {\n\t\toifname { \"eth1\",\n\t\t\t\"rmnet_data1\" } jump srcnat_wan\n\t}\n";
        assert!(fw4_chain_covers_iface(wrapped_set, "rmnet_data1"));
        let negated = "chain srcnat {\n\t\toifname != \"rmnet_data1\" jump srcnat_lan\n\t}\n";
        assert!(!fw4_chain_covers_iface(negated, "rmnet_data1"));
        // An inbound match on the same name is not coverage of the outbound direction.
        let inbound = "chain x {\n\t\tiifname \"rmnet_data1\" accept\n\t}\n";
        assert!(!fw4_chain_covers_iface(inbound, "rmnet_data1"));
        assert_eq!(
            nft_rule_ifname_patterns("iifname \"br-lan\" oifname { \"a\", \"b*\" } accept", "oifname"),
            vec!["a".to_string(), "b*".to_string()]
        );
    }

    #[test]
    fn fw4_forward_plan_adds_only_what_is_missing_and_drops_stale_rules() {
        let chain = |body: &str| format!("table inet fw4 {{\n\tchain accept_to_wan {{\n{body}\t}}\n}}\n");

        // Nothing for the iface yet: add ours.
        let p = plan_native_fw4_forward(&chain("\t\toifname \"eth1\" counter accept # handle 9\n"), "rmnet_data1");
        assert!(p.needs_add() && p.native_owned() && p.stale_handles.is_empty());
        assert_eq!(
            build_native_fw4_forward_ops(&p, "rmnet_data1").unwrap(),
            "add rule inet fw4 accept_to_wan oifname \"rmnet_data1\" counter accept comment \"qm_native\"\n"
        );

        // Ours is already there: a heal must not stack a duplicate.
        let present = chain("\t\toifname \"rmnet_data1\" counter accept comment \"qm_native\" # handle 77\n");
        let p = plan_native_fw4_forward(&present, "rmnet_data1");
        assert!(!p.needs_add() && p.native_present && p.stale_handles.is_empty());
        assert_eq!(build_native_fw4_forward_ops(&p, "rmnet_data1").unwrap(), "");

        // Interface changed: the old accept goes, the new one is added, duplicates collapse.
        let moved = chain(concat!(
            "\t\toifname \"rmnet_data0\" counter accept comment \"qm_native\" # handle 41\n",
            "\t\toifname \"rmnet_data1\" counter accept comment \"qm_native\" # handle 42\n",
            "\t\toifname \"rmnet_data1\" counter accept comment \"qm_native\" # handle 43\n",
        ));
        let p = plan_native_fw4_forward(&moved, "rmnet_data1");
        assert!(p.native_present && !p.needs_add());
        assert_eq!(p.stale_handles, vec![41, 43]);
        assert_eq!(
            build_native_fw4_forward_ops(&p, "rmnet_data1").unwrap(),
            "delete rule inet fw4 accept_to_wan handle 41\ndelete rule inet fw4 accept_to_wan handle 43\n"
        );

        // fw4 itself accepts the iface (wildcard): ours is redundant and is removed.
        let covered = chain(concat!(
            "\t\toifname \"rmnet_data*\" counter accept comment \"!fw4: accept wan IPv4/IPv6 traffic\" # handle 5\n",
            "\t\toifname \"rmnet_data1\" counter accept comment \"qm_native\" # handle 60\n",
        ));
        let p = plan_native_fw4_forward(&covered, "rmnet_data1");
        assert!(p.covered_by_fw4 && !p.native_owned() && !p.needs_add());
        assert_eq!(p.stale_handles, vec![60]);

        // fw4's NAT-leak guard matches the iface but drops: that is not coverage.
        let guard_only = chain(
            "\t\tmeta nfproto ipv4 oifname \"rmnet_data1\" ct state invalid counter drop comment \"!fw4: Prevent NAT leakage\" # handle 4\n",
        );
        assert!(plan_native_fw4_forward(&guard_only, "rmnet_data1").needs_add());

        let include = build_native_fw4_include("rmnet_data1").unwrap();
        assert!(include.contains("chain accept_to_wan {\n\toifname \"rmnet_data1\" counter accept comment \"qm_native\"\n}\n"));
        assert!(build_native_fw4_include("eth0").is_err());
        assert!(build_native_fw4_forward_ops(&Fw4ForwardPlan::default(), "br-lan; flush ruleset").is_err());
    }

    #[test]
    fn native_nft_script_replaces_the_table_atomically_and_gates_flow_offload() {
        let plain = build_native_nat_nft_script_ext("rmnet_data1", true, 1428, false, NatTableMode::Recreate).unwrap();
        assert!(plain.starts_with(
            "add table inet qm_native_nat\ndelete table inet qm_native_nat\nadd table inet qm_native_nat\n"
        ));
        assert!(!plain.contains("flowtable") && !plain.contains("flow add"));
        assert!(plain.contains("masquerade"));

        let ft = build_native_nat_nft_script_ext("rmnet_data1", true, 1428, true, NatTableMode::Flush).unwrap();
        assert!(ft.starts_with("add table inet qm_native_nat\nflush table inet qm_native_nat\n"));
        assert!(ft.contains(
            "add flowtable inet qm_native_nat qm_ft { hook ingress priority filter; devices = { \"br-lan\", \"rmnet_data1\" }; }"
        ));
        // SYNs must hit the MSS clamp before a flow can be offloaded.
        let clamp = ft.find("maxseg size set 1388").unwrap();
        let offload = ft.find("flow add @qm_ft").unwrap();
        assert!(clamp < offload);
        assert!(ft.contains("ct state established flow add @qm_ft"));
        assert!(build_native_nat_nft_script_ext("eth0", true, 1500, true, NatTableMode::Recreate).is_err());

        assert!(flow_offload_refusal(true, false, false).unwrap().contains("IPA"));
        assert!(flow_offload_refusal(false, true, false).unwrap().contains("Passthrough"));
        assert!(flow_offload_refusal(false, false, true).unwrap().contains("SFE"));
        assert!(flow_offload_refusal(false, false, false).is_none());

        // Off by default, and a change re-applies the firewall.
        let mut cfg = DataplaneConfig::default();
        assert!(!cfg.flow_offload);
        let base = AppliedCfgSig::from(&cfg);
        cfg.flow_offload = true;
        assert_ne!(base, AppliedCfgSig::from(&cfg));
        assert!(!bearer_restart_needed(Some(&base), &AppliedCfgSig::from(&cfg)));
        let mut warns = Vec::new();
        assert!(!effective_flow_offload(&cfg, &mut warns), "IPA offload is preserved by default");
        assert_eq!(warns.len(), 1);
    }

    fn fake_nft(sbx: &crate::paths::TestSandbox, fail_on: &str) {
        let root = sbx.root.display();
        sbx.write_exec(
            "/usr/sbin/nft",
            &format!(
                "#!/bin/sh\nR={root}\nif [ \"$1\" = \"-f\" ]; then\n  body=$(cat)\n  printf 'LOAD\\n%s\\nEND\\n' \"$body\" >> $R/nft.log\n  case \"$body\" in *{fail_on}*) echo refused >&2; exit 1;; esac\n  exit 0\nfi\necho \"CMD $*\" >> $R/nft.log\ncase \"$*\" in\n  \"list chain inet fw4 srcnat\") cat $R/srcnat.txt 2>/dev/null; exit 0;;\n  \"-a list chain inet fw4 accept_to_wan\") cat $R/accept.txt 2>/dev/null || exit 1;;\n  \"list table inet qm_native_nat\") [ -f $R/table_present ] || exit 1;;\nesac\nexit 0\n"
            ),
        );
    }

    fn nft_loads(sbx: &crate::paths::TestSandbox) -> Vec<String> {
        let log = fs::read_to_string(sbx.root.join("nft.log")).unwrap_or_default();
        log.split("LOAD\n")
            .skip(1)
            .map(|chunk| chunk.split("END\n").next().unwrap_or("").to_string())
            .collect()
    }

    #[tokio::test]
    async fn native_nat_is_one_transaction_and_heal_adds_only_the_missing_rule() {
        let sbx = crate::paths::TestSandbox::new("dp_nat_atomic");
        sbx.write(firewall_nft::FIREWALL_CONFIG_PATH, r#"{"enabled":false}"#);
        fake_nft(&sbx, "@@never@@");
        fs::create_dir_all(sbx.root.join("etc/nftables.d")).unwrap();
        let fw4_log = sbx.root.join("fw4.log");
        sbx.write_exec("/bin/fw4", &format!("#!/bin/sh\necho \"$*\" >> {}\nexit 0\n", fw4_log.display()));
        let accept = |body: &str| {
            sbx.write(
                "accept.txt",
                format!("table inet fw4 {{\n\tchain accept_to_wan {{\n{body}\t}}\n}}\n"),
            );
        };
        let own = "\t\toifname \"eth1\" counter accept # handle 9\n";
        accept(&format!(
            "{own}\t\toifname \"rmnet_data0\" counter accept comment \"qm_native\" # handle 41\n"
        ));
        let include = sbx.root.join("etc/nftables.d/30-cellcore-native-forward.nft");

        crate::paths::TEST_ENV
            .scope(sbx.env(), async {
                let mut nh = NativeHandles::new();
                let mut warns = Vec::new();
                apply_native_nat(&mut nh, "rmnet_data1", true, 1428, false, None, &mut warns).await;
                assert!(warns.is_empty(), "{warns:?}");
                // Nothing slow before the route: the include is written and checked afterwards.
                assert!(!include.exists() && !fw4_log.exists());
                sync_native_fw4_include(&mut nh, &mut warns).await;

                let loads = nft_loads(&sbx);
                assert_eq!(loads.len(), 1, "table and forward rule must go in as one transaction");
                let tx = &loads[0];
                assert!(tx.contains("add table inet qm_native_nat"));
                assert!(tx.contains("oifname \"rmnet_data1\" meta nfproto ipv4 masquerade"));
                assert!(tx.contains("maxseg size set 1388"));
                assert!(tx.contains("delete rule inet fw4 accept_to_wan handle 41"));
                assert!(tx.contains(
                    "add rule inet fw4 accept_to_wan oifname \"rmnet_data1\" counter accept comment \"qm_native\""
                ));
                let log = fs::read_to_string(sbx.root.join("nft.log")).unwrap();
                assert!(!log.contains("CMD delete"), "nothing may be torn down before the reload: {log}");

                let st = nh.native_nat.clone().unwrap();
                assert!(st.nft_table && st.fw4_forward && !st.flow_offload);
                assert_eq!(fs::read_to_string(&include).unwrap(), build_native_fw4_include("rmnet_data1").unwrap());
                assert_eq!(fs::read_to_string(&fw4_log).unwrap(), "check\n");

                // Refresh with the rule in place: still one transaction, no duplicate rule,
                // and an unchanged include is neither rewritten nor re-validated.
                accept(&format!(
                    "{own}\t\toifname \"rmnet_data1\" counter accept comment \"qm_native\" # handle 50\n"
                ));
                apply_native_nat(&mut nh, "rmnet_data1", true, 1428, false, None, &mut warns).await;
                sync_native_fw4_include(&mut nh, &mut warns).await;
                let loads = nft_loads(&sbx);
                assert_eq!(loads.len(), 2);
                assert!(loads[1].contains("add table inet qm_native_nat"));
                assert!(!loads[1].contains("fw4"));
                assert_eq!(fs::read_to_string(&fw4_log).unwrap(), "check\n");

                // fw4 reload wiped the accept rule; the NAT table is intact.
                sbx.write("table_present", "");
                accept(own);
                assert!(heal_native_firewall_if_needed(&mut nh, "rmnet_data1", true, 1428, false, None, &mut warns).await);
                let loads = nft_loads(&sbx);
                assert_eq!(loads.len(), 3);
                assert_eq!(
                    loads[2].trim(),
                    "add rule inet fw4 accept_to_wan oifname \"rmnet_data1\" counter accept comment \"qm_native\"",
                    "heal must not rebuild the NAT/MSS table when only the forward rule is missing"
                );

                // Everything in place: heal is a no-op.
                accept(&format!(
                    "{own}\t\toifname \"rmnet_data1\" counter accept comment \"qm_native\" # handle 51\n"
                ));
                assert!(!heal_native_firewall_if_needed(&mut nh, "rmnet_data1", true, 1428, false, None, &mut warns).await);
                assert_eq!(nft_loads(&sbx).len(), 3);

                // Table gone (firewall restart flushed the ruleset): reload it in one piece.
                fs::remove_file(sbx.root.join("table_present")).unwrap();
                assert!(heal_native_firewall_if_needed(&mut nh, "rmnet_data1", true, 1428, false, None, &mut warns).await);
                assert!(nft_loads(&sbx)[3].contains("add table inet qm_native_nat"));
                assert!(warns.is_empty(), "{warns:?}");

                // A bearer drop keeps the include; leaving native mode removes it.
                teardown_native_nat(&mut nh, &mut warns).await;
                assert!(include.exists());
                cleanup_orphaned_native_firewall_rules(&mut warns, false).await;
                assert!(include.exists());
                cleanup_orphaned_native_firewall_rules(&mut warns, true).await;
                assert!(!include.exists());
            })
            .await;
    }

    #[tokio::test]
    async fn rejected_fw4_include_is_removed_and_refused_flowtable_falls_back() {
        let sbx = crate::paths::TestSandbox::new("dp_nat_fallback");
        sbx.write(firewall_nft::FIREWALL_CONFIG_PATH, r#"{"enabled":false}"#);
        fake_nft(&sbx, "flowtable");
        fs::create_dir_all(sbx.root.join("etc/nftables.d")).unwrap();
        let fw4_log = sbx.root.join("fw4.log");
        sbx.write_exec(
            "/bin/fw4",
            &format!("#!/bin/sh\necho \"$*\" >> {}\necho 'syntax error' >&2\nexit 1\n", fw4_log.display()),
        );
        sbx.write("accept.txt", "table inet fw4 {\n\tchain accept_to_wan {\n\t}\n}\n");
        let include = sbx.root.join("etc/nftables.d/30-cellcore-native-forward.nft");

        crate::paths::TEST_ENV
            .scope(sbx.env(), async {
                let mut nh = NativeHandles::new();
                let mut warns = Vec::new();
                apply_native_nat(&mut nh, "rmnet_data1", true, 1500, true, None, &mut warns).await;
                sync_native_fw4_include(&mut nh, &mut warns).await;

                // The kernel refused the flowtable: same transaction again without it.
                let loads = nft_loads(&sbx);
                assert_eq!(loads.len(), 2);
                assert!(loads[0].contains("add flowtable"));
                assert!(!loads[1].contains("flowtable") && !loads[1].contains("flow add"));
                assert!(loads[1].contains("masquerade"));
                assert!(loads[1].contains("add rule inet fw4 accept_to_wan oifname \"rmnet_data1\""));
                let st = nh.native_nat.clone().unwrap();
                assert!(st.nft_table && st.fw4_forward && !st.flow_offload);
                assert!(warns.iter().any(|w| w.contains("flow offload not applied")), "{warns:?}");

                // fw4 rejected the include: it must not stay on disk, and is not retried.
                assert!(!include.exists());
                assert!(warns.iter().any(|w| w.contains("native fw4 include not installed")), "{warns:?}");
                assert_eq!(fs::read_to_string(&fw4_log).unwrap(), "check\n");
                warns.clear();
                apply_native_nat(&mut nh, "rmnet_data1", true, 1500, false, None, &mut warns).await;
                sync_native_fw4_include(&mut nh, &mut warns).await;
                assert!(!include.exists());
                assert_eq!(fs::read_to_string(&fw4_log).unwrap(), "check\n");
                assert!(warns.is_empty(), "{warns:?}");
            })
            .await;
    }

    #[tokio::test]
    async fn stale_rule_handle_is_retried_and_fallback_never_deletes_the_table_first() {
        // 1. fw4 reloads between the chain listing and the load: handle 41 is gone, the
        //    kernel rejects the transaction. The chain is read again and the same single
        //    transaction is sent once more, without the stale delete.
        let sbx = crate::paths::TestSandbox::new("dp_nat_stale_handle");
        sbx.write(firewall_nft::FIREWALL_CONFIG_PATH, r#"{"enabled":false}"#);
        let root = sbx.root.display().to_string();
        sbx.write_exec(
            "/usr/sbin/nft",
            &format!(
                "#!/bin/sh\nR={root}\nif [ \"$1\" = \"-f\" ]; then\n  body=$(cat)\n  printf 'LOAD\\n%s\\nEND\\n' \"$body\" >> $R/nft.log\n  case \"$body\" in *\"handle 41\"*) echo 'No such file or directory' >&2; exit 1;; esac\n  exit 0\nfi\necho \"CMD $*\" >> $R/nft.log\ncase \"$*\" in\n  \"-a list chain inet fw4 accept_to_wan\") if [ -f $R/listed ]; then cat $R/accept2.txt; else : > $R/listed; cat $R/accept.txt; fi;;\nesac\nexit 0\n"
            ),
        );
        sbx.write(
            "accept.txt",
            "table inet fw4 {\n\tchain accept_to_wan {\n\t\toifname \"rmnet_data0\" counter accept comment \"qm_native\" # handle 41\n\t}\n}\n",
        );
        sbx.write("accept2.txt", "table inet fw4 {\n\tchain accept_to_wan {\n\t}\n}\n");
        crate::paths::TEST_ENV
            .scope(sbx.env(), async {
                let mut nh = NativeHandles::new();
                let mut warns = Vec::new();
                apply_native_nat(&mut nh, "rmnet_data1", true, 1428, false, None, &mut warns).await;
                assert!(warns.is_empty(), "{warns:?}");
                let loads = nft_loads(&sbx);
                assert_eq!(loads.len(), 2, "one rejected transaction, one retry");
                assert!(loads[0].contains("delete rule inet fw4 accept_to_wan handle 41"));
                assert!(loads[1].contains("add table inet qm_native_nat"));
                assert!(loads[1].contains("masquerade"));
                assert!(!loads[1].contains("handle 41"));
                assert!(loads[1].contains("add rule inet fw4 accept_to_wan oifname \"rmnet_data1\""));
                let log = fs::read_to_string(sbx.root.join("nft.log")).unwrap();
                assert!(!log.contains("CMD delete"), "{log}");
                let st = nh.native_nat.clone().unwrap();
                assert!(st.nft_table && st.fw4_forward);
            })
            .await;

        // 2. The combined transaction keeps failing: table and forward rule go in as two
        //    loads, and the old table is replaced inside its own transaction instead of
        //    being deleted up front.
        let sbx = crate::paths::TestSandbox::new("dp_nat_split_fallback");
        sbx.write(firewall_nft::FIREWALL_CONFIG_PATH, r#"{"enabled":false}"#);
        fake_nft(&sbx, "qm_native_nat*accept_to_wan");
        sbx.write("accept.txt", "table inet fw4 {\n\tchain accept_to_wan {\n\t}\n}\n");
        crate::paths::TEST_ENV
            .scope(sbx.env(), async {
                let mut nh = NativeHandles::new();
                let mut warns = Vec::new();
                apply_native_nat(&mut nh, "rmnet_data1", true, 1428, false, None, &mut warns).await;
                assert!(warns.is_empty(), "{warns:?}");
                let loads = nft_loads(&sbx);
                assert_eq!(loads.len(), 3, "rejected transaction, table alone, forward rule alone: {loads:?}");
                assert!(loads[1].contains("add table inet qm_native_nat\ndelete table inet qm_native_nat\nadd table"));
                assert!(loads[1].contains("masquerade") && !loads[1].contains("fw4"));
                assert_eq!(
                    loads[2].trim(),
                    "add rule inet fw4 accept_to_wan oifname \"rmnet_data1\" counter accept comment \"qm_native\""
                );
                let log = fs::read_to_string(sbx.root.join("nft.log")).unwrap();
                assert!(!log.contains("CMD delete"), "no standalone table delete: {log}");
                let st = nh.native_nat.clone().unwrap();
                assert!(st.nft_table && st.fw4_forward);
            })
            .await;
    }

    #[tokio::test]
    async fn config_change_keeps_nat_in_place_for_the_atomic_refresh() {
        let sbx = crate::paths::TestSandbox::new("dp_cfg_keep_nat");
        sbx.write(firewall_nft::FIREWALL_CONFIG_PATH, r#"{"enabled":false}"#);
        fake_nft(&sbx, "@@never@@");
        sbx.write(
            "accept.txt",
            "table inet fw4 {\n\tchain accept_to_wan {\n\t\toifname \"rmnet_data1\" counter accept comment \"qm_native\" # handle 50\n\t}\n}\n",
        );
        crate::paths::TEST_ENV
            .scope(sbx.env(), async {
                assert!(native_nat_refresh_is_atomic());
                let cfg = DataplaneConfig::default();
                let mut nh = NativeHandles::new();
                let mut warns = Vec::new();
                apply_native_nat(&mut nh, "rmnet_data1", true, 1428, false, None, &mut warns).await;
                nh.last_applied_sig = Some(AppliedCfgSig::from(&cfg));
                nh.last_resolved_iface = Some("rmnet_data1".into());

                // Reconfiguration with the bearer up (ippt, manageDns, flowOffload, ...).
                teardown_ipa_and_dns(&mut nh, &cfg, false, true, &mut warns).await;
                let log = fs::read_to_string(sbx.root.join("nft.log")).unwrap();
                assert!(!log.contains("CMD delete"), "NAT and forward rule must stay until replaced: {log}");
                assert!(nh.native_nat.is_some());
                assert!(nh.last_applied_sig.is_none());
                // The re-apply (masquerade no longer wanted) replaces the table in one transaction.
                apply_native_nat(&mut nh, "rmnet_data1", false, 1428, false, None, &mut warns).await;
                let loads = nft_loads(&sbx);
                assert_eq!(loads.len(), 2);
                assert!(loads[1].contains("delete table inet qm_native_nat\nadd table inet qm_native_nat"));
                assert!(!loads[1].contains("masquerade"));
                assert!(!fs::read_to_string(sbx.root.join("nft.log")).unwrap().contains("CMD delete"));

                // Leaving native mode / losing the bearer really removes it.
                teardown_ipa_and_dns(&mut nh, &cfg, false, false, &mut warns).await;
                let log = fs::read_to_string(sbx.root.join("nft.log")).unwrap();
                assert!(log.contains("CMD delete table inet qm_native_nat"), "{log}");
                assert!(log.contains("CMD delete rule inet fw4 accept_to_wan handle 50"), "{log}");
                assert!(nh.native_nat.is_none());
                assert!(warns.is_empty(), "{warns:?}");
            })
            .await;
    }

    #[tokio::test(start_paused = true)]
    async fn liveness_races_both_targets_and_rechecks_failures_quickly() {
        let slow_fail = || async {
            tokio::time::sleep(Duration::from_secs(3)).await;
            false
        };
        let fast_ok = || async {
            tokio::time::sleep(Duration::from_millis(40)).await;
            true
        };
        let t0 = tokio::time::Instant::now();
        assert!(race_first_success(slow_fail(), fast_ok()).await);
        assert!(race_first_success(fast_ok(), slow_fail()).await);
        assert!(t0.elapsed() < Duration::from_millis(200), "a live target must not wait for the dead one");

        // Both dead: one timeout, not two back to back.
        let t1 = tokio::time::Instant::now();
        assert!(!race_first_success(slow_fail(), slow_fail()).await);
        assert!(t1.elapsed() < Duration::from_secs(4));

        assert_eq!(liveness_probe_interval_ms(false, false), 60_000);
        assert_eq!(liveness_probe_interval_ms(true, false), 5_000);
        assert_eq!(liveness_probe_interval_ms(false, true), 5_000);

        // Verdicts from a replaced or dropped session are ignored.
        assert_eq!(liveness_verdict_applies(Some(false), 3, 3, true), Some(false));
        assert_eq!(liveness_verdict_applies(Some(false), 2, 3, true), None);
        assert_eq!(liveness_verdict_applies(Some(false), 3, 3, false), None);
        assert_eq!(liveness_verdict_applies(None, 3, 3, true), None);

        let mut nh = NativeHandles::new();
        let stale = LivenessResult {
            v4: Some(false),
            v6: Some(false),
            v4_session: 9,
            v6_session: 9,
        };
        assert!(!fold_liveness_result(&mut nh, &stale, 1_000, true));
        assert_eq!((nh.v4_probe_failures, nh.v6_probe_failures), (0, 0));
        assert!(!nh.v4_zombie_pending && !nh.v6_zombie_pending);
    }

    #[test]
    fn passthrough_never_judges_the_session_by_ipv4() {
        let mut nh = NativeHandles::new();
        // Failures from before passthrough was switched on do not reconnect the session after it.
        for at in [0u64, 5_000, 61_000] {
            fold_liveness_verdicts(&mut nh, Some(false), None, 1_000 + at, false);
        }
        assert!(nh.v4_zombie_pending);
        forget_v4_verdicts(&mut nh);
        assert_eq!((nh.v4_usable, nh.v4_probe_failures, nh.v4_zombie_pending), (None, 0, false));
        // Not measured is not down: the session itself says whether IPv4 is there.
        assert_eq!(crate::ipc::resolve_wan_family_usable(nh.v4_usable, Some(true), true, true, true, 1), (1, 1));
    }

    #[test]
    fn short_outage_is_not_a_zombie_but_a_sustained_one_is() {
        let (fail, ok) = (Some(false), Some(true));

        // Modem carrying the house: probes fail at T+3, +8, +13 s (3 s timeout, 5 s retry
        // cadence). A 15 s radio stall produces three failures and must not reconnect.
        let mut nh = NativeHandles::new();
        let t0 = 500_000u64;
        for at in [3_000u64, 8_000, 13_000] {
            assert!(!fold_liveness_verdicts(&mut nh, fail, None, t0 + at, true), "failure at {at} ms");
        }
        assert_eq!(nh.v4_probe_failures, 3);
        assert_eq!(nh.v4_usable, Some(false));
        assert!(!nh.v4_zombie_pending, "a 15 s outage must not tear the bearer down");
        // The link recovers: the streak is forgotten.
        assert!(!fold_liveness_verdicts(&mut nh, ok, None, t0 + 18_000, true));
        assert_eq!((nh.v4_probe_failures, nh.v4_usable), (0, Some(true)));

        // A new outage that lasts: no verdict before the streak spans 30 s, one after.
        let t1 = t0 + 100_000;
        let mut at = 3_000u64;
        while at < 33_000 {
            assert!(!fold_liveness_verdicts(&mut nh, fail, None, t1 + at, true), "failure at {at} ms");
            at += 5_000;
        }
        assert!(!nh.v4_zombie_pending);
        assert!(fold_liveness_verdicts(&mut nh, fail, None, t1 + 33_000, true));
        assert!(nh.v4_zombie_pending && !nh.v6_zombie_pending);

        // Standby needs a 60 s streak; IPv6 is tracked on its own clock.
        let mut nh = NativeHandles::new();
        assert!(!fold_liveness_verdicts(&mut nh, ok, fail, t0 + 3_000, false));
        let mut at = 8_000u64;
        while at < 63_000 {
            assert!(!fold_liveness_verdicts(&mut nh, ok, fail, t0 + at, false), "standby failure at {at} ms");
            at += 5_000;
        }
        assert!(fold_liveness_verdicts(&mut nh, ok, fail, t0 + 63_000, false));
        assert!(nh.v6_zombie_pending && !nh.v4_zombie_pending);
        assert_eq!(nh.v4_probe_failures, 0);
        assert_eq!(liveness_zombie_min_streak_ms(true), 30_000);
        assert_eq!(liveness_zombie_min_streak_ms(false), 60_000);
        set_wds_family_usable(false, None);
        set_wds_family_usable(true, None);
    }

    #[test]
    fn netlink_drift_detects_external_changes_to_the_managed_interface() {
        let link = |up: bool| NetlinkLink {
            ifindex: 7,
            name: "rmnet_data1".into(),
            up,
            lower_up: up,
            mtu: 1428,
            kind: Some("rmnet".into()),
            rmnet_mux_id: Some(2),
            master_index: None,
        };
        let addr = |family: i32, address: &str, plen: u8| NetlinkAddr {
            ifindex: 7,
            family: family as u8,
            address: address.into(),
            prefix_len: plen,
            scope: 0,
        };
        let default = |family: i32, table: u32| NetlinkRoute {
            family: family as u8,
            dst: if family == libc::AF_INET { "0.0.0.0/0".into() } else { "::/0".into() },
            dst_len: 0,
            gateway: None,
            oif: Some(7),
            table,
            priority: None,
            ..Default::default()
        };
        let table = netlink::TABLE_MAIN;
        let links = vec![link(true)];
        let addrs = vec![
            addr(libc::AF_INET, "100.64.10.20", 29),
            addr(libc::AF_INET6, "2607:fb90:1234:5678::1", 64),
        ];
        let routes = vec![default(libc::AF_INET, table), default(libc::AF_INET6, table)];
        let v4 = Some("100.64.10.20");
        // Same address in a different textual form must still match.
        let v6 = Some("2607:fb90:1234:5678:0:0:0:1");

        let drift = |links: &[NetlinkLink], addrs: &[NetlinkAddr], routes: &[NetlinkRoute]| {
            native_netlink_drift(links, addrs, routes, "rmnet_data1", table, v4, v6)
        };
        assert_eq!(drift(&links, &addrs, &routes), None);
        // Nothing is expected for a family that is not connected.
        assert_eq!(native_netlink_drift(&links, &[], &[], "rmnet_data1", table, None, None), None);
        assert_eq!(native_netlink_drift(&[], &[], &[], "rmnet_data1", table, None, None), None);

        // The link itself: every connected family is affected.
        let d = drift(&[], &addrs, &routes).unwrap();
        assert!(d.reason.contains("disappeared") && d.v4 && d.v6);
        let d = drift(&[link(false)], &addrs, &routes).unwrap();
        assert!(d.reason.contains("set down") && d.v4 && d.v6);
        let d = native_netlink_drift(&[link(false)], &addrs, &routes, "rmnet_data1", table, v4, None).unwrap();
        assert!(d.v4 && !d.v6);

        // An address or route: only its own family is re-applied.
        let d = drift(&links, &addrs[1..], &routes).unwrap();
        assert!(d.reason.contains("IPv4 address") && d.v4 && !d.v6);
        let d = drift(&links, &addrs, &routes[1..]).unwrap();
        assert!(d.reason.contains("IPv4 default route") && d.v4 && !d.v6);
        let d = drift(&links, &addrs, &routes[..1]).unwrap();
        assert!(d.reason.contains("IPv6 default route") && !d.v4 && d.v6);
        let d = drift(&links, &addrs[..1], &routes).unwrap();
        assert!(d.reason.contains("IPv6 address") && !d.v4 && d.v6);
        let d = drift(&links, &addrs, &[]).unwrap();
        assert!(d.v4 && d.v6 && d.reason.contains("IPv4 default route") && d.reason.contains("IPv6 default route"));
        // A default route in another table does not count.
        let wrong_table = vec![default(libc::AF_INET, 100), default(libc::AF_INET6, table)];
        let d = drift(&links, &addrs, &wrong_table).unwrap();
        assert!(d.v4 && !d.v6);

        let mut nh = NativeHandles::new();
        assert_eq!(native_drift_needs_reapply(&mut nh, &[], &[], &[], 1_000), DriftCheck::Clean, "nothing applied yet");
        assert_eq!(drift_recheck_due_in(0, 5_000), None);
        assert_eq!(drift_recheck_due_in(20_000, 5_000), Some(Duration::from_millis(15_000)));
        assert_eq!(drift_recheck_due_in(20_000, 25_000), Some(Duration::ZERO));
    }

    #[test]
    fn rate_limited_netlink_drift_is_deferred_and_repaired_per_family() {
        let v4_route = || {
            Some(NetlinkDrift {
                reason: "IPv4 default route via rmnet_data1 missing".into(),
                v4: true,
                v6: false,
            })
        };
        let mut nh = NativeHandles::new();
        let t0 = 1_000_000u64;
        assert_eq!(rate_limit_drift(&mut nh, None, t0), DriftCheck::Clean);

        // First removal of the IPv4 default route: repaired at once, IPv4 only.
        let check = rate_limit_drift(&mut nh, v4_route(), t0);
        assert!(matches!(check, DriftCheck::Reapply(ref r) if r.contains("IPv4 default route")), "{check:?}");
        assert!(nh.force_reapply_v4 && !nh.force_reapply_v6, "the healthy family must be left alone");
        assert_eq!((nh.netlink_drift_reapplies, nh.drift_recheck_at_ms), (1, 0));
        nh.force_reapply_v4 = false;

        // Removed again 4 s later: inside the rate limit, so deferred, not dropped.
        assert_eq!(rate_limit_drift(&mut nh, v4_route(), t0 + 4_000), DriftCheck::Deferred);
        assert!(!nh.force_reapply_v4 && !nh.force_reapply_v6);
        assert_eq!(nh.netlink_drift_reapplies, 1);
        assert_eq!(nh.drift_recheck_at_ms, t0 + DRIFT_REAPPLY_MIN_INTERVAL_MS);
        assert_eq!(
            drift_recheck_due_in(nh.drift_recheck_at_ms, t0 + 4_000),
            Some(Duration::from_millis(11_000)),
            "the wait loop must wake when the limit expires"
        );

        // At that deadline the drift is still there: it is repaired now.
        let check = rate_limit_drift(&mut nh, v4_route(), t0 + DRIFT_REAPPLY_MIN_INTERVAL_MS);
        assert!(matches!(check, DriftCheck::Reapply(_)), "{check:?}");
        assert!(nh.force_reapply_v4 && !nh.force_reapply_v6);
        assert_eq!((nh.netlink_drift_reapplies, nh.drift_recheck_at_ms), (2, 0));

        // A deferred drift that healed by itself clears the deadline.
        nh.force_reapply_v4 = false;
        let v6_addr = Some(NetlinkDrift {
            reason: "IPv6 address missing".into(),
            v4: false,
            v6: true,
        });
        assert_eq!(rate_limit_drift(&mut nh, v6_addr, t0 + 16_000), DriftCheck::Deferred);
        assert_ne!(nh.drift_recheck_at_ms, 0);
        assert_eq!(rate_limit_drift(&mut nh, None, t0 + 17_000), DriftCheck::Clean);
        assert_eq!(nh.drift_recheck_at_ms, 0);
        assert!(!nh.force_reapply_v4 && !nh.force_reapply_v6);
    }

    #[test]
    fn native_proc_walk_is_eager_after_start_then_once_a_minute() {
        // Nothing cached: always walk.
        assert!(native_proc_scan_due(100, false));
        // The first passes (late-starting vendor daemons) all walk.
        for tick in 1..=NATIVE_PROC_SCAN_EAGER_TICKS {
            assert!(native_proc_scan_due(tick, true), "tick {tick}");
        }
        // Afterwards one pass in four.
        let later: Vec<u64> = (9..=20).filter(|t| native_proc_scan_due(*t, true)).collect();
        assert_eq!(later, vec![9, 13, 17]);
    }

    #[test]
    fn kernel_telemetry_is_collected_every_pass_only_while_watched() {
        assert!((1..=12).all(|t| kernel_telemetry_due(t, true, true)));
        assert!(kernel_telemetry_due(2, false, false));
        let idle: Vec<u64> = (1..=12).filter(|t| kernel_telemetry_due(*t, false, true)).collect();
        assert_eq!(idle, vec![1, 5, 9]);
    }

    #[test]
    fn vendor_daemons_are_looked_for_among_new_pids_between_full_walks() {
        let sbx = crate::paths::TestSandbox::new("comm-scan-window");
        let targets = ["ipacm", "QCMAP_ConnectionManager", "netmgrd"];
        sbx.write("/proc/1/comm", "procd\n");
        sbx.write("/proc/900/comm", "netmgrd\n");
        sbx.write("/proc/loadavg", "0.00 0.00 0.00 1/200 1000\n");
        let t0 = Instant::now();
        let mut scan = CommScan::new();
        assert_eq!(scan.present(&targets, t0), [false, false, true]);

        // Nothing was started since: no walk. (An entry at an old PID that a
        // walk would have found shows there was none.)
        sbx.write("/proc/50/comm", "ipacm\n");
        assert_eq!(scan.present(&targets, t0 + Duration::from_secs(15)), [false, false, true]);

        // Started since, with the 15-character kernel name: found.
        sbx.write("/proc/1004/comm", "QCMAP_Connectio\n");
        sbx.write("/proc/loadavg", "0.00 0.00 0.00 1/201 1004\n");
        assert_eq!(scan.present(&targets, t0 + Duration::from_secs(30)), [false, true, true]);

        // A known process that went away: everything is walked again, which
        // also finds the old-PID one.
        std::fs::remove_dir_all(sbx.root.join("proc/900")).unwrap();
        assert_eq!(scan.present(&targets, t0 + Duration::from_secs(45)), [true, true, false]);

        // The full walk also returns on its period.
        sbx.write("/proc/60/comm", "netmgrd\n");
        assert_eq!(scan.present(&targets, t0 + Duration::from_secs(60)), [true, true, false]);
        assert_eq!(
            scan.present(&targets, t0 + Duration::from_secs(45) + COMM_FULL_RESCAN),
            [true, true, true]
        );

        // Other names asked for, or no /proc/loadavg: a full walk each time.
        assert_eq!(scan.present(&["procd"], t0), [true]);
        std::fs::remove_file(sbx.root.join("proc/loadavg")).unwrap();
        sbx.write("/proc/61/comm", "ipacm\n");
        std::fs::remove_dir_all(sbx.root.join("proc/50")).unwrap();
        let mut scan = CommScan::new();
        assert_eq!(scan.present(&targets, t0), [true, true, true]);
        std::fs::remove_dir_all(sbx.root.join("proc/61")).unwrap();
        assert_eq!(scan.present(&targets, t0), [false, true, true]);
    }

    #[test]
    fn parses_rtk8125b_ipa_eth_stats_tables_and_sfe_auto_fallback() {
        let stats = concat!(
            "IPA_CLIENT_RTK_ETHERNET_CONS_RingUtilCount: 4200\n",
            "IPA_CLIENT_RTK_ETHERNET_PROD_RingUtilCount = 3100\n",
        );
        assert_eq!(parse_ipa_eth_stats(stats), (Some(4200), Some(3100)));
        assert_eq!(parse_ipa_eth_stats("empty"), (None, None));

        // Legacy ip4_rt / ip4_nat table dump files are intentionally never read on SDX75
        // (reading them floods dmesg and returns 0 bytes). Offload state comes from hw_stats/tethering.

        // Fail-closed hardware guard: SFE must be refused whenever /sys/module/ipa_clientsm
        // exists or /sys/kernel/debug/ipa/eth/status has an active Ethernet pipe, even when
        // preserve_ipa_offload and ippt are both false.
        let sbx_mod = crate::paths::TestSandbox::new("ipa_clientsm_sfe_guard");
        sbx_mod.write("/sys/module/ipa_clientsm/refcnt", "1\n");
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(crate::paths::TEST_ENV.scope(sbx_mod.env(), async {
            assert!(ipa_clientsm_or_eth_pipe_active());
            let w = sfe_mutual_exclusion_warning(false, false);
            assert!(w.as_deref().is_some_and(|s| s.contains("ipa_clientsm")), "{w:?}");
            let warns = reconcile_sfe_fastpath_with_guard(true, false, false, false).await;
            assert!(warns.iter().any(|s| s.contains("ipa_clientsm")), "{warns:?}");
        }));

        // Sandbox telemetry collection without IOSS (SDX75 RTK8125B debugfs layout).
        let sbx = crate::paths::TestSandbox::new("ipa_rtk8125b_stats");
        sbx.write("/sys/kernel/debug/ipa/eth/status", "protocol|instance\nRTK8125B|0\n");
        sbx.write(
            "/sys/kernel/debug/ipa/eth/rtk_stats",
            "IPA_CLIENT_RTK_ETHERNET_CONS_RingUtilCount: 0\nIPA_CLIENT_RTK_ETHERNET_PROD_RingUtilCount: 0\n",
        );
        sbx.write("/proc/modules", "shortcut_fe_cm 16384 0 - Live 0x0\n");

        rt.block_on(crate::paths::TEST_ENV.scope(sbx.env(), async {
            assert!(ipa_clientsm_or_eth_pipe_active());
            assert!(sfe_mutual_exclusion_warning(false, false).is_some());
            let k = collect_kernel_telemetry(KernelTuningProfile::Default, Vec::new(), Some("rmnet_data0"));
            assert_eq!(k.ipa_offload.eth_offload_driver.as_deref(), Some("RTK8125B"));
            assert_eq!(k.ipa_offload.ipa_eth_cons_ring_util, Some(0));
            assert_eq!(k.ipa_offload.ipa_eth_prod_ring_util, Some(0));
            assert_eq!(k.ipa_offload.eth_hardware_offload_pct, None);
            assert_eq!(k.ipa_offload.hw_offload_mode, "sfe");
            assert_eq!(k.ipa_offload.ipa_state, "sw_flowtable");
            assert!(is_sfe_loaded());
        }));
    }

    #[test]
    fn detects_redundant_legacy_filter_tables_and_prunes_legacy_fw4_alg_helpers() {
        let fw4_with_guard = "table inet fw4 {\n\tchain cellcore_ssh_wan_guard { }\n}\n";
        let legacy_only_wan_guard = concat!(
            "table ip filter {\n",
            "\tchain INPUT {\n",
            "\t\ttype filter hook input priority filter; policy accept;\n",
            "\t\tiifname \"rmnet_data*\" tcp dport { 22, 80, 443 } drop\n",
            "\t\tiifname \"wwan*\" tcp dport 22 drop\n",
            "\t}\n",
            "}\n",
        );
        let legacy_with_qcmap_and_mgw1 = concat!(
            "table ip filter {\n",
            "\tchain INPUT {\n",
            "\t\ttype filter hook input priority filter; policy accept;\n",
            "\t\tiifname \"rmnet_data*\" tcp dport 22 drop\n",
            "\t}\n",
            "\tchain QCMAP_FORWARD {\n",
            "\t}\n",
            "\tchain MGW1_WAN_IN {\n",
            "\t}\n",
            "}\n",
        );
        assert_eq!(
            detect_redundant_legacy_filter_tables(
                fw4_with_guard,
                Some(legacy_only_wan_guard),
                Some(legacy_only_wan_guard),
            ),
            (true, true)
        );
        assert_eq!(
            detect_redundant_legacy_filter_tables(
                fw4_with_guard,
                Some(legacy_with_qcmap_and_mgw1),
                Some(legacy_only_wan_guard),
            ),
            (false, true),
            "must never delete table ip filter when QCMAP_FORWARD / MGW1_WAN_IN chains exist"
        );
        assert_eq!(
            detect_redundant_legacy_filter_tables(
                "table inet fw4 { }",
                Some(legacy_only_wan_guard),
                Some(legacy_only_wan_guard),
            ),
            (false, false)
        );

        let helper_chain = concat!(
            "table inet fw4 {\n",
            "\tchain helper {\n",
            "\t\tudp dport 69 ct helper set \"tftp\" # handle 11\n",
            "\t\ttcp dport 6667 ct helper set \"irc\" # handle 12\n",
            "\t\ttcp dport 1720 ct helper set \"Q.931\" # handle 13\n",
            "\t\tudp dport 1719 ct helper set \"RAS\" # handle 14\n",
            "\t\ttcp dport 6566 ct helper set \"sane\" # handle 15\n",
            "\t\tudp dport 137 ct helper set \"netbios-ns\" # handle 16\n",
            "\t\tudp dport 10080 ct helper set \"amanda\" # handle 17\n",
            "\t\ttcp dport 21 ct helper set \"ftp\" # handle 18\n",
            "\t}\n",
            "}\n",
        );
        let handles = extract_legacy_alg_ct_helper_handles(helper_chain);
        assert_eq!(handles, vec![11, 12, 13, 14, 15, 16, 17]);
        let ops = build_prune_legacy_alg_ops("helper", &handles);
        assert!(ops.contains("delete rule inet fw4 helper handle 11\n"));
        assert!(!ops.contains("handle 18"));
    }

    #[tokio::test]
    async fn native_dmz_ippt_netmask_initial_odhcpd_reload_and_qrtr_radio_snapshot() {
        // Routed DMZ validation & nft script generation
        assert_eq!(validate_dmz_ip("192.168.224.2").unwrap(), Ipv4Addr::new(192, 168, 224, 2));
        for bad in ["", "not-an-ip", "0.0.0.0", "127.0.0.1", "224.0.0.1", "255.255.255.255", "169.254.1.1"] {
            assert!(validate_dmz_ip(bad).is_err(), "{bad}");
        }
        let dmz_script = build_native_nat_nft_script_with_dmz(
            "rmnet_data0",
            true,
            1428,
            false,
            NatTableMode::Recreate,
            Some(Ipv4Addr::new(192, 168, 224, 2)),
        )
        .unwrap();
        assert!(dmz_script.contains("prerouting iifname \"rmnet_data0\" meta nfproto ipv4 dnat ip to 192.168.224.2"));
        assert!(dmz_script.contains("forward iifname \"rmnet_data0\" ip daddr 192.168.224.2 ct state new,established,related accept"));

        // IPPT dnsmasq config includes explicit /32 netmask
        let ippt_conf = build_ippt_dnsmasq_conf(
            "aa:bb:cc:dd:ee:ff",
            Ipv4Addr::new(100, 64, 1, 2),
            Some(Ipv4Addr::new(100, 64, 1, 1)),
        )
        .unwrap();
        assert!(ippt_conf.contains("dhcp-option=tag:cellcore_ippt,option:netmask,255.255.255.255"));

        // Initial Native IPv6 attach (`prev_v6_key = None`, `v6_changed = true`) reloads odhcpd
        let sbx = crate::paths::TestSandbox::new("dp_odhcpd_init");
        let log_file = sbx.root.join("odhcpd.log");
        sbx.write_exec(
            "/etc/init.d/odhcpd",
            &format!("#!/bin/sh\necho \"$*\" >> {}\nexit 0\n", log_file.display()),
        );
        crate::paths::TEST_ENV
            .scope(sbx.env(), async {
                flush_stale_wan_conntrack_and_reload_odhcpd(None, false, None, None, true).await;
                let log = fs::read_to_string(&log_file).unwrap_or_default();
                assert!(log.contains("reload"), "expected odhcpd reload on initial IPv6 attach, got {log:?}");
            })
            .await;

        // QrtrRadioSnapshot synthesis from QMI DMS/UIM/NAS
        let sys = crate::qmi::nas::SysInfoSnapshot {
            nr5g_srv_status: Some(2),
            nr5g_ps_attached: true,
            registered: true,
            rat: "NR5G-SA",
            ..Default::default()
        };
        let sig = crate::qmi::nas::SignalInfoSnapshot {
            nr5g_rsrp_dbm: Some(-89),
            nr5g_rsrq_db: Some(-11),
            nr5g_snr_db: Some(21.5),
            ..Default::default()
        };
        let bands = vec![crate::qmi::nas::RfBandEntry {
            radio_if: 0x0C,
            band: 41,
            arfcn: 520110,
            bandwidth_raw: Some(100),
        }];
        let radio = build_qrtr_radio_snapshot(
            12345,
            true,
            Some("online"),
            None,
            Some(&sys),
            Some(&sig),
            &bands,
        );
        assert_eq!(radio.updated_at_ms, 12345);
        assert!(radio.available && radio.registered);
        assert_eq!(radio.rat.as_deref(), Some("NR5G-SA"));
        assert_eq!(radio.rsrp_dbm, Some(-89));
        assert_eq!(radio.rsrq_db, Some(-11));
        assert_eq!(radio.sinr_db, Some(21.5));
        assert_eq!(radio.band.as_deref(), Some("n41"));
        assert_eq!(radio.arfcn, Some(520110));
    }

    #[test]
    fn cellcore_firewall_downward_only_mss_ipv4_only_masquerade_and_unified_ippt() {
        // Explicit MSS ceiling calculation (downward-only, never upward-clamping)
        assert_eq!(firewall_nft::compute_mss_ceilings(None), (1432, 1412));
        assert_eq!(firewall_nft::compute_mss_ceilings(Some(1500)), (1432, 1412));
        assert_eq!(firewall_nft::compute_mss_ceilings(Some(1428)), (1388, 1368));
        assert_eq!(firewall_nft::compute_mss_ceilings(Some(1492)), (1452, 1432));
        assert_eq!(firewall_nft::compute_mss_ceilings(Some(1499)), (1452, 1432));
        assert_eq!(firewall_nft::compute_mss_ceilings(Some(1280)), (1240, 1220));
        assert_eq!(firewall_nft::compute_mss_ceilings(Some(900)), (1240, 1220));

        let cfg = firewall_nft::FirewallConfig::default();
        // Default / 1500 MTU -> mss4=1432, mss6=1412; 1492 MTU -> mss4=1452, mss6=1432.
        // Because every clamp rule matches `tcp option maxseg size > {mss}`, a SYN with
        // Route10 MSS 1420 (or VPN MSS 1340) is NEVER inflated upward!
        for (wan_mtu, want_mss4, want_mss6) in [
            (None, 1432u16, 1412u16),
            (Some(1500), 1432, 1412),
            (Some(1492), 1452, 1432),
            (Some(1428), 1388, 1368),
        ] {
            let ruleset = firewall_nft::render_nft_ruleset(
                &cfg,
                firewall_nft::ApplyRuntimeContext {
                    ippt_active: false,
                    ipa_offload_active: false,
                    wan_mtu,
                    ..Default::default()
                },
            );
            assert!(!ruleset.contains("set rt mtu"), "must not use upward-clamping set rt mtu: {ruleset}");
            for dir in ["oifname", "iifname"] {
                let v4_rule = format!(
                    "{dir} {{ \"rmnet_data*\", \"wwan*\", \"ccmni*\", \"usb_rmnet*\", \"clat*\" }} meta nfproto ipv4 tcp flags syn / syn,rst tcp option maxseg size > {want_mss4} tcp option maxseg size set {want_mss4}"
                );
                let v6_rule = format!(
                    "{dir} {{ \"rmnet_data*\", \"wwan*\", \"ccmni*\", \"usb_rmnet*\", \"clat*\" }} meta nfproto ipv6 tcp flags syn / syn,rst tcp option maxseg size > {want_mss6} tcp option maxseg size set {want_mss6}"
                );
                assert!(ruleset.contains(&v4_rule), "missing v4 downward clamp ({wan_mtu:?}): {ruleset}");
                assert!(ruleset.contains(&v6_rule), "missing v6 downward clamp ({wan_mtu:?}): {ruleset}");
            }
            // Verify strict IPv4-only masquerade (zero unscoped IPv6 NAT66)
            let masq_lines: Vec<&str> = ruleset.lines().filter(|l| l.contains("masquerade")).collect();
            assert_eq!(masq_lines.len(), 1);
            assert!(
                masq_lines[0].contains("meta nfproto ipv4 masquerade comment \"cellcore:wan-masquerade\""),
                "masquerade must be strictly IPv4-only: {}",
                masq_lines[0]
            );
        }

        // Unified IPPT detection (dataplane.json OR network.json) + live WAN MTU from /sys/class/net
        let sbx = crate::paths::TestSandbox::new("fw_rt_ctx");
        sbx.write("/sys/class/net/rmnet_data0/operstate", "down\n");
        sbx.write("/sys/class/net/rmnet_data0/carrier", "0\n");
        sbx.write("/sys/class/net/rmnet_data0/mtu", "1280\n");
        sbx.write("/sys/class/net/rmnet_data1/operstate", "unknown\n");
        sbx.write("/sys/class/net/rmnet_data1/flags", "0x10d1\n");
        sbx.write("/sys/class/net/rmnet_data1/carrier", "1\n");
        sbx.write("/sys/class/net/rmnet_data1/mtu", "1428\n");
        sbx.write(
            dhcp_lan::NETWORK_CONFIG_PATH,
            r#"{"ippt":{"enabled":true,"mac":"auto","leaseSecs":90}}"#,
        );
        crate::paths::TEST_ENV.sync_scope(sbx.env(), || {
            let rt = firewall_nft::current_runtime_context();
            assert!(rt.ippt_active, "network.json ippt.enabled must activate unified ippt_active");
            assert_eq!(rt.wan_mtu, Some(1428), "must read active UP+carrier cellular MTU and ignore down iface");
        });
    }

    #[tokio::test]
    async fn apply_native_nat_delegates_to_cellcore_and_deletes_stale_qm_native_nat() {
        let sbx = crate::paths::TestSandbox::new("dp_nat_cellcore_delegate");
        let root = sbx.root.display().to_string();
        let nft_script = format!(
            "#!/bin/sh\nR={root}\nif [ \"$1\" = \"-c\" ] && [ \"$2\" = \"-f\" ]; then\n  cat >/dev/null\n  echo \"DRYRUN\" >> $R/nft.log\n  exit 0\nfi\nif [ \"$1\" = \"-f\" ]; then\n  body=$(cat)\n  printf 'LOAD\\n%s\\nEND\\n' \"$body\" >> $R/nft.log\n  : > $R/cellcore_loaded\n  exit 0\nfi\necho \"CMD $*\" >> $R/nft.log\ncase \"$*\" in\n  \"list tables\") echo \"table inet cellcore\";;\n  \"list table inet cellcore\") [ -f $R/cellcore_loaded ] || exit 1;;\nesac\nexit 0\n"
        );
        sbx.write_exec("/usr/sbin/nft", &nft_script);
        sbx.write_exec("/bin/nft", &nft_script);
        // Default firewall.json has enabled=true -> apply_native_nat delegates to firewall_nft,
        // which takes the DMZ host from its own settings.
        sbx.write(firewall_nft::FIREWALL_CONFIG_PATH, r#"{"dmzIp":"192.168.1.50"}"#);
        crate::paths::TEST_ENV
            .scope(sbx.env(), async {
                let mut nh = NativeHandles::new();
                let mut warns = Vec::new();
                apply_native_nat(
                    &mut nh,
                    "rmnet_data1",
                    true,
                    1428,
                    false,
                    Some(Ipv4Addr::new(192, 168, 1, 50)),
                    &mut warns,
                )
                .await;
                assert!(warns.is_empty(), "{warns:?}");
                let st = nh.native_nat.as_ref().unwrap();
                assert!(st.cellcore_table && !st.nft_table && !st.fw4_forward);
                assert_eq!(st.link_mtu, 1428);

                let log = fs::read_to_string(sbx.root.join("nft.log")).unwrap();
                assert!(log.contains("CMD delete table inet qm_native_nat"), "{log}");
                let loads = nft_loads(&sbx);
                assert_eq!(loads.len(), 1);
                assert!(loads[0].contains("table inet cellcore"), "{}", loads[0]);
                assert!(!loads[0].contains("qm_native_nat"), "{}", loads[0]);
                assert!(loads[0].contains("maxseg size > 1388 tcp option maxseg size set 1388"), "{}", loads[0]);
                assert!(loads[0].contains("meta nfproto ipv4 masquerade"), "{}", loads[0]);
                assert!(loads[0].contains("dnat ip to 192.168.1.50 comment \"cellcore:dmz\""), "{}", loads[0]);

                // Heal is a no-op while `table inet cellcore` is present and MTU/DMZ unchanged.
                assert!(
                    !heal_native_firewall_if_needed(
                        &mut nh,
                        "rmnet_data1",
                        true,
                        1428,
                        false,
                        Some(Ipv4Addr::new(192, 168, 1, 50)),
                        &mut warns,
                    )
                    .await
                );
                assert_eq!(nft_loads(&sbx).len(), 1);
            })
            .await;
    }

    #[tokio::test]
    async fn v7_02_reconnect_queue_coalescing_and_aba_context_retirement() {
        let mut cfg = DataplaneConfig {
            mode: DataplaneMode::Native,
            ..Default::default()
        };
        let mut q = ReconnectQueue::for_config(&cfg);
        // Coalesce v4 + v6 within same epoch.
        let rx1 = q.enqueue(ReconnectFamilies::parse("ipv4"), 1, &cfg);
        let rx2 = q.enqueue(ReconnectFamilies::parse("ipv6"), 1, &cfg);
        assert!(rx1.same_channel(&rx2));
        assert_eq!(q.queued.as_ref().unwrap().families.as_str(), "all");

        // Running pass separates cleanly from subsequent queued batch.
        let (b1, fam1) = q.take_next_for_run(1, 1, &cfg).unwrap();
        assert_eq!(fam1.as_str(), "all");
        let rx_next = q.enqueue(ReconnectFamilies::parse("ipv4"), 1, &cfg);
        assert!(!rx1.same_channel(&rx_next));
        assert_eq!(*rx1.borrow(), ReconnectProgress::Running);
        assert_eq!(*rx_next.borrow(), ReconnectProgress::Queued);
        q.finish_running(b1, 1, 1, ReconnectProgress::Completed);
        assert_eq!(*rx1.borrow(), ReconnectProgress::Completed);
        assert_eq!(*rx_next.borrow(), ReconnectProgress::Queued);

        // DNS management change alone does NOT retire queued work.
        cfg.manage_dns = !cfg.manage_dns;
        q.sync_context(1, &cfg);
        assert_eq!(*rx_next.borrow(), ReconnectProgress::Queued);

        // A -> B -> A reversal retires queued work even though config returned to Native.
        let orig = cfg.clone();
        cfg.mode = DataplaneMode::Coexist;
        q.sync_context(1, &cfg);
        assert_eq!(*rx_next.borrow(), ReconnectProgress::Retired);
        cfg.mode = orig.mode;
        q.sync_context(1, &cfg);
        assert!(q.queued.is_none());

        // Each of the 11+ bearer fields retires queued work when changed.
        let mutations: Vec<fn(&mut DataplaneConfig)> = vec![
            |c| c.iface = "rmnet_data9".into(),
            |c| c.mux_id = 9,
            |c| c.ep_type = 9,
            |c| c.ep_iface_id = 9,
            |c| c.profile_index = 9,
            |c| c.ip_family = IpFamily::Ipv4,
            |c| c.route_table = 250,
            |c| c.ippt = true,
            |c| c.ippt_mac = Some("02:00:00:00:00:02".into()),
            |c| c.ippt_dev_type = "eth1".into(),
            |c| c.ippt_skip_nat = false,
            |c| c.ippt_vlan = 100,
            |c| c.dmz_ip = Some("192.168.1.99".into()),
        ];
        for mutate in mutations {
            let rx_m = q.enqueue(ReconnectFamilies::parse("all"), 1, &orig);
            let mut changed = orig.clone();
            mutate(&mut changed);
            q.sync_context(1, &changed);
            assert_eq!(*rx_m.borrow(), ReconnectProgress::Retired);
        }

        // Mismatched SIM/supervisor retires running batch under lock.
        let (b2, _) = {
            let _ = q.enqueue(ReconnectFamilies::parse("all"), 1, &orig);
            q.take_next_for_run(1, 1, &orig).unwrap()
        };
        q.finish_running(b2, 1, 2, ReconnectProgress::Completed);
        assert!(q.running.is_none());
    }

    #[test]
    fn v7_02_qrtr_service_identity_and_rpc_deadline_cancellation() {
        use crate::qmi::qrtr::{BusState, QrtrBusEvent, QrtrCtrlPkt, apply_ctrl_pkt, CMD_NEW_SERVER};
        let mut st = BusState::new(1, 0);
        let pkt1 = QrtrCtrlPkt { cmd: CMD_NEW_SERVER, service: SVC_WDS, version: 1, instance: 1, node: 0, port: 500 };
        let pkt2_same = QrtrCtrlPkt { cmd: CMD_NEW_SERVER, service: SVC_WDS, version: 1, instance: 1, node: 0, port: 500 };
        let pkt3_replaced = QrtrCtrlPkt { cmd: CMD_NEW_SERVER, service: SVC_WDS, version: 1, instance: 1, node: 0, port: 501 };

        assert!(matches!(apply_ctrl_pkt(&mut st, &pkt1, 100), Some(QrtrBusEvent::ServiceAdded(_))));
        // Identical re-announcement without withdrawal preserves live client (not ServiceReplaced).
        assert!(matches!(apply_ctrl_pkt(&mut st, &pkt2_same, 101), Some(QrtrBusEvent::ServiceAdded(_))));
        // Different port without withdrawal emits ServiceReplaced to invalidate stale client sockets.
        assert!(matches!(apply_ctrl_pkt(&mut st, &pkt3_replaced, 102), Some(QrtrBusEvent::ServiceReplaced { .. })));
    }

    #[tokio::test]
    async fn v7_02_multipdn_object_only_and_slices_firewall_pending() {
        let sbx = crate::paths::TestSandbox::new("v702-multipdn-slices");
        crate::paths::TEST_ENV
            .scope(sbx.env(), async {
                let slices_path = sbx.root.join("etc/cellcore/slices.json");
                std::fs::create_dir_all(slices_path.parent().unwrap()).unwrap();
                // Positional array rejected.
                std::fs::write(&slices_path, br#"[["s1","Slice 1",true]]"#).unwrap();
                assert!(multipdn::load_slices_config_checked().is_err());
                // Object containing positional array slice entry rejected.
                std::fs::write(&slices_path, br#"{"slices":[["s1"]]}"#).unwrap();
                assert!(multipdn::load_slices_config_checked().is_err());

                // Unreadable / corrupt config error is distinct from empty removal.
                std::fs::write(&slices_path, b"{bad json").unwrap();
                assert!(multipdn::load_slices_config_checked().is_err());

                // Valid config blocked when slices-firewall.pending exists.
                let cfg = multipdn::PdnSlicesConfig { slices: vec![multipdn::PdnSliceConfig {
                    id: "iot".into(),
                    name: "IoT".into(),
                    enabled: true,
                    profile_index: 2,
                    ip_family: "ipv4".into(),
                    mux_id: 2,
                    vlan_id: 20,
                    parent_iface: "eth0".into(),
                    forwarding_mode: "nat".into(),
                    ippt_mac: None,
                    subnet_cidr: Some("10.200.20.1/24".into()),
                }] };
                multipdn::save_slices_config(&cfg).unwrap();
                let pending = sbx.root.join("etc/cellcore/slices-firewall.pending");
                std::fs::write(&pending, b"1\n").unwrap();
                assert!(multipdn::slices_firewall_pending());
                assert!(multipdn::reconcile_from_disk().await.is_err());
            })
            .await;
    }
