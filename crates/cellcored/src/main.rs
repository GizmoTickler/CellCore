mod acme;
mod admin;
mod appbackup;
mod assurance;
mod at_recovery;
mod atguard;
mod audit;
mod auth;
mod cli;
mod dataplane;
mod esim;
mod firmware_ab;
mod hal;
mod handlers;
mod hardening;
mod http;
mod legacy_uci_import;
mod mbn_trial;
mod ipc;
mod netlink;
mod obs;
mod ota;
mod overlay;
mod parsers;
mod paths;
mod proc_exec;
mod profiles;
mod qmi;
mod reconcile;
mod revert;
mod safemode;
mod secroutes;
mod smd;
mod sms;
mod speedtest;
mod sshd;
mod state;
mod telemetry;
mod timesync;
mod tokens;
mod totp;
mod tower_finder;
mod tz;
#[cfg(test)]
mod fakeat;
mod radio;
mod safety;
mod radio_tuning;
#[cfg(test)]
mod validation_tests;
mod vpn;

use std::{
    collections::VecDeque,
    env,
    fs,
    net::SocketAddr,
    path::{Path, PathBuf},
    process,
    sync::Arc,
};

use tokio::sync::{Mutex, RwLock, broadcast, mpsc};

use crate::{
    auth::{AuthStore, SESSION_DIR},
    reconcile::run_boot_reconcile,
    smd::SmdClient,
    speedtest::SPEEDTEST_HISTORY_PATH,
    state::{
        AntennaAlignState, AppState, ETC_QM_DIR, LinkWatchRuntime, MemoryTelemetry, ModemSecrets,
        ModemSnapshot, SystemInternals, TMP_QM_DIR, TrafficRuntime, UptimeTelemetry,
        load_json_or_default, load_settings_from_uci_and_disk,
    },
    telemetry::{
        flush_persistent_state, load_initial_data_usage,
        spawn_background_tasks, spawn_liveness_watchdog,
    },
};

fn parse_addrs(raw: &str) -> Vec<SocketAddr> {
    raw.split(',')
        .filter_map(|s| s.trim().parse::<SocketAddr>().ok())
        .collect()
}

fn format_listen_addrs_with_extra(
    primary: Option<std::net::Ipv4Addr>,
    extra: &[std::net::Ipv4Addr],
    port: u16,
) -> Vec<SocketAddr> {
    let mut out = Vec::new();
    if let Some(ip) = primary
        && !ip.is_loopback()
        && !ip.is_unspecified()
    {
        out.push(SocketAddr::from((ip, port)));
    }
    let lo = SocketAddr::from(([127, 0, 0, 1], port));
    if !out.contains(&lo) {
        out.push(lo);
    }
    for &e in extra {
        let sa = SocketAddr::from((e, port));
        if !e.is_unspecified() && !out.contains(&sa) {
            out.push(sa);
        }
    }
    out
}

fn detect_lan_ipv4_with_retry<F>(
    mut detect: F,
    max_attempts: usize,
    delay: std::time::Duration,
) -> Option<std::net::Ipv4Addr>
where
    F: FnMut() -> Option<std::net::Ipv4Addr>,
{
    let attempts = max_attempts.max(1);
    for i in 0..attempts {
        if let Some(ip) = detect()
            && !ip.is_loopback()
            && !ip.is_unspecified()
        {
            return Some(ip);
        }
        if i + 1 < attempts {
            std::thread::sleep(delay);
        }
    }
    None
}

#[cfg(test)]
fn format_listen_addrs(primary: Option<std::net::Ipv4Addr>, port: u16) -> Vec<SocketAddr> {
    format_listen_addrs_with_extra(primary, &[], port)
}

fn extract_loopback_mgmt_ipv4s(
    links: &[netlink::NetlinkLink],
    addrs: &[netlink::NetlinkAddr],
) -> Vec<std::net::Ipv4Addr> {
    let Some(lo_idx) = links.iter().find(|l| l.name == "lo").map(|l| l.ifindex) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for a in addrs {
        if a.ifindex != lo_idx || a.family != libc::AF_INET as u8 || a.prefix_len != 32 {
            continue;
        }
        if let Ok(ip) = a.address.parse::<std::net::Ipv4Addr>() {
            let [o0, o1, _, _] = ip.octets();
            if o0 == 10 && o1 == 254 && !out.contains(&ip) {
                out.push(ip);
            }
        }
    }
    out.sort();
    out
}

fn detect_loopback_mgmt_ipv4s() -> Vec<std::net::Ipv4Addr> {
    let (Ok(links), Ok(addrs)) = (netlink::list_links(), netlink::list_addrs()) else {
        return Vec::new();
    };
    extract_loopback_mgmt_ipv4s(&links, &addrs)
}

fn detect_lan_ipv4() -> Option<std::net::Ipv4Addr> {
    netlink::get_iface_ipv4("br-lan")
        .or_else(|| netlink::get_iface_ipv4("eth0"))
        .or_else(|| {
            dataplane::dhcp_lan::load_network_config()
                .lan_ip
                .parse::<std::net::Ipv4Addr>()
                .ok()
        })
}

fn resolve_listen_addrs(
    env_key: &str,
    detected_lan: Option<std::net::Ipv4Addr>,
    loopback_mgmt: &[std::net::Ipv4Addr],
    port: u16,
) -> Vec<SocketAddr> {
    if let Ok(raw) = env::var(env_key) {
        let parsed = parse_addrs(&raw);
        if !parsed.is_empty() {
            return parsed;
        }
    }
    format_listen_addrs_with_extra(detected_lan, loopback_mgmt, port)
}

/// How long a starting daemon waits for the device lock before giving up.
/// Longer than procd's kill timeout for the previous instance (30 s in the
/// init script) and than the CLI's direct-access budget, so a restart or a
/// CLI fallback in progress never makes the new daemon exit.
const DAEMON_LOCK_WAIT: std::time::Duration = std::time::Duration::from_secs(40);

const DAEMON_USAGE: &str = "usage: cellcored                      run the daemon (no arguments)
       cellcored --version | -V | version
       cellcored verify | upgrade [...]
       cellcored overlay | firmware-flash | acme | security [...]
       cellcored reconcile | dataplane-restore | hold-session [pid]";

/// The daemon itself takes no arguments. Anything `main` did not recognise
/// as a subcommand is a mistake and must never start a second daemon.
fn daemon_args_verdict(first_arg: Option<&str>) -> Result<(), String> {
    match first_arg {
        None => Ok(()),
        Some(other) => Err(format!("cellcored: unknown argument '{other}'\n{DAEMON_USAGE}")),
    }
}

/// Single-instance guard, run before anything touches the modem, the system
/// configuration or the IPC socket. `Ok(lock)` is the device lock to hold for
/// the daemon's lifetime (`None` only when the lock file itself cannot be
/// used, in which case the CLI falls back to process detection as before).
/// `Err` means another daemon is alive: the caller exits non-zero.
fn single_instance_guard(
    lock_path: &str,
    sock_path: &str,
    wait: std::time::Duration,
) -> Result<Option<cli::DeviceLock>, String> {
    let lock = match cli::acquire_daemon_lock_within(lock_path, wait) {
        Ok(Some(lock)) => Some(lock),
        Ok(None) => {
            return Err(format!(
                "another instance holds {lock_path}; refusing to start a second daemon"
            ));
        }
        Err(e) => {
            eprintln!("cellcored: device lock unavailable ({e}); CLI falls back to process detection");
            None
        }
    };
    // A daemon that does not hold the lock (an older build, or one that
    // could not open the lock file) still answers on its socket.
    if ipc::ipc_socket_is_live(sock_path) {
        return Err(format!(
            "another instance answers on {sock_path}; refusing to start a second daemon"
        ));
    }
    Ok(lock)
}

/// Tokio worker threads. The HTTP handshake limit (`http::ConnLimits`) is
/// sized against this.
pub const TOKIO_WORKERS: usize = 2;

fn main() {
    let _ = rustls::crypto::ring::default_provider().install_default();

    let args: Vec<String> = env::args().collect();
    let bin_name = args
        .first()
        .and_then(|p| Path::new(p).file_stem())
        .and_then(|s| s.to_str())
        .unwrap_or("cellcored");

    if bin_name == "r10-modem-ctl" || bin_name == "modem-ctl" {
        let code = cli::run_r10_modem_ctl(&args[1..]);
        process::exit(code);
    }
    if bin_name == "cellctl" || bin_name == "quecctl" || bin_name == "menu" {
        let code = cli::run_cellctl(&args[1..]);
        process::exit(code);
    }
    match args.get(1).map(|s| s.as_str()) {
        Some("--version" | "-V" | "version") => {
            println!("cellcored {}", env!("CARGO_PKG_VERSION"));
            return;
        }
        Some("ssh-watchdog") => process::exit(sshd::run_watchdog()),
        Some("ssh-drain") => process::exit(sshd::run_drain(&args[2..])),
        Some("--help" | "-h" | "help") => {
            println!("{DAEMON_USAGE}");
            return;
        }
        Some("verify" | "upgrade") => {
            let code = cli::run_cellctl(&args[1..]);
            process::exit(code);
        }
        Some("overlay") => {
            let code = overlay::run_cli(&args[2..]);
            process::exit(code);
        }
        Some("firmware-flash") => {
            let code = firmware_ab::run_cli(&args[2..]);
            process::exit(code);
        }
        Some("acme") => {
            let code = acme::run_cli(&args[2..]);
            process::exit(code);
        }
        Some("security") => {
            let code = hardening::run_cli(&args[2..]);
            process::exit(code);
        }
        Some("reconcile") => {
            let report = run_boot_reconcile(true);
            println!("{}", serde_json::to_string_pretty(&report).unwrap_or_default());
            return;
        }
        Some("hold-session") => {
            let code = dataplane::session_hold::run_cli(&args[2..]);
            process::exit(code);
        }
        Some("dataplane-restore") => {
            let code = dataplane::run_dataplane_restore_cli();
            process::exit(code);
        }
        other => {
            if let Err(msg) = daemon_args_verdict(other) {
                eprintln!("{msg}");
                process::exit(2);
            }
        }
    }

    // Own the AT device for the daemon's whole lifetime; `r10-modem-ctl` /
    // `cellctl` only open it directly when they can take this lock. Taken
    // before the boot reconcile, the AT device and the IPC socket so a second
    // copy of the daemon can never disturb the running one.
    let device_lock = match single_instance_guard(
        &cli::daemon_lock_path(),
        &ipc::ipc_socket_path(),
        DAEMON_LOCK_WAIT,
    ) {
        Ok(lock) => lock,
        Err(msg) => {
            eprintln!("cellcored: {msg}");
            process::exit(1);
        }
    };
    // Counted only now: a refused second copy is not a start. From here to
    // the end of the clean shutdown, any exit is an abnormal one.
    let _ = safemode::begin(env!("CARGO_PKG_VERSION"));
    // Daemon path only, before any thread exists (the flag is per-thread).
    // The outcome goes to the daemon log once it exists; a refusal also to stderr.
    if let auth::NoNewPrivs::Refused(errno) = auth::apply_no_new_privs() {
        eprintln!("cellcored: PR_SET_NO_NEW_PRIVS refused (errno {errno})");
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(TOKIO_WORKERS)
        .max_blocking_threads(16)
        .enable_all()
        .build()
        .expect("Failed to create tokio runtime");

    rt.block_on(async_main());
    drop(device_lock);
}

async fn async_main() {
    let _ = fs::create_dir_all(paths::p(ETC_QM_DIR));
    let _ = fs::create_dir_all(paths::p(TMP_QM_DIR));
    // Before anything below writes its own state under /etc/cellcore.
    let setup_required = handlers::settle_setup_marker_at_start();
    let _ = fs::create_dir_all(paths::p(&format!("{TMP_QM_DIR}/signal_graphs")));

    let (detected_lan, loopback_mgmt) =
        if env::var_os("QM_HTTPS_ADDR").is_some() && env::var_os("QM_HTTP_ADDR").is_some() {
            (None, Vec::new())
        } else {
            tokio::task::spawn_blocking(|| {
                let lan = detect_lan_ipv4_with_retry(
                    detect_lan_ipv4,
                    10,
                    std::time::Duration::from_millis(500),
                );
                let lo_mgmt = detect_loopback_mgmt_ipv4s();
                if lan.is_none() {
                    eprintln!(
                        "cellcored: br-lan IPv4 unavailable after boot wait; binding loopback/mgmt only (never 0.0.0.0)"
                    );
                }
                (lan, lo_mgmt)
            })
            .await
            .unwrap_or((None, Vec::new()))
        };
    let https_addrs = resolve_listen_addrs("QM_HTTPS_ADDR", detected_lan, &loopback_mgmt, 443);
    let http_addrs = resolve_listen_addrs("QM_HTTP_ADDR", detected_lan, &loopback_mgmt, 80);
    let enforce_uhttpd_loopback = https_addrs.iter().any(|a| a.port() == 443);

    // 0. One-shot pure-Rust migration from legacy /etc/config/* (if present and JSON stores missing),
    //    followed by non-destructive kernel LAN/static-route snapshot & diff-only AF_NETLINK reconcile.
    let imported = tokio::task::spawn_blocking(|| {
        let imported = legacy_uci_import::run_one_shot_import();
        let net_cfg = dataplane::dhcp_lan::ensure_network_snapshot();
        if let Err(e) = dataplane::dhcp_lan::reconcile_lan_netlink(&net_cfg) {
            eprintln!("cellcored: LAN netlink reconcile warning: {e}");
        }
        // The saved address was only just added, after the addresses to serve were looked up.
        if let Ok(ip) = net_cfg.lan_ip.trim().parse() {
            http::listen_on_lan(ip);
        }
        imported
    })
    .await
    .unwrap_or_default();
    if !imported.is_empty() {
        eprintln!("cellcored: migrated legacy UCI configs to /etc/cellcore/*.json: {}", imported.join(", "));
    }

    // Run boot reconcile and atomic `table inet cellcore` firewall apply concurrently
    // so startup latency is minimized while ensuring `wan-mgmt-lock` and `uhttpd` loopback
    // migration finish before HTTP/HTTPS listeners bind.
    let (reconcile_res, fw_res) = tokio::join!(
        tokio::task::spawn_blocking(move || run_boot_reconcile(enforce_uhttpd_loopback)),
        async {
            if dataplane::firewall_nft::undo_interrupted_trial() {
                eprintln!("cellcored: a firewall change was still on trial at the restart: undone");
            }
            dataplane::firewall_nft::adopt_dataplane_dmz();
            let fw_cfg = dataplane::firewall_nft::load_firewall_config();
            let fw_rt = dataplane::firewall_nft::current_runtime_context();
            dataplane::firewall_nft::apply_firewall_atomic(&fw_cfg, fw_rt).await
        }
    );
    let report = reconcile_res.unwrap_or_default();
    if let Err(e) = fw_res {
        eprintln!("cellcored: initial firewall apply warning: {e}");
    }
    let _dhcp_task = dataplane::dhcp_lan::spawn_dhcpv4_server();

    let smd_dev = paths::smd_device();
    let www_dir = PathBuf::from(env::var("QM_WWW_DIR").unwrap_or_else(|_| paths::p("/www")));

    let smd = SmdClient::spawn(smd_dev);
    let auth = AuthStore::new(paths::p(SESSION_DIR)).with_known_peers(paths::p(auth::KNOWN_PEERS_FILE));
    auth.ensure_dir();

    let (ws_tx, _) = broadcast::channel(64);
    let (rf_refresh_tx, rf_refresh_rx) = mpsc::channel(4);

    let data_usage = load_initial_data_usage();
    let speedtest_history = load_json_or_default(SPEEDTEST_HISTORY_PATH);
    let settings = load_settings_from_uci_and_disk();
    let initial_https_redirect = settings.https_redirect;
    let (init_bypassed, init_bypass_reason, init_bypassed_arfcn) =
        crate::telemetry::load_initial_cell_lock_bypass_with_arfcn();

    let internals = SystemInternals {
        last_reconcile: Some(report),
        ..Default::default()
    };

    let init_hb = state::mono_ms();
    let state = AppState {
        version: env!("CARGO_PKG_VERSION").to_string(),
        build_package: "sdxpinn-cellcore".to_string(),
        www_dir,
        smd,
        auth,
        ws_tx,
        rf_refresh_tx,
        modem: Arc::new(RwLock::new(ModemSnapshot::default())),
        secrets: Arc::new(RwLock::new(ModemSecrets::default())),
        rsrp_hist: Arc::new(RwLock::new(VecDeque::with_capacity(180))),
        rsrq_hist: Arc::new(RwLock::new(VecDeque::with_capacity(180))),
        sinr_hist: Arc::new(RwLock::new(VecDeque::with_capacity(180))),
        traffic: Arc::new(RwLock::new(TrafficRuntime::default())),
        data_usage: Arc::new(RwLock::new(data_usage)),
        ping_realtime: Arc::new(RwLock::new(VecDeque::with_capacity(180))),
        ping_hourly: Arc::new(RwLock::new(VecDeque::with_capacity(120))),
        ping_twelvehour: Arc::new(RwLock::new(VecDeque::with_capacity(144))),
        ping_daily: Arc::new(RwLock::new(VecDeque::with_capacity(144))),
        memory: Arc::new(RwLock::new(MemoryTelemetry::default())),
        device_uptime: Arc::new(RwLock::new(UptimeTelemetry::default())),
        session_uptime: Arc::new(RwLock::new(UptimeTelemetry::disconnected(0, String::new()))),
        internals: Arc::new(RwLock::new(internals)),
        speedtest_live: Arc::new(RwLock::new(Default::default())),
        speedtest_history: Arc::new(RwLock::new(speedtest_history)),
        speedtest_pid: Arc::new(Mutex::new(None)),
        speedtest_cancel: Arc::new(Mutex::new(None)),
        antenna_align: Arc::new(RwLock::new(AntennaAlignState::default())),
        align_notify: Arc::new(tokio::sync::Notify::new()),
        phy_diag: Arc::new(RwLock::new(Default::default())),
        dsp_telemetry: Arc::new(RwLock::new(Default::default())),
        tls_cert_info: Arc::new(RwLock::new(Default::default())),
        tuning_cache: Arc::new(RwLock::new(None)),
        settings: Arc::new(RwLock::new(settings)),
        quecwatch: Arc::new(RwLock::new(LinkWatchRuntime {
            status: "idle".into(),
            message: "LinkWatch ready".into(),
            ..Default::default()
        })),
        alerts: Arc::new(RwLock::new(VecDeque::with_capacity(24))),
        qscan_running: Arc::new(Mutex::new(None)),
        qscan_last: Arc::new(RwLock::new(None)),
        daemon_logs: Arc::new(RwLock::new(VecDeque::with_capacity(250))),
        audit: audit::AuditLog::new(Some(PathBuf::from(crate::paths::p(audit::AUDIT_DIR))), true),
        tokens: tokens::TokenStore::new(Some(PathBuf::from(crate::paths::p(tokens::TOKENS_PATH)))),
        radio: Default::default(),
        radio_lock: Default::default(),
        cell_lock_bypassed: Arc::new(std::sync::atomic::AtomicBool::new(init_bypassed)),
        cell_lock_bypass_reason: Arc::new(std::sync::atomic::AtomicU8::new(init_bypass_reason.to_u8())),
        aim_viewers: Arc::default(),
        recovery_in_progress: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        maintenance_pause: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        linkwatch_writer_active: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        coordinator: Arc::new(safety::RecoveryCoordinator::new()),
        bypassed_nr_arfcn: Arc::new(std::sync::Mutex::new(init_bypassed_arfcn)),
        saved_nr_arfcn_lock: Arc::new(std::sync::Mutex::new(Vec::new())),
        https_redirect_cached: Arc::new(std::sync::atomic::AtomicBool::new(initial_https_redirect)),
        hb_rf_ms: Arc::new(std::sync::atomic::AtomicU64::new(init_hb)),
        hb_net_ms: Arc::new(std::sync::atomic::AtomicU64::new(init_hb)),
        hb_linkwatch_ms: Arc::new(std::sync::atomic::AtomicU64::new(init_hb)),
        hb_http_ms: Arc::new(std::sync::atomic::AtomicU64::new(init_hb)),
        qscan_started_ms: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        phy_diag_updated_ms: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        dsp_telemetry_updated_ms: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        process_rss_bytes: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        process_open_fds: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        last_sim_slot: Arc::new(std::sync::atomic::AtomicI32::new(0)),
        sim_switched_at_ms: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        sched_boot_checked: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        rf_last_refresh_ms: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        fast_compound_failed_open: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        spn_cache: Arc::new(RwLock::new((String::new(), String::new(), String::new()))),
        ab_flash: Arc::new(firmware_ab::AbFlashState::new()),
        console_at_window: Arc::new(std::sync::Mutex::new(state::ConsoleAtWindow::default())),
        last_rrc_connected: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        last_hal_ca_query_ms: Arc::new(std::sync::atomic::AtomicU64::new(0)),
    };
    state.audit.spawn_flusher();

    state.push_daemon_log(format!("cellcored v{} started", state.version));
    if let Some(outcome) = auth::no_new_privs_outcome() {
        state.push_daemon_log(outcome.log_line());
    }
    if setup_required {
        state.push_daemon_log("First-run setup is pending");
    }
    let boot_revert_state = state.clone();
    let _ = tokio::task::spawn_blocking(move || revert::load_persisted(&boot_revert_state)).await;

    obs::start(&state);
    if safemode::active() {
        // Crash loop: management plane and AT channel only (see safemode.rs).
        let banner = safemode::banner_now();
        state.push_daemon_log(banner.clone());
        obs::emit(obs::EventKind::SafeMode, obs::Severity::Critical, "Daemon started in safe mode", safemode::status_json());
        eprintln!("cellcored: {banner}");
        // Whatever a crashed native data plane left behind goes back to the
        // vendor connection manager; with nothing left behind this is a no-op.
        dataplane::shutdown_cleanly(&state).await;
        // Our own SSH server may be what crashes: `dropbear` serves.
        sshd::stand_down();
    } else {
        vpn::start(&state);
        dataplane::start(&state);
        sshd::spawn(state.clone());
        dataplane::ul_shaper::spawn_ul_shaper_loop(state.clone());
        dataplane::clat::spawn_clat_supervisor(state.clone());
        let boot_app = state.clone();
        tokio::spawn(async move {
            let _ = dataplane::multipdn::reconcile_from_disk().await;
            let wg_errs = vpn::wireguard::reconcile_all().await;
            for err in &wg_errs {
                boot_app.push_daemon_log(format!("WireGuard boot reconcile warning: {err}"));
            }
            tokio::spawn(qmi::loc::keep_running(boot_app.clone()));
            tokio::spawn(dataplane::multipdn::keep_running(boot_app.clone()));
            if !wg_errs.is_empty() {
                let mut wait = 15;
                loop {
                    tokio::time::sleep(std::time::Duration::from_secs(wait)).await;
                    if vpn::wireguard::bring_up_missing().await.is_empty() {
                        boot_app.push_daemon_log("WireGuard: all tunnels are up now");
                        break;
                    }
                    wait = (wait * 2).min(300);
                }
            }
        });
        acme::spawn_renewal_task();
        firmware_ab::spawn_boot_auto_confirm(state.clone());
    }
    timesync::spawn(state.clone());
    revert::spawn_tick(state.clone());
    hardening::spawn_dropbear_boot_watchdog(state.clone());
    spawn_background_tasks(state.clone(), rf_refresh_rx);
    at_recovery::spawn(state.clone());
    spawn_liveness_watchdog(&state);
    ipc::spawn_ipc_server(state.clone(), enforce_uhttpd_loopback);

    if let Err(e) =
        http::serve_http_and_https(state.clone(), https_addrs, http_addrs, enforce_uhttpd_loopback)
            .await
    {
        eprintln!("cellcored HTTP/TLS init failed: {e}");
        process::exit(1);
    }

    // Wait for SIGTERM or SIGINT and flush persistent counters
    #[cfg(unix)]
    {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("SIGTERM handler");
        let mut int = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
            .expect("SIGINT handler");
        tokio::select! {
            _ = term.recv() => {},
            _ = int.recv() => {},
        }
    }
    sshd::stop(Path::new(&paths::p(dataplane::HITLESS_TEARDOWN_MARKER)).exists()).await;
    // Persist first: these are bounded local writes, and the data-plane
    // shutdown below can take many seconds (supervisor wait, vendor restore).
    // If procd's kill timeout lands in the middle of that, counters, events,
    // the audit tail and the clean-shutdown flag are already on flash.
    flush_persistent_state(&state).await;
    state.audit.flush_now();
    if tokio::time::timeout(DATAPLANE_SHUTDOWN_BUDGET, dataplane::shutdown_cleanly(&state))
        .await
        .is_err()
    {
        state.push_daemon_log("dataplane shutdown exceeded its budget; exiting");
    }
    state.push_daemon_log("cellcored shutting down cleanly");
    // Anything recorded during the data-plane shutdown (skipped when clean).
    let _ = tokio::task::spawn_blocking(|| obs::flush_now(true)).await;
    state.audit.flush_now();
    // Last: only a shutdown that got this far counts as a clean one.
    safemode::mark_clean_exit();
    sshd::leave_running();
}

/// Upper bound for the data-plane part of a clean shutdown; below the
/// `term_timeout` the init script gives procd before it sends SIGKILL.
const DATAPLANE_SHUTDOWN_BUDGET: std::time::Duration = std::time::Duration::from_secs(25);

#[cfg(test)]
mod tests {
    #[test]
    fn init_script_respawns_forever() {
        // procd: respawn <threshold> <timeout> <retry>; retry 0 = unlimited.
        // With "3600 5 5" five crashes inside an hour left the backup-WAN
        // modem's daemon dead until the next reboot.
        let init = include_str!("../../../scripts/etc/init.d/cellcored");
        let line = init.lines().find(|l| l.contains("procd_set_param respawn")).expect("respawn line");
        let retry = line.split_whitespace().last().unwrap();
        assert!(retry == "0" || retry.ends_with(":-0}"), "{line}");
    }

    #[test]
    fn init_script_kill_timeout_covers_clean_shutdown() {
        // procd sends SIGKILL `term_timeout` seconds after SIGTERM (default 5).
        // It must exceed the data-plane shutdown budget, and the next
        // daemon's lock wait must exceed it in turn.
        let init = include_str!("../../../scripts/etc/init.d/cellcored");
        let line = init
            .lines()
            .find(|l| l.contains("procd_set_param term_timeout"))
            .expect("term_timeout line");
        let secs: u64 = line.split_whitespace().last().unwrap().parse().expect("seconds");
        assert!(secs > super::DATAPLANE_SHUTDOWN_BUDGET.as_secs(), "{line}");
        assert!(super::DAEMON_LOCK_WAIT.as_secs() > secs, "{line}");
    }

    #[test]
    fn crate_version_matches_package() {
        // The package version in CONTROL/control is the crate version plus a
        // package revision ("2.1.1-1").
        let control = include_str!("../../../packaging/sdxpinn-cellcore/CONTROL/control");
        let pkg = control.lines().find_map(|l| l.strip_prefix("Version:")).expect("Version field").trim();
        assert_eq!(crate::ota::upstream_version(pkg), env!("CARGO_PKG_VERSION"), "CONTROL/control says {pkg}");
    }

    #[test]
    fn unknown_arguments_never_start_a_daemon() {
        assert!(super::daemon_args_verdict(None).is_ok());
        // `cellcored r10 metrics` once started a second daemon on a live unit.
        for bad in ["r10", "metrics", "status", "--foreground", ""] {
            let err = super::daemon_args_verdict(Some(bad)).expect_err(bad);
            assert!(err.contains("unknown argument"), "{err}");
            assert!(err.contains("usage: cellcored"), "{err}");
        }
    }

    fn guard_paths(tag: &str) -> (std::path::PathBuf, String, String) {
        let dir = std::env::temp_dir().join(format!("cc-guard-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let lock = dir.join("cellcored.lock").to_str().unwrap().to_string();
        let sock = dir.join("cellcored.sock").to_str().unwrap().to_string();
        (dir, lock, sock)
    }

    #[test]
    fn second_instance_is_refused_while_the_lock_is_held() {
        use std::time::{Duration, Instant};
        let (dir, lock, sock) = guard_paths("lock");
        let first = super::single_instance_guard(&lock, &sock, Duration::from_millis(50))
            .expect("first instance starts")
            .expect("lock taken");
        let t0 = Instant::now();
        let err = super::single_instance_guard(&lock, &sock, Duration::from_millis(250))
            .err()
            .expect("second instance must be refused");
        assert!(err.contains("another instance holds"), "{err}");
        assert!(t0.elapsed() >= Duration::from_millis(250), "waited for the holder first");
        // The holder going away (restart, CLI fallback done) lets the next one in.
        drop(first);
        assert!(super::single_instance_guard(&lock, &sock, Duration::from_millis(50)).unwrap().is_some());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn lock_wait_lets_a_restarting_predecessor_finish() {
        use std::time::Duration;
        let (dir, lock, sock) = guard_paths("handover");
        let old = crate::cli::acquire_daemon_lock_within(&lock, Duration::ZERO).unwrap().expect("old daemon");
        let releaser = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(200));
            drop(old);
        });
        let got = super::single_instance_guard(&lock, &sock, Duration::from_secs(10)).expect("new daemon starts");
        assert!(got.is_some());
        releaser.join().unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn live_ipc_socket_refuses_start_and_is_left_in_place() {
        use std::time::Duration;
        let (dir, lock, sock) = guard_paths("sock");
        // A daemon that does not hold the lock but answers on the socket.
        let listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        let err = super::single_instance_guard(&lock, &sock, Duration::from_millis(50))
            .err()
            .expect("live socket must refuse the start");
        assert!(err.contains("answers on"), "{err}");
        assert!(std::path::Path::new(&sock).exists(), "live socket must not be unlinked");
        assert!(std::os::unix::net::UnixStream::connect(&sock).is_ok(), "still reachable");
        // Once that process is gone the leftover file is stale and no obstacle.
        drop(listener);
        assert!(!crate::ipc::ipc_socket_is_live(&sock));
        assert!(super::single_instance_guard(&lock, &sock, Duration::from_millis(50)).is_ok());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn dynamic_listen_addrs_never_falls_back_to_wildcard() {
        use std::net::{Ipv4Addr, SocketAddr};
        assert_eq!(
            super::format_listen_addrs(Some(Ipv4Addr::new(192, 168, 1, 1)), 443),
            vec![
                SocketAddr::from(([192, 168, 1, 1], 443)),
                SocketAddr::from(([127, 0, 0, 1], 443)),
            ]
        );
        // When br-lan is unavailable (None, loopback, or 0.0.0.0), bind ONLY loopback/mgmt, NEVER 0.0.0.0.
        assert_eq!(
            super::format_listen_addrs(None, 443),
            vec![SocketAddr::from(([127, 0, 0, 1], 443))]
        );
        assert_eq!(
            super::format_listen_addrs(Some(Ipv4Addr::new(127, 0, 0, 1)), 80),
            vec![SocketAddr::from(([127, 0, 0, 1], 80))]
        );
        assert_eq!(
            super::format_listen_addrs(Some(Ipv4Addr::UNSPECIFIED), 443),
            vec![SocketAddr::from(([127, 0, 0, 1], 443))]
        );
        assert_eq!(
            super::format_listen_addrs_with_extra(
                None,
                &[Ipv4Addr::new(10, 254, 224, 1), Ipv4Addr::UNSPECIFIED],
                443,
            ),
            vec![
                SocketAddr::from(([127, 0, 0, 1], 443)),
                SocketAddr::from(([10, 254, 224, 1], 443)),
            ]
        );
        assert_eq!(
            super::format_listen_addrs_with_extra(
                Some(Ipv4Addr::new(192, 168, 224, 1)),
                &[Ipv4Addr::new(10, 254, 224, 1), Ipv4Addr::new(10, 254, 228, 1)],
                443,
            ),
            vec![
                SocketAddr::from(([192, 168, 224, 1], 443)),
                SocketAddr::from(([127, 0, 0, 1], 443)),
                SocketAddr::from(([10, 254, 224, 1], 443)),
                SocketAddr::from(([10, 254, 228, 1], 443)),
            ]
        );
    }

    #[test]
    fn detect_lan_ipv4_retries_briefly_until_available() {
        use std::net::Ipv4Addr;
        let mut calls = 0usize;
        let ip = super::detect_lan_ipv4_with_retry(
            || {
                calls += 1;
                if calls < 3 {
                    None
                } else {
                    Some(Ipv4Addr::new(192, 168, 224, 1))
                }
            },
            5,
            std::time::Duration::from_millis(1),
        );
        assert_eq!(ip, Some(Ipv4Addr::new(192, 168, 224, 1)));
        assert_eq!(calls, 3);

        let mut miss_calls = 0usize;
        let none = super::detect_lan_ipv4_with_retry(
            || {
                miss_calls += 1;
                Some(Ipv4Addr::UNSPECIFIED)
            },
            3,
            std::time::Duration::from_millis(1),
        );
        assert_eq!(none, None);
        assert_eq!(miss_calls, 3);
    }

    #[test]
    fn extracts_only_10_254_slash_32_loopback_mgmt_ips() {
        use std::net::Ipv4Addr;
        let links = vec![
            crate::netlink::NetlinkLink {
                ifindex: 1,
                name: "lo".into(),
                up: true,
                lower_up: true,
                mtu: 65536,
                kind: None,
                rmnet_mux_id: None,
                master_index: None,
            },
            crate::netlink::NetlinkLink {
                ifindex: 2,
                name: "br-lan".into(),
                up: true,
                lower_up: true,
                mtu: 1500,
                kind: None,
                rmnet_mux_id: None,
                master_index: None,
            },
        ];
        let addrs = vec![
            crate::netlink::NetlinkAddr {
                ifindex: 1,
                family: libc::AF_INET as u8,
                address: "127.0.0.1".into(),
                prefix_len: 8,
                scope: 254,
            },
            crate::netlink::NetlinkAddr {
                ifindex: 1,
                family: libc::AF_INET as u8,
                address: "10.254.228.1".into(),
                prefix_len: 32,
                scope: 0,
            },
            crate::netlink::NetlinkAddr {
                ifindex: 1,
                family: libc::AF_INET as u8,
                address: "10.254.224.1".into(),
                prefix_len: 32,
                scope: 0,
            },
            crate::netlink::NetlinkAddr {
                ifindex: 1,
                family: libc::AF_INET as u8,
                address: "10.254.1.1".into(),
                prefix_len: 24,
                scope: 0,
            },
            crate::netlink::NetlinkAddr {
                ifindex: 2,
                family: libc::AF_INET as u8,
                address: "10.254.99.1".into(),
                prefix_len: 32,
                scope: 0,
            },
        ];
        assert_eq!(
            super::extract_loopback_mgmt_ipv4s(&links, &addrs),
            vec![Ipv4Addr::new(10, 254, 224, 1), Ipv4Addr::new(10, 254, 228, 1)]
        );
    }
}
