use std::{
    fs,
    future::Future,
    os::unix::fs::PermissionsExt,
    path::Path,
    sync::{Arc, LazyLock, Mutex},
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{UnixListener, UnixStream},
};

use crate::{
    parsers::{clean_at_lines, parse_carrier_aggregation, parse_scalar_at_value, parse_serving_cell, split_csv_fields, unquote},
    reconcile::run_boot_reconcile,
    smd::Priority,
    state::AppState,
    proc_exec::run_cmd,
};

pub const IPC_SOCKET_PATH: &str = "/var/run/cellcored.sock";
const IPC_READ_TIMEOUT: Duration = Duration::from_secs(5);
const IPC_MAX_REQUEST_BYTES: u64 = 64 * 1024;

/// Route10's watchdog kills the SSH session after 25 s. The daemon answers
/// `status` within this budget (the CLI adds connect/print overhead).
#[allow(dead_code)]
pub const R10_STATUS_BUDGET: Duration = Duration::from_secs(18);
/// wan-restart / modem-reset reply after at most this long; a sequence that
/// is still running keeps going in the background and is reported as
/// `state=in_progress`.
pub const R10_ACTION_REPLY_BUDGET: Duration = Duration::from_secs(20);
pub const R10_ADMISSION_WARN: Duration = Duration::from_secs(5);
pub const R10_ADMISSION_TIMEOUT: Duration = Duration::from_secs(15);
/// A gate older than this is considered wedged and may be re-taken.
const R10_ACTION_MAX_AGE: Duration = Duration::from_secs(120);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum R10Action {
    WanRestart,
    ModemReset,
}

impl R10Action {
    pub fn name(self) -> &'static str {
        match self {
            R10Action::WanRestart => "wan-restart",
            R10Action::ModemReset => "modem-reset",
        }
    }
}

/// At most one recovery action (wan-restart / modem-reset) runs at a time;
/// a request arriving while one is running is reported, not re-run.
pub struct ActionGate {
    running: Mutex<Option<(u64, R10Action, Instant)>>,
    next_run_id: std::sync::atomic::AtomicU64,
}

impl Default for ActionGate {
    fn default() -> Self {
        Self {
            running: Mutex::new(None),
            next_run_id: std::sync::atomic::AtomicU64::new(1),
        }
    }
}

pub struct ActionToken {
    gate: Arc<ActionGate>,
    run_id: u64,
}

impl Drop for ActionToken {
    fn drop(&mut self) {
        if let Ok(mut g) = self.gate.running.lock()
            && g.as_ref().is_some_and(|(id, _, _)| *id == self.run_id)
        {
            *g = None;
        }
    }
}

impl ActionGate {
    pub fn try_start(gate: &Arc<ActionGate>, action: R10Action) -> Result<ActionToken, (R10Action, Duration)> {
        let mut g = gate.running.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((_, running, since)) = *g
            && since.elapsed() < R10_ACTION_MAX_AGE
        {
            return Err((running, since.elapsed()));
        }
        let run_id = gate
            .next_run_id
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel)
            .max(1);
        *g = Some((run_id, action, Instant::now()));
        Ok(ActionToken {
            gate: Arc::clone(gate),
            run_id,
        })
    }
}

static R10_GATE: LazyLock<Arc<ActionGate>> = LazyLock::new(|| Arc::new(ActionGate::default()));

/// Run `work` under `gate`, replying within `budget` and propagating worker
/// join failures (panic / abort) as `Err` instead of false `result=ok`.
pub async fn run_gated_action_checked<F, S, B>(
    gate: &Arc<ActionGate>,
    action: R10Action,
    budget: Duration,
    on_start: S,
    on_busy: B,
    work: F,
) -> Result<String, String>
where
    F: Future<Output = ()> + Send + 'static,
    S: FnOnce(),
    B: FnOnce(R10Action, Duration),
{
    match ActionGate::try_start(gate, action) {
        Err((running, elapsed)) => {
            on_busy(running, elapsed);
            Ok(format!(
                "result=ok action={} state=in_progress running={} elapsed_s={}\n",
                action.name(),
                running.name(),
                elapsed.as_secs()
            ))
        }
        Ok(token) => {
            on_start();
            let handle = tokio::spawn(async move {
                let _token = token;
                work.await;
            });
            match tokio::time::timeout(budget, handle).await {
                Ok(Ok(())) => Ok(format!("result=ok action={}\n", action.name())),
                Ok(Err(join_err)) => Err(format!("recovery worker failed: {join_err}")),
                Err(_) => Ok(format!("result=ok action={}\nstate=in_progress\n", action.name())),
            }
        }
    }
}

/// Backwards-compatible wrapper used by unit tests; callers requiring explicit
/// worker-failure IPC errors use [`run_gated_action_checked`].
#[cfg(test)]
pub async fn run_gated_action<F, S, B>(gate: &Arc<ActionGate>, action: R10Action, budget: Duration, on_start: S, on_busy: B, work: F) -> String
where
    F: Future<Output = ()> + Send + 'static,
    S: FnOnce(),
    B: FnOnce(R10Action, Duration),
{
    run_gated_action_checked(gate, action, budget, on_start, on_busy, work)
        .await
        .unwrap_or_else(|e| format!("error=worker_failed detail={e}\n"))
}

/// A reboot is issued at most once: a retried / concurrent `reboot` while
/// one is already under way is reported, not re-issued. The gate is never
/// released (the device is going down); it only expires after
/// `R10_ACTION_MAX_AGE`, in case the reboot command itself failed.
#[derive(Default)]
pub struct RebootGate {
    started: Mutex<Option<Instant>>,
}

impl RebootGate {
    /// `Ok` = this request issues the reboot; `Err(elapsed)` = one is under way.
    pub fn try_start(&self) -> Result<(), Duration> {
        let mut g = self.started.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(since) = *g
            && since.elapsed() < R10_ACTION_MAX_AGE
        {
            return Err(since.elapsed());
        }
        *g = Some(Instant::now());
        Ok(())
    }
}

static R10_REBOOT_GATE: LazyLock<RebootGate> = LazyLock::new(RebootGate::default);

async fn wan_restart_sequence(state: AppState) {
    {
        let guard = crate::radio::lock_bounded(&state, Duration::from_secs(5)).await;
        if guard.is_none() {
            state.push_daemon_log("r10-modem-ctl: radio_lock busy for 5s; continuing wan-restart recovery");
        }
        let mut reset_cfun = false;
        if let Ok(cfun_res) = state
            .smd
            .exec("AT+CFUN?", Priority::Emergency, Duration::from_secs(5))
            .await
        {
            let cfun_str = parse_scalar_at_value(&cfun_res.body, "+CFUN:");
            if cfun_str.trim() != "1" {
                let _ = crate::telemetry::ensure_cfun_one_with_retries(&state, Duration::from_secs(10)).await;
                crate::handlers::forget_radio_mode(&state);
                reset_cfun = true;
            }
        }
        drop(guard);
        if reset_cfun {
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    }
    if !crate::dataplane::trigger_native_reconnect_if_active().await {
        let _ = run_cmd("ubus", &["call", "network.interface.wan", "down"], Duration::from_secs(3)).await;
        tokio::time::sleep(Duration::from_secs(2)).await;
        let _ = run_cmd("ubus", &["call", "network.interface.wan", "up"], Duration::from_secs(3)).await;
        let _ = run_cmd("ubus", &["call", "network.interface.wan_v6", "up"], Duration::from_secs(3)).await;
    }
}

async fn modem_reset_sequence(state: AppState) {
    {
        let guard = crate::radio::lock_bounded(&state, Duration::from_secs(5)).await;
        if guard.is_none() {
            state.push_daemon_log("r10-modem-ctl: radio_lock busy for 5s; continuing modem-reset recovery");
        }
        let _ = state
            .smd
            .exec("AT+CFUN=0", Priority::Emergency, Duration::from_secs(10))
            .await;
        tokio::time::sleep(Duration::from_secs(3)).await;
        let _ = crate::telemetry::ensure_cfun_one_with_retries(&state, Duration::from_secs(15)).await;
        crate::handlers::forget_radio_mode(&state);
        drop(guard);
    }
    tokio::time::sleep(Duration::from_secs(5)).await;
    if !crate::dataplane::trigger_native_reconnect_if_active().await {
        let _ = run_cmd("ubus", &["call", "network.interface.wan", "up"], Duration::from_secs(3)).await;
        let _ = run_cmd("ubus", &["call", "network.interface.wan_v6", "up"], Duration::from_secs(3)).await;
    }
}

pub fn ipc_socket_path() -> String {
    crate::paths::ipc_socket()
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "kebab-case")]
pub enum IpcRequest {
    R10Status,
    R10WanRestart,
    R10ModemReset,
    R10Reboot,
    QuectelAt { command: String, timeout_secs: Option<u64> },
    QuectelStatus,
    Reconcile,
    /// Prometheus text from cached state (no AT).
    Metrics,
    /// Route10's failover hint: "active" | "standby".
    Role { role: String },
    /// Trigger ACME certificate issuance inside the running daemon (supports both HTTP-01 and DNS-01).
    AcmeIssue,
    /// AT channel counters, latency histogram and per-command table, plus
    /// daemon start timings. Read-only, no AT, and (unlike `Metrics`) it does
    /// not count as a metrics scrape, so reading it does not move the daemon
    /// into its "watched" polling cadence.
    AtStats,
    /// Time the telemetry serialisation paths inside the running daemon
    /// (`cellctl bench`). Touches cached state only: no AT, no device files.
    Bench {
        #[serde(default)]
        iters: Option<u32>,
    },
    /// Run the speed test's download and upload workers against a server on
    /// 127.0.0.1 inside the daemon (`cellctl bench speedtest`): about six
    /// seconds of loopback traffic, nothing on the WAN.
    BenchSpeedtest,
    /// Start a speed test (`cellctl speedtest`); same engines and checks as
    /// `POST /api/v1/speedtest/start`.
    SpeedtestStart {
        #[serde(default)]
        engine: Option<String>,
        #[serde(default)]
        server_id: Option<i64>,
    },
    /// The live speed test state as JSON (the `live` object of
    /// `GET /api/v1/speedtest/history`).
    SpeedtestStatus,
    SpeedtestStop,
    /// Real-time PHY capacity ceiling and pre-congestion snapshot (`cellctl phy-capacity`).
    PhyCapacity,
    /// Non-disruptive UDP wake packet + RF loop wake (`cellctl rrc-wake`).
    RrcWake,
    /// Native / coexist dataplane snapshot (`cellctl dataplane status`).
    DataplaneStatus,
    /// Modem PDP/WDS profiles (`cellctl dataplane profiles`).
    DataplaneProfiles,
    /// Current dataplane configuration (`cellctl dataplane config`).
    DataplaneConfigGet,
    /// Update dataplane configuration (`cellctl dataplane config --mode ...`).
    DataplaneConfigSet {
        #[serde(default)]
        mode: Option<String>,
        #[serde(default)]
        iface: Option<String>,
        #[serde(default)]
        profile_index: Option<u8>,
    },
    /// Trigger native dataplane reconnect (`cellctl dataplane reconnect`).
    DataplaneReconnect,
    /// Query active/configured LTE & NR5G bands (`cellctl bands get`).
    BandsGet,
    /// Set or reset LTE / NR5G-NSA / NR5G-SA band masks (`cellctl bands set|reset`).
    BandsSet {
        #[serde(default)]
        lte: Option<Vec<String>>,
        #[serde(default)]
        nsa: Option<Vec<String>>,
        #[serde(default)]
        sa: Option<Vec<String>>,
        #[serde(default)]
        reset: bool,
    },
    /// Query network mode preference & NR5G disable mask (`cellctl mode get`).
    ModeGet,
    /// Set network mode preference / NR5G disable mask (`cellctl mode set`).
    ModeSet {
        #[serde(default)]
        mode_pref: Option<String>,
        #[serde(default)]
        nr5g_disable: Option<i32>,
    },
    /// Query radio tuning & PHY diagnostics (`cellctl tuning get`).
    TuningGet,
    /// Apply radio tuning JSON patch (`cellctl tuning set`).
    TuningSet {
        patch: serde_json::Value,
    },
    /// Query cell-lock status & schedule (`cellctl lock status`).
    LockStatus,
    /// Apply LTE or NR5G cell lock (`cellctl lock set`).
    LockSet {
        rat: String,
        pci: i64,
        arfcn: i64,
        #[serde(default)]
        scs: Option<i64>,
        #[serde(default)]
        band: Option<i64>,
        #[serde(default)]
        persist: bool,
    },
    /// Clear LTE and/or NR5G cell locks (`cellctl lock clear`).
    LockClear {
        #[serde(default)]
        rat: Option<String>,
    },
    /// Read or toggle cell-lock bypass state (`cellctl lock bypass`).
    LockBypass {
        #[serde(default)]
        enabled: Option<bool>,
    },
    /// Query keep-or-revert trial status (`cellctl revert status`).
    RevertStatus,
    /// Confirm/keep pending radio trial (`cellctl revert keep`).
    RevertKeep,
    /// Immediately revert pending radio trial (`cellctl revert revert`).
    RevertNow,
    /// Start background cell scan (`cellctl scan start`).
    ScanStart {
        #[serde(default)]
        mode: Option<String>,
    },
    /// Query cell scan status & last result (`cellctl scan status`).
    ScanStatus,
    /// List stored ICCID profiles (`cellctl profiles list`).
    ProfilesList,
    /// Trigger ICCID profile sync/apply (`cellctl profiles apply`).
    ProfilesApply {
        #[serde(default)]
        index: Option<usize>,
    },
    /// Save or update a profile (`cellctl profiles save`).
    ProfilesSave {
        profile: serde_json::Value,
        #[serde(default)]
        edit_index: Option<usize>,
    },
    /// Delete a profile by index (`cellctl profiles delete`).
    ProfilesDelete {
        index: usize,
    },
    /// Query active SIM slot & identity (`cellctl sim status`).
    SimStatus,
    /// Switch active SIM slot 1|2 (`cellctl sim switch`).
    SimSwitch {
        slot: u8,
    },
    /// Query tunnel status for warp|cloudflared|tailscale (`cellctl tunnels <t> status`).
    TunnelStatus {
        tunnel: String,
    },
    /// Start/stop/restart tunnel service (`cellctl tunnels <t> <start|stop|restart>`).
    TunnelAction {
        tunnel: String,
        action: String,
    },
    /// Query observability event ring (`cellctl events [--limit N]`).
    Events {
        #[serde(default)]
        limit: Option<usize>,
    },
    /// Query failover status (`cellctl failover status`).
    FailoverStatus,
    /// Query failover configuration (`cellctl failover config`).
    FailoverConfigGet,
    /// Update failover configuration (`cellctl failover config ...`).
    FailoverConfigSet {
        #[serde(default)]
        throughput_detect: Option<bool>,
        #[serde(default)]
        baseline_bps: Option<u64>,
        #[serde(default)]
        sustain_secs: Option<u64>,
        #[serde(default)]
        release_secs: Option<u64>,
        #[serde(default)]
        hint_ttl_secs: Option<u64>,
    },
    /// List API tokens (`cellctl tokens list`).
    TokensList,
    /// Create an API token (`cellctl tokens create`).
    TokensCreate {
        name: String,
        kind: String,
        #[serde(default)]
        expires_in_days: Option<u32>,
    },
    /// Revoke an API token by id (`cellctl tokens revoke`).
    TokensRevoke {
        id: String,
    },
    /// Query TOTP step-up MFA status (`cellctl totp status`).
    TotpStatus,
    /// Disable TOTP step-up MFA (`cellctl totp disable`).
    TotpDisable {
        #[serde(default)]
        code: Option<String>,
    },
    /// List SMS inbox (`cellctl sms list`).
    SmsList,
    /// Send SMS (`cellctl sms send`).
    SmsSend {
        phone: String,
        message: String,
    },
    /// Delete SMS message indices (`cellctl sms delete`).
    SmsDelete {
        indices: Vec<i32>,
    },
    /// Export configuration backup bundle (`cellctl backup export`).
    BackupExport {
        #[serde(default)]
        include_identifiers: bool,
        #[serde(default)]
        with_radio: bool,
    },
    /// Validate / preview / import configuration backup bundle (`cellctl backup import`).
    BackupImport {
        bundle_json: String,
        #[serde(default)]
        dry_run: bool,
    },
    /// Query crash-loop safe-mode status (`cellctl safe-mode status`).
    SafeModeStatus,
    /// Exit safe mode via clean daemon restart (`cellctl safe-mode exit`).
    SafeModeExit,
    /// Query eUICC / eSIM status and installed profiles (`cellctl esim status|list`).
    EsimStatus {
        #[serde(default)]
        slot: Option<u8>,
    },
    /// Download and install an eSIM profile from an SM-DP+ activation code (`cellctl esim download`).
    EsimDownload {
        activation_code: String,
        #[serde(default)]
        confirmation_code: Option<String>,
        #[serde(default)]
        slot: Option<u8>,
    },
    /// Enable an installed eSIM profile (`cellctl esim enable`).
    EsimEnable {
        iccid: String,
        #[serde(default)]
        slot: Option<u8>,
    },
    /// Disable an active eSIM profile (`cellctl esim disable`).
    EsimDisable {
        iccid: String,
        #[serde(default)]
        slot: Option<u8>,
    },
    /// Set nickname for an installed eSIM profile (`cellctl esim nickname`).
    EsimNickname {
        iccid: String,
        nickname: String,
        #[serde(default)]
        slot: Option<u8>,
    },
    /// Delete a disabled eSIM profile (`cellctl esim delete`).
    EsimDelete {
        iccid: String,
        #[serde(default)]
        slot: Option<u8>,
    },
    /// Send the notices the carriers wait for (`cellctl esim notifications`).
    EsimNotifications {
        #[serde(default)]
        slot: Option<u8>,
    },
    /// Query native QMI_LOC GNSS status and cached fix (`cellctl gnss status`).
    GnssStatus,
    /// Enable or disable native QMI_LOC GNSS receiver (`cellctl gnss enable|disable`).
    GnssSet {
        enabled: bool,
        #[serde(default)]
        auto_sync: Option<bool>,
    },
    /// Query native QMI_VOICE USSD session status (`cellctl ussd status`).
    UssdStatus,
    /// Originate a USSD request (`cellctl ussd send`).
    UssdSend {
        code: String,
    },
    /// Reply to an active interactive USSD session (`cellctl ussd reply`).
    UssdReply {
        text: String,
    },
    /// Cancel an active USSD session (`cellctl ussd cancel`).
    UssdCancel,
    /// Query adaptive UL shaper config and runtime (`cellctl shaper status`).
    ShaperStatus,
    /// Update adaptive UL shaper config (`cellctl shaper set|off`).
    ShaperSet {
        #[serde(default)]
        mode: Option<String>,
        #[serde(default)]
        iface: Option<String>,
        #[serde(default)]
        static_ul_mbps: Option<f64>,
        #[serde(default)]
        min_ul_mbps: Option<f64>,
        #[serde(default)]
        max_ul_mbps: Option<f64>,
    },
    /// Probe UL shaper once on an interface (`cellctl shaper probe`).
    ShaperProbe {
        iface: String,
        rate_mbps: f64,
    },
    /// Detach root qdisc on an interface (`cellctl shaper detach`).
    ShaperDetach {
        iface: String,
    },
    /// Query 464XLAT CLAT config and runtime (`cellctl clat status`).
    ClatStatus,
    /// Update 464XLAT CLAT config (`cellctl clat set|off`).
    ClatSet {
        #[serde(default)]
        mode: Option<String>,
        #[serde(default)]
        fallback_nat64_prefix: Option<String>,
        #[serde(default)]
        iface: Option<String>,
    },
    /// Run `/dev/net/tun` RFC 7915 CLAT loopback self-test (`cellctl clat selftest`).
    ClatSelftest,
    /// List Multi-PDN 802.1Q VLAN slices config and runtime (`cellctl slices status|list`).
    SlicesStatus,
    /// Delete a Multi-PDN VLAN slice by slug id (`cellctl slices delete`).
    SlicesDelete {
        id: String,
    },
    /// Reconcile Multi-PDN VLAN slices from disk (`cellctl slices reconcile`).
    SlicesReconcile,
    /// List WireGuard tunnels and live kernel telemetry (`cellctl wg status|list`).
    WgList,
    /// Generate a fresh WireGuard X25519 keypair (`cellctl wg keygen`).
    WgKeygen,
    /// Import a wg-quick `.conf` payload into a WireGuard slot (`cellctl wg import`).
    WgImport {
        #[serde(default)]
        id: Option<String>,
        #[serde(default)]
        name: Option<String>,
        conf: String,
        #[serde(default)]
        enabled: bool,
    },
    /// Enable or disable a WireGuard tunnel (`cellctl wg toggle`).
    WgToggle {
        id: String,
        enabled: bool,
    },
    /// Tear down and delete a WireGuard tunnel (`cellctl wg delete`).
    WgDelete {
        id: String,
    },
    /// Inspect ConfigFS USB3 gadget personality (`cellctl usb status`).
    UsbStatus,
    /// Switch ConfigFS USB3 network gadget personality (`cellctl usb set-mode`).
    UsbSetMode {
        mode: String,
    },
}

#[derive(Debug, Serialize, Deserialize)]
pub struct IpcResponse {
    pub ok: bool,
    pub output: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// True when a process accepts connections on the IPC socket at `path`
/// (a leftover socket file with no listener refuses the connection).
pub fn ipc_socket_is_live(path: &str) -> bool {
    std::os::unix::net::UnixStream::connect(path).is_ok()
}

/// Bind the control socket. A socket file left by a dead daemon is replaced;
/// one a live daemon still answers on is left alone, so a second `cellcored`
/// started by accident cannot steal the running daemon's control channel
/// (the first would keep the modem but `cellctl` would talk to the second).
async fn claim_socket(sock: &Path) -> Result<UnixListener, String> {
    if sock.exists() {
        match tokio::time::timeout(Duration::from_secs(2), UnixStream::connect(sock)).await {
            Ok(Err(_)) => {
                // nobody listening: a stale file
                let _ = fs::remove_file(sock);
            }
            // connected, or a listener too busy to accept within the timeout
            Ok(Ok(_)) | Err(_) => {
                return Err(format!("{} is in use by a running cellcored; control socket not started", sock.display()));
            }
        }
    }
    let listener = UnixListener::bind(sock).map_err(|e| format!("Failed to bind {}: {e}", sock.display()))?;
    let _ = fs::set_permissions(sock, fs::Permissions::from_mode(0o600));
    Ok(listener)
}

pub fn spawn_ipc_server(state: AppState, enforce_uhttpd_loopback: bool) {
    tokio::spawn(async move {
        let sock_path = ipc_socket_path();
        let sock = Path::new(&sock_path);
        if let Some(parent) = sock.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let listener = match claim_socket(sock).await {
            Ok(l) => l,
            Err(e) => {
                state.push_daemon_log(e);
                return;
            }
        };

        loop {
            let stream = match listener.accept().await {
                Ok((stream, _)) => stream,
                Err(_) => {
                    // EMFILE/ENFILE etc.: back off instead of spinning.
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    continue;
                }
            };
            let st = state.clone();
            tokio::spawn(async move {
                handle_ipc_client(st, stream, enforce_uhttpd_loopback).await;
            });
        }
    });
}

async fn handle_ipc_client(
    state: AppState,
    stream: UnixStream,
    enforce_uhttpd_loopback: bool,
) {
    use tokio::io::AsyncReadExt;
    let (r, mut w) = stream.into_split();
    let mut reader = BufReader::new(r.take(IPC_MAX_REQUEST_BYTES));
    let mut line = String::new();
    match tokio::time::timeout(IPC_READ_TIMEOUT, reader.read_line(&mut line)).await {
        Ok(Ok(_)) if !line.trim().is_empty() => {}
        _ => return,
    }
    let resp = match serde_json::from_str::<IpcRequest>(line.trim()) {
        Ok(req) => dispatch_ipc(state, req, enforce_uhttpd_loopback).await,
        Err(e) => IpcResponse {
            ok: false,
            output: String::new(),
            error: Some(format!("Invalid IPC JSON: {e}")),
        },
    };
    if let Ok(mut out) = serde_json::to_string(&resp) {
        out.push('\n');
        let _ = w.write_all(out.as_bytes()).await;
    }
}

/// Execute a staged external router recovery action (`wan-restart`, `modem-reset`, `reboot`)
/// sharing the same single-flight gate, audit log, and event emission as `r10-modem-ctl`.
pub async fn run_external_recovery(state: &AppState, action: &str) -> Result<String, String> {
    let req = match action {
        "wan-restart" => IpcRequest::R10WanRestart,
        "modem-reset" => IpcRequest::R10ModemReset,
        "reboot" => IpcRequest::R10Reboot,
        other => {
            return Err(format!(
                "Invalid recovery action {other:?} (expected wan-restart, modem-reset, or reboot)"
            ));
        }
    };
    let resp = dispatch_ipc(state.clone(), req, false).await;
    if resp.ok {
        Ok(resp.output)
    } else {
        Err(resp.error.unwrap_or_else(|| "recovery action failed".into()))
    }
}

pub(crate) async fn dispatch_ipc(
    state: AppState,
    req: IpcRequest,
    enforce_uhttpd_loopback: bool,
) -> IpcResponse {
    match req {
        IpcRequest::R10Status => {
            let text = build_r10_status_text_async(&state).await;
            IpcResponse {
                ok: true,
                output: text,
                error: None,
            }
        }
        IpcRequest::R10WanRestart | IpcRequest::R10ModemReset => {
            let is_reset = matches!(req, IpcRequest::R10ModemReset);
            let r10_action = if is_reset {
                R10Action::ModemReset
            } else {
                R10Action::WanRestart
            };
            let started = Instant::now();
            let lease = match state
                .coordinator
                .acquire_cooperative(
                    crate::safety::Action::Route10,
                    || false,
                    R10_ADMISSION_WARN,
                    Duration::from_secs(60),
                )
                .await
            {
                Ok(l) => l,
                Err(crate::safety::Refusal::Busy | crate::safety::Refusal::Cancelling) => {
                    state.push_daemon_log(format!(
                        "r10-modem-ctl: {} waiting >{}s for recovery coordinator admission",
                        r10_action.name(),
                        R10_ADMISSION_WARN.as_secs()
                    ));
                    let rem = R10_ADMISSION_TIMEOUT.saturating_sub(started.elapsed());
                    match state
                        .coordinator
                        .acquire_cooperative(
                            crate::safety::Action::Route10,
                            || false,
                            rem,
                            Duration::from_secs(60),
                        )
                        .await
                    {
                        Ok(l) => l,
                        Err(err) => {
                            return IpcResponse {
                                ok: false,
                                output: String::new(),
                                error: Some(format!(
                                    "refused: coordinator unavailable for {} within {}s ({err:?})",
                                    r10_action.name(),
                                    R10_ADMISSION_TIMEOUT.as_secs()
                                )),
                            };
                        }
                    }
                }
                Err(err) => {
                    return IpcResponse {
                        ok: false,
                        output: String::new(),
                        error: Some(format!(
                            "refused: coordinator rejected {} ({err:?})",
                            r10_action.name()
                        )),
                    };
                }
            };
            let rem_budget = R10_ACTION_REPLY_BUDGET.saturating_sub(started.elapsed());
            let st = state.clone();
            let res = run_gated_action_checked(
                &R10_GATE,
                r10_action,
                rem_budget,
                || {
                    if is_reset {
                        state.push_daemon_log("modem-ctl: Stage 2 modem-reset (CFUN=0 -> CFUN=1)");
                        crate::obs::events::r10_action("modem-reset");
                        state.audit.event(
                            "ipc",
                            "r10/modem-reset",
                            "External recovery stage 2: modem reset (CFUN=0 -> CFUN=1)",
                        );
                    } else {
                        state.push_daemon_log("modem-ctl: Stage 1 wan-restart");
                        crate::obs::events::r10_action("wan-restart");
                        state.audit.event("ipc", "r10/wan-restart", "External recovery stage 1: WAN restart");
                    }
                },
                |running, elapsed| log_r10_busy(&state, r10_action, running, elapsed),
                async move {
                    let _lease = lease;
                    if is_reset {
                        modem_reset_sequence(st).await;
                    } else {
                        wan_restart_sequence(st).await;
                    }
                    let _ = _lease.finish(crate::safety::Terminal::Completed);
                },
            )
            .await;
            match res {
                Ok(output) => IpcResponse {
                    ok: true,
                    output,
                    error: None,
                },
                Err(e) => IpcResponse {
                    ok: false,
                    output: String::new(),
                    error: Some(e),
                },
            }
        }
        IpcRequest::R10Reboot => {
            if let Err(elapsed) = R10_REBOOT_GATE.try_start() {
                state.push_daemon_log(format!(
                    "r10-modem-ctl: reboot already under way ({}s ago); not issued again",
                    elapsed.as_secs()
                ));
                return IpcResponse {
                    ok: true,
                    output: format!("result=ok action=reboot state=in_progress elapsed_s={}\n", elapsed.as_secs()),
                    error: None,
                };
            }
            state.push_daemon_log("modem-ctl: Stage 3 reboot requested via IPC");
            crate::obs::events::r10_action("reboot");
            crate::obs::set_boot_reason("reboot requested via IPC");
            state.audit.event("ipc", "r10/reboot", "External recovery stage 3: reboot");
            // Reply first, then persist and reboot: the reply must never wait
            // on the flushes, or a slow flush outlasts the CLI's IPC read and
            // the CLI's own fallback reboots a second time.
            let st = state.clone();
            tokio::spawn(async move {
                st.audit.flush_now();
                crate::telemetry::flush_persistent_state(&st).await;
                let _ = run_cmd("sync", &[], Duration::from_secs(3)).await;
                tokio::time::sleep(Duration::from_secs(1)).await;
                let _ = run_cmd("/sbin/reboot", &[], Duration::from_secs(3)).await;
            });
            IpcResponse {
                ok: true,
                output: "result=ok action=reboot\n".into(),
                error: None,
            }
        }
        IpcRequest::QuectelAt {
            command,
            timeout_secs,
        } => {
            let dur = Duration::from_secs(timeout_secs.unwrap_or(10).clamp(1, 180));
            let deadline = tokio::time::Instant::now() + dur;
            // cellctl / menu / r10-modem-ctl may change the network mode
            // behind the band-lock checks' back; a radio write waits for (and
            // holds off) the radio endpoints' read-plan-write.
            let _radio = if crate::radio::is_radio_write(&command) {
                match tokio::time::timeout_at(deadline, crate::radio::lock(&state)).await {
                    Ok(g) => Some(g),
                    Err(_) => {
                        return IpcResponse {
                            ok: false,
                            output: String::new(),
                            error: Some(format!("AT command timed out ({command}): radio busy")),
                        };
                    }
                }
            } else {
                None
            };
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            if rem.is_zero() {
                return IpcResponse {
                    ok: false,
                    output: String::new(),
                    error: Some(format!("AT command timed out ({command}): radio busy")),
                };
            }
            crate::handlers::note_raw_at_command(&state, &command);
            let exec = state.smd.exec(command.clone(), Priority::Interactive, rem).await;
            crate::handlers::note_raw_at_command(&state, &command);
            match exec {
                Ok(r) => IpcResponse {
                    ok: r.ok,
                    output: r.body,
                    error: if r.ok { None } else { Some("AT ERROR".into()) },
                },
                Err(e) => IpcResponse {
                    ok: false,
                    output: String::new(),
                    error: Some(e),
                },
            }
        }
        IpcRequest::QuectelStatus => IpcResponse {
            ok: true,
            output: quectel_status_json(&state).await,
            error: None,
        },
        IpcRequest::Metrics => IpcResponse {
            ok: true,
            output: crate::obs::metrics::render_state(&state).await,
            error: None,
        },
        IpcRequest::AtStats => IpcResponse {
            ok: true,
            output: at_stats_text(&state),
            error: None,
        },
        IpcRequest::Bench { iters } => IpcResponse {
            ok: true,
            output: crate::telemetry::bench_serialisation(&state, iters.unwrap_or(200)).await,
            error: None,
        },
        IpcRequest::SpeedtestStart { engine, server_id } => {
            let started = match crate::speedtest::parse_start(engine.as_deref(), server_id) {
                Ok(engine) => crate::speedtest::start_speedtest(state.clone(), engine).await,
                Err(e) => Err(e),
            };
            match started {
                Ok(()) => {
                    state.audit.event("ipc", "speedtest/start", "Speed test started from cellctl");
                    IpcResponse { ok: true, output: "started\n".into(), error: None }
                }
                Err(e) => IpcResponse { ok: false, output: String::new(), error: Some(e) },
            }
        }
        IpcRequest::SpeedtestStatus => {
            let live = state.speedtest_live.read().await.clone();
            IpcResponse {
                ok: true,
                output: serde_json::to_string(&live).unwrap_or_default(),
                error: None,
            }
        }
        IpcRequest::SpeedtestStop => {
            let _ = crate::speedtest::stop_speedtest(&state).await;
            IpcResponse { ok: true, output: "stopped\n".into(), error: None }
        }
        IpcRequest::BenchSpeedtest => match crate::speedtest::bench_loopback().await {
            Ok(output) => IpcResponse { ok: true, output, error: None },
            Err(e) => IpcResponse { ok: false, output: String::new(), error: Some(e) },
        },
        IpcRequest::Role { role } => match crate::obs::failover::Role::parse(&role) {
            Some(r) => IpcResponse {
                ok: true,
                output: crate::obs::failover::set_hint(r),
                error: None,
            },
            None => IpcResponse {
                ok: false,
                output: String::new(),
                error: Some("role must be active or standby".into()),
            },
        },
        IpcRequest::AcmeIssue => {
            let cfg = crate::acme::load_config();
            if cfg.domains.is_empty() {
                return IpcResponse {
                    ok: false,
                    output: String::new(),
                    error: Some("No ACME domains configured. Run `cellctl acme config --domains ...` first.".into()),
                };
            }
            state.audit.event("ipc", "acme-issue", "ACME issuance requested over IPC");
            match crate::acme::issue_certificate(cfg).await {
                Ok(msg) => {
                    state.push_daemon_log(format!("ACME (CLI): {msg}"));
                    IpcResponse {
                        ok: true,
                        output: format!("{msg}\n"),
                        error: None,
                    }
                }
                Err(e) => {
                    state.push_daemon_log(format!("ACME (CLI) failed: {e}"));
                    IpcResponse {
                        ok: false,
                        output: String::new(),
                        error: Some(e),
                    }
                }
            }
        }
        IpcRequest::Reconcile => {
            state.audit.event("ipc", "reconcile", "boot reconcile requested over IPC");
            let report = tokio::task::spawn_blocking(move || run_boot_reconcile(enforce_uhttpd_loopback))
                .await
                .unwrap_or_default();
            state.internals.write().await.last_reconcile = Some(report.clone());
            IpcResponse {
                ok: true,
                output: serde_json::to_string_pretty(&report).unwrap_or_default(),
                error: None,
            }
        }
        IpcRequest::PhyCapacity => {
            let cap = crate::dataplane::phy_capacity::current_phy_capacity(&state).await;
            ok_json(&cap)
        }
        IpcRequest::RrcWake => dispatch_rrc_wake(&state).await,
        IpcRequest::DataplaneStatus => {
            let snap = crate::dataplane::current_snapshot().await;
            ok_json(snap.as_ref())
        }
        IpcRequest::DataplaneProfiles => {
            let snap = crate::dataplane::current_snapshot().await;
            ok_json(&serde_json::json!({
                "status": "ok",
                "source": snap.profiles_source,
                "profiles": snap.profiles,
            }))
        }
        IpcRequest::DataplaneConfigGet => {
            let cfg = crate::dataplane::load_config();
            ok_json(&cfg)
        }
        IpcRequest::DataplaneConfigSet { mode, iface, profile_index } => {
            dispatch_dataplane_config_set(&state, mode, iface, profile_index).await
        }
        IpcRequest::DataplaneReconnect => {
            let native = crate::dataplane::trigger_native_reconnect_if_active().await;
            ok_json(&serde_json::json!({
                "status": "ok",
                "nativeReconnected": native,
            }))
        }
        IpcRequest::BandsGet => dispatch_bands_get(&state).await,
        IpcRequest::BandsSet { lte, nsa, sa, reset } => {
            dispatch_bands_set(&state, lte, nsa, sa, reset).await
        }
        IpcRequest::ModeGet => dispatch_mode_get(&state).await,
        IpcRequest::ModeSet { mode_pref, nr5g_disable } => {
            dispatch_mode_set(&state, mode_pref, nr5g_disable).await
        }
        IpcRequest::TuningGet => dispatch_tuning_get(&state).await,
        IpcRequest::TuningSet { patch } => dispatch_tuning_set(&state, patch).await,
        IpcRequest::LockStatus => dispatch_lock_status(&state).await,
        IpcRequest::LockSet { rat, pci, arfcn, scs, band, persist } => {
            dispatch_lock_set(&state, &rat, pci, arfcn, scs, band, persist).await
        }
        IpcRequest::LockClear { rat } => dispatch_lock_clear(&state, rat.as_deref()).await,
        IpcRequest::LockBypass { enabled } => dispatch_lock_bypass(&state, enabled).await,
        IpcRequest::RevertStatus => ok_json(&crate::revert::status_json(&state)),
        IpcRequest::RevertKeep => {
            let outcome = match crate::revert::confirm(&state).await {
                crate::revert::Confirmed::Kept => "kept",
                crate::revert::Confirmed::Nothing => "nothing_pending",
                crate::revert::Confirmed::Reverting => "already_reverting",
                crate::revert::Confirmed::StorageError(e) => {
                    return IpcResponse {
                        ok: false,
                        output: serde_json::json!({
                            "status": "error",
                            "code": "rollback_storage",
                            "confirmed": false,
                            "error": e,
                            "revert": crate::revert::status_json(&state),
                        })
                        .to_string(),
                        error: Some(e),
                    };
                }
            };
            ok_json(&serde_json::json!({
                "status": "ok",
                "outcome": outcome,
                "revert": crate::revert::status_json(&state),
            }))
        }
        IpcRequest::RevertNow => {
            let result = crate::revert::revert_now(&state, "cli").await;
            ok_json(&serde_json::json!({
                "status": "ok",
                "reverted": result.is_some(),
                "result": result,
                "revert": crate::revert::status_json(&state),
            }))
        }
        IpcRequest::ScanStart { mode } => dispatch_scan_start(&state, mode.as_deref()).await,
        IpcRequest::ScanStatus => {
            let running = state.qscan_running.lock().await.is_some();
            let started_ms = state.qscan_started_ms.load(std::sync::atomic::Ordering::Acquire);
            let last_scan = state.qscan_last.read().await.clone();
            ok_json(&serde_json::json!({
                "status": "ok",
                "scanRunning": running,
                "scanStartedMs": started_ms,
                "scanResult": last_scan,
            }))
        }
        IpcRequest::ProfilesList => {
            let profiles = crate::profiles::list_profiles().await;
            ok_json(&serde_json::json!({
                "status": "ok",
                "profiles": profiles,
            }))
        }
        IpcRequest::ProfilesApply { index } => {
            crate::profiles::tick_iccid_profile_sync(&state).await;
            ok_json(&serde_json::json!({
                "status": "ok",
                "applied": true,
                "index": index,
            }))
        }
        IpcRequest::ProfilesSave { profile, edit_index } => {
            let input: crate::profiles::ProfileInput = match serde_json::from_value(profile) {
                Ok(p) => p,
                Err(e) => return err_ipc(format!("Invalid profile JSON: {e}")),
            };
            let reported = crate::handlers::reported_bands(&state);
            match crate::profiles::upsert_profile(edit_index, input, &reported, crate::profiles::ProfileOrigin::Api).await {
                Ok(()) => ok_json(&serde_json::json!({ "status": "ok", "saved": true, "editIndex": edit_index })),
                Err(e) => err_ipc(e.to_string()),
            }
        }
        IpcRequest::ProfilesDelete { index } => match crate::profiles::delete_profile(index).await {
            Ok(()) => ok_json(&serde_json::json!({ "status": "ok", "deleted": index })),
            Err(e) => err_ipc(e.to_string()),
        },
        IpcRequest::SimStatus => {
            let m = state.modem.read().await;
            let last_slot = state.last_sim_slot.load(std::sync::atomic::Ordering::Acquire);
            let switched_at = state.sim_switched_at_ms.load(std::sync::atomic::Ordering::Acquire);
            ok_json(&serde_json::json!({
                "status": "ok",
                "simSlot": m.identity.sim_slot,
                "lastSimSlot": last_slot,
                "iccid": m.identity.masked_iccid,
                "imsi": m.identity.masked_imsi,
                "phoneNumber": m.identity.phone_number,
                "switchedAtMs": switched_at,
            }))
        }
        IpcRequest::SimSwitch { slot } => {
            if slot != 1 && slot != 2 {
                return err_ipc("SIM slot must be 1 or 2");
            }
            let cmd = format!("AT+QUIMSLOT={slot}");
            match state.smd.exec(cmd, Priority::Interactive, Duration::from_secs(10)).await {
                Ok(r) if r.ok => {
                    crate::handlers::post_sim_slot(&state).await;
                    state.audit.event("ipc", "sim/switch", format!("SIM slot switched to {slot} via cellctl"));
                    ok_json(&serde_json::json!({ "status": "ok", "simSlot": slot }))
                }
                Ok(r) => err_ipc(format!("Modem rejected SIM switch: {}", r.body)),
                Err(e) => err_ipc(e),
            }
        }
        IpcRequest::TunnelStatus { tunnel } => dispatch_tunnel_status(&tunnel),
        IpcRequest::TunnelAction { tunnel, action } => dispatch_tunnel_action(&state, &tunnel, &action).await,
        IpcRequest::Events { limit } => {
            let cap = limit.unwrap_or(50).clamp(1, crate::obs::events::RING_CAP);
            let (events, counts, stored) = {
                let st = crate::obs::lock(&crate::obs::obs().events);
                (st.query(None, &[], cap), st.counts.clone(), st.len())
            };
            let counts_map: std::collections::BTreeMap<&str, u64> = crate::obs::events::EventKind::ALL
                .iter()
                .map(|k| (k.as_str(), counts.get(k).copied().unwrap_or(0)))
                .collect();
            ok_json(&serde_json::json!({
                "status": "ok",
                "events": events,
                "stored": stored,
                "countsSinceStart": counts_map,
            }))
        }
        IpcRequest::FailoverStatus => ok_json(&crate::obs::failover::status_json()),
        IpcRequest::FailoverConfigGet => {
            let cfg = crate::obs::lock(&crate::obs::obs().config).failover.clone();
            ok_json(&cfg)
        }
        IpcRequest::FailoverConfigSet {
            throughput_detect,
            baseline_bps,
            sustain_secs,
            release_secs,
            hint_ttl_secs,
        } => {
            {
                let mut obs_cfg = crate::obs::lock(&crate::obs::obs().config);
                if let Some(v) = throughput_detect {
                    obs_cfg.failover.throughput_detect = v;
                }
                if let Some(v) = baseline_bps {
                    if !(64_000..=10_000_000_000).contains(&v) {
                        return err_ipc("baseline_bps must be between 64000 and 10000000000");
                    }
                    obs_cfg.failover.baseline_bps = v;
                }
                if let Some(v) = sustain_secs {
                    if !(5..=3600).contains(&v) {
                        return err_ipc("sustain_secs must be between 5 and 3600");
                    }
                    obs_cfg.failover.sustain_secs = v;
                }
                if let Some(v) = release_secs {
                    if !(5..=3600).contains(&v) {
                        return err_ipc("release_secs must be between 5 and 3600");
                    }
                    obs_cfg.failover.release_secs = v;
                }
                if let Some(v) = hint_ttl_secs {
                    if !(10..=86400).contains(&v) {
                        return err_ipc("hint_ttl_secs must be between 10 and 86400");
                    }
                    obs_cfg.failover.hint_ttl_secs = v;
                }
            }
            if let Err(e) = crate::obs::save_config_async().await {
                return err_ipc(e);
            }
            let cfg = crate::obs::lock(&crate::obs::obs().config).failover.clone();
            ok_json(&cfg)
        }
        IpcRequest::TokensList => {
            let tokens = state.tokens.list();
            ok_json(&serde_json::json!({
                "status": "ok",
                "tokens": tokens,
            }))
        }
        IpcRequest::TokensCreate { name, kind, expires_in_days } => {
            let parsed_kind = match kind.to_ascii_lowercase().as_str() {
                "read" => crate::tokens::TokenKind::Read,
                "rw" => crate::tokens::TokenKind::Rw,
                _ => return err_ipc("Token kind must be 'read' or 'rw'"),
            };
            match state.tokens.create(&name, parsed_kind, expires_in_days) {
                Ok((info, plain)) => {
                    state.audit.event("ipc", "tokens/create", format!("Token {:?} created via cellctl", info.name));
                    ok_json(&serde_json::json!({
                        "status": "ok",
                        "info": info,
                        "token": plain,
                    }))
                }
                Err(e) => err_ipc(e),
            }
        }
        IpcRequest::TokensRevoke { id } => match state.tokens.revoke(&id) {
            Ok(Some(name)) => {
                state.audit.event("ipc", "tokens/revoke", format!("Token {name:?} revoked via cellctl"));
                ok_json(&serde_json::json!({ "status": "ok", "revoked": true, "id": id, "name": name }))
            }
            Ok(None) => err_ipc(format!("Token {id:?} not found")),
            Err(e) => err_ipc(e),
        },
        IpcRequest::TotpStatus => {
            let cfg: crate::totp::TotpConfig =
                crate::state::load_json_or_default(&crate::paths::p(crate::totp::TOTP_STATE_PATH));
            ok_json(&serde_json::json!({
                "status": "ok",
                "enabled": cfg.enabled,
                "pending": cfg.pending,
                "armed": crate::totp::is_totp_armed(),
                "algorithm": cfg.algorithm.as_str(),
                "digits": cfg.digits,
                "periodSecs": cfg.period_secs,
                "recoveryCodesRemaining": cfg.recovery_code_hashes.len(),
                "enrolledAt": cfg.enrolled_at,
            }))
        }
        IpcRequest::TotpDisable { code } => dispatch_totp_disable(&state, code.as_deref()),
        IpcRequest::SmsList => dispatch_sms_list(&state).await,
        IpcRequest::SmsSend { phone, message } => dispatch_sms_send(&state, &phone, &message).await,
        IpcRequest::SmsDelete { indices } => dispatch_sms_delete(&state, &indices).await,
        IpcRequest::BackupExport { include_identifiers, with_radio } => {
            let bundle = crate::appbackup::collect(&state, include_identifiers, with_radio).await;
            ok_json(&bundle)
        }
        IpcRequest::BackupImport { bundle_json, dry_run } => {
            dispatch_backup_import(&state, &bundle_json, dry_run).await
        }
        IpcRequest::SafeModeStatus => ok_json(&crate::safemode::status_json()),
        IpcRequest::SafeModeExit => {
            if !crate::safemode::active() {
                return err_ipc("The daemon is not in safe mode");
            }
            state.push_daemon_log("Leaving safe mode via cellctl: restarting the daemon");
            tokio::spawn(async {
                tokio::time::sleep(Duration::from_millis(500)).await;
                // SAFETY: signalling our own pid; SIGTERM runs the clean shutdown.
                unsafe { libc::kill(libc::getpid(), libc::SIGTERM) };
            });
            ok_json(&serde_json::json!({ "status": "restarting", "restartSecs": 8 }))
        }
        IpcRequest::EsimStatus { slot } => match crate::esim::esim_status(slot).await {
            Ok(resp) => ok_json(&resp),
            Err(e) => err_ipc(e.to_string()),
        },
        IpcRequest::EsimDownload {
            activation_code,
            confirmation_code,
            slot,
        } => {
            let req = crate::esim::EsimDownloadReq {
                activation_code,
                confirmation_code,
                slot,
            };
            let imei = Some(state.secrets.read().await.imei.clone()).filter(|i| !i.is_empty());
            match crate::esim::esim_download_with_imei(req, imei.as_deref()).await {
                Ok(resp) => {
                    state.audit.event(
                        "ipc",
                        "esim/download",
                        format!("Downloaded eSIM profile from {} on slot {} via cellctl", resp.smdp_address, resp.slot),
                    );
                    ok_json(&resp)
                }
                Err(e) => err_ipc(e.to_string()),
            }
        }
        IpcRequest::EsimEnable { iccid, slot } => {
            let req = crate::esim::EsimToggleReq {
                iccid,
                slot,
                refresh: true,
            };
            match crate::esim::esim_enable(req).await {
                Ok(resp) => {
                    crate::esim::after_profile_switch(&state, resp.slot).await;
                    state.audit.event(
                        "ipc",
                        "esim/enable",
                        format!("Enabled eSIM profile {} on slot {} via cellctl", resp.iccid, resp.slot),
                    );
                    ok_json(&resp)
                }
                Err(e) => err_ipc(e.to_string()),
            }
        }
        IpcRequest::EsimDisable { iccid, slot } => {
            let req = crate::esim::EsimToggleReq {
                iccid,
                slot,
                refresh: true,
            };
            match crate::esim::esim_disable(req).await {
                Ok(resp) => {
                    crate::esim::after_profile_switch(&state, resp.slot).await;
                    state.audit.event(
                        "ipc",
                        "esim/disable",
                        format!("Disabled eSIM profile {} on slot {} via cellctl", resp.iccid, resp.slot),
                    );
                    ok_json(&resp)
                }
                Err(e) => err_ipc(e.to_string()),
            }
        }
        IpcRequest::EsimNickname { iccid, nickname, slot } => {
            let req = crate::esim::EsimNicknameReq { iccid, nickname, slot };
            match crate::esim::esim_set_nickname(req).await {
                Ok(resp) => {
                    state.audit.event(
                        "ipc",
                        "esim/nickname",
                        format!("Updated eSIM profile {} nickname on slot {} via cellctl", resp.iccid, resp.slot),
                    );
                    ok_json(&resp)
                }
                Err(e) => err_ipc(e.to_string()),
            }
        }
        IpcRequest::EsimDelete { iccid, slot } => match crate::esim::esim_delete(&iccid, slot).await {
            Ok(resp) => {
                state.audit.event(
                    "ipc",
                    "esim/delete",
                    format!("Deleted eSIM profile {} on slot {} via cellctl", resp.iccid, resp.slot),
                );
                ok_json(&resp)
            }
            Err(e) => err_ipc(e.to_string()),
        },
        IpcRequest::EsimNotifications { slot } => match crate::esim::esim_send_notifications(slot).await {
            Ok(resp) => {
                state.audit.event(
                    "ipc",
                    "esim/notifications",
                    format!("Sent {} carrier notice(s) from slot {} via cellctl", resp.flushed, resp.slot),
                );
                ok_json(&resp)
            }
            Err(e) => err_ipc(e.to_string()),
        },
        IpcRequest::GnssStatus => ok_json(&crate::qmi::loc::get_gnss_snapshot_for_cli(&state).await),
        IpcRequest::GnssSet { enabled, auto_sync } => {
            match crate::qmi::loc::set_gnss_enabled(&state, enabled, auto_sync).await {
                Ok(resp) => {
                    state.audit.event(
                        "ipc",
                        "gnss/set",
                        format!("GNSS enabled={enabled} auto_sync={auto_sync:?} via cellctl"),
                    );
                    ok_json(&resp)
                }
                Err(e) => err_ipc(e),
            }
        }
        IpcRequest::UssdStatus => ok_json(&crate::qmi::ussd::ussd_status().await),
        IpcRequest::UssdSend { code } => match crate::qmi::ussd::ussd_send(&code).await {
            Ok(resp) => ok_json(&resp),
            Err(e) => err_ipc(e),
        },
        IpcRequest::UssdReply { text } => match crate::qmi::ussd::ussd_reply(&text).await {
            Ok(resp) => ok_json(&resp),
            Err(e) => err_ipc(e),
        },
        IpcRequest::UssdCancel => match crate::qmi::ussd::ussd_cancel().await {
            Ok(resp) => ok_json(&resp),
            Err(e) => err_ipc(e),
        },
        IpcRequest::ShaperStatus => ok_json(&serde_json::json!({
            "status": "ok",
            "config": crate::dataplane::ul_shaper::load_ul_shaper_config(),
            "runtime": crate::dataplane::ul_shaper::current_runtime(),
        })),
        IpcRequest::ShaperSet {
            mode,
            iface,
            static_ul_mbps,
            min_ul_mbps,
            max_ul_mbps,
        } => dispatch_shaper_set(&state, mode, iface, static_ul_mbps, min_ul_mbps, max_ul_mbps).await,
        IpcRequest::ShaperProbe { iface, rate_mbps } => {
            if !rate_mbps.is_finite() || !(0.5..=2000.0).contains(&rate_mbps) {
                return err_ipc("rate_mbps must be between 0.5 and 2000.0");
            }
            match crate::dataplane::ul_shaper::apply_shaper_once(&iface, rate_mbps).await {
                Ok(receipt) => ok_json(&serde_json::json!({
                    "status": "ok",
                    "receipt": receipt,
                })),
                Err(e) => err_ipc(e),
            }
        }
        IpcRequest::ShaperDetach { iface } => match crate::dataplane::ul_shaper::detach_shaper(&iface).await {
            Ok(()) => ok_json(&serde_json::json!({
                "status": "ok",
                "detached": iface,
            })),
            Err(e) => err_ipc(e),
        },
        IpcRequest::ClatStatus => ok_json(&serde_json::json!({
            "status": "ok",
            "config": crate::dataplane::clat::load_clat_config(),
            "runtime": crate::dataplane::clat::current_runtime(),
        })),
        IpcRequest::ClatSet {
            mode,
            fallback_nat64_prefix,
            iface,
        } => dispatch_clat_set(&state, mode, fallback_nat64_prefix, iface),
        IpcRequest::ClatSelftest => {
            match tokio::task::spawn_blocking(crate::dataplane::clat::run_tun_loopback_selftest).await {
                Ok(Ok(receipt)) => ok_json(&serde_json::json!({
                    "status": "ok",
                    "receipt": receipt,
                })),
                Ok(Err(e)) => err_ipc(e),
                Err(e) => err_ipc(format!("CLAT self-test task panicked: {e}")),
            }
        }
        IpcRequest::SlicesStatus => {
            let status = crate::dataplane::multipdn::list_slices_status().await;
            ok_json(&serde_json::json!({
                "status": "ok",
                "config": status["config"],
                "runtime": status["runtime"],
            }))
        }
        IpcRequest::SlicesDelete { id } => dispatch_slices_delete(&state, &id).await,
        IpcRequest::SlicesReconcile => match crate::dataplane::multipdn::reconcile_from_disk().await {
            Ok(runtime) => {
                state.audit.event("ipc", "slices/reconcile", "Reconciled Multi-PDN slices via cellctl");
                ok_json(&serde_json::json!({
                    "status": "ok",
                    "runtime": runtime,
                }))
            }
            Err(e) => err_ipc(e),
        },
        IpcRequest::WgList => match crate::vpn::wireguard::wg_list().await {
            Ok(v) => ok_json(&v),
            Err(e) => err_ipc(e),
        },
        IpcRequest::WgKeygen => {
            let (private_key, public_key) = crate::vpn::wireguard::wg_keygen();
            ok_json(&serde_json::json!({
                "status": "ok",
                "privateKey": private_key,
                "publicKey": public_key,
            }))
        }
        IpcRequest::WgImport {
            id,
            name,
            conf,
            enabled,
        } => match crate::vpn::wireguard::wg_import_conf(id, name, &conf, enabled).await {
            Ok(view) => {
                state.audit.event(
                    "ipc",
                    "wg/import",
                    format!("Imported WireGuard tunnel {} via cellctl", view.id),
                );
                ok_json(&serde_json::json!({
                    "status": "ok",
                    "tunnel": view,
                }))
            }
            Err(e) => err_ipc(e),
        },
        IpcRequest::WgToggle { id, enabled } => match crate::vpn::wireguard::wg_toggle(&id, enabled).await {
            Ok(view) => {
                state.audit.event(
                    "ipc",
                    "wg/toggle",
                    format!("Toggled WireGuard tunnel {} enabled={enabled} via cellctl", view.id),
                );
                ok_json(&serde_json::json!({
                    "status": "ok",
                    "tunnel": view,
                }))
            }
            Err(e) => err_ipc(e),
        },
        IpcRequest::WgDelete { id } => match crate::vpn::wireguard::wg_delete(&id).await {
            Ok(()) => {
                state.audit.event(
                    "ipc",
                    "wg/delete",
                    format!("Deleted WireGuard tunnel {id} via cellctl"),
                );
                ok_json(&serde_json::json!({
                    "status": "ok",
                    "deleted": id,
                }))
            }
            Err(e) => err_ipc(e),
        },
        IpcRequest::UsbStatus => {
            let mut status = tokio::task::spawn_blocking(crate::dataplane::usb_gadget::inspect_usb_gadget)
                .await
                .unwrap_or_default();
            let configured = state.settings.read().await.usb_gadget_mode.clone();
            if !configured.is_empty() {
                status.configured_mode = Some(configured);
            }
            ok_json(&serde_json::json!({
                "status": "ok",
                "usbGadget": status,
            }))
        }
        IpcRequest::UsbSetMode { mode } => {
            match crate::dataplane::usb_gadget::set_usb_gadget_mode(&state, &mode).await {
                Ok(status) => {
                    state.audit.event(
                        "ipc",
                        "usb/set-mode",
                        format!("Switched USB gadget mode to {} via cellctl", status.active_mode),
                    );
                    ok_json(&serde_json::json!({
                        "status": "ok",
                        "usbGadget": status,
                    }))
                }
                Err(e) => err_ipc(e),
            }
        }
    }
}

fn ok_json<T: Serialize + ?Sized>(value: &T) -> IpcResponse {
    match serde_json::to_string_pretty(value) {
        Ok(mut s) => {
            s.push('\n');
            IpcResponse { ok: true, output: s, error: None }
        }
        Err(e) => err_ipc(format!("JSON serialization error: {e}")),
    }
}

fn err_ipc(msg: impl Into<String>) -> IpcResponse {
    IpcResponse { ok: false, output: String::new(), error: Some(msg.into()) }
}

async fn dispatch_rrc_wake(state: &AppState) -> IpcResponse {
    let current = crate::dataplane::phy_capacity::current_phy_capacity(state).await;
    let on_active_5g = matches!(
        current.rrc_camp_posture.as_str(),
        "active_5g_sa" | "active_5g_endc"
    );
    if crate::obs::failover::is_active() && on_active_5g {
        return err_ipc("RRC wake refused: failover is active and modem is already on active 5G");
    }
    let ipv6_only = crate::telemetry::current_own_link(state).await == crate::telemetry::OwnLink::Ipv6Only;
    let (bind_addr, target) = if ipv6_only {
        ("[::]:0", "[2606:4700:4700::1111]:53")
    } else {
        ("0.0.0.0:0", "1.1.1.1:53")
    };
    let probe_res = match tokio::net::UdpSocket::bind(bind_addr).await {
        Ok(sock) => sock.send_to(&[0u8; 12], target).await.map(|_| ()).map_err(|e| e.to_string()),
        Err(e) => Err(e.to_string()),
    };
    state.wake_rf_loop();
    let updated = crate::dataplane::phy_capacity::current_phy_capacity(state).await;
    ok_json(&serde_json::json!({
        "status": "ok",
        "target": target,
        "probeSent": probe_res.is_ok(),
        "probeError": probe_res.err(),
        "capacity": updated,
    }))
}

async fn dispatch_dataplane_config_set(
    state: &AppState,
    mode: Option<String>,
    iface: Option<String>,
    profile_index: Option<u8>,
) -> IpcResponse {
    let mut cfg = crate::dataplane::load_config();
    if let Some(m) = mode {
        match m.to_ascii_lowercase().as_str() {
            "native" => cfg.mode = crate::dataplane::DataplaneMode::Native,
            "coexist" => cfg.mode = crate::dataplane::DataplaneMode::Coexist,
            _ => return err_ipc("mode must be 'native' or 'coexist'"),
        }
    }
    if let Some(i) = iface {
        cfg.iface = i;
    }
    if let Some(idx) = profile_index {
        cfg.profile_index = idx;
    }
    if let Err(e) = crate::dataplane::validate_full_config(&cfg) {
        return err_ipc(e);
    }
    if let Err(e) = crate::dataplane::apply_config_from_backup(state, cfg.clone()).await {
        return err_ipc(e);
    }
    ok_json(&cfg)
}

async fn dispatch_bands_get(state: &AppState) -> IpcResponse {
    match crate::handlers::read_radio_fields(state).await {
        Ok((cfg, _)) => ok_json(&serde_json::json!({
            "status": "ok",
            "live": true,
            "lte": cfg.lte,
            "nsa": cfg.nsa,
            "sa": cfg.sa,
            "modePref": cfg.mode,
            "nr5gDisable": cfg.disable,
        })),
        Err(_) => {
            let reported = crate::handlers::reported_bands(state);
            ok_json(&serde_json::json!({
                "status": "ok",
                "live": false,
                "lte": crate::handlers::modem_band_set(&reported, crate::handlers::BandRat::Lte),
                "nsa": crate::handlers::modem_band_set(&reported, crate::handlers::BandRat::NsaNr5g),
                "sa": crate::handlers::modem_band_set(&reported, crate::handlers::BandRat::SaNr5g),
            }))
        }
    }
}

async fn dispatch_bands_set(
    state: &AppState,
    lte: Option<Vec<String>>,
    nsa: Option<Vec<String>>,
    sa: Option<Vec<String>>,
    reset: bool,
) -> IpcResponse {
    let _op_lease = match crate::handlers::acquire_operator_radio_lease(state).await {
        Ok(l) => l,
        Err(e) => return err_ipc(e),
    };
    let _radio = crate::radio::lock(state).await;
    if let Err(e) = _op_lease.check(false) {
        return err_ipc(format!("Band change cancelled or superseded ({e:?})"));
    }
    let _inv = crate::handlers::ReadCacheInvalidateGuard(state);
    let (cur, _) = match crate::handlers::read_radio_fields(state).await {
        Ok(v) => v,
        Err(e) => return err_ipc(e),
    };
    let next_bands = if reset {
        let reported = crate::handlers::reported_bands(state);
        [
            crate::handlers::modem_band_set(&reported, crate::handlers::BandRat::Lte),
            crate::handlers::modem_band_set(&reported, crate::handlers::BandRat::NsaNr5g),
            crate::handlers::modem_band_set(&reported, crate::handlers::BandRat::SaNr5g),
        ]
    } else {
        let clean = |rat: crate::handlers::BandRat, opt: Option<Vec<String>>, cur_list: &[String]| {
            match opt {
                Some(list) => crate::handlers::clean_band_list(rat, &list, None),
                None => Ok(cur_list.to_vec()),
            }
        };
        let lte_v = match clean(crate::handlers::BandRat::Lte, lte, &cur.lte) {
            Ok(v) => v,
            Err(e) => return err_ipc(e),
        };
        let nsa_v = match clean(crate::handlers::BandRat::NsaNr5g, nsa, &cur.nsa) {
            Ok(v) => v,
            Err(e) => return err_ipc(e),
        };
        let sa_v = match clean(crate::handlers::BandRat::SaNr5g, sa, &cur.sa) {
            Ok(v) => v,
            Err(e) => return err_ipc(e),
        };
        [lte_v, nsa_v, sa_v]
    };
    let steps = crate::handlers::plan_radio_steps(&cur, Some(&next_bands), None, None);
    let mut applied = Vec::with_capacity(steps.len());
    for step in &steps {
        match state.smd.exec(step.command(), Priority::Interactive, Duration::from_secs(10)).await {
            Ok(r) if r.ok => applied.push(step.name().to_string()),
            Ok(r) => return err_ipc(format!("Band write {} failed: {}", step.name(), r.body)),
            Err(e) => return err_ipc(format!("Band write {} failed: {e}", step.name())),
        }
    }
    crate::handlers::forget_radio_mode(state);
    ok_json(&serde_json::json!({
        "status": "ok",
        "reset": reset,
        "appliedSteps": applied,
        "lte": next_bands[0],
        "nsa": next_bands[1],
        "sa": next_bands[2],
    }))
}

async fn dispatch_mode_get(state: &AppState) -> IpcResponse {
    match crate::handlers::read_radio_fields(state).await {
        Ok((cfg, _)) => ok_json(&serde_json::json!({
            "status": "ok",
            "live": true,
            "modePref": cfg.mode,
            "nr5gDisable": cfg.disable,
        })),
        Err(_) => ok_json(&serde_json::json!({
            "status": "ok",
            "live": false,
            "modePref": "AUTO",
            "nr5gDisable": 0,
        })),
    }
}

async fn dispatch_mode_set(
    state: &AppState,
    mode_pref: Option<String>,
    nr5g_disable: Option<i32>,
) -> IpcResponse {
    if mode_pref.is_none() && nr5g_disable.is_none() {
        return err_ipc("Specify mode_pref and/or nr5g_disable");
    }
    if let Some(d) = nr5g_disable
        && !(0..=3).contains(&d)
    {
        return err_ipc("nr5g_disable must be 0, 1, 2, or 3");
    }
    let _op_lease = match crate::handlers::acquire_operator_radio_lease(state).await {
        Ok(l) => l,
        Err(e) => return err_ipc(e),
    };
    let _radio = crate::radio::lock(state).await;
    if let Err(e) = _op_lease.check(false) {
        return err_ipc(format!("Mode change cancelled or superseded ({e:?})"));
    }
    let _inv = crate::handlers::ReadCacheInvalidateGuard(state);
    let (cur, _) = match crate::handlers::read_radio_fields(state).await {
        Ok(v) => v,
        Err(e) => return err_ipc(e),
    };
    let steps = crate::handlers::plan_radio_steps(&cur, None, mode_pref.as_deref(), nr5g_disable);
    let mut applied = Vec::with_capacity(steps.len());
    for step in &steps {
        match state.smd.exec(step.command(), Priority::Interactive, Duration::from_secs(10)).await {
            Ok(r) if r.ok => applied.push(step.name().to_string()),
            Ok(r) => return err_ipc(format!("Mode write {} failed: {}", step.name(), r.body)),
            Err(e) => return err_ipc(format!("Mode write {} failed: {e}", step.name())),
        }
    }
    crate::handlers::forget_radio_mode(state);
    ok_json(&serde_json::json!({
        "status": "ok",
        "appliedSteps": applied,
        "modePref": mode_pref.unwrap_or(cur.mode),
        "nr5gDisable": nr5g_disable.unwrap_or(cur.disable),
    }))
}

async fn dispatch_tuning_get(state: &AppState) -> IpcResponse {
    match crate::radio_tuning::tuning_for_read(state, false).await {
        Ok((tuning, phy, cached)) => ok_json(&serde_json::json!({
            "status": "ok",
            "live": true,
            "cached": cached,
            "tuning": tuning,
            "phy": phy,
        })),
        Err(_) => {
            let phy = state.phy_diag.read().await.clone();
            ok_json(&serde_json::json!({
                "status": "ok",
                "live": false,
                "cached": true,
                "tuning": crate::radio_tuning::RadioTuningState::default(),
                "phy": phy,
            }))
        }
    }
}

async fn dispatch_tuning_set(state: &AppState, patch_val: serde_json::Value) -> IpcResponse {
    let patch: crate::radio_tuning::RadioTuningPatch = match serde_json::from_value(patch_val) {
        Ok(p) => p,
        Err(e) => return err_ipc(format!("Invalid tuning patch JSON: {e}")),
    };
    let _inv = crate::handlers::ReadCacheInvalidateGuard(state);
    match crate::radio_tuning::apply_tuning_patch(state, patch).await {
        Ok(applied) => ok_json(&serde_json::json!({
            "status": "ok",
            "applied": applied,
        })),
        Err((_, msg, _)) => err_ipc(msg),
    }
}

async fn dispatch_lock_status(state: &AppState) -> IpcResponse {
    let cmds = vec![
        ("AT+QNWLOCK=\"common/4g\"".into(), Duration::from_secs(4)),
        ("AT+QNWLOCK=\"common/5g\"".into(), Duration::from_secs(4)),
        ("AT+QNWLOCK=\"save_ctrl\"".into(), Duration::from_secs(4)),
    ];
    let res = state.smd.exec_batch(cmds, Priority::Interactive).await.ok();
    let get_b = |i: usize| -> String {
        res.as_ref()
            .and_then(|v| v.get(i))
            .and_then(|r| r.as_ref().ok())
            .map(|r| r.body.clone())
            .unwrap_or_default()
    };
    let s = state.settings.read().await.clone();
    let bypassed = state.cell_lock_bypassed.load(std::sync::atomic::Ordering::Acquire);
    let reason = crate::state::CellLockBypassReason::from_u8(
        state.cell_lock_bypass_reason.load(std::sync::atomic::Ordering::Acquire),
    );
    ok_json(&serde_json::json!({
        "status": "ok",
        "lteRaw": get_b(0),
        "nr5gRaw": get_b(1),
        "saveCtrlRaw": get_b(2),
        "bypassed": bypassed,
        "bypassReason": reason.as_str(),
        "cellLockDeadmanEnabled": s.cell_lock_deadman_enabled,
        "cellLockDeadmanSecs": s.cell_lock_deadman_secs,
        "schedule": {
            "enabled": s.cell_lock_sched_enabled,
            "startTime": s.cell_lock_start_time,
            "endTime": s.cell_lock_end_time,
            "lteLock": s.cell_lock_lte,
            "nr5gLock": s.cell_lock_nr5g,
            "nrArfcnLock": s.cell_lock_nr_arfcn,
            "ltePersist": s.cell_lock_lte_persist,
            "nr5gPersist": s.cell_lock_nr5g_persist,
        },
    }))
}

async fn dispatch_lock_set(
    state: &AppState,
    rat: &str,
    pci: i64,
    arfcn: i64,
    scs: Option<i64>,
    band: Option<i64>,
    persist: bool,
) -> IpcResponse {
    let rat = match rat.to_ascii_lowercase().as_str() {
        "lte" | "4g" => "lte",
        "nr5g" | "5g" => "nr5g",
        _ => return err_ipc("rat must be 'lte' or 'nr5g'"),
    };
    let req = crate::handlers::CellLockReq::from_cli(rat, pci, arfcn, scs, band, persist);
    relay(crate::handlers::post_cell_lock(axum::extract::State(http_ctx(state)), axum::Json(req)).await).await
}

async fn dispatch_lock_clear(state: &AppState, rat: Option<&str>) -> IpcResponse {
    let rat = match rat.map(|s| s.to_ascii_lowercase()).as_deref() {
        None | Some("all") => "all",
        Some("lte" | "4g") => "lte",
        Some("nr5g" | "5g") => "nr5g",
        Some(_) => return err_ipc("rat must be 'lte', 'nr5g', or 'all'"),
    };
    let q = crate::handlers::RatQuery::for_rat(rat);
    relay(crate::handlers::delete_cell_lock(axum::extract::State(http_ctx(state)), axum::extract::Query(q)).await).await
}

fn http_ctx(state: &AppState) -> crate::http::HttpCtx {
    crate::http::HttpCtx { app: state.clone(), enforce_uhttpd_loopback: false }
}

/// The answer of an API handler as an IPC answer.
async fn relay(resp: axum::response::Response) -> IpcResponse {
    let ok = resp.status().is_success();
    let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024).await.unwrap_or_default();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap_or_default();
    if ok {
        ok_json(&v)
    } else {
        err_ipc(v["error"].as_str().unwrap_or("The request failed"))
    }
}

async fn dispatch_lock_bypass(state: &AppState, enabled: Option<bool>) -> IpcResponse {
    if let Some(en) = enabled {
        state.cell_lock_bypassed.store(en, std::sync::atomic::Ordering::Release);
        if !en {
            state.cell_lock_bypass_reason.store(
                crate::state::CellLockBypassReason::None.to_u8(),
                std::sync::atomic::Ordering::Release,
            );
        }
    }
    let bypassed = state.cell_lock_bypassed.load(std::sync::atomic::Ordering::Acquire);
    let reason = crate::state::CellLockBypassReason::from_u8(
        state.cell_lock_bypass_reason.load(std::sync::atomic::Ordering::Acquire),
    );
    ok_json(&serde_json::json!({
        "status": "ok",
        "bypassed": bypassed,
        "bypassReason": reason.as_str(),
    }))
}

async fn dispatch_scan_start(state: &AppState, mode: Option<&str>) -> IpcResponse {
    let (mode_label, qscan_cmd) = match crate::handlers::qscan_command_for_mode(mode) {
        Ok(v) => v,
        Err(e) => return err_ipc(e),
    };
    {
        let mut guard = state.qscan_running.lock().await;
        if guard.is_some() {
            return err_ipc("A cell scan is already running");
        }
        *guard = Some(serde_json::json!({ "mode": mode_label }));
    }
    state
        .qscan_started_ms
        .store(crate::state::mono_ms(), std::sync::atomic::Ordering::Release);
    let st = state.clone();
    let cmd = qscan_cmd.to_string();
    let label = mode_label.to_string();
    tokio::spawn(async move {
        let res = st.smd.exec(cmd, Priority::Interactive, Duration::from_secs(120)).await;
        // The same record the console's scan leaves, so its results page can show this one.
        let error = match res {
            Ok(r) if r.ok => Ok(r.body),
            Ok(r) if r.body.trim().is_empty() => Err("Cell scan failed".to_string()),
            Ok(r) => Err(r.body),
            Err(e) => Err(e),
        };
        let payload = match error {
            Ok(raw) => serde_json::json!({
                "status": "completed",
                "mode": label,
                "timestamp": crate::state::format_now_hms(),
                "entries": crate::parsers::parse_qscan_entries(&raw),
                "raw": raw,
            }),
            Err(e) => serde_json::json!({
                "status": "error",
                "mode": label,
                "error": e,
                "timestamp": crate::state::format_now_hms(),
            }),
        };
        *st.qscan_last.write().await = Some(payload);
        *st.qscan_running.lock().await = None;
        st.qscan_started_ms.store(0, std::sync::atomic::Ordering::Release);
    });
    ok_json(&serde_json::json!({
        "status": "started",
        "mode": mode_label,
    }))
}

fn dispatch_tunnel_status(tunnel: &str) -> IpcResponse {
    match tunnel.to_ascii_lowercase().as_str() {
        "warp" => {
            let st = crate::vpn::load_state();
            let rt = crate::vpn::runtime();
            let mode = crate::vpn::current_mode();
            ok_json(&serde_json::json!({
                "status": "ok",
                "tunnel": "warp",
                "mode": mode,
                "state": st,
                "runtime": rt,
            }))
        }
        "cloudflared" => {
            let init_path = crate::paths::p("/etc/init.d/cloudflared");
            let init_exists = Path::new(&init_path).exists();
            let installed = crate::vpn::have("cloudflared");
            ok_json(&serde_json::json!({
                "status": "ok",
                "tunnel": "cloudflared",
                "installed": installed,
                "configured": init_exists,
            }))
        }
        "tailscale" => {
            let pulse = crate::vpn::cached_tailscale_pulse();
            ok_json(&serde_json::json!({
                "status": "ok",
                "tunnel": "tailscale",
                "enabled": pulse.enabled,
                "running": pulse.running,
                "loggedIn": pulse.logged_in,
            }))
        }
        _ => err_ipc("tunnel must be 'warp', 'cloudflared', or 'tailscale'"),
    }
}

async fn dispatch_tunnel_action(state: &AppState, tunnel: &str, action: &str) -> IpcResponse {
    let t = tunnel.to_ascii_lowercase();
    let a = action.to_ascii_lowercase();
    if !matches!(a.as_str(), "start" | "stop" | "restart") {
        return err_ipc("action must be 'start', 'stop', or 'restart'");
    }
    // The console's own handlers: the same checks, and the same look at whether it really runs.
    let service = serde_json::json!({ "action": a });
    let ctx = axum::extract::State(http_ctx(state));
    let answer = match t.as_str() {
        "cloudflared" => match serde_json::from_value(service) {
            Ok(req) => crate::vpn::cloudflared::post_service(ctx, axum::Json(req)).await,
            Err(e) => return err_ipc(e.to_string()),
        },
        "tailscale" => match serde_json::from_value(service) {
            Ok(req) => crate::vpn::tailscale::post_service(ctx, axum::Json(req)).await,
            Err(e) => return err_ipc(e.to_string()),
        },
        "warp" => {
            let action = match a.as_str() {
                "start" => "up",
                "stop" => "down",
                other => other,
            };
            match crate::vpn::warp_connection(action).await {
                Ok(()) => crate::admin::ok(serde_json::json!({})),
                Err(e) => crate::admin::server(e),
            }
        }
        _ => return err_ipc("tunnel must be 'warp', 'cloudflared', or 'tailscale'"),
    };
    state.audit.event("ipc", &format!("tunnels/{t}/{a}"), format!("Tunnel {t} {a} via cellctl"));
    match relay(answer).await {
        r if r.ok => ok_json(&serde_json::json!({ "status": "ok", "tunnel": t, "action": a, "output": "" })),
        refused => refused,
    }
}

fn dispatch_totp_disable(state: &AppState, code: Option<&str>) -> IpcResponse {
    let path = crate::paths::p(crate::totp::TOTP_STATE_PATH);
    let mut cfg: crate::totp::TotpConfig = crate::state::load_json_or_default(&path);
    if cfg.enabled {
        let Some(presented) = code.map(str::trim).filter(|s| !s.is_empty()) else {
            return err_ipc("totp_required");
        };
        if let Err(why) = crate::totp::verify_code_against_config(
            &mut cfg,
            presented,
            crate::auth::now_secs(),
            true,
        ) {
            return err_ipc(why);
        }
    }
    let reset = crate::totp::TotpConfig::default();
    let bytes = match serde_json::to_vec_pretty(&reset) {
        Ok(b) => b,
        Err(e) => return err_ipc(format!("Serialize TOTP config: {e}")),
    };
    if let Err(e) = crate::state::atomic_write(Path::new(&path), &bytes, 0o600) {
        return err_ipc(e);
    }
    crate::totp::clear_all_elevated();
    state.push_daemon_log("TOTP step-up MFA disabled via cellctl");
    ok_json(&serde_json::json!({ "status": "ok", "enabled": false }))
}

async fn dispatch_sms_list(state: &AppState) -> IpcResponse {
    let (msgs, transport) = crate::qmi::wms::list_inbox(state).await;
    ok_json(&serde_json::json!({
        "status": "ok",
        "transport": transport,
        "messages": msgs,
    }))
}

async fn dispatch_sms_send(state: &AppState, phone: &str, message: &str) -> IpcResponse {
    match crate::qmi::wms::send_sms(state, phone, message).await {
        Ok((segments, transport)) => ok_json(&serde_json::json!({
            "status": "ok",
            "segments": segments,
            "transport": transport,
        })),
        Err(e) => err_ipc(e),
    }
}

async fn dispatch_sms_delete(state: &AppState, indices: &[i32]) -> IpcResponse {
    let (transport, deleted) = crate::qmi::wms::delete_sms(state, indices, None).await;
    ok_json(&serde_json::json!({
        "status": "ok",
        "deleted": deleted,
        "transport": transport,
    }))
}

async fn dispatch_shaper_set(
    state: &AppState,
    mode: Option<String>,
    iface: Option<String>,
    static_ul_mbps: Option<f64>,
    min_ul_mbps: Option<f64>,
    max_ul_mbps: Option<f64>,
) -> IpcResponse {
    let mut cfg = crate::dataplane::ul_shaper::load_ul_shaper_config();
    if let Some(m) = mode {
        cfg.mode = m.trim().to_ascii_lowercase();
    }
    if let Some(i) = iface {
        let trimmed = i.trim();
        cfg.iface = if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("auto") {
            None
        } else {
            Some(trimmed.to_string())
        };
    }
    if let Some(v) = static_ul_mbps {
        cfg.static_ul_mbps = v;
    }
    if let Some(v) = min_ul_mbps {
        cfg.min_ul_mbps = v;
    }
    if let Some(v) = max_ul_mbps {
        cfg.max_ul_mbps = v;
    }
    if let Err(e) = crate::dataplane::ul_shaper::validate_ul_shaper_config(&cfg) {
        return err_ipc(e);
    }
    if let Err(e) = crate::dataplane::ul_shaper::save_ul_shaper_config(&cfg) {
        return err_ipc(e);
    }
    crate::dataplane::ul_shaper::reconcile_once(state, &cfg).await;
    state.audit.event(
        "ipc",
        "shaper/set",
        format!(
            "UL shaper updated via cellctl (mode={}, static={} Mbps, range={}..={} Mbps)",
            cfg.mode, cfg.static_ul_mbps, cfg.min_ul_mbps, cfg.max_ul_mbps
        ),
    );
    ok_json(&serde_json::json!({
        "status": "ok",
        "config": cfg,
        "runtime": crate::dataplane::ul_shaper::current_runtime(),
    }))
}

fn dispatch_clat_set(
    state: &AppState,
    mode: Option<String>,
    fallback_nat64_prefix: Option<String>,
    iface: Option<String>,
) -> IpcResponse {
    let mut cfg = crate::dataplane::clat::load_clat_config();
    if let Some(m) = mode {
        cfg.mode = m.trim().to_ascii_lowercase();
    }
    if let Some(pfx) = fallback_nat64_prefix {
        cfg.fallback_nat64_prefix = pfx.trim().to_string();
    }
    if let Some(i) = iface {
        cfg.iface = i.trim().to_string();
    }
    if let Err(e) = crate::dataplane::clat::validate_clat_config(&cfg) {
        return err_ipc(e);
    }
    if let Err(e) = crate::dataplane::clat::save_clat_config(&cfg) {
        return err_ipc(e);
    }
    crate::dataplane::clat::notify_wake();
    state.audit.event(
        "ipc",
        "clat/set",
        format!(
            "CLAT updated via cellctl (mode={}, iface={}, fallback={})",
            cfg.mode, cfg.iface, cfg.fallback_nat64_prefix
        ),
    );
    ok_json(&serde_json::json!({
        "status": "ok",
        "config": cfg,
        "runtime": crate::dataplane::clat::current_runtime(),
    }))
}

async fn dispatch_slices_delete(state: &AppState, id: &str) -> IpcResponse {
    let mut cfg = crate::dataplane::multipdn::load_slices_config();
    let before = cfg.slices.len();
    cfg.slices.retain(|s| s.id != id);
    if cfg.slices.len() == before {
        return err_ipc(format!("unknown slice {id:?}"));
    }
    let runtime = match crate::dataplane::multipdn::store_and_apply(&cfg).await {
        Ok(rt) => rt,
        Err(e) => return err_ipc(e),
    };
    state.audit.event(
        "ipc",
        "slices/delete",
        format!("Deleted Multi-PDN slice {id} via cellctl"),
    );
    ok_json(&serde_json::json!({
        "status": "ok",
        "deleted": id,
        "runtime": runtime,
    }))
}

async fn dispatch_backup_import(state: &AppState, bundle_json: &str, dry_run: bool) -> IpcResponse {
    let bundle = match crate::appbackup::parse_bundle(bundle_json.as_bytes()) {
        Ok(b) => b,
        Err(errs) => return err_ipc(format!("Bundle rejected: {}", errs.join("; "))),
    };
    if let Err(errs) = crate::appbackup::validate(&bundle) {
        return err_ipc(format!("Bundle invalid: {}", errs.join("; ")));
    }
    let current = crate::appbackup::collect(state, false, false).await;
    let items = crate::appbackup::preview(&current, &bundle);
    if !dry_run {
        if let Some(dp) = bundle.dataplane.clone()
            && let Err(e) = crate::dataplane::apply_config_from_backup(state, dp).await
        {
            return err_ipc(format!("Apply dataplane failed: {e}"));
        }
        state.audit.event("ipc", "backup/import", "Configuration backup imported via cellctl");
    }
    ok_json(&serde_json::json!({
        "status": "ok",
        "dryRun": dry_run,
        "validated": true,
        "items": items,
    }))
}

/// Body of the `cellctl status` reply. Serialised from borrowed state: the
/// snapshot (with its raw AT reply cache) is not cloned and no intermediate
/// JSON tree is built. Same members and two-space indent as before; the
/// top-level keys keep their (sorted) order, members of the nested objects
/// now come in declaration order instead of sorted.
pub(crate) async fn quectel_status_json(state: &AppState) -> String {
    #[derive(Serialize)]
    struct Status<'a> {
        bearers: &'a [crate::parsers::WwanBearerInfo],
        carriers: &'a [crate::parsers::CarrierComponent],
        internals: &'a crate::state::SystemInternals,
        mimo: &'a crate::parsers::MimoSignalData,
        operator: &'a str,
        serving: &'a Option<crate::parsers::ServingCellInfo>,
        version: &'a str,
    }
    let modem = state.modem.read().await;
    let internals = state.internals.read().await;
    let mut json = serde_json::to_string_pretty(&Status {
        bearers: &modem.bearers,
        carriers: &modem.carriers,
        internals: &internals,
        mimo: &modem.mimo,
        operator: &modem.operator,
        serving: &modem.serving,
        version: &state.version,
    })
    .unwrap_or_default();
    json.push('\n');
    json
}

/// `key value` lines for `cellctl metrics --at` (and `scripts/dev/bench-modem.sh`).
pub(crate) fn at_stats_text(state: &AppState) -> String {
    use std::fmt::Write;
    use std::sync::atomic::Ordering::Relaxed;
    let st = state.smd.stats();
    let mut out = String::with_capacity(2048);
    let _ = writeln!(out, "at_commands {}", st.commands_total.load(Relaxed));
    let _ = writeln!(out, "at_errors {}", st.at_errors.load(Relaxed));
    let _ = writeln!(out, "at_timeouts {}", st.timeouts.load(Relaxed));
    let _ = writeln!(out, "at_preempted {}", st.preempted.load(Relaxed));
    let _ = writeln!(out, "at_port_opens {}", st.port_opens.load(Relaxed));
    let _ = writeln!(out, "rf_polls_fast {}", st.rf_fast_polls.load(Relaxed));
    let _ = writeln!(out, "rf_polls_full {}", st.rf_full_polls.load(Relaxed));
    let _ = writeln!(out, "rf_signal_queries_down {}", u8::from(st.signal_queries_down.load(Relaxed)));
    let _ = writeln!(out, "rf_one_line_allowed {}", u8::from(crate::telemetry::fast_compound_allowed(state)));
    let count = st.latency_count.load(Relaxed);
    let _ = writeln!(out, "at_lat_count {count}");
    let _ = writeln!(out, "at_lat_sum_us {}", st.latency_sum_us.load(Relaxed));
    let buckets: Vec<u64> = st.latency_buckets.iter().map(|b| b.load(Relaxed)).collect();
    for q in [50u64, 90, 99] {
        let _ = writeln!(
            out,
            "at_lat_p{q}_le_us {}",
            latency_quantile_bound_us(&buckets, count, q).map_or_else(|| "inf".to_string(), |b| b.to_string())
        );
    }
    let mut cum = 0u64;
    for (bound, n) in crate::smd::LATENCY_BUCKETS_US.iter().zip(&buckets) {
        cum += n;
        let _ = writeln!(out, "at_lat_bucket_le_us {bound} {cum}");
    }
    let _ = writeln!(out, "ws_clients {}", state.ws_tx.receiver_count());
    let _ = writeln!(out, "daemon_uptime_ms {}", crate::telemetry::process_age_ms().unwrap_or(0));
    let (first_ms, first_cmds) = crate::telemetry::first_snapshot_timing();
    let _ = writeln!(out, "first_snapshot_ms {first_ms}");
    let _ = writeln!(out, "first_snapshot_at_commands {first_cmds}");
    for row in st.per_command_snapshot() {
        let _ = writeln!(
            out,
            "at_cmd count={} failed={} avg_us={} max_us={} total_ms={} cmd={}",
            row.count,
            row.failed,
            row.total_us / row.count.max(1),
            row.max_us,
            row.total_us / 1000,
            row.command
        );
    }
    out
}

/// Upper bucket bound (µs) under which `q` percent of the samples fall;
/// `None` when it lies beyond the last finite bucket (or there are none).
pub(crate) fn latency_quantile_bound_us(buckets: &[u64], count: u64, q: u64) -> Option<u64> {
    if count == 0 {
        return None;
    }
    let want = (count * q).div_ceil(100).max(1);
    let mut cum = 0u64;
    for (bound, n) in crate::smd::LATENCY_BUCKETS_US.iter().zip(buckets) {
        cum += n;
        if cum >= want {
            return Some(*bound);
        }
    }
    None
}

fn log_r10_busy(state: &AppState, requested: R10Action, running: R10Action, elapsed: Duration) {
    state.push_daemon_log(format!(
        "r10-modem-ctl: {} requested while {} is in progress ({}s); not re-run",
        requested.name(),
        running.name(),
        elapsed.as_secs()
    ));
}

async fn build_r10_status_text_async(state: &AppState) -> String {
    // Synthesize all 19 legacy `r10-modem-ctl status` keys directly from
    // cached daemon state + live RTNETLINK with 0 `/dev/smd11` AT commands,
    // 0 `Priority::Emergency` preemptions, and 0 `ubus` subprocess forks.
    let dp = crate::dataplane::current_snapshot().await;
    let (wan_up, wan_uptime, l3_device) = query_wan_zero_fork(&dp).await;
    let modem_uptime_s = read_proc_uptime_secs();
    let maintenance_pause = is_maintenance_pause_active(state).await;

    let mut text = {
        let modem = state.modem.read().await;
        format_r10_status_from_cached(
            wan_up,
            wan_uptime,
            &l3_device,
            modem_uptime_s,
            &modem,
            &dp,
        )
    };
    if maintenance_pause {
        text.push_str("maintenance_pause=1\n");
    }
    let (wan_v4_usable, wan_v6_usable) = resolve_wan_family_usable(
        crate::dataplane::wds_v4_usable(),
        crate::dataplane::wds_v6_usable(),
        crate::dataplane::is_native_mode(),
        crate::dataplane::is_wds_v4_connected(),
        crate::dataplane::is_wds_v6_connected(),
        wan_up,
    );
    text.push_str(&format!(
        "wan_v4_usable={wan_v4_usable}\nwan_v6_usable={wan_v6_usable}\n"
    ));
    append_phy_capacity_status_lines(&mut text, state, &dp).await;
    text
}

/// Appends the 6 PHY/offload status lines (`dl_phy_ceiling_mbps`,
/// `ul_phy_ceiling_mbps`, `pre_congestion_signal`, `ul_power_headroom_db`,
/// `hw_offload_mode`, `hw_offload_pct`) after the 19 legacy Route10 keys.
async fn append_phy_capacity_status_lines(
    out: &mut String,
    state: &AppState,
    _dp: &crate::dataplane::DataplaneSnapshot,
) {
    let cap = crate::dataplane::phy_capacity::current_phy_capacity(state).await;
    crate::dataplane::phy_capacity::append_r10_phy_offload_lines(out, &cap);
}

/// Zero-fork WAN liveness check using pure `AF_NETLINK` + native WDS state.
async fn query_wan_zero_fork(dp: &crate::dataplane::DataplaneSnapshot) -> (u8, u64, String) {
    let native_mode = crate::dataplane::is_native_mode();
    let wds_connected = crate::dataplane::is_wds_connected();
    let netlink_dev = if !native_mode || wds_connected {
        tokio::task::spawn_blocking(crate::netlink::detect_active_rmnet_wan_live)
            .await
            .ok()
            .flatten()
    } else {
        None
    };
    let (wan_up, wan_uptime, mut l3_device) = resolve_native_wan_up(
        native_mode,
        wds_connected,
        netlink_dev,
        crate::dataplane::native_wan_uptime_secs(),
        read_proc_uptime_secs(),
    );
    if l3_device == "none" {
        l3_device = dp
            .links
            .iter()
            .find(|l| l.name.starts_with("rmnet_data") && l.up)
            .map(|l| l.name.clone())
            .unwrap_or_else(detect_first_up_rmnet);
    }
    (wan_up, wan_uptime, l3_device)
}

/// Synthesize the 17 core `r10-modem-ctl status` `key=value` lines directly
/// from cached `ModemSnapshot` + QRTR `DataplaneSnapshot` (0 AT commands).
pub(crate) fn format_r10_status_from_cached(
    wan_up: u8,
    wan_uptime: u64,
    l3_device: &str,
    modem_uptime_s: u64,
    modem: &crate::state::ModemSnapshot,
    dp: &crate::dataplane::DataplaneSnapshot,
) -> String {
    let cfun: i32 = if let Some(op) = dp.operating_mode.as_deref() {
        match op.to_ascii_lowercase().as_str() {
            "online" => 1,
            "low-power" | "lpm" => 0,
            "offline" => 4,
            _ if modem.answering == Some(true) || modem.updated_mono_ms > 0 => modem.identity.cfun,
            _ => 1,
        }
    } else if modem.answering == Some(true) || modem.updated_mono_ms > 0 {
        modem.identity.cfun
    } else if dp.qrtr.available && dp.nas_sys.is_some() {
        1
    } else {
        -1
    };
    let at_token_ok = if cfun != -1 { 1 } else { 0 };

    let mut mode = String::new();
    let mut lte_band = String::new();
    let mut lte_rsrp = String::new();
    let mut lte_rsrq = String::new();
    let mut nr_band = String::new();
    let mut nr_rsrp = String::new();
    let mut nr_sinr = String::new();
    let mut nr_rsrq = String::new();
    let mut band = String::new();

    if let Some(sc) = modem.serving.as_ref()
        && !sc.state.eq_ignore_ascii_case("SEARCH")
        && !sc.rat.is_empty()
        && sc.rat != "UNKNOWN"
    {
        if sc.rat == "NR5G-SA" {
            mode = "NR5G-SA".into();
            if sc.band != "-" && !sc.band.is_empty() {
                nr_band = sc.band.clone();
            }
            if let Some(v) = sc.rsrp.filter(|&v| v > -140.0 && v < 0.0) {
                nr_rsrp = format!("{}", v.round() as i64);
            }
            if let Some(v) = sc.rsrq.filter(|&v| (-40.0..=5.0).contains(&v)) {
                nr_rsrq = format!("{}", v.round() as i64);
            }
            if let Some(v) = sc.sinr.filter(|&v| (-30.0..=60.0).contains(&v)) {
                nr_sinr = format!("{}", v.round() as i64);
            }
            if !nr_band.is_empty() {
                let bnum = nr_band.trim_start_matches('n');
                if !sc.duplex_mode.is_empty() && !sc.mcc.is_empty() {
                    band = format!(
                        "{} NR5G,{}{},NR5G BAND {},{}",
                        sc.duplex_mode,
                        sc.mcc,
                        sc.mnc,
                        bnum,
                        sc.arfcn.unwrap_or(0)
                    );
                } else {
                    band = format!("NR5G BAND {bnum}");
                }
            }
        } else if sc.rat.starts_with("LTE") || sc.rat == "NR5G-NSA" || sc.rat.contains("EN-DC") {
            mode = "LTE".into();
            if sc.band != "-" && !sc.band.is_empty() {
                lte_band = sc.band.clone();
            }
            if let Some(v) = sc.rsrp.filter(|&v| v > -140.0 && v < 0.0) {
                lte_rsrp = format!("{}", v.round() as i64);
            }
            if let Some(v) = sc.rsrq.filter(|&v| (-40.0..=5.0).contains(&v)) {
                lte_rsrq = format!("{}", v.round() as i64);
            }
            if sc.rat == "NR5G-NSA"
                || sc.nsa_nr5g_band.is_some()
                || sc.nsa_nr5g_rsrp.is_some()
            {
                mode = "NR5G-NSA".into();
                if let Some(ref b) = sc.nsa_nr5g_band
                    && !b.is_empty()
                    && b != "-"
                {
                    nr_band = if b.bytes().all(|c| c.is_ascii_digit()) {
                        format!("n{b}")
                    } else {
                        b.clone()
                    };
                }
                if let Some(v) = sc.nsa_nr5g_rsrp.filter(|&v| v > -140.0 && v < 0.0) {
                    nr_rsrp = format!("{}", v.round() as i64);
                }
                if let Some(v) = sc.nsa_nr5g_sinr.filter(|&v| (-30.0..=60.0).contains(&v)) {
                    nr_sinr = format!("{}", v.round() as i64);
                }
                if let Some(v) = sc.nsa_nr5g_rsrq.filter(|&v| (-40.0..=5.0).contains(&v)) {
                    nr_rsrq = format!("{}", v.round() as i64);
                }
            }
            if !lte_band.is_empty() {
                let bnum = lte_band.trim_start_matches('B');
                if !sc.duplex_mode.is_empty() && !sc.mcc.is_empty() {
                    band = format!(
                        "{} LTE,{}{},LTE BAND {},{}",
                        sc.duplex_mode,
                        sc.mcc,
                        sc.mnc,
                        bnum,
                        sc.arfcn.unwrap_or(0)
                    );
                } else {
                    band = format!("LTE BAND {bnum}");
                }
            }
        }
    }

    // Fill any missing RF fields from native QRTR NAS telemetry so status
    // stays complete even when `/dev/smd11` AT polling is idle (~0 AT/min).
    if mode.is_empty()
        && let Some(sys) = dp.nas_sys.as_ref()
        && sys.registered
        && sys.rat != "none"
    {
        mode = match sys.rat {
            "NR5G-NSA+SA" => "NR5G-SA".into(),
            other => other.into(),
        };
    }
    if let Some(sig) = dp.nas_signal.as_ref() {
        if nr_rsrp.is_empty()
            && let Some(v) = sig.nr5g_rsrp_dbm.filter(|&v| (-139..0).contains(&v))
        {
            nr_rsrp = v.to_string();
        }
        if nr_rsrq.is_empty()
            && let Some(v) = sig.nr5g_rsrq_db.filter(|&v| (-40..=5).contains(&v))
        {
            nr_rsrq = v.to_string();
        }
        if nr_sinr.is_empty()
            && let Some(v) = sig.nr5g_snr_db.filter(|&v| (-30.0..=60.0).contains(&v))
        {
            nr_sinr = format!("{}", v.round() as i64);
        }
        if lte_rsrp.is_empty()
            && let Some(v) = sig.lte_rsrp_dbm.filter(|&v| (-139..0).contains(&v))
        {
            lte_rsrp = v.to_string();
        }
        if lte_rsrq.is_empty()
            && let Some(v) = sig.lte_rsrq_db.filter(|&v| (-40..=5).contains(&v))
        {
            lte_rsrq = v.to_string();
        }
    }
    for entry in &dp.nas_bands {
        if entry.radio_if == crate::qmi::nas::RADIO_IF_NR5G && nr_band.is_empty() && entry.band > 0 {
            nr_band = format!("n{}", entry.band);
        } else if entry.radio_if == crate::qmi::nas::RADIO_IF_LTE
            && lte_band.is_empty()
            && entry.band > 0
        {
            lte_band = format!("B{}", entry.band);
        }
    }
    if band.is_empty() {
        if !nr_band.is_empty() {
            band = format!("NR5G BAND {}", nr_band.trim_start_matches('n'));
        } else if !lte_band.is_empty() {
            band = format!("LTE BAND {}", lte_band.trim_start_matches('B'));
        }
    }

    let rat = modem
        .mimo
        .rat
        .as_deref()
        .map(str::to_ascii_uppercase)
        .filter(|r| matches!(r.as_str(), "LTE" | "NR5G"))
        .unwrap_or_else(|| {
            if mode.starts_with("NR5G") || !nr_rsrp.is_empty() {
                "NR5G".into()
            } else if mode == "LTE" || !lte_rsrp.is_empty() {
                "LTE".into()
            } else {
                String::new()
            }
        });

    let mimo_rsrp = modem
        .mimo
        .rsrp
        .iter()
        .copied()
        .flatten()
        .find(|&v| v > -140.0 && v < 0.0)
        .map(|v| format!("{}", v.round() as i64))
        .unwrap_or_default();

    let rsrp_dbm = if !nr_rsrp.is_empty() {
        nr_rsrp.clone()
    } else if !lte_rsrp.is_empty() {
        lte_rsrp.clone()
    } else {
        mimo_rsrp
    };

    format!(
        "wan_up={wan_up}\n\
wan_uptime={wan_uptime}\n\
l3_device={l3_device}\n\
modem_uptime_s={modem_uptime_s}\n\
at_token_ok={at_token_ok}\n\
cfun={cfun}\n\
rsrp_dbm={rsrp_dbm}\n\
rat={rat}\n\
band={band}\n\
mode={mode}\n\
lte_band={lte_band}\n\
lte_rsrp_dbm={lte_rsrp}\n\
lte_rsrq_db={lte_rsrq}\n\
nr_band={nr_band}\n\
nr_rsrp_dbm={nr_rsrp}\n\
nr_sinr_db={nr_sinr}\n\
nr_rsrq_db={nr_rsrq}\n"
    )
}

pub(crate) fn resolve_wan_family_usable(
    v4_usable: Option<bool>,
    v6_usable: Option<bool>,
    native_mode: bool,
    v4_wds_connected: bool,
    v6_wds_connected: bool,
    wan_up: u8,
) -> (u8, u8) {
    let map_fam = |probe: Option<bool>, wds_conn: bool| -> u8 {
        match probe {
            Some(true) => 1,
            Some(false) => 0,
            None => {
                if native_mode {
                    u8::from(wds_conn)
                } else {
                    u8::from(wan_up == 1)
                }
            }
        }
    };
    (
        map_fam(v4_usable, v4_wds_connected),
        map_fam(v6_usable, v6_wds_connected),
    )
}

pub(crate) async fn is_maintenance_pause_active(state: &AppState) -> bool {
    let active_now = || {
        state
            .maintenance_pause
            .load(std::sync::atomic::Ordering::Acquire)
            > 0
            || state
                .recovery_in_progress
                .load(std::sync::atomic::Ordering::Acquire)
            || state.coordinator.active_owner().is_some()
    };
    if active_now() {
        return true;
    }
    if state.antenna_align.read().await.active {
        return true;
    }
    if active_now() {
        return true;
    }
    if state.quecwatch.read().await.status == "recovering" {
        return true;
    }
    active_now()
}

/// Combine netlink rmnet liveness with native QMI WDS bearer state so Route10
/// never receives a false `wan_up=1` after a PDN drop while stale addresses linger.
pub(crate) fn resolve_native_wan_up(
    native_mode: bool,
    wds_connected: bool,
    netlink_dev: Option<String>,
    native_uptime: Option<u64>,
    proc_uptime: u64,
) -> (u8, u64, String) {
    if native_mode && !wds_connected {
        return (0, 0, String::from("none"));
    }
    if let Some(dev) = netlink_dev {
        let up = native_uptime.unwrap_or_else(|| proc_uptime.max(1));
        return (1, up, dev);
    }
    (0, 0, String::from("none"))
}

pub fn read_proc_uptime_secs() -> u64 {
    fs::read_to_string(crate::paths::p("/proc/uptime"))
        .ok()
        .and_then(|s| s.split_whitespace().next()?.parse::<f64>().ok())
        .map(|f| f as u64)
        .unwrap_or(0)
}

pub fn detect_first_up_rmnet() -> String {
    if let Ok(entries) = fs::read_dir(crate::paths::p("/sys/class/net")) {
        let mut names: Vec<String> = entries
            .flatten()
            .map(|e| e.file_name().to_string_lossy().to_string())
            .filter(|n| n.starts_with("rmnet_data"))
            .collect();
        names.sort();
        for name in &names {
            let up = fs::read_to_string(crate::paths::p(&format!("/sys/class/net/{name}/operstate")))
                .unwrap_or_default();
            if up.trim() == "up" {
                return name.clone();
            }
        }
        if let Some(first) = names.into_iter().next() {
            return first;
        }
    }
    "none".into()
}

#[allow(clippy::too_many_arguments)]
pub fn format_r10_status_lines(
    wan_up: u8,
    wan_uptime: u64,
    l3_device: &str,
    modem_uptime_s: u64,
    cfun_out: &str,
    qeng_out: &str,
    qrsrp_out: &str,
    qnwinfo_out: &str,
) -> String {
    let cfun = parse_scalar_at_value(cfun_out, "+CFUN:")
        .parse::<i32>()
        .unwrap_or(-1);
    let at_token_ok = if cfun != -1 { 1 } else { 0 };

    let serving = parse_serving_cell(qeng_out, &parse_carrier_aggregation(""));
    let mut mode = String::new();
    let mut lte_band = String::new();
    let mut lte_rsrp = String::new();
    let mut lte_rsrq = String::new();
    let mut nr_band = String::new();
    let mut nr_rsrp = String::new();
    let mut nr_sinr = String::new();
    let mut nr_rsrq = String::new();

    if let Some(sc) = serving {
        if sc.rat == "NR5G-SA" {
            mode = "NR5G-SA".into();
            if sc.band != "-" {
                nr_band = sc.band;
            }
            if let Some(v) = sc.rsrp.filter(|&v| v > -140.0 && v < 0.0) {
                nr_rsrp = format!("{}", v.round() as i64);
            }
            if let Some(v) = sc.rsrq.filter(|&v| (-40.0..=5.0).contains(&v)) {
                nr_rsrq = format!("{}", v.round() as i64);
            }
            if let Some(v) = sc.sinr.filter(|&v| (-30.0..=60.0).contains(&v)) {
                nr_sinr = format!("{}", v.round() as i64);
            }
        } else if sc.rat.starts_with("LTE") {
            mode = "LTE".into();
            if sc.band != "-" {
                lte_band = sc.band;
            }
            if let Some(v) = sc.rsrp.filter(|&v| v > -140.0 && v < 0.0) {
                lte_rsrp = format!("{}", v.round() as i64);
            }
            if let Some(v) = sc.rsrq.filter(|&v| (-40.0..=5.0).contains(&v)) {
                lte_rsrq = format!("{}", v.round() as i64);
            }
        }
    }

    // Parse NR5G-NSA secondary line if present
    for line in clean_at_lines(qeng_out) {
        if let Some(body) = line.strip_prefix("+QENG:") {
            let f = split_csv_fields(body);
            if unquote(f.first().map(|s| s.as_str())) == "NR5G-NSA" {
                mode = "NR5G-NSA".into();
                if let Some(v) = f.get(4).and_then(|s| unquote(Some(s)).parse::<i64>().ok())
                    && (-139..0).contains(&v)
                {
                    nr_rsrp = v.to_string();
                }
                if let Some(v) = f.get(5).and_then(|s| unquote(Some(s)).parse::<i64>().ok())
                    && (-30..=60).contains(&v)
                {
                    nr_sinr = v.to_string();
                }
                if let Some(v) = f.get(6).and_then(|s| unquote(Some(s)).parse::<i64>().ok())
                    && (-40..=5).contains(&v)
                {
                    nr_rsrq = v.to_string();
                }
                let b = unquote(f.get(8).map(|s| s.as_str()));
                if !b.is_empty() && b.bytes().all(|c| c.is_ascii_digit()) {
                    nr_band = format!("n{b}");
                }
            }
        }
    }

    let mut rat = String::new();
    let mut qrsrp_val = String::new();
    for line in clean_at_lines(qrsrp_out) {
        if let Some(rest) = line.strip_prefix("+QRSRP:") {
            let f = split_csv_fields(rest);
            if let Some(v) = f.first().and_then(|s| unquote(Some(s)).parse::<i64>().ok())
                && (-139..0).contains(&v)
            {
                qrsrp_val = v.to_string();
            }
            let raw_rat = unquote(f.last().map(|s| s.as_str())).to_ascii_uppercase();
            if matches!(raw_rat.as_str(), "LTE" | "NR5G") {
                rat = raw_rat;
            }
            break;
        }
    }

    let rsrp_dbm = if !nr_rsrp.is_empty() {
        nr_rsrp.clone()
    } else if !lte_rsrp.is_empty() {
        lte_rsrp.clone()
    } else {
        qrsrp_val
    };
    if mode.is_empty() && rat == "LTE" {
        mode = "LTE".into();
    }

    let band = clean_at_lines(qnwinfo_out)
        .into_iter()
        .find_map(|l| {
            l.strip_prefix("+QNWINFO:")
                .map(|r| r.trim().replace('"', ""))
        })
        .filter(|b| {
            !b.is_empty()
                && b != "-"
                && !b.eq_ignore_ascii_case("No Service")
                && !b.eq_ignore_ascii_case("NONE")
        })
        .unwrap_or_default();

    format!(
        "wan_up={wan_up}\n\
wan_uptime={wan_uptime}\n\
l3_device={l3_device}\n\
modem_uptime_s={modem_uptime_s}\n\
at_token_ok={at_token_ok}\n\
cfun={cfun}\n\
rsrp_dbm={rsrp_dbm}\n\
rat={rat}\n\
band={band}\n\
mode={mode}\n\
lte_band={lte_band}\n\
lte_rsrp_dbm={lte_rsrp}\n\
lte_rsrq_db={lte_rsrq}\n\
nr_band={nr_band}\n\
nr_rsrp_dbm={nr_rsrp}\n\
nr_sinr_db={nr_sinr}\n\
nr_rsrq_db={nr_rsrq}\n"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_live_control_socket_is_never_stolen() {
        let dir = std::env::temp_dir().join(format!("qm-ipc-claim-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("cellcored.sock");
        let first = claim_socket(&sock).await.expect("first daemon binds");
        assert_eq!(fs::metadata(&sock).unwrap().permissions().mode() & 0o777, 0o600);
        // a second daemon must leave it alone
        let err = claim_socket(&sock).await.unwrap_err();
        assert!(err.contains("in use by a running cellcored"), "{err}");
        assert!(UnixStream::connect(&sock).await.is_ok(), "the first daemon still owns the path");
        // once the owner is gone the stale file is replaced
        drop(first);
        assert!(sock.exists(), "the file outlives its listener");
        // Tests run in parallel: a child another one is just forking holds a copy
        // of the listener until it execs, and until then the socket still answers.
        for _ in 0..200 {
            if std::os::unix::net::UnixStream::connect(&sock).is_err() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let again = claim_socket(&sock).await.expect("stale socket is reclaimed");
        drop(again);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn formats_r10_status_from_live_sdx75_outputs() {
        let qeng = r#"+QENG: "servingcell","NOCONN","NR5G-SA","TDD",310,260,1060F4137,258,B0FB00,521310,41,14,-101,-11,9,1,-"#;
        let qrsrp = "+QRSRP: -102,-106,-140,-140,NR5G";
        let qnwinfo = r#"+QNWINFO: "TDD NR5G","310260","NR5G BAND 41",521310"#;
        let out = format_r10_status_lines(1, 15261, "rmnet_data1", 21534, "+CFUN: 1", qeng, qrsrp, qnwinfo);
        assert!(out.contains("at_token_ok=1\n"));
        assert!(out.contains("cfun=1\n"));
        assert!(out.contains("rsrp_dbm=-101\n"));
        assert!(out.contains("rat=NR5G\n"));
        assert!(out.contains("band=TDD NR5G,310260,NR5G BAND 41,521310\n"));
        assert!(out.contains("mode=NR5G-SA\n"));
        assert!(out.contains("nr_band=n41\n"));
        assert!(out.contains("nr_rsrp_dbm=-101\n"));
        assert!(out.contains("nr_sinr_db=9\n"));
        assert!(out.contains("nr_rsrq_db=-11\n"));
        assert_eq!(out.lines().count(), 17);
    }

    #[test]
    fn status_format_is_byte_for_byte_stable() {
        let qeng = r#"+QENG: "servingcell","NOCONN","NR5G-SA","TDD",310,260,1060F4137,258,B0FB00,521310,41,14,-101,-11,9,1,-"#;
        let out = format_r10_status_lines(
            1,
            15261,
            "rmnet_data1",
            21534,
            "+CFUN: 1",
            qeng,
            "+QRSRP: -102,-106,-140,-140,NR5G",
            r#"+QNWINFO: "TDD NR5G","310260","NR5G BAND 41",521310"#,
        );
        assert_eq!(
            out,
            "wan_up=1\nwan_uptime=15261\nl3_device=rmnet_data1\nmodem_uptime_s=21534\nat_token_ok=1\ncfun=1\n\
rsrp_dbm=-101\nrat=NR5G\nband=TDD NR5G,310260,NR5G BAND 41,521310\nmode=NR5G-SA\nlte_band=\nlte_rsrp_dbm=\n\
lte_rsrq_db=\nnr_band=n41\nnr_rsrp_dbm=-101\nnr_sinr_db=9\nnr_rsrq_db=-11\n"
        );
        // AT channel unavailable: same 17 keys, at_token_ok=0, cfun=-1
        let dead = format_r10_status_lines(0, 0, "none", 5, "", "", "", "");
        assert_eq!(dead.lines().count(), 17);
        assert!(dead.contains("\nat_token_ok=0\ncfun=-1\n"));
    }

    #[test]
    fn searching_and_none_states_keep_rat_and_mode_clean() {
        let out = format_r10_status_lines(
            0,
            0,
            "none",
            100,
            "+CFUN: 1",
            r#"+QENG: "servingcell","SEARCH""#,
            "+QRSRP: -140,-140,-140,-140,NONE",
            "+QNWINFO: \"No Service\"",
        );
        assert!(out.contains("rat=\n"), "{out}");
        assert!(out.contains("band=\n"), "{out}");
        assert!(out.contains("mode=\n"), "{out}");
        assert!(!out.contains("UNKNOWN"), "{out}");
        assert!(!out.contains("NONE"), "{out}");
        assert!(!out.contains("=-"), "{out}");

        // NR5G QRSRP without QENG serving cell keeps rat=NR5G and mode=""
        let nr_only = format_r10_status_lines(
            0,
            0,
            "none",
            100,
            "+CFUN: 1",
            r#"+QENG: "servingcell","LIMSRV","UNKNOWN","-""#,
            "+QRSRP: -95,-96,-140,-140,NR5G",
            "+QNWINFO: \"-\"",
        );
        assert!(nr_only.contains("rat=NR5G\n"), "{nr_only}");
        assert!(nr_only.contains("mode=\n"), "{nr_only}");
        assert!(nr_only.contains("band=\n"), "{nr_only}");

        let nsa = "+QENG: \"servingcell\",\"NOCONN\"\r\n\
                   +QENG: \"LTE\",\"FDD\",310,260,1A2B3C,100,1950,4,5,5,A1B2,-90,-10,-62,15\r\n\
                   +QENG: \"NR5G-NSA\",310,260,589,-93,14,-10,521310,41,12";
        let nsa_out = format_r10_status_lines(
            1,
            100,
            "rmnet_data1",
            200,
            "+CFUN: 1",
            nsa,
            "+QRSRP: -93,-104,-140,-140,NR5G",
            "",
        );
        assert!(nsa_out.contains("mode=NR5G-NSA\n"), "{nsa_out}");
        assert!(nsa_out.contains("lte_band=B4\n"), "{nsa_out}");
        assert!(nsa_out.contains("nr_band=n41\n"), "{nsa_out}");
    }

    #[tokio::test]
    async fn speedtest_ops_check_requests_and_report_the_live_state() {
        let _serial = crate::speedtest::TEST_SERIAL.lock().await;
        let env = crate::paths::TestSandbox::new("ipc-speedtest");
        let auth = crate::auth::AuthStore::new(env.root.join("sessions"));
        let app = AppState::for_tests(env.root.clone(), auth);
        crate::paths::TEST_ENV
            .scope(env.env(), async {
                let start = |engine: Option<&str>, server_id| IpcRequest::SpeedtestStart {
                    engine: engine.map(str::to_string),
                    server_id,
                };
                for (req, want) in [
                    (start(Some("fast"), None), "Unsupported speedtest engine"),
                    (start(Some("cloudflare"), Some(5)), "serverId is not supported"),
                    (start(Some("ookla"), None), "no longer offered"),
                ] {
                    let r = dispatch_ipc(app.clone(), req, false).await;
                    assert!(!r.ok && r.error.as_deref().unwrap_or("").contains(want), "{r:?}");
                }
                assert!(app.speedtest_pid.lock().await.is_none());
                let r = dispatch_ipc(app.clone(), IpcRequest::SpeedtestStatus, false).await;
                assert!(r.ok);
                let v: serde_json::Value = serde_json::from_str(&r.output).unwrap();
                assert_eq!(v["phase"], "idle");
                assert!(dispatch_ipc(app.clone(), IpcRequest::SpeedtestStop, false).await.ok);
            })
            .await;
    }

    #[test]
    fn metrics_and_role_ops_wire_names() {
        assert_eq!(serde_json::to_string(&IpcRequest::Metrics).unwrap(), r#"{"op":"metrics"}"#);
        assert_eq!(serde_json::to_string(&IpcRequest::AtStats).unwrap(), r#"{"op":"at-stats"}"#);
        assert!(matches!(
            serde_json::from_str::<IpcRequest>(r#"{"op":"bench"}"#).unwrap(),
            IpcRequest::Bench { iters: None }
        ));
        assert_eq!(serde_json::to_string(&IpcRequest::BenchSpeedtest).unwrap(), r#"{"op":"bench-speedtest"}"#);
        assert!(matches!(
            serde_json::from_str::<IpcRequest>(r#"{"op":"speedtest-start","engine":"mlab"}"#).unwrap(),
            IpcRequest::SpeedtestStart { engine: Some(ref e), server_id: None } if e == "mlab"
        ));
        assert!(matches!(
            serde_json::from_str::<IpcRequest>(r#"{"op":"speedtest-start"}"#).unwrap(),
            IpcRequest::SpeedtestStart { engine: None, server_id: None }
        ));
        assert_eq!(serde_json::to_string(&IpcRequest::SpeedtestStatus).unwrap(), r#"{"op":"speedtest-status"}"#);
        assert_eq!(serde_json::to_string(&IpcRequest::SpeedtestStop).unwrap(), r#"{"op":"speedtest-stop"}"#);
        let r: IpcRequest = serde_json::from_str(r#"{"op":"role","role":"active"}"#).unwrap();
        assert!(matches!(r, IpcRequest::Role { ref role } if role == "active"));
        // existing ops keep their names
        assert_eq!(serde_json::to_string(&IpcRequest::R10Status).unwrap(), r#"{"op":"r10-status"}"#);
    }

    #[test]
    fn v43_domain_ipc_ops_wire_names_roundtrip() {
        let cases: Vec<(IpcRequest, &str)> = vec![
            (IpcRequest::EsimStatus { slot: None }, "esim-status"),
            (
                IpcRequest::EsimDownload {
                    activation_code: "LPA:1$smdp.example.com$MATCH".into(),
                    confirmation_code: Some("1234".into()),
                    slot: Some(1),
                },
                "esim-download",
            ),
            (IpcRequest::EsimEnable { iccid: "8901260000000000001".into(), slot: Some(2) }, "esim-enable"),
            (IpcRequest::EsimDisable { iccid: "8901260000000000001".into(), slot: None }, "esim-disable"),
            (
                IpcRequest::EsimNickname {
                    iccid: "8901260000000000001".into(),
                    nickname: "Primary".into(),
                    slot: None,
                },
                "esim-nickname",
            ),
            (IpcRequest::EsimDelete { iccid: "8901260000000000001".into(), slot: None }, "esim-delete"),
            (IpcRequest::EsimNotifications { slot: None }, "esim-notifications"),
            (IpcRequest::GnssStatus, "gnss-status"),
            (IpcRequest::GnssSet { enabled: true, auto_sync: Some(true) }, "gnss-set"),
            (IpcRequest::UssdStatus, "ussd-status"),
            (IpcRequest::UssdSend { code: "*#06#".into() }, "ussd-send"),
            (IpcRequest::UssdReply { text: "1".into() }, "ussd-reply"),
            (IpcRequest::UssdCancel, "ussd-cancel"),
            (IpcRequest::ShaperStatus, "shaper-status"),
            (
                IpcRequest::ShaperSet {
                    mode: Some("phy_coupled".into()),
                    iface: Some("rmnet_data0".into()),
                    static_ul_mbps: Some(40.0),
                    min_ul_mbps: Some(5.0),
                    max_ul_mbps: Some(120.0),
                },
                "shaper-set",
            ),
            (IpcRequest::ShaperProbe { iface: "rmnet_data0".into(), rate_mbps: 25.0 }, "shaper-probe"),
            (IpcRequest::ShaperDetach { iface: "rmnet_data0".into() }, "shaper-detach"),
            (IpcRequest::ClatStatus, "clat-status"),
            (
                IpcRequest::ClatSet {
                    mode: Some("auto".into()),
                    fallback_nat64_prefix: Some("64:ff9b::/96".into()),
                    iface: None,
                },
                "clat-set",
            ),
            (IpcRequest::ClatSelftest, "clat-selftest"),
            (IpcRequest::SlicesStatus, "slices-status"),
            (IpcRequest::SlicesDelete { id: "iot".into() }, "slices-delete"),
            (IpcRequest::SlicesReconcile, "slices-reconcile"),
            (IpcRequest::WgList, "wg-list"),
            (IpcRequest::WgKeygen, "wg-keygen"),
            (
                IpcRequest::WgImport {
                    id: Some("wg0".into()),
                    name: Some("Lab".into()),
                    conf: "[Interface]\n".into(),
                    enabled: false,
                },
                "wg-import",
            ),
            (IpcRequest::WgToggle { id: "wg0".into(), enabled: true }, "wg-toggle"),
            (IpcRequest::WgDelete { id: "wg0".into() }, "wg-delete"),
            (IpcRequest::UsbStatus, "usb-status"),
            (IpcRequest::UsbSetMode { mode: "gsi.ecm".into() }, "usb-set-mode"),
        ];
        for (req, expected_op) in cases {
            let wire = serde_json::to_string(&req).unwrap();
            let v: serde_json::Value = serde_json::from_str(&wire).unwrap();
            assert_eq!(v["op"], expected_op, "wire={wire}");
            let _rt: IpcRequest = serde_json::from_str(&wire).unwrap();
        }
    }

    #[tokio::test]
    async fn recovery_action_in_progress_is_reported_not_rerun() {
        let gate = Arc::new(ActionGate::default());
        let runs = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let r1 = Arc::clone(&runs);
        let t0 = Instant::now();
        let first = run_gated_action(&gate, R10Action::ModemReset, Duration::from_millis(100), || {}, |_, _| {}, async move {
            r1.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(600)).await;
        })
        .await;
        assert!(t0.elapsed() < Duration::from_millis(400), "reply must respect the budget");
        assert_eq!(first, "result=ok action=modem-reset\nstate=in_progress\n");
        let r2 = Arc::clone(&runs);
        let second = run_gated_action(&gate, R10Action::ModemReset, Duration::from_secs(1), || {}, |_, _| {}, async move {
            r2.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        })
        .await;
        assert!(second.starts_with("result=ok action=modem-reset state=in_progress running=modem-reset"));
        let r3 = Arc::clone(&runs);
        let third = run_gated_action(&gate, R10Action::WanRestart, Duration::from_secs(1), || {}, |_, _| {}, async move {
            r3.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        })
        .await;
        assert!(third.contains("state=in_progress running=modem-reset"));
        assert_eq!(runs.load(std::sync::atomic::Ordering::SeqCst), 1);
        // the background sequence finishes even though the caller stopped waiting
        tokio::time::sleep(Duration::from_millis(700)).await;
        let r4 = Arc::clone(&runs);
        let fourth = run_gated_action(&gate, R10Action::WanRestart, Duration::from_secs(1), || {}, |_, _| {}, async move {
            r4.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        })
        .await;
        assert_eq!(fourth, "result=ok action=wan-restart\n");
        assert_eq!(runs.load(std::sync::atomic::Ordering::SeqCst), 2);
    }
    /// HARD-05: the execution ledger (daemon log / event / audit) is written
    /// only by the request that actually starts the action. A Route10 retry
    /// queued behind a killed client, or two parallel calls, must leave
    /// exactly one "Stage 1 wan-restart" record and one execution.
    #[tokio::test]
    async fn ledger_records_one_start_for_retried_and_parallel_wan_restart() {
        use std::sync::atomic::{AtomicU32, Ordering::SeqCst};
        let gate = Arc::new(ActionGate::default());
        let runs = Arc::new(AtomicU32::new(0));
        let starts = Arc::new(AtomicU32::new(0));
        let busy = Arc::new(AtomicU32::new(0));
        let call = |gate: Arc<ActionGate>, runs: Arc<AtomicU32>, starts: Arc<AtomicU32>, busy: Arc<AtomicU32>, budget: Duration| async move {
            run_gated_action(
                &gate,
                R10Action::WanRestart,
                budget,
                || {
                    starts.fetch_add(1, SeqCst);
                },
                |running, _| {
                    assert_eq!(running, R10Action::WanRestart);
                    busy.fetch_add(1, SeqCst);
                },
                async move {
                    runs.fetch_add(1, SeqCst);
                    tokio::time::sleep(Duration::from_millis(500)).await;
                },
            )
            .await
        };
        // first client "killed" early: its request future is dropped mid-wait
        let first = tokio::spawn(call(gate.clone(), runs.clone(), starts.clone(), busy.clone(), Duration::from_secs(5)));
        tokio::time::sleep(Duration::from_millis(50)).await;
        first.abort();
        // the Route10 retry and a parallel duplicate
        let (a, b) = tokio::join!(
            call(gate.clone(), runs.clone(), starts.clone(), busy.clone(), Duration::from_secs(5)),
            call(gate.clone(), runs.clone(), starts.clone(), busy.clone(), Duration::from_secs(5)),
        );
        for out in [&a, &b] {
            assert!(out.contains("state=in_progress running=wan-restart"), "{out}");
        }
        tokio::time::sleep(Duration::from_millis(700)).await;
        assert_eq!(runs.load(SeqCst), 1, "executions");
        assert_eq!(starts.load(SeqCst), 1, "ledger records a single start");
        assert_eq!(busy.load(SeqCst), 2, "the two duplicates are logged as refused");
    }

    #[test]
    fn reboot_is_issued_once_while_one_is_under_way() {
        let gate = RebootGate::default();
        assert!(gate.try_start().is_ok());
        assert!(gate.try_start().is_err(), "a retried reboot must not be issued again");
        assert!(gate.try_start().is_err());
        // a reboot that never happened (wedged command) may be retried later
        *gate.started.lock().unwrap() = Some(Instant::now() - R10_ACTION_MAX_AGE - Duration::from_secs(1));
        assert!(gate.try_start().is_ok());
    }

    #[tokio::test]
    async fn maintenance_pause_tracks_align_linkwatch_and_recovery_state() {
        let sbx = crate::paths::TestSandbox::new("ipc-maint-pause");
        let auth = crate::auth::AuthStore::new(sbx.root.join("sessions"));
        let app = AppState::for_tests(sbx.root.clone(), auth);

        assert!(!is_maintenance_pause_active(&app).await);

        app.antenna_align.write().await.active = true;
        assert!(is_maintenance_pause_active(&app).await);
        app.antenna_align.write().await.active = false;
        assert!(!is_maintenance_pause_active(&app).await);

        app.quecwatch.write().await.status = "recovering".into();
        assert!(is_maintenance_pause_active(&app).await);
        app.quecwatch.write().await.status = "healthy".into();
        assert!(!is_maintenance_pause_active(&app).await);

        app.recovery_in_progress
            .store(true, std::sync::atomic::Ordering::Release);
        assert!(is_maintenance_pause_active(&app).await);
        app.recovery_in_progress
            .store(false, std::sync::atomic::Ordering::Release);
        assert!(!is_maintenance_pause_active(&app).await);
    }

    #[test]
    fn native_wan_up_requires_both_netlink_and_wds_connected() {
        // PDN dropped (WDS disconnected) while stale rmnet IP still lingers -> MUST report wan_up=0!
        assert_eq!(
            resolve_native_wan_up(true, false, Some("rmnet_data0".into()), Some(120), 500),
            (0, 0, "none".into())
        );
        // WDS connected but netlink has no IP/UP -> MUST report wan_up=0!
        assert_eq!(
            resolve_native_wan_up(true, true, None, Some(120), 500),
            (0, 0, "none".into())
        );
        // Both WDS connected AND netlink UP -> wan_up=1 with native uptime.
        assert_eq!(
            resolve_native_wan_up(true, true, Some("rmnet_data1".into()), Some(42), 500),
            (1, 42, "rmnet_data1".into())
        );
        // Coexist mode (native_mode=false) relies on netlink liveness when ubus is absent.
        assert_eq!(
            resolve_native_wan_up(false, false, Some("rmnet_data0".into()), None, 500),
            (1, 500, "rmnet_data0".into())
        );
    }

    #[test]
    fn resolves_per_family_wan_usable_flags() {
        assert_eq!(resolve_wan_family_usable(Some(true), Some(false), true, true, true, 1), (1, 0));
        assert_eq!(resolve_wan_family_usable(Some(false), Some(true), true, true, true, 1), (0, 1));
        assert_eq!(resolve_wan_family_usable(None, None, true, true, false, 1), (1, 0));
        assert_eq!(resolve_wan_family_usable(None, None, false, false, false, 1), (1, 1));
        assert_eq!(resolve_wan_family_usable(None, None, false, false, false, 0), (0, 0));
    }

    #[test]
    fn latency_quantiles_come_from_the_non_cumulative_buckets() {
        let mut b = [0u64; crate::smd::LATENCY_BUCKETS_US.len()];
        assert_eq!(latency_quantile_bound_us(&b, 0, 50), None);
        b[0] = 90; // <= 250 us
        b[7] = 9; // <= 50 ms
        b[11] = 1; // <= 1 s
        assert_eq!(latency_quantile_bound_us(&b, 100, 50), Some(250));
        assert_eq!(latency_quantile_bound_us(&b, 100, 90), Some(250));
        assert_eq!(latency_quantile_bound_us(&b, 100, 99), Some(50_000));
        assert_eq!(latency_quantile_bound_us(&b, 100, 100), Some(1_000_000));
        // A sample past the last bound is counted but in no bucket.
        assert_eq!(latency_quantile_bound_us(&b, 101, 100), None);
        // One sample: every quantile is its bucket.
        let mut one = [0u64; crate::smd::LATENCY_BUCKETS_US.len()];
        one[3] = 1;
        assert_eq!(latency_quantile_bound_us(&one, 1, 50), Some(2_500));
    }

    #[tokio::test]
    async fn at_stats_are_reported_without_counting_as_a_scrape() {
        let sbx = crate::paths::TestSandbox::new("ipc-at-stats");
        let auth = crate::auth::AuthStore::new(sbx.root.join("sessions"));
        let app = AppState::for_tests(sbx.root.clone(), auth);
        let st = app.smd.stats();
        st.commands_total.fetch_add(3, std::sync::atomic::Ordering::Relaxed);
        st.observe_latency_us(200);
        st.observe_latency_us(300);
        st.observe_latency_us(40_000);
        st.observe_command("AT+QENG=\"servingcell\"", 40_000, true);
        st.observe_command("AT+CFUN?", 200, true);
        st.observe_command("AT+CFUN?", 300, false);

        let text = at_stats_text(&app);
        assert!(text.contains("at_commands 3\n"), "{text}");
        assert!(text.contains("at_lat_count 3\n"), "{text}");
        assert!(text.contains("at_lat_sum_us 40500\n"), "{text}");
        assert!(text.contains("at_lat_p50_le_us 500\n"), "{text}");
        assert!(text.contains("at_lat_p99_le_us 50000\n"), "{text}");
        assert!(text.contains("ws_clients 0\n"), "{text}");
        // Costliest command first, with its own totals.
        let rows: Vec<&str> = text.lines().filter(|l| l.starts_with("at_cmd ")).collect();
        assert_eq!(rows.len(), 2, "{text}");
        assert!(rows[0].contains("count=1 failed=0 avg_us=40000 max_us=40000") && rows[0].ends_with("cmd=AT+QENG=\"servingcell\""), "{}", rows[0]);
        assert!(rows[1].contains("count=2 failed=1 avg_us=250 max_us=300") && rows[1].ends_with("cmd=AT+CFUN?"), "{}", rows[1]);
    }

    #[tokio::test]
    async fn status_json_keeps_its_fields_and_matches_the_snapshot() {
        let sbx = crate::paths::TestSandbox::new("ipc-status-json");
        let auth = crate::auth::AuthStore::new(sbx.root.join("sessions"));
        let app = AppState::for_tests(sbx.root.clone(), auth);
        {
            let mut m = app.modem.write().await;
            m.operator = "T-Mobile \"5G\"".into();
            m.carriers.push(crate::parsers::CarrierComponent::default());
        }
        let v: serde_json::Value = serde_json::from_str(&quectel_status_json(&app).await).unwrap();
        let keys: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
        assert_eq!(keys, ["bearers", "carriers", "internals", "mimo", "operator", "serving", "version"]);
        assert_eq!(v["operator"], "T-Mobile \"5G\"");
        assert_eq!(v["carriers"].as_array().unwrap().len(), 1);
        assert!(v["serving"].is_null());
        assert_eq!(v["version"], app.version.as_str());
        // Same values as serialising the snapshot itself.
        let m = app.modem.read().await;
        assert_eq!(v["mimo"], serde_json::to_value(&m.mimo).unwrap());
        assert_eq!(v["carriers"], serde_json::to_value(&m.carriers).unwrap());
    }

    #[test]
    fn cached_r10_status_matches_legacy_format_and_overlays_qrtr() {
        let modem = crate::state::ModemSnapshot {
            answering: Some(true),
            updated_mono_ms: 1000,
            identity: crate::state::ModemIdentity {
                cfun: 1,
                ..Default::default()
            },
            serving: Some(crate::parsers::ServingCellInfo {
                state: "NOCONN".into(),
                rat: "NR5G-SA".into(),
                duplex_mode: "TDD".into(),
                mcc: "310".into(),
                mnc: "260".into(),
                arfcn: Some(521310),
                band: "n41".into(),
                rsrp: Some(-101.0),
                rsrq: Some(-11.0),
                sinr: Some(9.0),
                ..Default::default()
            }),
            mimo: crate::parsers::MimoSignalData {
                rat: Some("NR5G".into()),
                ..Default::default()
            },
            ..Default::default()
        };
        let dp = crate::dataplane::DataplaneSnapshot::default();

        let out = format_r10_status_from_cached(1, 15261, "rmnet_data1", 21534, &modem, &dp);
        assert_eq!(
            out,
            "wan_up=1\nwan_uptime=15261\nl3_device=rmnet_data1\nmodem_uptime_s=21534\nat_token_ok=1\ncfun=1\n\
rsrp_dbm=-101\nrat=NR5G\nband=TDD NR5G,310260,NR5G BAND 41,521310\nmode=NR5G-SA\nlte_band=\nlte_rsrp_dbm=\n\
lte_rsrq_db=\nnr_band=n41\nnr_rsrp_dbm=-101\nnr_sinr_db=9\nnr_rsrq_db=-11\n"
        );

        // QRTR-only synthesis when AT snapshot is completely empty
        let empty_modem = crate::state::ModemSnapshot::default();
        let mut qrtr_dp = crate::dataplane::DataplaneSnapshot::default();
        qrtr_dp.qrtr.available = true;
        qrtr_dp.operating_mode = Some("online".into());
        qrtr_dp.nas_sys = Some(crate::qmi::nas::SysInfoSnapshot {
            nr5g_srv_status: Some(2),
            nr5g_ps_attached: true,
            registered: true,
            rat: "NR5G-SA",
            ..Default::default()
        });
        qrtr_dp.nas_signal = Some(crate::qmi::nas::SignalInfoSnapshot {
            nr5g_rsrp_dbm: Some(-88),
            nr5g_rsrq_db: Some(-10),
            nr5g_snr_db: Some(19.6),
            ..Default::default()
        });
        qrtr_dp.nas_bands.push(crate::qmi::nas::RfBandEntry {
            radio_if: crate::qmi::nas::RADIO_IF_NR5G,
            band: 41,
            arfcn: 521310,
            bandwidth_raw: Some(90),
        });
        let qrtr_out = format_r10_status_from_cached(1, 60, "rmnet_data0", 120, &empty_modem, &qrtr_dp);
        assert!(qrtr_out.contains("at_token_ok=1\ncfun=1\n"), "{qrtr_out}");
        assert!(qrtr_out.contains("rsrp_dbm=-88\nrat=NR5G\n"), "{qrtr_out}");
        assert!(qrtr_out.contains("mode=NR5G-SA\n"), "{qrtr_out}");
        assert!(qrtr_out.contains("nr_band=n41\nnr_rsrp_dbm=-88\nnr_sinr_db=20\nnr_rsrq_db=-10\n"), "{qrtr_out}");
    }

    #[tokio::test]
    async fn r10_status_ipc_executes_zero_at_commands() {
        let sbx = crate::paths::TestSandbox::new("ipc-r10-zero-at");
        let auth = crate::auth::AuthStore::new(sbx.root.join("sessions"));
        let app = AppState::for_tests(sbx.root.clone(), auth);
        {
            let mut m = app.modem.write().await;
            m.answering = Some(true);
            m.updated_mono_ms = 500;
            m.identity.cfun = 1;
        }
        let resp = dispatch_ipc(app.clone(), IpcRequest::R10Status, false).await;
        assert!(resp.ok);
        assert_eq!(resp.output.lines().count(), 25, "{}", resp.output);
        assert_eq!(
            app.smd.stats().commands_total.load(std::sync::atomic::Ordering::Relaxed),
            0,
            "R10Status must issue 0 AT commands"
        );
    }

    #[tokio::test]
    async fn v7_02_action_token_per_run_identity_and_join_error_and_budget() {
        // 1. Late token drop from expired run #1 must NOT clear run #2's active gate.
        let gate = Arc::new(ActionGate::default());
        let t1 = ActionGate::try_start(&gate, R10Action::WanRestart).unwrap();
        {
            let mut g = gate.running.lock().unwrap();
            if let Some((id, act, _)) = *g {
                *g = Some((id, act, Instant::now() - R10_ACTION_MAX_AGE - Duration::from_secs(1)));
            }
        }
        let _t2 = ActionGate::try_start(&gate, R10Action::ModemReset).unwrap();
        drop(t1);
        assert!(
            ActionGate::try_start(&gate, R10Action::WanRestart).is_err(),
            "expired t1 drop must not clear active t2 gate"
        );
        drop(_t2);

        // 2. Worker panic/join error returns Err (IPC ok=false), never result=ok.
        let res = run_gated_action_checked(
            &gate,
            R10Action::WanRestart,
            Duration::from_secs(1),
            || {},
            |_, _| {},
            async {
                panic!("simulated worker panic");
            },
        )
        .await;
        assert!(res.is_err(), "worker join error must fail explicitly: {res:?}");

        // 3. Held Restore coordinator refuses Route10 cleanly inside admission budget.
        let sbx = crate::paths::TestSandbox::new("ipc-r10-coord");
        let auth = crate::auth::AuthStore::new(sbx.root.join("sessions"));
        let app = AppState::for_tests(sbx.root.clone(), auth);
        app.coordinator.set_restore_pending(true);
        let resp = dispatch_ipc(app, IpcRequest::R10WanRestart, false).await;
        assert!(!resp.ok, "RestoreFirst must refuse Route10 via IPC error");
        assert!(resp.error.as_deref().unwrap_or("").contains("RestoreFirst"));
    }

    #[tokio::test]
    async fn v7_02_ipc_dispatch_bands_and_mode_set_respect_coordinator_restore_first() {
        let sbx = crate::paths::TestSandbox::new("ipc-bands-mode-coord");
        let auth = crate::auth::AuthStore::new(sbx.root.join("sessions"));
        let app = AppState::for_tests(sbx.root.clone(), auth);

        app.coordinator.set_restore_pending(true);
        let b_resp = dispatch_bands_set(
            &app,
            Some(vec!["2".into()]),
            None,
            None,
            false,
        )
        .await;
        assert!(!b_resp.ok, "RestoreFirst must refuse dispatch_bands_set: {b_resp:?}");
        assert!(
            b_resp.error.as_deref().unwrap_or("").contains("restoration"),
            "{:?}",
            b_resp.error
        );

        let m_resp = dispatch_mode_set(&app, Some("LTE".into()), None).await;
        assert!(!m_resp.ok, "RestoreFirst must refuse dispatch_mode_set: {m_resp:?}");
        assert!(
            m_resp.error.as_deref().unwrap_or("").contains("restoration"),
            "{:?}",
            m_resp.error
        );
        assert_eq!(
            app.smd.stats().commands_total.load(std::sync::atomic::Ordering::Relaxed),
            0,
            "refused IPC bands/mode writes must execute 0 AT commands"
        );
        assert!(app.coordinator.active_owner().is_none());
    }
}
