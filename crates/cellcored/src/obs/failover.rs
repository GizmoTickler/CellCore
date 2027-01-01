//! Failover awareness: is the modem carrying production traffic right now?
//!
//! Two inputs: an explicit hint from Route10 (`r10-modem-ctl role
//! active|standby`), which wins while fresh, and sustained rmnet throughput
//! above a configurable baseline. While active, daemon-initiated disruptive
//! work is deferred and user-initiated disruptive API calls need
//! `force: true`. Route10's own recovery commands are never gated.

use std::{
    collections::VecDeque,
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
    time::{Duration, Instant},
};

use axum::{
    Json,
    body::Body,
    extract::Request,
    http::{Method, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};

use super::{
    config::FailoverConfig,
    events::{EventKind, Severity, emit, work_deferred},
    lock, obs,
};
use crate::{auth::now_secs, state::AppState};

/// Samples (1 s each) averaged before comparing with the baseline.
pub const AVG_WINDOW: usize = 10;
/// A deferred scheduled reboot runs once the link has been standby this long ...
pub const DEFERRED_REBOOT_QUIET_SECS: u64 = 600;
/// ... and is dropped if that does not happen within this long.
pub const DEFERRED_REBOOT_MAX_AGE_SECS: u64 = 6 * 3600;
const GUARD_MAX_BODY: usize = 64 * 1024;

static ACTIVE: AtomicBool = AtomicBool::new(false);
static LAST_PREWARM_MONO_MS: AtomicU64 = AtomicU64::new(0);
#[cfg(test)]
static TEST_PREWARM_COUNT: AtomicU64 = AtomicU64::new(0);

/// Cheap check for the deferral points (scheduler, LinkWatch, profiles).
pub fn is_active() -> bool {
    ACTIVE.load(Ordering::Relaxed)
}

/// Authoritative standby-role knowledge for shadow policy evaluation:
/// - `Some(true)`: fresh upstream router hint confirms `Standby`
/// - `Some(false)`: fresh hint or sustained throughput confirms `Active`
/// - `None`: no fresh router role hint while idle (unknown)
pub fn known_standby_role() -> Option<bool> {
    let cfg = lock(&obs().config).failover.clone();
    let f = lock(&obs().failover);
    let mono_now = Instant::now();
    if let Some((role, at)) = f.hint
        && mono_now.saturating_duration_since(at) <= Duration::from_secs(cfg.hint_ttl_secs)
    {
        return Some(role == Role::Standby);
    }
    if f.active {
        return Some(false);
    }
    None
}

/// Fire a lightweight detached async RRC wake probe via `rmnet_data*` so the
/// cellular modem transitions RRC Idle -> Connected immediately when failover
/// begins, before user TCP SYNs hit the link.
pub(crate) fn spawn_rrc_prewarm_probe(force: bool) {
    let now_ms = crate::state::mono_ms();
    let prev = LAST_PREWARM_MONO_MS.load(Ordering::Acquire);
    if !force && prev != 0 && now_ms.saturating_sub(prev) < 5_000 {
        return;
    }
    LAST_PREWARM_MONO_MS.store(now_ms, Ordering::Release);

    #[cfg(test)]
    {
        TEST_PREWARM_COUNT.fetch_add(1, Ordering::Relaxed);
    }

    #[cfg(not(test))]
    if let Ok(rt) = tokio::runtime::Handle::try_current() {
        rt.spawn(async move {
            let udp_ok = tokio::task::spawn_blocking(send_rrc_prewarm_udp_poke)
                .await
                .unwrap_or(false);
            if !udp_ok {
                let _ = tokio::time::timeout(
                    Duration::from_secs(2),
                    crate::telemetry::icmp_ping_once("1.1.1.1", 0xFA11),
                )
                .await;
            }
        });
    }
}

#[cfg(not(test))]
fn send_rrc_prewarm_udp_poke() -> bool {
    use std::os::fd::AsRawFd;
    let iface = crate::netlink::detect_active_rmnet_wan_live().unwrap_or_else(|| {
        let cand = crate::ipc::detect_first_up_rmnet();
        if cand == "none" { String::new() } else { cand }
    });
    if iface.is_empty() {
        return false;
    }
    let (local, target) = if crate::dataplane::passthrough() {
        ("[::]:0", "[2606:4700:4700::1111]:53")
    } else {
        ("0.0.0.0:0", "1.1.1.1:53")
    };
    let Ok(sock) = std::net::UdpSocket::bind(local) else {
        return false;
    };
    let _ = sock.set_nonblocking(true);
    let mut ifname = iface.into_bytes();
    ifname.push(0);
    let rc = unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            ifname.as_ptr().cast::<libc::c_void>(),
            ifname.len() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return false;
    }
    // Minimal 12-byte DNS header poke to trigger UL RRC resume immediately.
    let poke = [0xFA, 0x11, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
    sock.send_to(&poke, target).is_ok()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Active,
    Standby,
}

impl Role {
    pub fn parse(s: &str) -> Option<Role> {
        match s.trim() {
            "active" => Some(Role::Active),
            "standby" => Some(Role::Standby),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Role::Active => "active",
            Role::Standby => "standby",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Source {
    Hint,
    Throughput,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Episode {
    pub started_at: u64,
    pub bytes: u64,
    pub source: Source,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct EpisodeSummary {
    pub started_at: u64,
    pub ended_at: u64,
    pub duration_secs: u64,
    pub bytes: u64,
    pub source: Source,
}

/// Traffic side of the decision, with hysteresis: on after the 10 s average
/// has stayed "busy" for `sustain_secs`, off after it has stayed "quiet" for
/// `release_secs`. Two signals count as busy:
///
/// * throughput: average rx+tx >= `baseline_bps` (quiet below half of it);
/// * activity, for light traffic far below the baseline: average rx+tx
///   packet rate >= `activity_pps` *and* average >= `activity_min_bps`
///   (quiet when the packet rate is below half of `activity_pps` or the
///   average below half of `activity_min_bps`).
///
/// Why 50 packets/s and 64 kbit/s: on standby the cellular link still carries
/// Route10's own probes. Its upload autorate pings one of six reflectors every
/// 0.2 s (about 5 echo requests + 5 replies a second, ~84-byte packets, about
/// 7 kbit/s), mwan3 tracks with one ping per 5 s per target, and an HTTP
/// health check every few seconds adds a short burst of a few dozen packets,
/// which the 10 s average spreads to a few packets/s. The modem's own
/// telemetry (latency ping, DNS, NTP) adds a few more. That is about 10-15
/// packets/s and under 20 kbit/s, so 50 packets/s plus a 64 kbit/s floor
/// leaves a margin of 3x or more, while a household on the backup WAN (TCP
/// ACKs, keepalives, push channels, DNS, IoT cloud sessions) is well above
/// 50 packets/s even when it moves far less than 2 Mbit/s.
///
/// These thresholds are reasoned from the probe schedules, not measured: they
/// must be confirmed on a unit with SIM service (standby packet rate with
/// Route10's probes running, and a light-traffic failover) before relying on
/// them. They are settings (`activityPps`, `activityMinBps`; 0 pps turns the
/// signal off).
///
/// Uses monotonic `Instant` so NTP clock jumps never trigger false failover episodes.
#[derive(Debug, Default, Clone)]
pub struct ThroughputDetector {
    window: VecDeque<(u64, u64)>,
    above_since: Option<Instant>,
    below_since: Option<Instant>,
    pub active: bool,
    pub avg_bps: u64,
    pub avg_pps: u64,
}

impl ThroughputDetector {
    #[cfg(test)]
    pub fn tick(&mut self, mono_now: Instant, bps: u64, cfg: &FailoverConfig) -> bool {
        self.tick_with_packets(mono_now, bps, 0, cfg)
    }

    /// One second of input: rx+tx bit/s and rx+tx packets/s.
    pub fn tick_with_packets(&mut self, mono_now: Instant, bps: u64, pps: u64, cfg: &FailoverConfig) -> bool {
        if self.window.len() >= AVG_WINDOW {
            self.window.pop_front();
        }
        self.window.push_back((bps, pps));
        let n = self.window.len() as u64;
        self.avg_bps = self.window.iter().map(|s| s.0).sum::<u64>() / n;
        self.avg_pps = self.window.iter().map(|s| s.1).sum::<u64>() / n;
        let base = cfg.baseline_bps.max(1);
        let busy_packets = cfg.activity_pps > 0
            && self.avg_pps >= cfg.activity_pps
            && self.avg_bps >= cfg.activity_min_bps;
        // Busy needs both the packet rate and the byte floor, so either one
        // under half its threshold is quiet. By packet rate alone, measured
        // standby (21-25 packets/s) touched half of the default 50 and held
        // an episode open indefinitely; its ~25 kbit/s is well under 32.
        let quiet_packets = cfg.activity_pps == 0
            || self.avg_pps < cfg.activity_pps / 2
            || self.avg_bps < cfg.activity_min_bps / 2;
        if self.avg_bps >= base || busy_packets {
            self.above_since.get_or_insert(mono_now);
            self.below_since = None;
        } else if self.avg_bps < base / 2 && quiet_packets {
            self.below_since.get_or_insert(mono_now);
            self.above_since = None;
        } else {
            // Between half and full baseline: hold the current state.
            self.above_since = None;
            self.below_since = None;
        }
        if !self.active
            && self
                .above_since
                .is_some_and(|t| mono_now.saturating_duration_since(t) >= Duration::from_secs(cfg.sustain_secs))
        {
            self.active = true;
        } else if self.active
            && self
                .below_since
                .is_some_and(|t| mono_now.saturating_duration_since(t) >= Duration::from_secs(cfg.release_secs))
        {
            self.active = false;
        }
        self.active
    }

    /// Freeze sustain/release timers while local self-traffic (speedtest) is
    /// running so an active failover episode is never prematurely released and
    /// an idle standby link purges any pre/during-test sliding-window samples.
    pub fn freeze(&mut self) {
        self.above_since = None;
        self.below_since = None;
        if !self.active {
            self.window.clear();
            self.avg_bps = 0;
            self.avg_pps = 0;
        }
    }
}

/// Combine the hint and the throughput detector. A fresh hint (monotonic TTL) wins.
pub fn decide(
    hint: Option<(Role, Instant)>,
    throughput_active: bool,
    mono_now: Instant,
    cfg: &FailoverConfig,
) -> (bool, Option<Source>) {
    if let Some((role, at)) = hint
        && mono_now.saturating_duration_since(at) <= Duration::from_secs(cfg.hint_ttl_secs)
    {
        return (role == Role::Active, Some(Source::Hint));
    }
    if cfg.throughput_detect && throughput_active {
        return (true, Some(Source::Throughput));
    }
    (false, None)
}

#[derive(Debug, Clone, PartialEq)]
pub enum Transition {
    Started(Episode),
    Ended(EpisodeSummary),
}

#[derive(Debug, Default)]
pub struct FailoverRuntime {
    pub throughput: ThroughputDetector,
    pub active: bool,
    pub source: Option<Source>,
    /// When the current state (active or standby) began (unix seconds).
    pub since: u64,
    /// Monotonic timestamp (`mono_ms()`) when the current state began.
    pub since_mono_ms: u64,
    pub hint: Option<(Role, Instant)>,
    pub episode: Option<Episode>,
    pub(crate) episode_started_mono: Option<Instant>,
    /// Seconds the current episode had already run before this daemon start
    /// (a resumed episode); 0 for one that began in this run.
    pub(crate) episode_prior_secs: u64,
    pub last_episode: Option<EpisodeSummary>,
    /// Monotonic timestamp (`mono_ms()`) when a scheduled reboot was deferred.
    pub deferred_reboot_mono_ms: Option<u64>,
    /// Age (s) a deferral carried over from a previous daemon run already had
    /// at this start, so its 6 h expiry does not restart with the daemon.
    pub deferred_reboot_prior_age_secs: u64,
    /// Work already reported as deferred in this episode (one event each).
    pub deferred_noted: Vec<&'static str>,
}

impl FailoverRuntime {
    /// Monotonic elapsed seconds of the current episode (falling back to wall clock only on resumed episodes).
    pub fn episode_elapsed_secs(&self, now_wall: u64) -> u64 {
        if let Some(mono) = self.episode_started_mono {
            self.episode_prior_secs.saturating_add(mono.elapsed().as_secs())
        } else {
            self.episode
                .as_ref()
                .map(|e| now_wall.saturating_sub(e.started_at))
                .unwrap_or(0)
        }
    }

    /// Continue an episode that was running when the daemon restarted. The
    /// throughput side starts "on", so the episode ends only after
    /// `release_secs` of low traffic (or a standby hint), not on the first tick.
    pub fn resume(&mut self, ep: Episode) {
        self.resume_at(ep, crate::auth::now_secs());
        ACTIVE.store(true, Ordering::Relaxed);
    }

    fn resume_at(&mut self, ep: Episode, now_wall: u64) {
        self.active = true;
        self.throughput.active = true;
        self.source = Some(ep.source);
        self.since = ep.started_at;
        self.since_mono_ms = crate::state::mono_ms();
        // Monotonic from here on. The time before the restart is known only
        // when both wall timestamps are real: an episode that began before
        // time sync would otherwise report a duration of decades.
        self.episode_prior_secs = wall_age_secs(ep.started_at, now_wall).unwrap_or(0);
        self.episode_started_mono = Some(Instant::now());
        self.episode = Some(ep);
    }

    /// One second of input. Pure apart from the struct itself.
    #[cfg(test)]
    pub fn tick(
        &mut self,
        now: u64,
        mono_now: Instant,
        bps: u64,
        bytes: u64,
        cfg: &FailoverConfig,
    ) -> Option<Transition> {
        self.tick_with_self_traffic(now, mono_now, bps, bytes, false, cfg)
    }

    /// One second of input with awareness of local self-generated speedtest traffic.
    /// When `speedtest_active` is true, throughput activation and release transitions
    /// are frozen (preserving any active episode) while explicit Route10 `Role` hints
    /// are still honored immediately.
    #[cfg(test)]
    pub fn tick_with_self_traffic(
        &mut self,
        now: u64,
        mono_now: Instant,
        bps: u64,
        bytes: u64,
        speedtest_active: bool,
        cfg: &FailoverConfig,
    ) -> Option<Transition> {
        self.tick_with_activity(now, mono_now, bps, 0, bytes, speedtest_active, cfg)
    }

    /// [`Self::tick_with_self_traffic`] with the rx+tx packet rate as well.
    #[allow(clippy::too_many_arguments)]
    pub fn tick_with_activity(
        &mut self,
        now: u64,
        mono_now: Instant,
        bps: u64,
        pps: u64,
        bytes: u64,
        speedtest_active: bool,
        cfg: &FailoverConfig,
    ) -> Option<Transition> {
        let (tp, counted_bytes) = if speedtest_active {
            self.throughput.freeze();
            (self.throughput.active, 0)
        } else {
            (self.throughput.tick_with_packets(mono_now, bps, pps, cfg), bytes)
        };
        self.apply_decision(tp, now, mono_now, counted_bytes, cfg)
    }

    pub fn apply_decision(
        &mut self,
        tp: bool,
        now: u64,
        mono_now: Instant,
        bytes: u64,
        cfg: &FailoverConfig,
    ) -> Option<Transition> {
        let (want, source) = decide(self.hint, tp, mono_now, cfg);
        if let Some(ep) = self.episode.as_mut() {
            ep.bytes = ep.bytes.saturating_add(bytes);
        }
        if want == self.active {
            if want {
                self.source = source;
            }
            return None;
        }
        self.active = want;
        let prev_since = std::mem::replace(&mut self.since, now);
        self.since_mono_ms = crate::state::mono_ms();
        self.deferred_noted.clear();
        if want {
            let ep = Episode { started_at: now, bytes: 0, source: source.unwrap_or(Source::Throughput) };
            self.source = source;
            self.episode = Some(ep.clone());
            self.episode_started_mono = Some(mono_now);
            self.episode_prior_secs = 0;
            Some(Transition::Started(ep))
        } else {
            self.source = None;
            let ep = self.episode.take().unwrap_or(Episode {
                started_at: prev_since,
                bytes: 0,
                source: Source::Throughput,
            });
            let duration_secs = self
                .episode_started_mono
                .take()
                .map(|t| {
                    std::mem::take(&mut self.episode_prior_secs)
                        .saturating_add(mono_now.saturating_duration_since(t).as_secs())
                })
                .unwrap_or_else(|| now.saturating_sub(ep.started_at));
            let sum = EpisodeSummary {
                started_at: ep.started_at,
                ended_at: now,
                duration_secs,
                bytes: ep.bytes,
                source: ep.source,
            };
            self.last_episode = Some(sum.clone());
            Some(Transition::Ended(sum))
        }
    }
}

pub fn human_bytes(b: u64) -> String {
    const U: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = b as f64;
    let mut i = 0;
    while v >= 1024.0 && i < U.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 { format!("{b} B") } else { format!("{v:.1} {}", U[i]) }
}

pub fn human_secs(s: u64) -> String {
    crate::telemetry::format_duration_hms(s)
}

fn emit_transition(tr: Transition) {
    match tr {
        Transition::Started(ep) => {
            spawn_rrc_prewarm_probe(true);
            lock(&obs().persisted).failover_episodes += 1;
            obs().mark_state_dirty();
            emit(
                EventKind::FailoverStart,
                Severity::Warning,
                match ep.source {
                    Source::Hint => "Carrying failover traffic (router hint)".to_string(),
                    Source::Throughput => "Carrying failover traffic (sustained throughput)".to_string(),
                },
                serde_json::json!({ "source": ep.source, "startedAt": ep.started_at }),
            );
        }
        Transition::Ended(sum) => {
            obs().mark_state_dirty();
            emit(
                EventKind::FailoverEnd,
                Severity::Info,
                format!(
                    "Failover ended after {} ({})",
                    human_secs(sum.duration_secs),
                    human_bytes(sum.bytes)
                ),
                serde_json::to_value(&sum).unwrap_or_default(),
            );
        }
    }
    broadcast_status();
}

/// Called every second by the obs loop.
#[allow(dead_code)]
pub fn on_tick(now: u64, bps: u64, bytes: u64) {
    on_tick_with_self_traffic(now, bps, bytes, false);
}

/// Called every second by the obs loop with lock-free self-traffic awareness.
pub fn on_tick_with_self_traffic(now: u64, bps: u64, bytes: u64, speedtest_active: bool) {
    on_tick_with_activity(now, bps, 0, bytes, speedtest_active);
}

/// Called every second by the obs loop: rx+tx bit/s, rx+tx packets/s, bytes
/// moved since the last tick, and whether a local speed test is running.
pub fn on_tick_with_activity(now: u64, bps: u64, pps: u64, bytes: u64, speedtest_active: bool) {
    let mono_now = Instant::now();
    let cfg = lock(&obs().config).failover.clone();
    let tr = {
        let mut f = lock(&obs().failover);
        let tr = f.tick_with_activity(now, mono_now, bps, pps, bytes, speedtest_active, &cfg);
        ACTIVE.store(f.active, Ordering::Relaxed);
        tr
    };
    if let Some(tr) = tr {
        emit_transition(tr);
    }
}

/// `r10-modem-ctl role active|standby` (IPC).
pub fn set_hint(role: Role) -> String {
    let now = now_secs();
    let mono_now = Instant::now();
    let cfg = lock(&obs().config).failover.clone();
    let tr = {
        let mut f = lock(&obs().failover);
        f.hint = Some((role, mono_now));
        let tp = f.throughput.active;
        let tr = f.apply_decision(tp, now, mono_now, 0, &cfg);
        ACTIVE.store(f.active, Ordering::Relaxed);
        tr
    };
    if let Some(tr) = tr {
        emit_transition(tr);
    } else {
        if role == Role::Active {
            spawn_rrc_prewarm_probe(false);
        }
        broadcast_status();
    }
    format!("result=ok role={} ttl_s={}\n", role.as_str(), cfg.hint_ttl_secs)
}

pub fn clear_hint() -> String {
    let now = now_secs();
    let mono_now = Instant::now();
    let cfg = lock(&obs().config).failover.clone();
    let tr = {
        let mut f = lock(&obs().failover);
        f.hint = None;
        let tp = f.throughput.active;
        let tr = f.apply_decision(tp, now, mono_now, 0, &cfg);
        ACTIVE.store(f.active, Ordering::Relaxed);
        tr
    };
    if let Some(tr) = tr {
        emit_transition(tr);
    } else {
        broadcast_status();
    }
    "result=ok role=clear\n".into()
}

pub fn status_json() -> serde_json::Value {
    let cfg = lock(&obs().config).failover.clone();
    let (episodes, deferred_reboot_at) = {
        let p = lock(&obs().persisted);
        (p.failover_episodes, p.deferred_reboot_at)
    };
    let f = lock(&obs().failover);
    let mono_now = Instant::now();
    let hint = f.hint.map(|(r, at)| {
        let age = mono_now.saturating_duration_since(at).as_secs();
        serde_json::json!({
            "role": r,
            "ageSecs": age,
            "fresh": age <= cfg.hint_ttl_secs,
        })
    });
    serde_json::json!({
        "active": f.active,
        "source": f.source,
        "since": f.since,
        "avgBps": f.throughput.avg_bps,
        "avgPps": f.throughput.avg_pps,
        "baselineBps": cfg.baseline_bps,
        "activityPps": cfg.activity_pps,
        "throughputActive": f.throughput.active,
        "hint": hint,
        "episode": f.episode,
        "lastEpisode": f.last_episode,
        "episodesTotal": episodes,
        "deferredRebootAt": deferred_reboot_at,
        "config": cfg,
    })
}

pub fn broadcast_status() {
    if !obs().has_ws_clients() {
        return;
    }
    obs().broadcast(&serde_json::json!({ "channel": "failover", "failover": status_json() }));
}

/// Record deferred periodic work once per episode (the scheduler ticks
/// every minute; one event per kind of work is enough).
pub fn note_deferred(what: &'static str) {
    let first = {
        let mut f = lock(&obs().failover);
        let first = !f.deferred_noted.contains(&what);
        if first {
            f.deferred_noted.push(what);
        }
        first
    };
    if first {
        work_deferred(what, "carrying failover traffic");
    }
}

/// Scheduled reboot hit its minute while carrying traffic: remember it.
pub fn defer_scheduled_reboot(now: u64) {
    let first = {
        let mut p = lock(&obs().persisted);
        let first = p.deferred_reboot_at.is_none();
        if first {
            p.deferred_reboot_at = Some(now);
            obs().mark_state_dirty();
        }
        first
    };
    if first {
        {
            let mut f = lock(&obs().failover);
            f.deferred_reboot_mono_ms = Some(crate::state::mono_ms());
            f.deferred_reboot_prior_age_secs = 0;
        }
        work_deferred("scheduled reboot", "runs after 10 min back in standby, or is dropped after 6 h");
    }
}

/// `now - then` when both are real wall-clock times (after time sync) and in
/// order; `None` when either is a pre-sync boot clock.
pub fn wall_age_secs(then: u64, now: u64) -> Option<u64> {
    (then >= crate::state::MIN_VALID_WALL_CLOCK_SECS
        && now >= crate::state::MIN_VALID_WALL_CLOCK_SECS
        && now >= then)
        .then(|| now - then)
}

/// A persisted deferral found at daemon start: `None` drops it, `Some(age)`
/// keeps it with the age it already has.
///
/// It is dropped when the device has booted since it was recorded (the
/// reboot it stood for has happened): uptime shorter than the deferral's
/// age, or, with no usable wall clock, a device that came up minutes ago.
/// Without this a power cycle during a deferral was followed by a second
/// reboot ten minutes after start.
pub fn deferral_at_start(deferred_at: u64, now_wall: u64, uptime_secs: u64) -> Option<u64> {
    match wall_age_secs(deferred_at, now_wall) {
        Some(age) if uptime_secs < age => None,
        Some(age) => Some(age),
        None if uptime_secs < DEFERRAL_FRESH_BOOT_SECS => None,
        None => Some(0),
    }
}

/// With no usable wall clock, a device up for less than this is taken to
/// have rebooted since the deferral was recorded.
pub const DEFERRAL_FRESH_BOOT_SECS: u64 = 300;

/// Apply [`deferral_at_start`] to the persisted state (called once from
/// `obs::start`, before the background tasks run).
pub fn reconcile_deferral_at_start(
    persisted: &mut super::PersistedObs,
    runtime: &mut FailoverRuntime,
    now_wall: u64,
    uptime_secs: u64,
) {
    let Some(at) = persisted.deferred_reboot_at else {
        return;
    };
    match deferral_at_start(at, now_wall, uptime_secs) {
        None => {
            persisted.deferred_reboot_at = None;
            runtime.deferred_reboot_mono_ms = None;
            runtime.deferred_reboot_prior_age_secs = 0;
        }
        Some(age) => {
            runtime.deferred_reboot_mono_ms = Some(crate::state::mono_ms());
            runtime.deferred_reboot_prior_age_secs = age;
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum DeferredReboot {
    Wait,
    Run,
    Drop,
}

pub fn deferred_reboot_action(deferred_at: u64, now: u64, active: bool, standby_since: u64) -> DeferredReboot {
    if now.saturating_sub(deferred_at) > DEFERRED_REBOOT_MAX_AGE_SECS {
        return DeferredReboot::Drop;
    }
    if !active && now.saturating_sub(standby_since) >= DEFERRED_REBOOT_QUIET_SECS {
        return DeferredReboot::Run;
    }
    DeferredReboot::Wait
}

fn forget_deferred_reboot() {
    lock(&obs().persisted).deferred_reboot_at = None;
    {
        let mut f = lock(&obs().failover);
        f.deferred_reboot_mono_ms = None;
        f.deferred_reboot_prior_age_secs = 0;
    }
    obs().mark_state_dirty();
}

pub async fn check_deferred_reboot(state: &AppState, now: u64) {
    let Some(at) = lock(&obs().persisted).deferred_reboot_at else {
        return;
    };
    if !state.settings.read().await.scheduled_reboot_enabled {
        forget_deferred_reboot();
        state.push_daemon_log("Deferred scheduled reboot dropped: the schedule was turned off");
        return;
    }
    let mono_now_s = crate::state::mono_ms() / 1000;
    let (active, since_mono_s, deferred_mono_s, prior_age_s) = {
        let mut f = lock(&obs().failover);
        let prior_age_s = f.deferred_reboot_prior_age_secs;
        let def_ms = *f.deferred_reboot_mono_ms.get_or_insert_with(crate::state::mono_ms);
        let s_ms = if f.since_mono_ms == 0 {
            f.since_mono_ms = crate::state::mono_ms();
            f.since_mono_ms
        } else {
            f.since_mono_ms
        };
        (f.active, s_ms / 1000, def_ms / 1000, prior_age_s)
    };
    let _ = now;
    // The age includes what the deferral had accumulated before this daemon
    // start, so restarts cannot extend the 6 h limit.
    let total_age_s = prior_age_s.saturating_add(mono_now_s.saturating_sub(deferred_mono_s));
    let action = if total_age_s > DEFERRED_REBOOT_MAX_AGE_SECS {
        DeferredReboot::Drop
    } else {
        deferred_reboot_action(deferred_mono_s, mono_now_s, active, since_mono_s)
    };
    match action {
        DeferredReboot::Wait => {}
        DeferredReboot::Drop => {
            forget_deferred_reboot();
            emit(
                EventKind::ScheduledReboot,
                Severity::Warning,
                "Deferred scheduled reboot dropped (link stayed busy for 6 h)",
                serde_json::json!({ "deferredAt": at, "ran": false }),
            );
        }
        DeferredReboot::Run => {
            if state.ab_flash.job.read().await.running {
                state.push_daemon_log(
                    "Deferred scheduled reboot delayed: A/B NAND firmware flash is in progress",
                );
                return;
            }
            let uptime = crate::profiles::read_proc_uptime_secs();
            let last_persisted = crate::profiles::read_last_scheduled_reboot_min();
            if let Err(reason) =
                crate::profiles::should_allow_scheduled_reboot(now, uptime, last_persisted)
            {
                state.push_daemon_log(format!("Deferred scheduled reboot held: {reason}"));
                return;
            }
            if let Err(e) = crate::profiles::persist_last_scheduled_reboot_min(now / 60) {
                state.push_daemon_log(format!(
                    "Deferred scheduled reboot aborted: failed to persist last_scheduled_reboot_min: {e}"
                ));
                return;
            }
            forget_deferred_reboot();
            emit(
                EventKind::ScheduledReboot,
                Severity::Info,
                "Running deferred scheduled reboot",
                serde_json::json!({ "deferredAt": at, "ran": true }),
            );
            state.push_daemon_log("Running deferred scheduled reboot (link back in standby)");
            super::set_boot_reason("deferred scheduled reboot");
            crate::telemetry::flush_persistent_state(state).await;
            let _ = crate::proc_exec::run_cmd("sync", &[], Duration::from_secs(3)).await;
            let _ = crate::proc_exec::run_cmd("/sbin/reboot", &[], Duration::from_secs(3)).await;
        }
    }
}

// ---------------------------------------------------------------------------
// API guard for user-initiated disruptive actions
// ---------------------------------------------------------------------------

/// The user-initiated actions that can interrupt traffic. OTA only for the
/// "upgrade" action (checked against the body).
pub fn disruptive_action(method: &Method, path: &str) -> Option<&'static str> {
    let m = method.as_str();
    match (m, path) {
        ("POST", "/api/v1/cellular/scan") => Some("cell scan (QSCAN)"),
        ("POST", "/api/v1/system/ota") => Some("OTA upgrade"),
        ("POST", "/api/v1/system/firmware-ab/switch") => Some("A/B slot switch"),
        ("POST", "/api/v1/system/firmware-ab/flash") => Some("A/B firmware flash & reboot"),
        ("POST", "/api/v1/speedtest/start") => Some("speedtest"),
        ("POST", "/api/v1/cellular/bands") => Some("band lock"),
        ("POST", "/api/v1/cellular/mode") => Some("network mode change"),
        ("POST" | "DELETE", "/api/v1/cellular/cell-lock") => Some("cell lock"),
        ("POST", "/api/v1/cellular/tuning") => Some("radio tuning"),
        ("POST", "/api/v1/cellular/mbn") => Some("MBN change"),
        ("POST", "/api/v1/modem/imei") => Some("IMEI change"),
        ("POST", "/api/v1/cellular/esim/enable") => Some("eSIM profile enable"),
        ("POST", "/api/v1/cellular/esim/disable") => Some("eSIM profile disable"),
        ("DELETE", p) if p.starts_with("/api/v1/cellular/esim/profiles/") => Some("eSIM profile delete"),
        ("POST", "/api/v1/admin/software/self-upgrade") => Some("CellCore self-upgrade"),
        ("POST", "/api/v1/system/reboot") => Some("reboot"),
        ("PUT" | "POST", "/api/v1/system/usb-gadget") => Some("USB gadget mode switch"),
        ("POST", "/api/v1/vpn/warp/policy") => Some("WARP routing change"),
        ("POST", "/api/v1/vpn/warp/connection") => Some("WARP tunnel up/down"),
        ("POST", "/api/v1/vpn/warp/remove") => Some("WARP removal"),
        ("POST", "/api/v1/vpn/wireguard") => Some("WireGuard tunnel configuration"),
        ("POST", p) if p.starts_with("/api/v1/vpn/wireguard/") && p.ends_with("/toggle") => Some("WireGuard tunnel toggle"),
        ("DELETE", p) if p.starts_with("/api/v1/vpn/wireguard/") => Some("WireGuard tunnel delete"),
        ("POST", "/api/v1/vpn/tailscale/settings") => Some("Tailscale exit node change"),
        ("POST", "/api/v1/dataplane/config") => Some("dataplane config change"),
        ("POST", "/api/v1/dataplane/reconnect") => Some("dataplane reconnect"),
        ("PUT", "/api/v1/dataplane/shaper") => Some("UL shaper change"),
        ("PUT", "/api/v1/dataplane/clat") => Some("464XLAT CLAT change"),
        ("PUT", "/api/v1/dataplane/slices") => Some("Multi-PDN slices change"),
        ("POST", p) if p.starts_with("/api/v1/dataplane/slices/") => Some("Multi-PDN slice update"),
        ("DELETE", p) if p.starts_with("/api/v1/dataplane/slices/") => Some("Multi-PDN slice delete"),
        ("POST", "/api/v1/network/lan") => Some("network/LAN change"),
        ("POST", "/api/v1/modem/at") => Some("raw AT command"),
        _ => None,
    }
}

pub(crate) fn query_force(query: Option<&str>) -> bool {
    query.is_some_and(|q| {
        q.split('&').any(|kv| matches!(kv, "force=true" | "force=1"))
    })
}

#[derive(Debug, PartialEq, Eq)]
pub enum GuardVerdict {
    Pass,
    Forced,
    Block,
}

/// Pure decision for the guard. `body` is the parsed JSON body (or Null).
pub fn guard_verdict(active: bool, action: Option<&str>, path: &str, body: &serde_json::Value, query: Option<&str>) -> GuardVerdict {
    let Some(_) = action.filter(|_| active) else {
        return GuardVerdict::Pass;
    };
    if path == "/api/v1/system/ota" && !matches!(body.get("action").and_then(|a| a.as_str()), Some("upgrade" | "upgradeBundle")) {
        return GuardVerdict::Pass;
    }
    // Flashing the inactive A/B slot without rebooting (or dry-run) does not interrupt active traffic.
    if path == "/api/v1/system/firmware-ab/flash"
        && (body.get("dryRun").and_then(|v| v.as_bool()) == Some(true)
            || body.get("reboot").and_then(|v| v.as_bool()) != Some(true))
    {
        return GuardVerdict::Pass;
    }
    // Only the exit node moves traffic among the Tailscale settings.
    if path == "/api/v1/vpn/tailscale/settings" && body.get("exitNode").is_none() {
        return GuardVerdict::Pass;
    }
    // Generating a local X25519 keypair does not touch kernel interfaces or routing.
    if path == "/api/v1/vpn/wireguard"
        && body.get("action").and_then(|a| a.as_str()) == Some("generate_keypair")
    {
        return GuardVerdict::Pass;
    }
    // Changing the lock *schedule* settings does not touch the radio.
    if path == "/api/v1/cellular/cell-lock" && body.get("scheduleEnabled").is_some() && body.get("rat").is_none() {
        return GuardVerdict::Pass;
    }
    if body.get("force").and_then(|f| f.as_bool()) == Some(true) || query_force(query) {
        GuardVerdict::Forced
    } else {
        GuardVerdict::Block
    }
}

/// Route layer on the protected router (inside auth): while carrying
/// failover traffic, disruptive calls need `force: true` (body) or
/// `?force=true`. Everything else passes untouched and unbuffered.
pub async fn guard_middleware(req: Request, next: Next) -> Response {
    let action = disruptive_action(req.method(), req.uri().path());
    if action.is_none() || !is_active() {
        return next.run(req).await;
    }
    let path = req.uri().path().to_string();
    let query = req.uri().query().map(str::to_string);
    let (parts, body) = req.into_parts();
    let bytes = match axum::body::to_bytes(body, GUARD_MAX_BODY).await {
        Ok(b) => b,
        Err(_) => {
            return (
                StatusCode::PAYLOAD_TOO_LARGE,
                Json(serde_json::json!({ "status": "error", "error": "Request body too large" })),
            )
                .into_response();
        }
    };
    let mut parts = parts;
    let mut json: serde_json::Value = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    let mut forward_body = Body::from(bytes);
    match guard_verdict(true, action, &path, &json, query.as_deref()) {
        GuardVerdict::Pass => {}
        GuardVerdict::Forced => {
            let what = action.unwrap_or("action");
            emit(
                EventKind::ForcedAction,
                Severity::Warning,
                format!("{what} forced while carrying failover traffic"),
                serde_json::json!({ "action": what, "path": path }),
            );
            // Strip `force` from JSON object bodies before forwarding so downstream
            // handlers using `#[serde(deny_unknown_fields)]` never reject forced calls.
            if let Some(map) = json.as_object_mut()
                && map.remove("force").is_some()
                && let Ok(rewritten) = serde_json::to_vec(&json)
            {
                if parts.headers.contains_key(axum::http::header::CONTENT_LENGTH)
                    && let Ok(val) = axum::http::HeaderValue::from_str(&rewritten.len().to_string())
                {
                    parts.headers.insert(axum::http::header::CONTENT_LENGTH, val);
                } else {
                    parts.headers.remove(axum::http::header::CONTENT_LENGTH);
                }
                forward_body = Body::from(rewritten);
            }
        }
        GuardVerdict::Block => {
            return (
                StatusCode::CONFLICT,
                Json(serde_json::json!({
                    "status": "error",
                    "code": "failover_active",
                    "error": format!(
                        "The modem is carrying failover traffic; {} would interrupt it. Resend with force:true to proceed.",
                        action.unwrap_or("this action")
                    ),
                    "failover": status_json(),
                })),
            )
                .into_response();
        }
    }
    next.run(Request::from_parts(parts, forward_body)).await
}

#[cfg(test)]
pub(crate) fn test_active_lock() -> &'static tokio::sync::Mutex<()> {
    static GLOBAL_ACTIVE_TEST_LOCK: std::sync::OnceLock<tokio::sync::Mutex<()>> =
        std::sync::OnceLock::new();
    GLOBAL_ACTIVE_TEST_LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> FailoverConfig {
        FailoverConfig {
            throughput_detect: true,
            baseline_bps: 1000,
            sustain_secs: 30,
            release_secs: 60,
            hint_ttl_secs: 180,
            ..FailoverConfig::default()
        }
    }

    /// Per-second (bit/s, packets/s) from cumulative rx+tx byte and packet
    /// counters, as telemetry derives them from /proc/net/dev.
    fn rates(counters: &[(u64, u64)]) -> Vec<(u64, u64)> {
        counters.windows(2).map(|w| ((w[1].0 - w[0].0) * 8, w[1].1 - w[0].1)).collect()
    }

    /// Synthetic standby counters for `secs` seconds: Route10's autorate (an
    /// 84-byte echo request + reply every 0.2 s), mwan3 tracking (one ping
    /// per 5 s), an HTTP health check every 10 s (30 packets, 12 KB), and
    /// the modem's own latency ping and a DNS lookup each second.
    fn standby_counters(secs: u64) -> Vec<(u64, u64)> {
        let (mut bytes, mut pkts) = (0u64, 0u64);
        let mut out = vec![(0, 0)];
        for t in 1..=secs {
            bytes += 10 * 84;
            pkts += 10;
            if t % 5 == 0 {
                bytes += 2 * 84;
                pkts += 2;
            }
            if t % 10 == 0 {
                bytes += 12_000;
                pkts += 30;
            }
            bytes += 2 * 84 + 2 * 90;
            pkts += 4;
            out.push((bytes, pkts));
        }
        out
    }

    #[test]
    fn light_traffic_is_detected_by_packet_rate_but_route10_probes_are_not() {
        let c = FailoverConfig::default();
        assert_eq!((c.activity_pps, c.activity_min_bps, c.baseline_bps), (50, 64_000, 2_000_000));
        let t0 = Instant::now();
        let at = |s: u64| t0 + Duration::from_secs(s);

        // 30 minutes of standby probes never count.
        let standby = rates(&standby_counters(1800));
        let mut f = FailoverRuntime::default();
        for (i, &(bps, pps)) in standby.iter().enumerate() {
            let tr = f.tick_with_activity(i as u64, at(i as u64), bps, pps, bps / 8, false, &c);
            assert!(tr.is_none(), "probe traffic started an episode at {i}s");
        }
        assert!(f.throughput.avg_pps < c.activity_pps / 2, "standby {} pps", f.throughput.avg_pps);
        assert!(f.throughput.avg_bps < c.activity_min_bps, "standby {} bit/s", f.throughput.avg_bps);

        // Light household traffic on top: ~90 packets/s of ACKs, keepalives and
        // small requests averaging 350 bytes, about 250 kbit/s: far below the
        // 2 Mbit/s baseline, so only the packet signal can see it.
        let mut counters = standby_counters(600);
        let (mut b, mut p) = *counters.last().unwrap();
        let base_len = counters.len();
        for i in 0..base_len - 1 {
            let (sb, sp) = (counters[i + 1].0 - counters[i].0, counters[i + 1].1 - counters[i].1);
            b += sb + 90 * 350;
            p += sp + 90;
            counters.push((b, p));
        }
        let light = rates(&counters[base_len - 1..]);
        let mut f = FailoverRuntime::default();
        let mut started = None;
        for (i, &(bps, pps)) in light.iter().enumerate() {
            assert!(bps < c.baseline_bps, "light traffic must stay under the throughput baseline");
            if let Some(Transition::Started(ep)) = f.tick_with_activity(i as u64, at(i as u64), bps, pps, bps / 8, false, &c) {
                assert_eq!(ep.source, Source::Throughput);
                started = Some(i as u64);
                break;
            }
        }
        let started = started.expect("light traffic was never detected");
        assert!((c.sustain_secs..c.sustain_secs + 2).contains(&started), "started at {started}s");

        // Back to probes only: released after release_secs below half the rate.
        let mut ended = None;
        for (i, &(bps, pps)) in standby.iter().enumerate() {
            let s = started + 1 + i as u64;
            if let Some(Transition::Ended(_)) = f.tick_with_activity(s, at(s), bps, pps, bps / 8, false, &c) {
                ended = Some(i as u64);
                break;
            }
        }
        let ended = ended.expect("never released");
        assert!(ended >= c.release_secs && ended <= c.release_secs + AVG_WINDOW as u64, "released after {ended}s");
    }

    /// Standby as measured on the production RM551E-GL (3.0.0, T-Mobile,
    /// Route10 probes running, 2026-12-05): the 10 s average on rmnet_ipa0
    /// sat at 21-25 packets/s and 23-26 kbit/s. A burst once a minute lifts
    /// the average to exactly half of `activityPps` (25), which is not
    /// "quiet" by packet rate; the byte rate is far under half the floor.
    #[test]
    fn an_episode_releases_on_measured_standby_traffic_that_touches_half_the_packet_rate() {
        let t0 = Instant::now();
        let at = |s: u64| t0 + Duration::from_secs(s);
        let c = FailoverConfig::default();
        assert_eq!(c.activity_pps / 2, 25);
        let mut d = ThroughputDetector::default();
        // Light failover traffic: 90 packets/s, 250 kbit/s.
        let mut t = 0;
        while !d.active {
            d.tick_with_packets(at(t), 250_000, 90, &c);
            t += 1;
            assert!(t < 60, "light traffic was never detected");
        }
        // Back to standby: 21 packets/s plus 40 more once a minute, 25 kbit/s.
        let quiet_from = t;
        let mut released = None;
        for s in 0..(c.release_secs * 3) {
            let pps = if s % 60 == 0 { 61 } else { 21 };
            if !d.tick_with_packets(at(quiet_from + s), 25_000, pps, &c) {
                released = Some(s);
                break;
            }
        }
        let released = released.expect("never released on standby traffic");
        assert!(
            released <= c.release_secs + AVG_WINDOW as u64,
            "released after {released}s (release_secs {})",
            c.release_secs
        );
    }

    #[test]
    fn the_packet_signal_needs_its_byte_floor_and_can_be_turned_off() {
        let t0 = Instant::now();
        let at = |s: u64| t0 + Duration::from_secs(s);
        let c = FailoverConfig::default();
        // A flood of tiny probe packets (200 pps of 84 bytes = 134 kbit/s) passes the floor...
        let mut d = ThroughputDetector::default();
        for t in 0..60 {
            d.tick_with_packets(at(t), 200 * 84 * 8, 200, &c);
        }
        assert!(d.active);
        // ...100 pps of 60-byte packets (48 kbit/s) does not.
        let mut d = ThroughputDetector::default();
        for t in 0..60 {
            d.tick_with_packets(at(t), 100 * 60 * 8, 100, &c);
        }
        assert!(!d.active, "small packets alone must not count");
        // activityPps 0 turns the signal off.
        let off = FailoverConfig { activity_pps: 0, ..c.clone() };
        let mut d = ThroughputDetector::default();
        for t in 0..60 {
            d.tick_with_packets(at(t), 500_000, 400, &off);
        }
        assert!(!d.active);
        // Between half and full rate the state holds (no flapping).
        let mut d = ThroughputDetector::default();
        for t in 0..30 {
            d.tick_with_packets(at(t), 200_000, 80, &c);
        }
        assert!(d.active);
        for t in 30..1000 {
            d.tick_with_packets(at(t), 100_000, 30, &c);
        }
        assert!(d.active, "30 pps is above half of 50: hold");
    }

    #[test]
    fn throughput_needs_sustain_and_releases_with_hysteresis() {
        let c = cfg();
        let t0 = Instant::now();
        let at = |s: u64| t0 + Duration::from_secs(s);
        let mut d = ThroughputDetector::default();
        // a 5 s burst does not count
        for t in 0..5 {
            assert!(!d.tick(at(t), 50_000, &c));
        }
        for t in 5..30 {
            d.tick(at(t), 0, &c);
        }
        assert!(!d.active);
        let mut went_active = None;
        for t in 100..200 {
            if d.tick(at(t), 5000, &c) && went_active.is_none() {
                went_active = Some(t);
            }
        }
        // the 10 s mean reaches the baseline at t=101; active 30 s later
        assert_eq!(went_active, Some(131));
        // between half and full baseline: holds
        for t in 200..400 {
            assert!(d.tick(at(t), 700, &c), "hysteresis band holds active at {t}");
        }
        // below half: releases after release_secs (+ window drain)
        let mut released = None;
        for t in 400..600 {
            if !d.tick(at(t), 0, &c) && released.is_none() {
                released = Some(t);
            }
        }
        let r = released.expect("released");
        assert!((460..=470).contains(&r), "released at {r}");
    }

    #[test]
    fn fresh_hint_wins_then_expires_on_monotonic_instant() {
        let c = cfg();
        let t0 = Instant::now();
        let at = |s: u64| t0 + Duration::from_secs(s);
        assert_eq!(decide(Some((Role::Standby, at(100))), true, at(150), &c), (false, Some(Source::Hint)));
        assert_eq!(decide(Some((Role::Active, at(100))), false, at(280), &c), (true, Some(Source::Hint)));
        assert_eq!(decide(Some((Role::Active, at(100))), false, at(281), &c), (false, None), "stale hint ignored");
        assert_eq!(decide(Some((Role::Standby, at(100))), true, at(281), &c), (true, Some(Source::Throughput)));
        let mut off = c.clone();
        off.throughput_detect = false;
        assert_eq!(decide(None, true, at(0), &off), (false, None));
    }

    #[test]
    fn ntp_wall_clock_jump_does_not_trigger_false_failover_or_expire_hint() {
        let c = cfg();
        let t0 = Instant::now();
        let mut f = FailoverRuntime {
            hint: Some((Role::Standby, t0)),
            ..Default::default()
        };
        // Standby hint arrives before NTP sync (unix epoch = 120), plus a 1 s traffic spike.
        assert_eq!(f.tick(120, t0, 50_000, 5000, &c), None);
        assert!(!f.active);

        // NTP jumps wall clock by +1.79 billion seconds 1 monotonic second later!
        let ntp_now = 1_795_200_000;
        assert_eq!(f.tick(ntp_now, t0 + Duration::from_secs(1), 50_000, 5000, &c), None);
        assert!(!f.active, "NTP jump must not expire fresh standby hint or satisfy sustain_secs");

        // Even without a hint, a 1 s burst across an NTP wall-clock jump must NOT trigger sustain!
        let mut f2 = FailoverRuntime::default();
        assert_eq!(f2.tick(100, t0, 50_000, 1000, &c), None);
        assert_eq!(f2.tick(ntp_now, t0 + Duration::from_secs(1), 50_000, 1000, &c), None);
        assert!(!f2.active, "ThroughputDetector must use monotonic Instant");
    }

    #[test]
    fn episodes_record_duration_and_bytes() {
        let c = cfg();
        let t0 = Instant::now();
        let at = |s: u64| t0 + Duration::from_secs(s);
        let mut f = FailoverRuntime::default();
        assert_eq!(f.tick(1, at(1), 0, 0, &c), None);
        f.hint = Some((Role::Active, at(10)));
        let Some(Transition::Started(ep)) = f.tick(10, at(10), 0, 0, &c) else { panic!("start") };
        assert_eq!(ep.source, Source::Hint);
        for t in 11..=70 {
            assert_eq!(f.tick(t, at(t), 0, 1000, &c), None);
        }
        f.hint = Some((Role::Standby, at(71)));
        let Some(Transition::Ended(sum)) = f.tick(71, at(71), 0, 500, &c) else { panic!("end") };
        assert_eq!(sum.duration_secs, 61);
        assert_eq!(sum.bytes, 60 * 1000 + 500);
        assert!(!f.active);
        assert_eq!(f.last_episode.as_ref(), Some(&sum));
    }

    #[test]
    fn deferral_is_dropped_after_a_reboot_and_keeps_its_age_across_restarts() {
        let t0 = crate::state::MIN_VALID_WALL_CLOCK_SECS + 1_000_000;
        // Daemon restart, device up the whole time: kept, age carried over.
        assert_eq!(deferral_at_start(t0, t0 + 3600, 86_400), Some(3600));
        // Device booted 2 min ago, deferral recorded an hour ago: the reboot happened.
        assert_eq!(deferral_at_start(t0, t0 + 3600, 120), None);
        // Uptime exactly covers the age: not a reboot since.
        assert_eq!(deferral_at_start(t0, t0 + 3600, 3600), Some(3600));
        // No usable wall clock (pre-sync boot clock on either side).
        assert_eq!(deferral_at_start(t0, 5_000, 120), None, "fresh boot");
        assert_eq!(deferral_at_start(t0, 5_000, 4000), Some(0), "long uptime: keep, age unknown");
        assert_eq!(deferral_at_start(900, t0, 100), None);
        // Clock stepped back behind the deferral.
        assert_eq!(deferral_at_start(t0, t0 - 50, 10_000), Some(0));

        let mut p = super::super::PersistedObs { deferred_reboot_at: Some(t0), ..Default::default() };
        let mut f = FailoverRuntime::default();
        reconcile_deferral_at_start(&mut p, &mut f, t0 + 5 * 3600, 7 * 86_400);
        assert_eq!(p.deferred_reboot_at, Some(t0));
        assert_eq!(f.deferred_reboot_prior_age_secs, 5 * 3600, "6 h limit keeps counting");
        assert!(f.deferred_reboot_mono_ms.is_some());

        let mut f = FailoverRuntime::default();
        reconcile_deferral_at_start(&mut p, &mut f, t0 + 5 * 3600, 200);
        assert_eq!(p.deferred_reboot_at, None, "no second reboot after a power cycle");
        assert_eq!(f.deferred_reboot_mono_ms, None);
    }

    #[test]
    fn resumed_episode_duration_ignores_pre_sync_timestamps() {
        let c = FailoverConfig::default();
        let t0 = crate::state::MIN_VALID_WALL_CLOCK_SECS + 500;
        assert_eq!(wall_age_secs(t0, t0 + 90), Some(90));
        assert_eq!(wall_age_secs(1_000, t0), None);
        assert_eq!(wall_age_secs(t0, t0 - 1), None);

        // Began before time sync (started_at is a 1970-based boot clock),
        // then the daemon restarted: the duration must not be decades.
        let mut f = FailoverRuntime::default();
        f.resume_at(Episode { started_at: 4_000, bytes: 10, source: Source::Hint }, t0);
        assert_eq!(f.episode_prior_secs, 0);
        assert!(f.episode_elapsed_secs(t0) < 60);
        let now_mono = Instant::now();
        f.hint = Some((Role::Standby, now_mono));
        let Some(Transition::Ended(sum)) = f.apply_decision(false, t0 + 5, now_mono, 0, &c) else {
            panic!("episode should end")
        };
        assert!(sum.duration_secs < 60, "got {}", sum.duration_secs);

        // Both timestamps real: the time before the restart still counts.
        let mut f = FailoverRuntime::default();
        f.resume_at(Episode { started_at: t0, bytes: 0, source: Source::Hint }, t0 + 900);
        f.hint = Some((Role::Standby, now_mono));
        let Some(Transition::Ended(sum)) = f.apply_decision(false, t0 + 905, now_mono, 0, &c) else {
            panic!("episode should end")
        };
        assert!((900..960).contains(&sum.duration_secs), "got {}", sum.duration_secs);
    }

    #[test]
    fn deferred_reboot_waits_for_quiet_standby_and_expires() {
        assert_eq!(deferred_reboot_action(1000, 1100, true, 0), DeferredReboot::Wait);
        assert_eq!(deferred_reboot_action(1000, 1500, false, 1200), DeferredReboot::Wait, "only 300 s standby");
        assert_eq!(deferred_reboot_action(1000, 1800, false, 1200), DeferredReboot::Run);
        assert_eq!(deferred_reboot_action(1000, 1000 + 6 * 3600 + 1, false, 0), DeferredReboot::Drop);
    }

    #[test]
    fn guard_blocks_disruptive_calls_only_while_active() {
        let null = serde_json::Value::Null;
        let scan = disruptive_action(&Method::POST, "/api/v1/cellular/scan");
        assert!(scan.is_some());
        let tuning = disruptive_action(&Method::POST, "/api/v1/cellular/tuning");
        assert_eq!(tuning, Some("radio tuning"));
        assert_eq!(guard_verdict(true, tuning, "/api/v1/cellular/tuning", &serde_json::json!({"nrCaEnabled":true}), None), GuardVerdict::Block);
        assert_eq!(guard_verdict(true, tuning, "/api/v1/cellular/tuning", &serde_json::json!({"nrCaEnabled":true,"force":true}), None), GuardVerdict::Forced);
        assert!(disruptive_action(&Method::GET, "/api/v1/cellular/tuning").is_none());
        assert_eq!(guard_verdict(false, scan, "/api/v1/cellular/scan", &null, None), GuardVerdict::Pass);
        assert_eq!(guard_verdict(true, scan, "/api/v1/cellular/scan", &null, None), GuardVerdict::Block);
        assert_eq!(guard_verdict(true, scan, "/api/v1/cellular/scan", &null, Some("force=true")), GuardVerdict::Forced);
        let force = serde_json::json!({ "bands": "1:2", "force": true });
        let bands = disruptive_action(&Method::POST, "/api/v1/cellular/bands");
        assert_eq!(guard_verdict(true, bands, "/api/v1/cellular/bands", &force, None), GuardVerdict::Forced);
        let not_bool = serde_json::json!({ "force": "true" });
        assert_eq!(guard_verdict(true, bands, "/api/v1/cellular/bands", &not_bool, None), GuardVerdict::Block);
        // OTA check is harmless; only upgrade is gated
        let ota = disruptive_action(&Method::POST, "/api/v1/system/ota");
        let check = serde_json::json!({ "action": "check" });
        let up = serde_json::json!({ "action": "upgrade" });
        assert_eq!(guard_verdict(true, ota, "/api/v1/system/ota", &check, None), GuardVerdict::Pass);
        assert_eq!(guard_verdict(true, ota, "/api/v1/system/ota", &up, None), GuardVerdict::Block);
        // A/B firmware switch is gated while active; flash is only gated when reboot:true and not dryRun
        let ab_sw = disruptive_action(&Method::POST, "/api/v1/system/firmware-ab/switch");
        assert!(ab_sw.is_some());
        assert_eq!(guard_verdict(true, ab_sw, "/api/v1/system/firmware-ab/switch", &serde_json::json!({"reboot":true}), None), GuardVerdict::Block);
        assert_eq!(guard_verdict(true, ab_sw, "/api/v1/system/firmware-ab/switch", &serde_json::json!({"reboot":true,"force":true}), None), GuardVerdict::Forced);
        let ab_fl = disruptive_action(&Method::POST, "/api/v1/system/firmware-ab/flash");
        assert!(ab_fl.is_some());
        assert_eq!(guard_verdict(true, ab_fl, "/api/v1/system/firmware-ab/flash", &serde_json::json!({"path":"/tmp/fw.zip","dryRun":true,"reboot":true}), None), GuardVerdict::Pass);
        assert_eq!(guard_verdict(true, ab_fl, "/api/v1/system/firmware-ab/flash", &serde_json::json!({"path":"/tmp/fw.zip","activateSlot":false,"reboot":false}), None), GuardVerdict::Pass);
        assert_eq!(guard_verdict(true, ab_fl, "/api/v1/system/firmware-ab/flash", &serde_json::json!({"path":"/tmp/fw.zip","activateSlot":true,"reboot":true}), None), GuardVerdict::Block);
        assert_eq!(guard_verdict(true, ab_fl, "/api/v1/system/firmware-ab/flash", &serde_json::json!({"path":"/tmp/fw.zip","activateSlot":true,"reboot":true,"force":true}), None), GuardVerdict::Forced);
        // reads and unrelated writes are never gated
        assert!(disruptive_action(&Method::GET, "/api/v1/cellular/scan").is_none());
        assert!(disruptive_action(&Method::POST, "/api/v1/modem/refresh").is_none());
        assert!(disruptive_action(&Method::DELETE, "/api/v1/cellular/cell-lock").is_some());
        let lock = disruptive_action(&Method::POST, "/api/v1/cellular/cell-lock");
        let sched = serde_json::json!({ "scheduleEnabled": true, "startTime": "08:00" });
        let pin = serde_json::json!({ "rat": "nr5g", "pci": 1 });
        assert_eq!(guard_verdict(true, lock, "/api/v1/cellular/cell-lock", &sched, None), GuardVerdict::Pass);
        assert_eq!(guard_verdict(true, lock, "/api/v1/cellular/cell-lock", &pin, None), GuardVerdict::Block);
        assert_eq!(guard_verdict(true, lock, "/api/v1/cellular/cell-lock", &null, None), GuardVerdict::Block, "DELETE has no body");
        // VPN: routing changes are gated; Tailscale settings only for the exit node
        let pol = disruptive_action(&Method::POST, "/api/v1/vpn/warp/policy");
        assert_eq!(guard_verdict(true, pol, "/api/v1/vpn/warp/policy", &serde_json::json!({"mode":"lan"}), None), GuardVerdict::Block);
        assert_eq!(guard_verdict(true, pol, "/api/v1/vpn/warp/policy", &serde_json::json!({"mode":"lan","force":true}), None), GuardVerdict::Forced);
        assert!(disruptive_action(&Method::GET, "/api/v1/vpn/warp").is_none());
        let ts = disruptive_action(&Method::POST, "/api/v1/vpn/tailscale/settings");
        assert_eq!(guard_verdict(true, ts, "/api/v1/vpn/tailscale/settings", &serde_json::json!({"ssh":true}), None), GuardVerdict::Pass);
        assert_eq!(guard_verdict(true, ts, "/api/v1/vpn/tailscale/settings", &serde_json::json!({"exitNode":"nas01"}), None), GuardVerdict::Block);
        // v1.6.0: dataplane config/reconnect, network/lan, and raw modem/at are gated while active
        for path in [
            "/api/v1/dataplane/config",
            "/api/v1/dataplane/reconnect",
            "/api/v1/network/lan",
            "/api/v1/modem/at",
        ] {
            let act = disruptive_action(&Method::POST, path);
            assert!(act.is_some(), "expected {path} to be guarded");
            assert_eq!(guard_verdict(true, act, path, &null, None), GuardVerdict::Block, "{path}");
            assert_eq!(guard_verdict(true, act, path, &serde_json::json!({"force":true}), None), GuardVerdict::Forced, "{path}");
            assert_eq!(guard_verdict(false, act, path, &null, None), GuardVerdict::Pass, "{path}");
            assert!(disruptive_action(&Method::GET, path).is_none(), "GET {path} must not be gated");
        }
        // v4.3.0: WireGuard POST, per-slice POST/DELETE, and USB gadget POST are gated while active
        let wg_post = disruptive_action(&Method::POST, "/api/v1/vpn/wireguard");
        assert_eq!(wg_post, Some("WireGuard tunnel configuration"));
        assert_eq!(guard_verdict(true, wg_post, "/api/v1/vpn/wireguard", &null, None), GuardVerdict::Block);
        assert_eq!(guard_verdict(true, wg_post, "/api/v1/vpn/wireguard", &serde_json::json!({"id":"wg0","enabled":true}), None), GuardVerdict::Block);
        assert_eq!(guard_verdict(true, wg_post, "/api/v1/vpn/wireguard", &serde_json::json!({"id":"wg0","enabled":true,"force":true}), None), GuardVerdict::Forced);
        assert_eq!(guard_verdict(true, wg_post, "/api/v1/vpn/wireguard", &serde_json::json!({"action":"generate_keypair"}), None), GuardVerdict::Pass);
        assert_eq!(guard_verdict(false, wg_post, "/api/v1/vpn/wireguard", &null, None), GuardVerdict::Pass);
        assert!(disruptive_action(&Method::GET, "/api/v1/vpn/wireguard").is_none());

        let slice_post = disruptive_action(&Method::POST, "/api/v1/dataplane/slices/iot");
        assert_eq!(slice_post, Some("Multi-PDN slice update"));
        assert_eq!(guard_verdict(true, slice_post, "/api/v1/dataplane/slices/iot", &null, None), GuardVerdict::Block);
        assert_eq!(guard_verdict(true, slice_post, "/api/v1/dataplane/slices/iot", &serde_json::json!({"force":true}), None), GuardVerdict::Forced);
        assert_eq!(guard_verdict(false, slice_post, "/api/v1/dataplane/slices/iot", &null, None), GuardVerdict::Pass);

        let slice_del = disruptive_action(&Method::DELETE, "/api/v1/dataplane/slices/iot");
        assert_eq!(slice_del, Some("Multi-PDN slice delete"));
        assert_eq!(guard_verdict(true, slice_del, "/api/v1/dataplane/slices/iot", &null, None), GuardVerdict::Block);
        assert_eq!(guard_verdict(true, slice_del, "/api/v1/dataplane/slices/iot", &null, Some("force=true")), GuardVerdict::Forced);
        assert_eq!(guard_verdict(false, slice_del, "/api/v1/dataplane/slices/iot", &null, None), GuardVerdict::Pass);

        let usb_post = disruptive_action(&Method::POST, "/api/v1/system/usb-gadget");
        assert_eq!(usb_post, Some("USB gadget mode switch"));
        assert_eq!(guard_verdict(true, usb_post, "/api/v1/system/usb-gadget", &serde_json::json!({"enabled":false}), None), GuardVerdict::Block);
        assert_eq!(guard_verdict(true, usb_post, "/api/v1/system/usb-gadget", &serde_json::json!({"enabled":false,"force":true}), None), GuardVerdict::Forced);
        assert_eq!(guard_verdict(false, usb_post, "/api/v1/system/usb-gadget", &null, None), GuardVerdict::Pass);
        assert!(disruptive_action(&Method::GET, "/api/v1/system/usb-gadget").is_none());
    }

    #[test]
    fn set_hint_updates_failover_active_synchronously() {
        let _test_guard = test_active_lock().blocking_lock();
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                let mut f = lock(&obs().failover);
                f.hint = None;
                f.active = false;
                f.source = None;
                f.episode = None;
                f.last_episode = None;
                ACTIVE.store(false, Ordering::Relaxed);
            }
        }
        let _reset = Reset;
        assert!(!is_active());
        let out = set_hint(Role::Active);
        assert!(out.contains("role=active"), "{out}");
        assert!(is_active(), "is_active must reflect active hint immediately without waiting for on_tick");
        assert_eq!(status_json()["active"], serde_json::json!(true));

        let out2 = set_hint(Role::Standby);
        assert!(out2.contains("role=standby"), "{out2}");
        assert!(!is_active(), "is_active must reflect standby hint immediately");
        assert_eq!(status_json()["active"], serde_json::json!(false));
    }

    #[tokio::test]
    async fn guard_middleware_strips_force_for_deny_unknown_fields_handlers() {
        use axum::{Router, routing::post};
        use tower::ServiceExt;

        let _test_guard = test_active_lock().lock().await;

        #[derive(Debug, Deserialize)]
        #[serde(deny_unknown_fields)]
        struct StrictPayload {
            bands: String,
        }

        async fn strict_handler(Json(p): Json<StrictPayload>) -> impl IntoResponse {
            (StatusCode::OK, Json(serde_json::json!({ "bands": p.bands })))
        }

        struct ActiveReset;
        impl Drop for ActiveReset {
            fn drop(&mut self) {
                ACTIVE.store(false, Ordering::Relaxed);
            }
        }
        let _reset = ActiveReset;
        ACTIVE.store(true, Ordering::Relaxed);

        let app = Router::new()
            .route("/api/v1/cellular/bands", post(strict_handler))
            .route_layer(axum::middleware::from_fn(guard_middleware));

        // Without force -> 409 Conflict
        let req_block = axum::http::Request::builder()
            .method(Method::POST)
            .uri("/api/v1/cellular/bands")
            .header(axum::http::header::CONTENT_TYPE, "application/json")
            .body(Body::from(r#"{"bands":"2:66"}"#))
            .unwrap();
        let resp_block = app.clone().oneshot(req_block).await.unwrap();
        assert_eq!(resp_block.status(), StatusCode::CONFLICT);

        // With force:true -> guard strips `force` so `deny_unknown_fields` handler succeeds (200 OK)!
        let req_force = axum::http::Request::builder()
            .method(Method::POST)
            .uri("/api/v1/cellular/bands")
            .header(axum::http::header::CONTENT_TYPE, "application/json")
            .body(Body::from(r#"{"bands":"2:66","force":true}"#))
            .unwrap();
        let resp_force = app.oneshot(req_force).await.unwrap();
        assert_eq!(resp_force.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp_force.into_body(), 4096).await.unwrap();
        let val: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(val["bands"], "2:66");
    }

    #[test]
    fn speedtest_self_traffic_freezes_active_failover_but_honors_route10_hints() {
        let c = cfg();
        let t0 = Instant::now();
        let at = |s: u64| t0 + Duration::from_secs(s);
        let mut f = FailoverRuntime::default();

        // Drive throughput detector active via sustained production traffic.
        for t in 0..45 {
            f.tick_with_self_traffic(t, at(t), 5_000, 5_000, false, &c);
        }
        assert!(f.active, "failover should be active after sustained traffic");
        let bytes_before = f.episode.as_ref().unwrap().bytes;

        // Run a local speedtest for longer than release_secs (120 s > 60 s):
        // failover MUST remain active and speedtest bytes MUST NOT inflate episode bytes.
        for t in 45..165 {
            assert_eq!(
                f.tick_with_self_traffic(t, at(t), 0, 100_000, true, &c),
                None,
                "speedtest must freeze failover without releasing at t={t}"
            );
            assert!(f.active);
        }
        assert_eq!(f.episode.as_ref().unwrap().bytes, bytes_before);

        // An explicit Route10 Standby hint MUST still end the episode even while speedtest is active!
        f.hint = Some((Role::Standby, at(165)));
        let tr = f.tick_with_self_traffic(165, at(165), 0, 100_000, true, &c);
        assert!(matches!(tr, Some(Transition::Ended(_))));
        assert!(!f.active);
    }

    #[test]
    fn speedtest_on_standby_purges_window_and_never_trips_failover() {
        let c = FailoverConfig::default();
        let t0 = Instant::now();
        let at = |s: u64| t0 + Duration::from_secs(s);
        let mut f = FailoverRuntime::default();

        // Pre-speedtest brief spike (< sustain_secs) followed by a 1 Gbps local speedtest:
        for t in 0..8 {
            assert!(
                f.tick_with_activity(t, at(t), 50_000_000, 4_000, 6_250_000, false, &c)
                    .is_none()
            );
        }
        for t in 8..35 {
            assert!(
                f.tick_with_activity(t, at(t), 1_000_000_000, 90_000, 125_000_000, true, &c)
                    .is_none()
            );
            assert!(!f.active);
            assert_eq!(f.throughput.avg_bps, 0, "standby freeze must purge window avg_bps");
            assert_eq!(f.throughput.avg_pps, 0, "standby freeze must purge window avg_pps");
        }
        // Post-settle normal standby probes (9 pps, 6 kbps):
        for t in 35..80 {
            assert!(
                f.tick_with_activity(t, at(t), 6_000, 9, 750, false, &c)
                    .is_none()
            );
            assert!(!f.active);
        }
    }

    #[test]
    fn failover_active_transition_and_hint_trigger_rrc_prewarm_probe() {
        let before = TEST_PREWARM_COUNT.load(Ordering::Relaxed);
        emit_transition(Transition::Started(Episode {
            started_at: 100,
            bytes: 0,
            source: Source::Hint,
        }));
        let after_start = TEST_PREWARM_COUNT.load(Ordering::Relaxed);
        assert!(
            after_start > before,
            "Transition::Started must trigger RRC pre-warm probe"
        );

        // Reset cooldown and verify set_hint(Role::Active) fires pre-warm even if already active
        LAST_PREWARM_MONO_MS.store(0, Ordering::Release);
        let _ = set_hint(Role::Active);
        assert!(
            TEST_PREWARM_COUNT.load(Ordering::Relaxed) > after_start,
            "set_hint(Role::Active) must trigger RRC pre-warm probe"
        );
        // Clean up global failover state after test
        let _ = set_hint(Role::Standby);
    }
}
