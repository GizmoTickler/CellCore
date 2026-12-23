//! LAN router advertisements (RFC 4861, RFC 8106, RFC 7278 `/64` sharing).
//!
//! Replaces `odhcpd` in native mode: the cellular `/64` is announced on
//! `br-lan`, devices that ask (Router Solicitation) are answered, and the
//! prefix is withdrawn once it is really gone. There is no DHCPv6 server;
//! addresses come from SLAAC and DNS servers from the announcement.
//!
//! The supervisor only says what should be announced ([`announce`]); one task
//! owns the socket, the timing and the LAN side of the prefix.

use std::{
    fs, io, mem,
    net::Ipv6Addr,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    path::Path,
    sync::{Mutex, OnceLock},
    time::Duration,
};

use serde::Serialize;
use tokio::{io::unix::AsyncFd, sync::watch, time::Instant};

use super::ipv6::{IPV6_ALL_NODES_MULTICAST, Rfc7278RaConfig, build_rfc7278_ra, mask_ipv6_prefix};
use crate::{
    admin::exec::{ExecOpts, KIB, run},
    netlink,
};

const LAN_IFACE: &str = "br-lan";
const ALL_ROUTERS: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 2);
const ND_ROUTER_SOLICIT: u8 = 133;
const ICMP6_FILTER: libc::c_int = 1;
/// Below the 256 the kernel gives the same `/64` on the cellular interface, so
/// replies to LAN devices always leave towards the LAN.
const LAN_ROUTE_METRIC: u32 = 128;

/// RFC 4861 section 6.2.1 / 10.
const INITIAL_COUNT: u8 = 3;
const INITIAL_INTERVAL: Duration = Duration::from_secs(16);
const MIN_INTERVAL: Duration = Duration::from_secs(200);
const MAX_INTERVAL: Duration = Duration::from_secs(600);
const MIN_DELAY_BETWEEN: Duration = Duration::from_secs(3);
const MAX_SOLICITED_DELAY_MS: u64 = 500;
/// A reconnect usually takes seconds: do not take the LAN's IPv6 away for it.
const WITHDRAW_AFTER: Duration = Duration::from_secs(30);
const RETRY_AFTER_ERROR: Duration = Duration::from_secs(10);

const ODHCPD_INIT: &str = "/etc/init.d/odhcpd";
/// Present while `odhcpd` is off because of us, so it can be given back.
const ODHCPD_MARKER: &str = "/etc/cellcore/odhcpd-replaced";

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Announcement {
    pub prefix: Ipv6Addr,
    pub rdnss: Vec<Ipv6Addr>,
    pub mtu: u32,
}

#[derive(Debug, Clone, Default, PartialEq)]
struct Wanted {
    adv: Option<Announcement>,
    /// Withdraw without waiting for the session to come back.
    at_once: bool,
    /// Raised to have the current announcement repeated now.
    repeat: u64,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LanRaStatus {
    pub active: bool,
    pub prefix: Option<String>,
    pub sent: u64,
    /// Requests from devices on the LAN.
    pub solicitations: u64,
    pub last_sent_at: Option<u64>,
    pub last_error: Option<String>,
}

fn wanted() -> &'static watch::Sender<Wanted> {
    static W: OnceLock<watch::Sender<Wanted>> = OnceLock::new();
    W.get_or_init(|| watch::Sender::new(Wanted::default()))
}

fn status_cell() -> &'static Mutex<LanRaStatus> {
    static S: OnceLock<Mutex<LanRaStatus>> = OnceLock::new();
    S.get_or_init(Mutex::default)
}

fn with_status(f: impl FnOnce(&mut LanRaStatus)) {
    f(&mut status_cell().lock().unwrap_or_else(|e| e.into_inner()));
}

pub fn status() -> LanRaStatus {
    status_cell().lock().unwrap_or_else(|e| e.into_inner()).clone()
}

/// What the LAN should be told. `None` withdraws after [`WITHDRAW_AFTER`].
pub(super) fn announce(adv: Option<Announcement>) {
    set_wanted(adv, false);
}

/// Native mode or prefix sharing was switched off: withdraw now.
pub(super) fn stop_now() {
    set_wanted(None, true);
}

fn set_wanted(adv: Option<Announcement>, at_once: bool) {
    wanted().send_if_modified(|cur| {
        // A pending "at once" is not softened by a later plain withdrawal.
        if cur.adv == adv && (cur.at_once || !at_once) {
            return false;
        }
        cur.adv = adv;
        cur.at_once = at_once;
        true
    });
}

/// Before the daemon exits for good: let the LAN know, but never hang on it.
pub(super) async fn withdraw_for_exit() {
    stop_now();
    for _ in 0..20 {
        if !status().active {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn random_below(limit_ms: u64) -> Duration {
    let mut b = [0u8; 8];
    let _ = getrandom::getrandom(&mut b);
    Duration::from_millis(u64::from_le_bytes(b) % limit_ms.max(1))
}

/// When the next announcement is due.
#[derive(Debug)]
struct Schedule {
    next: Instant,
    last_sent: Option<Instant>,
    initial_left: u8,
}

impl Schedule {
    fn new(now: Instant) -> Self {
        Self { next: now, last_sent: None, initial_left: INITIAL_COUNT }
    }

    /// Something changed: tell everyone soon, then repeat a few times.
    fn restart(&mut self, now: Instant) {
        self.initial_left = INITIAL_COUNT;
        self.next = self.not_before(now);
    }

    fn solicited(&mut self, now: Instant, jitter: Duration) {
        self.next = self.next.min(self.not_before(now + jitter));
    }

    fn sent(&mut self, now: Instant, spread: Duration) {
        self.last_sent = Some(now);
        self.initial_left = self.initial_left.saturating_sub(1);
        self.next = now
            + if self.initial_left > 0 { INITIAL_INTERVAL } else { (MIN_INTERVAL + spread).min(MAX_INTERVAL) };
    }

    fn not_before(&self, at: Instant) -> Instant {
        self.last_sent.map_or(at, |t| at.max(t + MIN_DELAY_BETWEEN))
    }
}

/// A valid Router Solicitation (RFC 4861 section 6.1.1). Hop limit 255 proves
/// that it was not forwarded from another network.
fn is_valid_solicitation(pkt: &[u8], hop_limit: Option<i32>) -> bool {
    if hop_limit != Some(255) || pkt.len() < 8 || pkt[0] != ND_ROUTER_SOLICIT || pkt[1] != 0 {
        return false;
    }
    let mut opts = &pkt[8..];
    while !opts.is_empty() {
        let Some(&units) = opts.get(1) else { return false };
        let len = usize::from(units) * 8;
        if len == 0 || len > opts.len() {
            return false;
        }
        opts = &opts[len..];
    }
    true
}

fn ifindex_of(iface: &str) -> io::Result<u32> {
    let name = std::ffi::CString::new(iface).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    match unsafe { libc::if_nametoindex(name.as_ptr()) } {
        0 => Err(io::Error::new(io::ErrorKind::NotFound, format!("{iface} not found"))),
        i => Ok(i),
    }
}

fn set_opt<T>(fd: &OwnedFd, level: libc::c_int, name: libc::c_int, val: &T) -> io::Result<()> {
    let rc = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            level,
            name,
            (val as *const T).cast(),
            mem::size_of::<T>() as libc::socklen_t,
        )
    };
    if rc < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

struct RaSocket {
    fd: AsyncFd<OwnedFd>,
    iface: String,
    ifindex: u32,
}

impl RaSocket {
    fn open(iface: &str) -> io::Result<Self> {
        let ifindex = ifindex_of(iface)?;
        let raw = unsafe {
            libc::socket(
                libc::AF_INET6,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
                libc::IPPROTO_ICMPV6,
            )
        };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        // Only solicitations reach us: a set bit blocks that message type.
        let mut filter = [u32::MAX; 8];
        filter[usize::from(ND_ROUTER_SOLICIT >> 5)] &= !(1 << (ND_ROUTER_SOLICIT & 31));
        set_opt(&fd, libc::IPPROTO_ICMPV6, ICMP6_FILTER, &filter)?;
        let mut name = [0u8; libc::IFNAMSIZ];
        if iface.len() >= name.len() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        name[..iface.len()].copy_from_slice(iface.as_bytes());
        set_opt(&fd, libc::SOL_SOCKET, libc::SO_BINDTODEVICE, &name)?;
        set_opt(&fd, libc::IPPROTO_IPV6, libc::IPV6_MULTICAST_HOPS, &255i32)?;
        set_opt(&fd, libc::IPPROTO_IPV6, libc::IPV6_MULTICAST_IF, &ifindex)?;
        set_opt(&fd, libc::IPPROTO_IPV6, libc::IPV6_MULTICAST_LOOP, &0i32)?;
        set_opt(&fd, libc::IPPROTO_IPV6, libc::IPV6_RECVHOPLIMIT, &1i32)?;
        let group = libc::ipv6_mreq {
            ipv6mr_multiaddr: libc::in6_addr { s6_addr: ALL_ROUTERS.octets() },
            ipv6mr_interface: ifindex as _,
        };
        set_opt(&fd, libc::IPPROTO_IPV6, libc::IPV6_ADD_MEMBERSHIP, &group)?;
        Ok(Self { fd: unsafe { AsyncFd::register(fd) }?, iface: iface.to_string(), ifindex })
    }

    /// The interface was removed and created again since the socket was opened.
    fn stale(&self) -> bool {
        ifindex_of(&self.iface).ok() != Some(self.ifindex)
    }

    fn send(&self, pkt: &[u8]) -> io::Result<()> {
        let mut dst: libc::sockaddr_in6 = unsafe { mem::zeroed() };
        dst.sin6_family = libc::AF_INET6 as libc::sa_family_t;
        dst.sin6_addr.s6_addr = IPV6_ALL_NODES_MULTICAST.octets();
        dst.sin6_scope_id = self.ifindex;
        let n = unsafe {
            libc::sendto(
                self.fd.get_ref().as_raw_fd(),
                pkt.as_ptr().cast(),
                pkt.len(),
                0,
                (&raw const dst).cast(),
                mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
            )
        };
        if n < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
    }

    /// Wait for the next valid solicitation.
    async fn solicitation(&self) -> io::Result<()> {
        loop {
            let mut guard = self.fd.readable().await?;
            match guard.try_io(|fd| recv_with_hop_limit(fd.get_ref())) {
                Ok(Ok((pkt, hops))) if is_valid_solicitation(&pkt, hops) => return Ok(()),
                Ok(Ok(_)) | Err(_) => {}
                Ok(Err(e)) => return Err(e),
            }
        }
    }
}

fn recv_with_hop_limit(fd: &OwnedFd) -> io::Result<(Vec<u8>, Option<i32>)> {
    let mut buf = vec![0u8; 1500];
    let mut ctl = [0u64; 16];
    let mut iov = libc::iovec { iov_base: buf.as_mut_ptr().cast(), iov_len: buf.len() };
    let mut msg: libc::msghdr = unsafe { mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = ctl.as_mut_ptr().cast();
    msg.msg_controllen = mem::size_of_val(&ctl) as _;
    let n = unsafe { libc::recvmsg(fd.as_raw_fd(), &mut msg, 0) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    buf.truncate(n as usize);
    let mut hops = None;
    unsafe {
        let mut c = libc::CMSG_FIRSTHDR(&msg);
        while !c.is_null() {
            if (*c).cmsg_level == libc::IPPROTO_IPV6 && (*c).cmsg_type == libc::IPV6_HOPLIMIT {
                hops = Some(libc::CMSG_DATA(c).cast::<i32>().read_unaligned());
            }
            c = libc::CMSG_NXTHDR(&msg, c);
        }
    }
    Ok((buf, hops))
}

fn mac_of(iface: &str) -> Option<[u8; 6]> {
    let raw = fs::read_to_string(crate::paths::p(&format!("/sys/class/net/{iface}/address"))).ok()?;
    let mut mac = [0u8; 6];
    let mut parts = raw.trim().split(':');
    for b in &mut mac {
        *b = u8::from_str_radix(parts.next()?, 16).ok()?;
    }
    (parts.next().is_none() && mac != [0; 6]).then_some(mac)
}

fn build(adv: &Announcement, mac: Option<[u8; 6]>, withdraw: bool) -> Vec<u8> {
    let mut cfg = Rfc7278RaConfig::for_prefix64(adv.prefix, adv.rdnss.clone(), Some(adv.mtu));
    if withdraw {
        // No default route, no new addresses. Hosts keep the address itself
        // until it expires (RFC 4862 section 5.5.3) but stop preferring it.
        cfg.router_lifetime_secs = 0;
        cfg.preferred_lifetime_secs = 0;
        cfg.rdnss_lifetime_secs = 0;
    }
    let mut pkt = build_rfc7278_ra(&cfg);
    if let Some(mac) = mac {
        pkt.extend_from_slice(&[1, 1]); // source link-layer address
        pkt.extend_from_slice(&mac);
    }
    pkt
}

fn lan_address(prefix: Ipv6Addr) -> Ipv6Addr {
    let mut o = mask_ipv6_prefix(prefix, 64).octets();
    o[15] = 1;
    Ipv6Addr::from(o)
}

/// Give the gateway an address in the prefix on the LAN and make the LAN the
/// preferred way to it. Both are no-ops when already in place.
fn ensure_lan_side(iface: &str, prefix: Ipv6Addr) -> Result<(), String> {
    let ifindex = ifindex_of(iface).map_err(|e| e.to_string())? as i32;
    netlink::ensure_lan_addr_v6(iface, ifindex, lan_address(prefix), 64)?;
    netlink::replace_static_route_v6(
        mask_ipv6_prefix(prefix, 64),
        64,
        None,
        Some(ifindex),
        netlink::TABLE_MAIN,
        Some(LAN_ROUTE_METRIC),
    )
}

fn drop_lan_side(iface: &str, prefix: Ipv6Addr) {
    let Ok(ifindex) = ifindex_of(iface) else { return };
    let ifindex = ifindex as i32;
    let net = mask_ipv6_prefix(prefix, 64);
    let _ = netlink::del_static_route_v6(net, 64, None, Some(ifindex), netlink::TABLE_MAIN, Some(LAN_ROUTE_METRIC));
    let _ = netlink::del_lan_addr_v6(iface, ifindex, lan_address(prefix), 64);
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> Option<T> {
    tokio::task::spawn_blocking(f).await.ok()
}

/// The announcement task; runs for the daemon's lifetime. On daemon exit
/// nothing is withdrawn: the next daemon takes over within seconds.
pub(super) async fn run_task(state: crate::state::AppState) {
    let mut rx = wanted().subscribe();
    let mut sock: Option<RaSocket> = None;
    let mut current: Option<Announcement> = None;
    let mut withdraw_at: Option<Instant> = None;
    let mut sched = Schedule::new(Instant::now());
    let mut changed = true;
    let mut repeats = 0;
    loop {
        if changed {
            changed = false;
            let want = rx.borrow_and_update().clone();
            let now = Instant::now();
            match want.adv {
                Some(next) => {
                    withdraw_at = None;
                    if current.as_ref() != Some(&next) {
                        if let Some(old) = current.as_ref().filter(|c| c.prefix != next.prefix) {
                            let old = old.prefix;
                            blocking(move || drop_lan_side(LAN_IFACE, old)).await;
                        }
                        state.push_daemon_log(format!(
                            "dataplane: announcing IPv6 prefix {}/64 on {LAN_IFACE}",
                            next.prefix
                        ));
                        current = Some(next);
                        sched.restart(now);
                    } else if want.repeat != repeats {
                        sched.restart(now);
                    }
                    repeats = want.repeat;
                }
                None if current.is_some() => {
                    withdraw_at = Some(if want.at_once { now } else { now + WITHDRAW_AFTER });
                }
                None => {}
            }
        }
        let Some(adv) = current.clone() else {
            sock = None;
            if rx.changed().await.is_err() {
                return;
            }
            changed = true;
            continue;
        };
        if sock.as_ref().is_none_or(RaSocket::stale) {
            sock = match RaSocket::open(LAN_IFACE) {
                Ok(s) => Some(s),
                Err(e) => {
                    with_status(|s| s.last_error = Some(e.to_string()));
                    None
                }
            };
        }
        let now = Instant::now();
        if withdraw_at.is_some_and(|t| t <= now) {
            if let Some(s) = sock.as_ref() {
                let _ = s.send(&build(&adv, mac_of(LAN_IFACE), true));
            }
            let prefix = adv.prefix;
            blocking(move || drop_lan_side(LAN_IFACE, prefix)).await;
            state.push_daemon_log(format!("dataplane: withdrew IPv6 prefix {prefix}/64 from {LAN_IFACE}"));
            with_status(|s| {
                s.active = false;
                s.prefix = None;
            });
            current = None;
            withdraw_at = None;
            continue;
        }
        if sched.next <= now {
            let prefix = adv.prefix;
            let side = blocking(move || ensure_lan_side(LAN_IFACE, prefix)).await.unwrap_or(Ok(()));
            let sent = match sock.as_ref() {
                Some(s) => match s.send(&build(&adv, mac_of(LAN_IFACE), false)) {
                    // Nothing is plugged in, so the LAN has no link-local
                    // address to send from. Not a fault: wait for a device.
                    Err(e) if e.raw_os_error() == Some(libc::EADDRNOTAVAIL) => {
                        with_status(|s| {
                            s.active = false;
                            s.last_error = None;
                        });
                        sched.next = now + RETRY_AFTER_ERROR;
                        continue;
                    }
                    r => r.map_err(|e| e.to_string()),
                },
                None => Err(status().last_error.unwrap_or_else(|| "no LAN socket".into())),
            };
            match (side, sent) {
                (Ok(()), Ok(())) => {
                    sched.sent(now, random_below((MAX_INTERVAL - MIN_INTERVAL).as_millis() as u64));
                    with_status(|s| {
                        s.active = true;
                        s.prefix = Some(format!("{prefix}/64"));
                        s.sent += 1;
                        s.last_sent_at = Some(crate::auth::now_secs());
                        s.last_error = None;
                    });
                }
                (side, sent) => {
                    let e = side.err().or(sent.err()).unwrap_or_default();
                    if status().last_error.as_deref() != Some(e.as_str()) {
                        state.push_daemon_log(format!("dataplane: IPv6 announcement on {LAN_IFACE} failed: {e}"));
                    }
                    with_status(|s| s.last_error = Some(e));
                    sock = None;
                    sched.next = now + RETRY_AFTER_ERROR;
                }
            }
            continue;
        }
        let wake = withdraw_at.map_or(sched.next, |t| t.min(sched.next));
        let solicited = async {
            match sock.as_ref() {
                Some(s) => s.solicitation().await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            r = rx.changed() => {
                if r.is_err() {
                    return;
                }
                changed = true;
            }
            r = solicited => match r {
                Ok(()) => {
                    with_status(|s| s.solicitations += 1);
                    sched.solicited(Instant::now(), random_below(MAX_SOLICITED_DELAY_MS));
                }
                Err(_) => {
                    // Reopened on the next round; the pause keeps a dead socket from spinning.
                    sock = None;
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
            },
            _ = tokio::time::sleep_until(wake) => {}
        }
    }
}

/// Announce a prefix on one more LAN (a VLAN slice) until the sender is gone. A new prefix
/// replaces the old one; with the sender gone the prefix is withdrawn.
pub(super) async fn announce_on(iface: String, mut rx: watch::Receiver<Option<Announcement>>) {
    let mut sock: Option<RaSocket> = None;
    let mut current: Option<Announcement> = None;
    let mut sched = Schedule::new(Instant::now());
    loop {
        let gone = rx.has_changed().is_err();
        let want = if gone { None } else { rx.borrow_and_update().clone() };
        if want != current {
            if let Some(old) = current.take()
                && want.as_ref().is_none_or(|w| w.prefix != old.prefix)
            {
                if let Some(s) = sock.as_ref() {
                    let _ = s.send(&build(&old, mac_of(&iface), true));
                }
                let name = iface.clone();
                blocking(move || drop_lan_side(&name, old.prefix)).await;
            }
            current = want;
            sched.restart(Instant::now());
        }
        if gone {
            return;
        }
        let Some(adv) = current.clone() else {
            sock = None;
            let _ = rx.changed().await;
            continue;
        };
        if sock.as_ref().is_none_or(RaSocket::stale) {
            sock = RaSocket::open(&iface).ok();
        }
        let now = Instant::now();
        if sched.next <= now {
            let (name, prefix) = (iface.clone(), adv.prefix);
            let side = blocking(move || ensure_lan_side(&name, prefix)).await.unwrap_or(Ok(()));
            let sent = sock.as_ref().is_some_and(|s| s.send(&build(&adv, mac_of(&iface), false)).is_ok());
            if side.is_ok() && sent {
                sched.sent(now, random_below((MAX_INTERVAL - MIN_INTERVAL).as_millis() as u64));
            } else {
                sock = None;
                sched.next = now + RETRY_AFTER_ERROR;
            }
            continue;
        }
        let solicited = async {
            match sock.as_ref() {
                Some(s) => s.solicitation().await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            _ = rx.changed() => {}
            r = solicited => match r {
                Ok(()) => sched.solicited(Instant::now(), random_below(MAX_SOLICITED_DELAY_MS)),
                Err(_) => {
                    sock = None;
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
            },
            _ = tokio::time::sleep_until(sched.next) => {}
        }
    }
}

fn odhcpd_enabled() -> bool {
    fs::read_dir(crate::paths::p("/etc/rc.d"))
        .into_iter()
        .flatten()
        .flatten()
        .any(|e| e.file_name().to_string_lossy().strip_prefix('S').is_some_and(|n| n.ends_with("odhcpd")))
}

fn odhcpd_running() -> bool {
    static SCAN: Mutex<super::ipa::CommScan> = Mutex::new(super::ipa::CommScan::new());
    let mut scan = SCAN.lock().unwrap_or_else(|e| e.into_inner());
    scan.present(&["odhcpd"], std::time::Instant::now()).contains(&true)
}

/// Stop `odhcpd` and keep it off while native mode announces the prefix. Two
/// routers would contradict each other, and its DHCPv6 server is an exposed
/// root service nothing needs here. Returns true when something was changed.
pub(super) async fn replace_odhcpd() -> bool {
    if !Path::new(&crate::paths::p(ODHCPD_INIT)).exists() {
        return false;
    }
    let (enabled, running) = crate::paths::spawn_blocking(|| {
        (odhcpd_enabled(), odhcpd_running())
    })
    .await
    .unwrap_or((false, false));
    if !enabled && !running {
        return false;
    }
    // Written first: a crash in between must not leave it off for good.
    if crate::state::atomic_write(Path::new(&crate::paths::p(ODHCPD_MARKER)), b"1\n", 0o600).is_err() {
        return false;
    }
    let opts = || ExecOpts::new(10, 16 * KIB);
    let _ = run(ODHCPD_INIT, &["disable"], opts()).await;
    let _ = run(ODHCPD_INIT, &["stop"], opts()).await;
    // Its last announcement withdrew the default route: replace that at once.
    wanted().send_modify(|w| w.repeat += 1);
    true
}

/// Put `odhcpd` back as it was before [`replace_odhcpd`].
pub(super) async fn restore_odhcpd() -> bool {
    let marker = crate::paths::p(ODHCPD_MARKER);
    if !Path::new(&marker).exists() {
        return false;
    }
    let opts = || ExecOpts::new(10, 16 * KIB);
    let _ = run(ODHCPD_INIT, &["enable"], opts()).await;
    let _ = run(ODHCPD_INIT, &["start"], opts()).await;
    fs::remove_file(&marker).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn adv() -> Announcement {
        Announcement {
            prefix: "2607:fb91:1615:cf25::".parse().unwrap(),
            rdnss: vec!["fd00:976a::9".parse().unwrap()],
            mtu: 1472,
        }
    }

    #[tokio::test(start_paused = true)]
    async fn announces_quickly_at_first_then_settles() {
        let t0 = Instant::now();
        let mut s = Schedule::new(t0);
        assert_eq!(s.next, t0);
        s.sent(t0, Duration::ZERO);
        assert_eq!(s.next, t0 + INITIAL_INTERVAL);
        s.sent(s.next, Duration::ZERO);
        s.sent(s.next, Duration::ZERO);
        let last = s.last_sent.unwrap();
        assert_eq!(s.next, last + MIN_INTERVAL);
        s.sent(last, Duration::from_secs(9_999));
        assert_eq!(s.next, last + MAX_INTERVAL);
        // Hosts keep us as router for 1800 s: two losses in a row are harmless.
        assert!(MAX_INTERVAL.as_secs() * 3 <= 1800);
    }

    #[tokio::test(start_paused = true)]
    async fn answers_a_request_soon_but_never_floods() {
        let t0 = Instant::now();
        let mut s = Schedule::new(t0);
        for _ in 0..3 {
            s.sent(t0, Duration::ZERO);
        }
        // Long after the last one: only the random delay.
        let later = t0 + Duration::from_secs(60);
        s.solicited(later, Duration::from_millis(400));
        assert_eq!(s.next, later + Duration::from_millis(400));
        s.sent(s.next, Duration::ZERO);
        // A burst of requests right after: one answer, at least 3 s later.
        let sent = s.last_sent.unwrap();
        for ms in [1, 5, 300] {
            s.solicited(sent + Duration::from_millis(ms), Duration::ZERO);
        }
        assert_eq!(s.next, sent + MIN_DELAY_BETWEEN);
    }

    #[test]
    fn only_genuine_solicitations_count() {
        let rs = [133u8, 0, 0, 0, 0, 0, 0, 0];
        assert!(is_valid_solicitation(&rs, Some(255)));
        let mut with_mac = rs.to_vec();
        with_mac.extend([1, 1, 2, 0, 0, 0, 0, 1]);
        assert!(is_valid_solicitation(&with_mac, Some(255)));
        // Routed in from elsewhere, or no proof that it was not.
        assert!(!is_valid_solicitation(&rs, Some(64)));
        assert!(!is_valid_solicitation(&rs, None));
        assert!(!is_valid_solicitation(&rs[..7], Some(255)));
        assert!(!is_valid_solicitation(&[134, 0, 0, 0, 0, 0, 0, 0], Some(255)));
        // Malformed options: zero length, and longer than the packet.
        for bad in [[1u8, 0, 0, 0, 0, 0, 0, 0], [1, 2, 0, 0, 0, 0, 0, 0]] {
            let mut p = rs.to_vec();
            p.extend(bad);
            assert!(!is_valid_solicitation(&p, Some(255)));
        }
        let mut cut = rs.to_vec();
        cut.push(1);
        assert!(!is_valid_solicitation(&cut, Some(255)));
    }

    #[test]
    fn a_withdrawal_takes_back_route_and_dns() {
        let live = build(&adv(), Some([2, 0, 0, 0, 0, 1]), false);
        assert_eq!(live[live.len() - 8..], [1, 1, 2, 0, 0, 0, 0, 1]);
        assert_eq!(u16::from_be_bytes([live[6], live[7]]), 1800);
        let gone = build(&adv(), None, true);
        assert_eq!(gone[5], 0);
        assert_eq!(gone[6..8], [0, 0], "no default route");
        assert_eq!(gone[24..28], [0; 4], "prefix no longer preferred");
        assert_eq!(gone[60..64], [0; 4], "DNS servers dropped");
        assert_eq!(lan_address(adv().prefix), "2607:fb91:1615:cf25::1".parse::<Ipv6Addr>().unwrap());
    }

    #[tokio::test]
    async fn odhcpd_is_replaced_once_and_given_back() {
        let sbx = crate::paths::TestSandbox::new("dp_lan_ra_odhcpd");
        let log = sbx.root.join("calls.log");
        sbx.write_exec(
            ODHCPD_INIT,
            &format!(
                "#!/bin/sh\necho $1 >> {log}\n[ $1 = disable ] && rm -f {rc}\n[ $1 = enable ] && : > {rc}\nexit 0\n",
                log = log.display(),
                rc = sbx.root.join("etc/rc.d/S21odhcpd").display()
            ),
        );
        sbx.write("/etc/rc.d/S21odhcpd", "");
        sbx.write("/etc/rc.d/K78odhcpd", "");
        fs::create_dir_all(sbx.root.join("proc")).unwrap();
        crate::paths::TEST_ENV
            .scope(sbx.env(), async {
                let calls = || fs::read_to_string(&log).unwrap_or_default();
                // Never switched off by us: nothing to give back.
                assert!(!restore_odhcpd().await);
                assert_eq!(calls(), "");
                assert!(replace_odhcpd().await);
                assert_eq!(calls(), "disable\nstop\n");
                assert!(!replace_odhcpd().await, "already off");
                assert!(restore_odhcpd().await);
                assert_eq!(calls(), "disable\nstop\nenable\nstart\n");
                assert!(!restore_odhcpd().await);
            })
            .await;
    }

    /// The whole task against a real kernel acting as LAN device. Needs its own
    /// network namespace; run with `scripts/tests/test-lan-ra.sh`.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs a private network namespace"]
    async fn a_linux_host_configures_itself_from_the_announcement() {
        assert_eq!(std::env::var("CELLCORE_NETNS_TEST").as_deref(), Ok("1"));
        let sh = |cmd: &str| {
            let o = std::process::Command::new("sh").args(["-c", cmd]).output().unwrap();
            assert!(o.status.success(), "{cmd}: {}", String::from_utf8_lossy(&o.stderr));
            String::from_utf8_lossy(&o.stdout).into_owned()
        };
        let mut host = std::process::Command::new("unshare").args(["-n", "sleep", "120"]).spawn().unwrap();
        std::thread::sleep(Duration::from_millis(500));
        let pid = host.id();
        let on_host = |cmd: &str| sh(&format!("nsenter -t {pid} -n sh -c '{cmd}'"));
        sh("ip link add br-lan type veth peer name dev0 && ip link set lo up && ip link set br-lan up");
        sh(&format!("ip link set dev0 netns {pid}"));
        // The cellular side has the same prefix.
        sh("ip link add rmnet_data1 type dummy && ip link set rmnet_data1 up && ip -6 addr add 2001:db8:1:2::77/64 dev rmnet_data1 nodad");

        let www = std::env::temp_dir();
        let auth = crate::auth::AuthStore::new(www.join("lan-ra-sessions"));
        let task = tokio::spawn(run_task(crate::state::AppState::for_tests(www, auth)));
        let a = Announcement {
            prefix: "2001:db8:1:2::".parse().unwrap(),
            rdnss: vec!["fd00:976a::9".parse().unwrap()],
            mtu: 1472,
        };
        announce(Some(a.clone()));
        // Nothing plugged in yet: waiting, not failing.
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert_eq!((status().active, status().last_error), (false, None));
        on_host("ip link set dev0 up");
        tokio::time::sleep(Duration::from_secs(14)).await;
        // Unplugged and plugged in again right after an announcement: only an
        // answer to the device's own request can configure it this soon.
        let sent_before = status().sent;
        assert!(status().active && sent_before >= 1, "{:?}", status());
        on_host("ip link set dev0 down && ip link set dev0 up");
        tokio::time::sleep(Duration::from_secs(7)).await;
        let st = status();
        let addrs = on_host("ip -6 addr show dev dev0 scope global");
        let routes = on_host("ip -6 route show");
        println!("{st:?}\n{addrs}{routes}");
        assert!(st.solicitations >= 1 && st.sent > sent_before);
        assert!(addrs.contains("2001:db8:1:2:"), "{addrs}");
        assert!(routes.contains("default via fe80::"), "{routes}");
        assert_eq!(on_host("cat /proc/sys/net/ipv6/conf/dev0/mtu").trim(), "1472");
        assert!(sh("ip -6 route get 2001:db8:1:2::abcd").contains("dev br-lan"));
        on_host("ping -6 -c 1 -W 2 2001:db8:1:2::1");

        // Another prefix replaces it; a reconnect within the grace period is not seen.
        announce(None);
        announce(Some(Announcement { prefix: "2001:db8:9:9::".parse().unwrap(), ..a }));
        tokio::time::sleep(Duration::from_secs(5)).await;
        assert!(on_host("ip -6 addr show dev dev0 scope global").contains("2001:db8:9:9:"));
        assert!(!sh("ip -6 addr show dev br-lan").contains("2001:db8:1:2::1/"));

        withdraw_for_exit().await;
        assert!(!status().active);
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(!on_host("ip -6 route show").contains("default"), "default route withdrawn");
        assert!(!sh("ip -6 addr show dev br-lan").contains("2001:db8:9:9::1/"));
        task.abort();
        let _ = host.kill();
        let _ = host.wait();
    }
}
