use std::{
    net::SocketAddr,
    sync::Arc,
    time::Duration,
};

use axum::{Router, body::Body, extract::ConnectInfo};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use tokio::net::TcpListener;
use tower::Service;

/// Bounds that keep idle or slow clients from exhausting file descriptors.
#[derive(Clone, Copy, Debug)]
pub struct ConnLimits {
    /// Concurrent client connections across all listeners.
    pub max_conns: usize,
    /// Concurrent connections from one client IP.
    pub max_per_ip: usize,
    /// The last `reserved` global slots only go to IPs holding fewer than
    /// `light_client` connections, so a browser can still reach the UI while
    /// heavy clients have filled the rest.
    pub reserved: usize,
    pub light_client: usize,
    /// A new TLS connection must send its ClientHello within this. Until it
    /// does it holds only a cheap waiting slot, never a crypto slot.
    pub client_hello: Duration,
    /// Connections waiting for their ClientHello, overall and per client
    /// ([`client_key`]: an IPv4 address or an IPv6 /64). A known peer (one
    /// that logged in recently) is not counted against the overall cap.
    pub max_hello_waiting: usize,
    pub max_hello_waiting_per_ip: usize,
    /// The last `hello_reserved` overall waiting slots only go to clients
    /// holding fewer than `hello_light_client` of them.
    pub hello_reserved: usize,
    pub hello_light_client: usize,
    /// After the ClientHello: how long to wait for a crypto slot ...
    pub handshake: Duration,
    /// ... and how long the rest of the handshake may take once it has one.
    pub handshake_finish: Duration,
    /// Request headers (incl. on idle keep-alive connections) within this.
    pub header_read: Duration,
    /// HTTP/2 PING keepalive interval.
    pub h2_keep_alive_interval: Duration,
    /// HTTP/2 PING ack timeout before closing dead peers.
    pub h2_keep_alive_timeout: Duration,
    /// Maximum time an HTTP/2 connection may sit with zero in-flight requests.
    pub h2_idle_timeout: Duration,
    /// Maximum concurrent HTTP/2 streams per connection.
    pub h2_max_concurrent_streams: u32,
    /// New connections one client IP may open: a burst, refilled per second.
    pub new_conn_burst: u32,
    pub new_conn_per_sec: u32,
    /// TLS handshakes past their ClientHello (the crypto step), across all
    /// clients and per client.
    ///
    /// The default is 2 overall ([`crate::TOKIO_WORKERS`]) and 1 per client.
    /// Handshake crypto runs on the same 2 tokio workers as LinkWatch,
    /// failover and IPC. One handshake costs about 5 ms of CPU on the A55: a
    /// P-384 ECDSA signature measured 4.6 ms (`openssl speed ecdsap384` on the
    /// staging modem), plus about 0.3 ms of X25519. With at most 2 in this
    /// step, handshake crypto can hold both workers for about 5 ms at a time,
    /// well inside the 1 s control ticks.
    ///
    /// Stalling is bounded separately: a connection that never sends its
    /// ClientHello only holds a waiting slot (`max_hello_waiting`), for at
    /// most `client_hello`, and one that stalls after it holds a crypto slot
    /// for at most `handshake_finish`.
    pub max_handshakes: usize,
    pub max_handshakes_per_ip: usize,
    /// Handshakes of one client waiting for a crypto slot; more are dropped.
    pub max_handshake_waiting_per_ip: usize,
    /// Extra crypto slots only for known peers (addresses that logged in
    /// recently), so the owner still gets in while others hold the rest.
    pub reserved_known_handshakes: usize,
}

impl Default for ConnLimits {
    fn default() -> Self {
        Self {
            max_conns: 192,
            max_per_ip: 32,
            reserved: 24,
            light_client: 4,
            client_hello: Duration::from_secs(3),
            max_hello_waiting: 64,
            max_hello_waiting_per_ip: 6,
            hello_reserved: 16,
            hello_light_client: 2,
            handshake: Duration::from_secs(5),
            handshake_finish: Duration::from_secs(2),
            header_read: Duration::from_secs(15),
            h2_keep_alive_interval: Duration::from_secs(20),
            h2_keep_alive_timeout: Duration::from_secs(10),
            h2_idle_timeout: Duration::from_secs(60),
            h2_max_concurrent_streams: 64,
            new_conn_burst: 40,
            new_conn_per_sec: 10,
            max_handshakes: 2,
            max_handshakes_per_ip: 1,
            max_handshake_waiting_per_ip: 4,
            reserved_known_handshakes: 1,
        }
    }
}

/// Clients tracked by the new-connection rate limiter. A client whose bucket
/// has refilled is forgotten; one that is still paying is never evicted, and
/// clients beyond the table share a single bucket.
pub(super) const CONN_RATE_PEERS: usize = 512;

#[derive(Clone, Copy)]
pub(super) struct ConnBucket {
    /// Thousandths of a connection.
    milli: u64,
    at: std::time::Instant,
}

pub(super) struct ConnRate {
    pub(super) peers: std::collections::HashMap<std::net::IpAddr, ConnBucket>,
    overflow: ConnBucket,
}

impl ConnRate {
    pub(super) fn new(burst: u32, now: std::time::Instant) -> Self {
        Self {
            peers: std::collections::HashMap::new(),
            overflow: ConnBucket { milli: u64::from(burst) * 1000, at: now },
        }
    }

    pub(super) fn take(&mut self, ip: std::net::IpAddr, l: &ConnLimits, now: std::time::Instant) -> bool {
        let cap = u64::from(l.new_conn_burst) * 1000;
        let refill = |b: &mut ConnBucket| {
            let ms = now.saturating_duration_since(b.at).as_millis() as u64;
            b.milli = b.milli.saturating_add(ms.saturating_mul(u64::from(l.new_conn_per_sec))).min(cap);
            b.at = now;
        };
        if !self.peers.contains_key(&ip) && self.peers.len() >= CONN_RATE_PEERS {
            self.peers.retain(|_, b| {
                refill(b);
                b.milli < cap
            });
        }
        let bucket = if self.peers.contains_key(&ip) || self.peers.len() < CONN_RATE_PEERS {
            self.peers.entry(ip).or_insert(ConnBucket { milli: cap, at: now })
        } else {
            &mut self.overflow
        };
        refill(bucket);
        if bucket.milli < 1000 {
            return false;
        }
        bucket.milli -= 1000;
        true
    }
}

/// Global + per-IP connection accounting with reserved slots for light
/// clients, a per-IP new-connection rate, and the TLS handshake gate.
pub struct ConnTracker {
    limits: ConnLimits,
    /// Whether an address logged in recently (`AuthStore::is_known_peer`).
    known_peer: Option<Arc<dyn Fn(std::net::IpAddr) -> bool + Send + Sync>>,
    inner: std::sync::Mutex<(usize, std::collections::HashMap<std::net::IpAddr, usize>)>,
    rate: std::sync::Mutex<ConnRate>,
    hs_global: Arc<tokio::sync::Semaphore>,
    hs_reserved: Arc<tokio::sync::Semaphore>,
    pub(super) hs_per_ip: std::sync::Mutex<std::collections::HashMap<std::net::IpAddr, Arc<tokio::sync::Semaphore>>>,
    /// Handshakes waiting for a crypto slot, per client.
    hs_waiting: std::sync::Mutex<std::collections::HashMap<std::net::IpAddr, usize>>,
    /// Connections waiting for their ClientHello: the total of unknown
    /// clients, and per client.
    hello: std::sync::Mutex<(usize, std::collections::HashMap<std::net::IpAddr, usize>)>,
}

/// The unit the per-client limits count for a client that has not logged
/// in: an IPv4 address (also when it arrives IPv4-mapped), or the /64 of
/// any IPv6 address, link-local included, since a host can give itself as
/// many addresses in its /64 as it likes. Known peers are counted under
/// their full address instead (see [`accept_tls`]).
pub fn client_key(ip: std::net::IpAddr) -> std::net::IpAddr {
    match ip {
        std::net::IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => std::net::IpAddr::V4(v4),
            None => std::net::IpAddr::V6(std::net::Ipv6Addr::from(u128::from(v6) & !((1u128 << 64) - 1))),
        },
        v4 => v4,
    }
}

pub(super) fn count_down(map: &mut std::collections::HashMap<std::net::IpAddr, usize>, key: &std::net::IpAddr) {
    if let Some(c) = map.get_mut(key) {
        *c -= 1;
        if *c == 0 {
            map.remove(key);
        }
    }
}

/// Held while a connection waits for its ClientHello.
pub struct HelloPermit {
    tracker: Arc<ConnTracker>,
    key: std::net::IpAddr,
    counted: bool,
}

impl Drop for HelloPermit {
    fn drop(&mut self) {
        let mut g = self.tracker.hello.lock().unwrap_or_else(|e| e.into_inner());
        if self.counted {
            g.0 = g.0.saturating_sub(1);
        }
        count_down(&mut g.1, &self.key);
    }
}

/// Counts one handshake waiting for a crypto slot.
pub(super) struct CryptoWait {
    tracker: Arc<ConnTracker>,
    key: std::net::IpAddr,
}

impl Drop for CryptoWait {
    fn drop(&mut self) {
        count_down(&mut self.tracker.hs_waiting.lock().unwrap_or_else(|e| e.into_inner()), &self.key);
    }
}

pub struct ConnGuard {
    tracker: Arc<ConnTracker>,
    ip: std::net::IpAddr,
    known: bool,
}

impl ConnGuard {
    /// The key this connection is counted under ([`ConnTracker::peer_key`]).
    pub fn key(&self) -> std::net::IpAddr {
        self.ip
    }

    /// Whether the peer had logged in recently when it connected.
    pub fn known(&self) -> bool {
        self.known
    }
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        let mut g = self.tracker.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.0 = g.0.saturating_sub(1);
        if let Some(c) = g.1.get_mut(&self.ip) {
            *c -= 1;
            if *c == 0 {
                g.1.remove(&self.ip);
            }
        }
    }
}

/// Held while one TLS handshake runs.
pub struct HandshakePermit {
    tracker: Arc<ConnTracker>,
    ip: std::net::IpAddr,
    permits: Option<(tokio::sync::OwnedSemaphorePermit, tokio::sync::OwnedSemaphorePermit)>,
}

impl Drop for HandshakePermit {
    fn drop(&mut self) {
        self.permits = None;
        let mut g = self.tracker.hs_per_ip.lock().unwrap_or_else(|e| e.into_inner());
        // Only the table still holds it and nobody is queued: forget the client.
        if g.get(&self.ip).is_some_and(|s| Arc::strong_count(s) == 1) {
            g.remove(&self.ip);
        }
    }
}

impl ConnTracker {
    pub fn new(limits: ConnLimits) -> Self {
        Self {
            limits,
            known_peer: None,
            inner: std::sync::Mutex::new((0, std::collections::HashMap::new())),
            rate: std::sync::Mutex::new(ConnRate::new(limits.new_conn_burst, std::time::Instant::now())),
            hs_global: Arc::new(tokio::sync::Semaphore::new(limits.max_handshakes.max(1))),
            hs_reserved: Arc::new(tokio::sync::Semaphore::new(limits.reserved_known_handshakes)),
            hs_per_ip: std::sync::Mutex::new(std::collections::HashMap::new()),
            hs_waiting: std::sync::Mutex::new(std::collections::HashMap::new()),
            hello: std::sync::Mutex::new((0, std::collections::HashMap::new())),
        }
    }

    /// Recognise addresses that logged in recently.
    pub fn with_known_peers(mut self, f: impl Fn(std::net::IpAddr) -> bool + Send + Sync + 'static) -> Self {
        self.known_peer = Some(Arc::new(f));
        self
    }

    /// The one keying rule for every per-client limit (connection cap, new
    /// connection rate, ClientHello wait, crypto wait): a known peer is
    /// counted under its full address, anyone else under [`client_key`].
    pub fn peer_key(&self, ip: std::net::IpAddr) -> (std::net::IpAddr, bool) {
        let ip = match ip {
            std::net::IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, std::net::IpAddr::V4),
            v4 => v4,
        };
        if self.known_peer.as_ref().is_some_and(|f| f(ip)) { (ip, true) } else { (client_key(ip), false) }
    }

    /// Admit a new connection from `peer` (keyed with [`Self::peer_key`]).
    pub fn admit_peer(self: &Arc<Self>, peer: std::net::IpAddr) -> Option<ConnGuard> {
        let (key, known) = self.peer_key(peer);
        let mut g = self.try_admit_at(key, std::time::Instant::now())?;
        g.known = known;
        Some(g)
    }

    /// `ip` is the [`client_key`] of the peer.
    pub(super) fn try_admit_at(self: &Arc<Self>, ip: std::net::IpAddr, now: std::time::Instant) -> Option<ConnGuard> {
        let l = self.limits;
        {
            let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let mine = g.1.get(&ip).copied().unwrap_or(0);
            if g.0 >= l.max_conns || mine >= l.max_per_ip {
                return None;
            }
            if g.0 >= l.max_conns.saturating_sub(l.reserved) && mine >= l.light_client {
                return None;
            }
        }
        // Churn limit: checked only for connections that would otherwise be
        // admitted, so refused ones cost the client nothing extra.
        if !self.rate.lock().unwrap_or_else(|e| e.into_inner()).take(ip, &l, now) {
            return None;
        }
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mine = g.1.get(&ip).copied().unwrap_or(0);
        if g.0 >= l.max_conns || mine >= l.max_per_ip {
            return None;
        }
        g.0 += 1;
        *g.1.entry(ip).or_insert(0) += 1;
        Some(ConnGuard {
            tracker: Arc::clone(self),
            ip,
            known: false,
        })
    }

    /// A waiting slot for a connection that has not sent its ClientHello
    /// yet. Never waits: `None` closes the connection at once. `key` is the
    /// [`client_key`] for a stranger and the full address for a known peer,
    /// which does not count against the overall cap.
    ///
    /// The last `hello_reserved` overall slots only go to clients holding
    /// fewer than `hello_light_client` waiting slots, so clients sitting at
    /// their per-client cap cannot lock out a new one.
    pub fn try_hello(self: &Arc<Self>, key: std::net::IpAddr, known: bool) -> Option<HelloPermit> {
        let l = self.limits;
        let mut g = self.hello.lock().unwrap_or_else(|e| e.into_inner());
        let mine = g.1.get(&key).copied().unwrap_or(0);
        if mine >= l.max_hello_waiting_per_ip {
            return None;
        }
        if !known {
            if g.0 >= l.max_hello_waiting {
                return None;
            }
            if g.0 >= l.max_hello_waiting.saturating_sub(l.hello_reserved) && mine >= l.hello_light_client {
                return None;
            }
            g.0 += 1;
        }
        *g.1.entry(key).or_insert(0) += 1;
        Some(HelloPermit { tracker: Arc::clone(self), key, counted: !known })
    }

    /// Wait (bounded by the handshake deadline) for a crypto slot: first
    /// this client's own, then a global one, so a client that stalls its
    /// handshakes only queues behind itself. A known peer may also take a
    /// reserved slot. `None`: give up on the connection.
    /// At most `max_handshake_waiting_per_ip` handshakes of one client wait
    /// at a time; more are refused at once. `ip` is the key, as for
    /// [`Self::try_hello`].
    pub async fn handshake_permit(self: &Arc<Self>, ip: std::net::IpAddr, known: bool) -> Option<HandshakePermit> {
        let _waiting = {
            let mut g = self.hs_waiting.lock().unwrap_or_else(|e| e.into_inner());
            let n = g.entry(ip).or_insert(0);
            if *n >= self.limits.max_handshake_waiting_per_ip {
                if *n == 0 {
                    g.remove(&ip);
                }
                return None;
            }
            *n += 1;
            CryptoWait { tracker: Arc::clone(self), key: ip }
        };
        let per_ip = {
            let mut g = self.hs_per_ip.lock().unwrap_or_else(|e| e.into_inner());
            Arc::clone(
                g.entry(ip)
                    .or_insert_with(|| Arc::new(tokio::sync::Semaphore::new(self.limits.max_handshakes_per_ip.max(1)))),
            )
        };
        // From here on the guard owns the table entry's cleanup.
        let mut permit = HandshakePermit { tracker: Arc::clone(self), ip, permits: None };
        let global = Arc::clone(&self.hs_global);
        let reserved = Arc::clone(&self.hs_reserved);
        let both = async move {
            let mine = per_ip.acquire_owned().await.ok()?;
            let all = if known {
                tokio::select! {
                    biased;
                    g = global.acquire_owned() => g.ok()?,
                    r = reserved.acquire_owned() => r.ok()?,
                }
            } else {
                global.acquire_owned().await.ok()?
            };
            Some((mine, all))
        };
        let got = tokio::time::timeout(self.limits.handshake, both).await.ok().flatten()?;
        permit.permits = Some(got);
        Some(permit)
    }
}

/// Accept one TLS connection, with the stall bound kept apart from the CPU
/// bound: the connection first holds only a waiting slot until its
/// ClientHello arrives (`client_hello`), and takes a crypto slot only then,
/// for at most `handshake_finish`. `None`: the connection is dropped.
///
/// `key` and `known` come from [`ConnTracker::peer_key`] (via the
/// connection's [`ConnGuard`]): a known peer is counted under its full
/// address, so neighbours sharing its /64 cannot use up its slots.
pub async fn accept_tls<IO, C>(
    io: IO,
    key: std::net::IpAddr,
    known: bool,
    slots: &Arc<ConnTracker>,
    config: C,
) -> Option<tokio_rustls::server::TlsStream<IO>>
where
    IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    C: std::future::Future<Output = Arc<rustls::ServerConfig>>,
{
    let l = slots.limits;
    let waiting = slots.try_hello(key, known)?;
    let lazy = tokio_rustls::LazyConfigAcceptor::new(rustls::server::Acceptor::default(), io);
    let start = tokio::time::timeout(l.client_hello, lazy).await.ok()?.ok()?;
    drop(waiting);
    let _crypto = slots.handshake_permit(key, known).await?;
    let config = config.await;
    tokio::time::timeout(l.handshake_finish, start.into_stream(config)).await.ok()?.ok()
}

/// Detect a peer that vanished without closing (suspended laptop, pulled
/// cable): probe after 30 s idle, give up after three unanswered probes.
pub(super) fn set_tcp_keepalive(stream: &tokio::net::TcpStream) {
    use std::os::fd::AsRawFd;
    let fd = stream.as_raw_fd();
    let set = |level: libc::c_int, opt: libc::c_int, val: libc::c_int| {
        // SAFETY: fd is a live socket owned by `stream`; the option value is a c_int.
        unsafe {
            libc::setsockopt(
                fd,
                level,
                opt,
                &val as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    };
    set(libc::SOL_SOCKET, libc::SO_KEEPALIVE, 1);
    set(libc::IPPROTO_TCP, libc::TCP_KEEPIDLE, 30);
    set(libc::IPPROTO_TCP, libc::TCP_KEEPINTVL, 10);
    set(libc::IPPROTO_TCP, libc::TCP_KEEPCNT, 3);
}

/// Accept connections under the global/per-IP caps and the per-IP rate
/// (refused connections are closed at once) and back off on accept errors
/// such as EMFILE instead of spinning.
pub async fn accept_loop<F, Fut>(listener: TcpListener, slots: Arc<ConnTracker>, handle: F)
where
    F: Fn(tokio::net::TcpStream, SocketAddr, ConnGuard) -> Fut,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    loop {
        match listener.accept().await {
            Ok((stream, peer)) => {
                match slots.admit_peer(peer.ip()) {
                    Some(guard) => {
                        let _ = stream.set_nodelay(true);
                        set_tcp_keepalive(&stream);
                        tokio::spawn(handle(stream, peer, guard));
                    }
                    None => drop(stream),
                }
            }
            Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
        }
    }
}

pub(super) async fn serve_connection_with<S>(io: S, router: Router, peer: SocketAddr, limits: ConnLimits, h2: bool)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let hyper_io = TokioIo::new(io);
    if h2 {
        let in_flight = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let last_activity = Arc::new(std::sync::atomic::AtomicU64::new(crate::state::mono_ms()));
        struct InFlightGuard {
            in_flight: Arc<std::sync::atomic::AtomicUsize>,
            last_activity: Arc<std::sync::atomic::AtomicU64>,
        }
        impl Drop for InFlightGuard {
            fn drop(&mut self) {
                self.last_activity
                    .store(crate::state::mono_ms(), std::sync::atomic::Ordering::Release);
                self.in_flight.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
            }
        }
        let in_flight_svc = Arc::clone(&in_flight);
        let last_act_svc = Arc::clone(&last_activity);
        let svc = hyper::service::service_fn(move |mut req: hyper::Request<hyper::body::Incoming>| {
            req.extensions_mut().insert(ConnectInfo(peer));
            let mut r = router.clone();
            in_flight_svc.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
            last_act_svc.store(crate::state::mono_ms(), std::sync::atomic::Ordering::Release);
            let guard = InFlightGuard {
                in_flight: Arc::clone(&in_flight_svc),
                last_activity: Arc::clone(&last_act_svc),
            };
            async move {
                let _guard = guard;
                let axum_req = req.map(Body::new);
                r.call(axum_req).await
            }
        });
        let mut builder = hyper::server::conn::http2::Builder::new(TokioExecutor::new());
        builder
            .timer(TokioTimer::new())
            .keep_alive_interval(Some(limits.h2_keep_alive_interval))
            .keep_alive_timeout(limits.h2_keep_alive_timeout)
            .max_concurrent_streams(limits.h2_max_concurrent_streams);
        let mut conn = std::pin::pin!(builder.serve_connection(hyper_io, svc));
        let idle_ms = limits.h2_idle_timeout.as_millis() as u64;
        let tick_dur = (limits.h2_idle_timeout / 2).clamp(Duration::from_millis(50), Duration::from_secs(5));
        let mut tick = tokio::time::interval(tick_dur);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        tick.tick().await;
        loop {
            tokio::select! {
                _ = conn.as_mut() => break,
                _ = tick.tick() => {
                    if in_flight.load(std::sync::atomic::Ordering::Acquire) == 0
                        && crate::state::mono_ms()
                            .saturating_sub(last_activity.load(std::sync::atomic::Ordering::Acquire))
                            >= idle_ms
                    {
                        conn.as_mut().graceful_shutdown();
                        let _ = tokio::time::timeout(Duration::from_secs(2), conn.as_mut()).await;
                        break;
                    }
                }
            }
        }
    } else {
        let svc = hyper::service::service_fn(move |mut req: hyper::Request<hyper::body::Incoming>| {
            req.extensions_mut().insert(ConnectInfo(peer));
            let mut r = router.clone();
            async move {
                let axum_req = req.map(Body::new);
                r.call(axum_req).await
            }
        });
        let mut builder = hyper::server::conn::http1::Builder::new();
        builder.timer(TokioTimer::new()).header_read_timeout(limits.header_read);
        let _ = builder.serve_connection(hyper_io, svc).with_upgrades().await;
    }
}

