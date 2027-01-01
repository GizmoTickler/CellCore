//! One-shot checks. No scheduler, system resolver, retries, redirects or
//! background connection tasks. Only compiled in the Linux test harness.
use cellcore_model::{
    Verdict,
    service_checks::{Approval, Check, Denied, Journal, Ledger, Path, Schedule, Target},
};
use std::{
    ffi::CString,
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::{TcpSocket, UdpSocket},
};
use tokio_rustls::{
    TlsConnector,
    rustls::{self, pki_types::ServerName},
};

mod dns;
mod tests;

/// The caller supplies only a target. The name and interface always come
/// from the current approved profile, not an HTTP request or DNS result.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Profile<'a> {
    approval: Approval,
    name: &'a str,
    device: &'a str,
    path: Path,
}

impl Profile<'_> {
    fn valid(&self) -> bool {
        let Ok(device) = CString::new(self.device) else {
            return false;
        };
        // SAFETY: device is NUL-terminated for the duration of the call.
        let index = unsafe { libc::if_nametoindex(device.as_ptr()) };
        index != 0
            && index == self.path.interface
            && (self.approval.target.check == Check::Tcp || dns::valid_name(self.name))
    }
}

/// Synthetic lease for the isolated harness. A device implementation must
/// enforce the bound on packets independently of the lifetime of the socket.
/// A watch channel alone cannot enforce a traffic limit.
struct WirePermit<'a> {
    profile: Profile<'a>,
    bytes: u32,
    revoked: tokio::sync::watch::Receiver<()>,
}

async fn scheduled<'a, J: Journal + Send + 'static>(
    schedule: &mut Schedule,
    ledger: &mut Option<Ledger<J>>,
    snapshot: impl Fn(Target) -> Option<Profile<'a>>,
    bound: impl Fn(Profile<'a>) -> Option<u32>,
    reserve: impl FnOnce(Profile<'a>) -> Option<WirePermit<'a>>,
    clock: impl Fn() -> u64,
    roots: &rustls::RootCertStore,
) -> Result<Verdict, Denied> {
    let mut selected = None;
    let Some((approval, path)) = schedule.due(clock(), |target| {
        let p = snapshot(target)?;
        let bytes = bound(p)?;
        selected = Some((p, bytes));
        Some((p.path, bytes))
    })?
    else {
        return Ok(Verdict::Unverified);
    };
    let Some((profile, cost)) = selected else {
        return Ok(Verdict::Unverified);
    };
    if profile.approval != approval || profile.path != path || !profile.valid() {
        return Ok(Verdict::Unverified);
    }
    if matches!(
        profile.approval.target.check,
        Check::Tls | Check::HttpsHead
    ) && tls_lease_cap(profile, cost).is_none()
    {
        return Ok(Verdict::Unverified);
    }
    let Some(mut permit) = reserve(profile) else {
        return Ok(Verdict::Unverified);
    };
    if permit.profile != profile
        || permit.bytes != cost
        || !matches!(permit.revoked.has_changed(), Ok(false))
    {
        return Ok(Verdict::Unverified);
    }
    // A checkpoint can block while the path cost changes. Recheck the
    // exact quote and issuer at each snapshot, not just on selection.
    // A separate receiver observes changes without consuming the signal
    // used by select! to interrupt an already-running exchange.
    let validity = permit.revoked.clone();
    let current = || {
        snapshot(approval.target).filter(|p| {
            *p == profile && bound(*p) == Some(cost) && matches!(validity.has_changed(), Ok(false))
        })
    };
    // Revocation or loss of the issuer cancels I/O. If the ledger was
    // already taken, its next owner must reload the durable reservation.
    let result = tokio::select! {
        biased;
        _ = permit.revoked.changed() => return Ok(Verdict::Unverified),
        result = run_with_limit(ledger, approval.target, cost, current, clock, roots) => result,
    };
    if matches!(result, Err(Denied::Disabled)) || !matches!(permit.revoked.has_changed(), Ok(false))
    {
        return Ok(Verdict::Unverified);
    }
    result
}

fn tcp_open_min(peer: std::net::SocketAddr) -> u32 {
    if peer.is_ipv4() { 160 } else { 240 }
}

fn tls_lease_cap(profile: Profile<'_>, wire_limit: u32) -> Option<usize> {
    wire_limit
        .min(profile.approval.wire_bytes)
        .checked_sub(tcp_open_min(profile.approval.target.peer))
        .filter(|&left| left > 0)
        .map(|left| left as usize)
}

/// Move the ledger to a blocking worker only for the durable admission.
/// Cancellation drops the owner rather than making an in-flight ticket
/// reusable. Reopening the journal forfeits all unused prepaid bytes.
async fn run<'a, J: Journal + Send + 'static>(
    ledger: &mut Option<Ledger<J>>,
    target: Target,
    snapshot: impl Fn() -> Option<Profile<'a>>,
    clock: impl Fn() -> u64,
    roots: &rustls::RootCertStore,
) -> Result<Verdict, Denied> {
    run_with_limit(ledger, target, u32::MAX, snapshot, clock, roots).await
}

async fn run_with_limit<'a, J: Journal + Send + 'static>(
    ledger: &mut Option<Ledger<J>>,
    target: Target,
    wire_limit: u32,
    snapshot: impl Fn() -> Option<Profile<'a>>,
    clock: impl Fn() -> u64,
    roots: &rustls::RootCertStore,
) -> Result<Verdict, Denied> {
    let profile = snapshot().ok_or(Denied::Disabled)?;
    if profile.approval.target != target {
        return Err(Denied::NotApproved);
    }
    if !profile.valid() {
        return Err(Denied::NoPath);
    }
    if matches!(target.check, Check::Tls | Check::HttpsHead) && roots.is_empty() {
        return Err(Denied::Disabled);
    }
    let start = clock();
    let mut owner = ledger.take().ok_or(Denied::Storage)?;
    let approval = profile.approval;
    let path = profile.path;
    let (mut owner, admitted) = crate::paths::spawn_blocking(move || {
        let admitted = owner.admit(start, Some(approval), target, Some(path));
        (owner, admitted)
    })
    .await
    .map_err(|_| Denied::Storage)?;
    let ticket = match admitted {
        Ok(ticket) => ticket,
        Err(e) => {
            *ledger = Some(owner);
            return Err(e);
        }
    };
    let now = clock();
    let result = if now < start
        || now >= ticket.expires_at()
        || snapshot() != Some(profile)
        || !profile.valid()
    {
        None
    } else {
        let left = Duration::from_millis(ticket.expires_at() - now);
        tokio::time::timeout(left, exchange(profile, wire_limit, roots))
            .await
            .ok()
            .flatten()
    };
    let current = snapshot().filter(|p| *p == profile && p.valid());
    let verdict = owner.finish(
        ticket,
        clock(),
        current.map(|p| p.path),
        current.map(|p| p.approval),
        result,
    );
    *ledger = Some(owner);
    Ok(verdict)
}

async fn exchange(
    profile: Profile<'_>,
    wire_limit: u32,
    roots: &rustls::RootCertStore,
) -> Option<bool> {
    let a = profile.approval;
    let peer = a.target.peer;
    let device = profile.device.as_bytes();
    if a.target.check == Check::Dns {
        let bind = if peer.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        let socket = UdpSocket::bind(bind).await.ok()?;
        socket.bind_device(Some(device)).ok()?;
        if socket.device().ok()?.as_deref() != Some(device) {
            return None;
        }
        socket.connect(peer).await.ok()?;
        return dns::query(&socket, profile, wire_limit.min(a.wire_bytes)).await;
    }
    let tls_left = if matches!(a.target.check, Check::Tls | Check::HttpsHead) {
        Some(tls_lease_cap(profile, wire_limit)?)
    } else {
        None
    };
    let socket = if peer.is_ipv4() {
        TcpSocket::new_v4()
    } else {
        TcpSocket::new_v6()
    }
    .ok()?;
    socket.bind_device(Some(device)).ok()?;
    if socket.device().ok()?.as_deref() != Some(device) {
        return None;
    }
    let stream = match socket.connect(peer).await {
        Ok(stream) => stream,
        Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => return Some(false),
        Err(_) => return None,
    };
    if a.target.check == Check::Tcp {
        return Some(true);
    }
    let name = ServerName::try_from(profile.name.to_owned()).ok()?;
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .ok()?
    .with_root_certificates(roots.clone())
    .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(config));
    let stream = Capped {
        stream,
        left: tls_left?,
    };
    let tls = match connector.connect(name, stream).await {
        Ok(tls) => tls,
        Err(e)
            if e.get_ref()
                .and_then(|cause| cause.downcast_ref::<rustls::Error>())
                .is_some_and(|error| matches!(error, rustls::Error::InvalidCertificate(_))) =>
        {
            return Some(false);
        }
        Err(_) => return None,
    };
    if a.target.check == Check::Tls {
        return Some(true);
    }
    head(tls, profile).await
}

/// Count both directions including TLS records. Kernel retransmissions and
/// network headers are NOT covered: no deployment without a path cost bound.
struct Capped<S> {
    stream: S,
    left: usize,
}

impl<S: AsyncRead + Unpin> AsyncRead for Capped<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.left == 0 {
            return Poll::Ready(Err(io::Error::other("check byte cap")));
        }
        let n = self.left.min(dst.remaining());
        let mut limited = ReadBuf::new(dst.initialize_unfilled_to(n));
        std::task::ready!(Pin::new(&mut self.stream).poll_read(cx, &mut limited))?;
        let n = limited.filled().len();
        dst.advance(n);
        self.left -= n;
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Capped<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.left == 0 {
            return Poll::Ready(Err(io::Error::other("check byte cap")));
        }
        let n = bytes.len().min(self.left);
        let written = std::task::ready!(Pin::new(&mut self.stream).poll_write(cx, &bytes[..n]))?;
        self.left -= written;
        Poll::Ready(Ok(written))
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

async fn head<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    tls: S,
    profile: Profile<'_>,
) -> Option<bool> {
    use hyper_util::rt::TokioIo;
    use tokio::io::AsyncReadExt;
    let port = profile.approval.target.peer.port();
    let host = if port == 443 {
        profile.name.to_owned()
    } else {
        format!("{}:{port}", profile.name)
    };
    let request = hyper::Request::head("/")
        .header("host", host)
        .header("connection", "close")
        .body(axum::body::Body::empty())
        .ok()?;
    let (read, write) = tokio::io::split(tls);
    let bounded = tokio::io::join(read.take(profile.approval.response_bytes.into()), write);
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(bounded))
        .await
        .ok()?;
    let response = sender.send_request(request);
    tokio::pin!(response);
    let status = tokio::select! {
        result = &mut response => result.ok()?.status(),
        _ = connection => response.await.ok()?.status(),
    };
    Some(status.is_success())
}
