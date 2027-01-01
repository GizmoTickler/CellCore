use std::{
    collections::HashMap,
    fs,
    net::IpAddr,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use md5::Md5;
use ring::digest::{Context, SHA512};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::{Mutex, Semaphore, watch};

const CRYPT_B64: &[u8; 64] = b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

pub const SESSION_DIR: &str = "/tmp/cellcore/sessions";
pub const SESSION_MAX_AGE_SECS: u64 = 28_800; // 8 hours
pub const SESSION_IDLE_AGE_SECS: u64 = 7_200; // 2 hours
/// Minimum interval between rewriting a session file in `/tmp` on `touch`.
pub const SESSION_PERSIST_INTERVAL_SECS: u64 = 120;
pub const MAX_SESSIONS: usize = 64;
pub const MAX_RATE_LIMIT_PEERS: usize = 256;
const RATE_WINDOW_SECS: u64 = 60;
const RATE_MAX_FAILS: u32 = 5;
/// First lockout once a peer exceeds the window; doubles per repeat.
const LOCKOUT_BASE_SECS: u64 = 60;
const LOCKOUT_MAX_SECS: u64 = 1800;
/// A peer's backoff level is forgotten after this long without attempts.
const LOCKOUT_MEMORY_SECS: u64 = 3600;
/// Password checks allowed across all peers that have not logged in
/// recently: a burst, then one more every `GLOBAL_REFILL_SECS`.
const GLOBAL_BURST: u32 = 30;
const GLOBAL_REFILL_SECS: u64 = 10;
/// Peers with a successful login in this period keep their own per-peer
/// budget when the global one is exhausted (the owner is not locked out by
/// someone else's guessing). The list is kept on flash, so it holds across
/// daemon restarts, upgrades and reboots.
const TRUSTED_PEER_SECS: u64 = 30 * 86_400;
const MAX_TRUSTED_PEERS: usize = 16;
/// A known peer's entry on flash is rewritten at most this often.
const KNOWN_PEER_RESAVE_SECS: u64 = 86_400;
/// Where the known-good login addresses are kept.
pub const KNOWN_PEERS_FILE: &str = "/etc/cellcore/known-peers.json";
const KNOWN_PEERS_FILE_MAX: u64 = 16 * 1024;
/// sha-crypt cost grows with len(password)^2; real passwords are far shorter.
pub const MAX_PASSWORD_LEN: usize = 256;
/// At most this many password hashes are computed at once (half the cores).
pub const MAX_CONCURRENT_VERIFY: usize = 2;
const VERIFY_SLOT_WAIT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionRecord {
    pub token: String,
    pub csrf_token: String,
    pub created_at: u64,
    pub last_seen: u64,
    #[serde(skip, default = "Instant::now")]
    pub created_mono: Instant,
    #[serde(skip, default = "Instant::now")]
    pub last_seen_mono: Instant,
    #[serde(skip, default = "Instant::now")]
    pub last_persisted_mono: Instant,
}

#[derive(Debug, Clone, Copy)]
struct RateEntry {
    window_start: Instant,
    attempts: u32,
    /// Number of lockouts so far; the next one lasts `LOCKOUT_BASE_SECS << level`.
    level: u32,
    locked_until: Option<Instant>,
    last_seen: Instant,
}

impl RateEntry {
    fn new(now: Instant) -> Self {
        Self { window_start: now, attempts: 0, level: 0, locked_until: None, last_seen: now }
    }

    /// Nothing left to remember: not locked, window over, backoff forgotten.
    fn is_spent(&self, now: Instant) -> bool {
        if self.locked_until.is_some_and(|t| t > now) {
            return false;
        }
        let idle = now.saturating_duration_since(self.last_seen);
        if self.level > 0 {
            idle > Duration::from_secs(LOCKOUT_MEMORY_SECS)
        } else {
            idle > Duration::from_secs(RATE_WINDOW_SECS)
        }
    }

    fn admit(&mut self, now: Instant) -> Result<(), Throttled> {
        if let Some(until) = self.locked_until {
            if until > now {
                return Err(Throttled::peer(until.saturating_duration_since(now), false));
            }
            self.locked_until = None;
            self.window_start = now;
            self.attempts = 0;
        }
        if self.level > 0 && now.saturating_duration_since(self.last_seen) > Duration::from_secs(LOCKOUT_MEMORY_SECS) {
            self.level = 0;
        }
        if now.saturating_duration_since(self.window_start) > Duration::from_secs(RATE_WINDOW_SECS) {
            self.window_start = now;
            self.attempts = 0;
        }
        if self.attempts >= RATE_MAX_FAILS {
            let secs = LOCKOUT_BASE_SECS.saturating_mul(1u64 << self.level.min(16)).min(LOCKOUT_MAX_SECS);
            self.level = (self.level + 1).min(16);
            self.locked_until = Some(now + Duration::from_secs(secs));
            self.last_seen = now;
            return Err(Throttled::peer(Duration::from_secs(secs), true));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThrottleScope {
    /// This peer (or the shared bucket for peers beyond the table) is locked out.
    Peer,
    /// The budget shared by all peers without a recent successful login is used up.
    Global,
}

/// Why a password check was refused before any hashing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Throttled {
    pub scope: ThrottleScope,
    pub retry_after_secs: u64,
    /// True on the attempt that started this lockout (alert once, not per attempt).
    pub first: bool,
}

impl Throttled {
    fn peer(wait: Duration, first: bool) -> Self {
        Self { scope: ThrottleScope::Peer, retry_after_secs: wait.as_secs().max(1), first }
    }
}

/// Root-password attempt limiter. Three layers, all checked before hashing:
/// a per-peer window with exponential lockout, one shared bucket for peers
/// that do not fit the bounded table (a live entry is never evicted to make
/// room, so cycling source addresses cannot reset a counter), and a global
/// budget for every peer without a recent successful login.
#[derive(Debug)]
struct LoginThrottle {
    peers: HashMap<IpAddr, RateEntry>,
    overflow: RateEntry,
    global_tokens: u32,
    global_refilled: Instant,
    global_exhausted: bool,
    trusted: Vec<KnownPeer>,
}

/// An address the correct password was entered from.
#[derive(Debug, Clone, Copy)]
struct KnownPeer {
    ip: IpAddr,
    expires: Instant,
    /// Wall-clock second of the login last written to flash.
    seen: u64,
}

#[derive(Serialize, Deserialize)]
struct KnownPeerRecord {
    ip: IpAddr,
    seen: u64,
}

/// Entries of the known-peers file that are still within the trust period.
/// A missing, oversized or damaged file is an empty list. When either clock
/// reading is not a real date the age cannot be judged and the entry is kept
/// for one period from now.
fn load_known_peers(path: &Path, now: Instant, wall: u64) -> Vec<KnownPeer> {
    let small = fs::metadata(path).is_ok_and(|m| m.is_file() && m.len() <= KNOWN_PEERS_FILE_MAX);
    let records: Vec<KnownPeerRecord> = small
        .then(|| fs::read(path).ok())
        .flatten()
        .and_then(|raw| serde_json::from_slice(&raw).ok())
        .unwrap_or_default();
    let min = crate::state::MIN_VALID_WALL_CLOCK_SECS;
    let mut out: Vec<KnownPeer> = Vec::new();
    for r in records {
        let left = if wall >= min && r.seen >= min {
            TRUSTED_PEER_SECS.saturating_sub(wall.saturating_sub(r.seen))
        } else {
            TRUSTED_PEER_SECS
        };
        if left > 0 && out.len() < MAX_TRUSTED_PEERS && !out.iter().any(|k| k.ip == r.ip) {
            out.push(KnownPeer { ip: r.ip, expires: now + Duration::from_secs(left), seen: r.seen });
        }
    }
    out
}

impl LoginThrottle {
    fn new(now: Instant) -> Self {
        Self {
            peers: HashMap::new(),
            overflow: RateEntry::new(now),
            global_tokens: GLOBAL_BURST,
            global_refilled: now,
            global_exhausted: false,
            trusted: Vec::new(),
        }
    }

    fn refill(&mut self, now: Instant) {
        let step = Duration::from_secs(GLOBAL_REFILL_SECS);
        let n = (now.saturating_duration_since(self.global_refilled).as_secs() / GLOBAL_REFILL_SECS) as u32;
        if n > 0 {
            self.global_tokens = self.global_tokens.saturating_add(n).min(GLOBAL_BURST);
            self.global_refilled += step * n;
            if self.global_tokens == GLOBAL_BURST {
                self.global_refilled = now;
            }
        }
    }

    fn is_trusted(&mut self, ip: IpAddr, now: Instant) -> bool {
        self.trusted.retain(|k| k.expires > now);
        self.trusted.iter().any(|k| k.ip == ip)
    }

    /// Evict the single unlocked, past-window entry with the earliest `window_start`
    /// so stale backoff-memory entries cannot clog the table while active in-window
    /// or currently-locked brute-force counters remain protected.
    fn evict_oldest_stale_peer(&mut self, now: Instant) -> bool {
        let oldest_stale = self
            .peers
            .iter()
            .filter(|(_, e)| {
                e.locked_until.is_none_or(|u| u <= now)
                    && now.saturating_duration_since(e.window_start) > Duration::from_secs(RATE_WINDOW_SECS)
            })
            .min_by_key(|(_, e)| e.window_start)
            .map(|(k, _)| *k);
        if let Some(ip) = oldest_stale {
            self.peers.remove(&ip);
            true
        } else {
            false
        }
    }

    /// `authenticated`: the request already carries a valid credential (a
    /// password re-check inside a session). Like a known-good address it is
    /// held to the per-peer limit only.
    fn begin(&mut self, ip: IpAddr, now: Instant, authenticated: bool) -> Result<(), Throttled> {
        let existing = self.peers.get(&ip).copied();
        if existing.is_none() && self.peers.len() >= MAX_RATE_LIMIT_PEERS {
            self.peers.retain(|_, e| !e.is_spent(now));
            if self.peers.len() >= MAX_RATE_LIMIT_PEERS {
                self.evict_oldest_stale_peer(now);
            }
        }
        let tracked = existing.is_some() || self.peers.len() < MAX_RATE_LIMIT_PEERS;
        let mut entry = match existing {
            Some(e) => e,
            None if tracked => RateEntry::new(now),
            None => self.overflow,
        };
        let verdict = entry.admit(now);
        if verdict.is_ok() && !authenticated && !self.is_trusted(ip, now) {
            self.refill(now);
            if self.global_tokens == 0 {
                // Refused attempts leave no entry behind: the table can only
                // fill with attempts that were actually admitted.
                let first = !self.global_exhausted;
                self.global_exhausted = true;
                let wait = (self.global_refilled + Duration::from_secs(GLOBAL_REFILL_SECS)).saturating_duration_since(now);
                return Err(Throttled { scope: ThrottleScope::Global, retry_after_secs: wait.as_secs().max(1), first });
            }
            self.global_tokens -= 1;
            if self.global_tokens > GLOBAL_BURST / 2 {
                self.global_exhausted = false;
            }
        }
        if verdict.is_ok() {
            entry.attempts += 1;
            entry.last_seen = now;
        }
        if tracked {
            self.peers.insert(ip, entry);
        } else {
            self.overflow = entry;
        }
        verdict
    }

    /// Returns the list to write to flash when it changed enough to be worth
    /// a write: a new address, or one whose stored login is a day old.
    fn succeeded(&mut self, ip: IpAddr, now: Instant, wall: u64, authenticated: bool) -> Option<Vec<KnownPeerRecord>> {
        self.peers.remove(&ip);
        let known = self.is_trusted(ip, now);
        if !known && !authenticated {
            // the attempt that just succeeded does not count against others
            self.global_tokens = (self.global_tokens + 1).min(GLOBAL_BURST);
        }
        let stored = self.trusted.iter().find(|k| k.ip == ip).map(|k| k.seen);
        let save = stored.is_none_or(|seen| seen > wall || wall - seen >= KNOWN_PEER_RESAVE_SECS);
        self.trusted.retain(|k| k.ip != ip);
        if self.trusted.len() >= MAX_TRUSTED_PEERS {
            self.trusted.remove(0);
        }
        self.trusted.push(KnownPeer {
            ip,
            expires: now + Duration::from_secs(TRUSTED_PEER_SECS),
            seen: if save { wall } else { stored.unwrap_or(wall) },
        });
        save.then(|| self.trusted.iter().map(|k| KnownPeerRecord { ip: k.ip, seen: k.seen }).collect())
    }

    fn prune(&mut self, now: Instant) {
        self.peers.retain(|_, e| !e.is_spent(now));
    }
}

#[derive(Clone)]
pub struct AuthStore {
    session_dir: PathBuf,
    sessions: Arc<Mutex<HashMap<String, SessionRecord>>>,
    throttle: Arc<std::sync::Mutex<LoginThrottle>>,
    verify_slots: Arc<Semaphore>,
    revocations: Arc<watch::Sender<u64>>,
    /// Flash file the known-good login addresses are kept in, if any.
    known_peers: Option<Arc<PathBuf>>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum VerifyError {
    TooLong,
    Busy,
}

fn session_filename_hash(token: &str) -> String {
    let digest = hex::encode(Sha256::digest(token.as_bytes()));
    digest[..32].to_string()
}

fn is_session_expired_mono(rec: &SessionRecord, now_mono: Instant) -> bool {
    now_mono.saturating_duration_since(rec.created_mono) > Duration::from_secs(SESSION_MAX_AGE_SECS)
        || now_mono.saturating_duration_since(rec.last_seen_mono) > Duration::from_secs(SESSION_IDLE_AGE_SECS)
}

impl AuthStore {
    pub fn new(session_dir: impl Into<PathBuf>) -> Self {
        let dir = session_dir.into();
        let mut loaded: HashMap<String, SessionRecord> = HashMap::new();
        if let Ok(entries) = fs::read_dir(&dir) {
            let now = now_secs();
            let now_mono = Instant::now();
            let wall_valid = now >= crate::state::MIN_VALID_WALL_CLOCK_SECS;
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|e| e.to_str()) == Some("json")
                    && let Ok(text) = fs::read_to_string(&path)
                    && let Ok(mut rec) = serde_json::from_str::<SessionRecord>(&text)
                {
                    let wall_ok = if wall_valid && rec.created_at >= crate::state::MIN_VALID_WALL_CLOCK_SECS {
                        now.saturating_sub(rec.created_at) <= SESSION_MAX_AGE_SECS
                            && now.saturating_sub(rec.last_seen) <= SESSION_IDLE_AGE_SECS
                    } else {
                        true
                    };
                    if wall_ok {
                        if wall_valid && rec.created_at >= crate::state::MIN_VALID_WALL_CLOCK_SECS {
                            let age = Duration::from_secs(now.saturating_sub(rec.created_at));
                            let idle = Duration::from_secs(now.saturating_sub(rec.last_seen));
                            rec.created_mono = now_mono.checked_sub(age).unwrap_or(now_mono);
                            rec.last_seen_mono = now_mono.checked_sub(idle).unwrap_or(now_mono);
                        } else {
                            rec.created_mono = now_mono;
                            rec.last_seen_mono = now_mono;
                        }
                        rec.last_persisted_mono = now_mono;
                        loaded.insert(rec.token.clone(), rec);
                        continue;
                    }
                }
                if path.is_file() {
                    let _ = fs::remove_file(&path);
                }
            }
        }
        while loaded.len() > MAX_SESSIONS {
            let Some(oldest) = loaded
                .iter()
                .min_by_key(|(_, r)| r.last_seen_mono)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            loaded.remove(&oldest);
            let _ = fs::remove_file(dir.join(format!("{}.json", session_filename_hash(&oldest))));
            let _ = fs::remove_file(dir.join(format!("{oldest}.json")));
        }
        Self {
            session_dir: dir,
            sessions: Arc::new(Mutex::new(loaded)),
            throttle: Arc::new(std::sync::Mutex::new(LoginThrottle::new(Instant::now()))),
            verify_slots: Arc::new(Semaphore::new(MAX_CONCURRENT_VERIFY)),
            revocations: Arc::new(watch::channel(0u64).0),
            known_peers: None,
        }
    }

    /// Keep the known-good login addresses in `path` and load what is there.
    /// Without this the list lives in memory only, and after every restart
    /// the owner's address is a stranger to the global login budget again.
    /// Whether `ip` logged in recently (the known-peer list the login
    /// throttle keeps). Used to reserve a TLS handshake slot for the owner.
    pub fn is_known_peer(&self, ip: IpAddr) -> bool {
        self.throttle.lock().unwrap_or_else(|e| e.into_inner()).is_trusted(ip, Instant::now())
    }

    pub fn with_known_peers(mut self, path: impl Into<PathBuf>) -> Self {
        let path = path.into();
        let loaded = load_known_peers(&path, Instant::now(), now_secs());
        self.throttle.lock().unwrap_or_else(|e| e.into_inner()).trusted = loaded;
        self.known_peers = Some(Arc::new(path));
        self
    }

    /// Bumped whenever sessions are revoked; long-lived connections
    /// (WebSockets) re-validate their token when it changes.
    pub fn subscribe_revocations(&self) -> watch::Receiver<u64> {
        self.revocations.subscribe()
    }

    fn notify_revoked(&self) {
        self.revocations.send_modify(|g| *g = g.wrapping_add(1));
    }

    /// Atomically check every limit and count this attempt *before* any
    /// expensive work, so parallel requests cannot all slip under the limit.
    /// `Err` means the caller must be rejected without hashing. A successful
    /// check is reported with [`AuthStore::attempt_succeeded`].
    /// `authenticated` is true when the request already carries a valid
    /// session or token; such a re-check does not draw on the budget shared
    /// by unknown addresses.
    pub fn begin_attempt(&self, ip: IpAddr, authenticated: bool) -> Result<(), Throttled> {
        self.throttle.lock().unwrap_or_else(|e| e.into_inner()).begin(ip, Instant::now(), authenticated)
    }

    #[cfg(test)]
    fn begin_attempt_at(&self, ip: IpAddr, now: Instant) -> Result<(), Throttled> {
        self.throttle.lock().unwrap_or_else(|e| e.into_inner()).begin(ip, now, false)
    }

    /// Verify a password against the root shadow entry with a length cap and
    /// a bound on concurrent hash computations.
    pub async fn verify_password_bounded<F, T>(&self, plain: &str, verify: F) -> Result<T, VerifyError>
    where
        F: FnOnce(String) -> T + Send + 'static,
        T: Default + Send + 'static,
    {
        if plain.len() > MAX_PASSWORD_LEN {
            return Err(VerifyError::TooLong);
        }
        let permit = tokio::time::timeout(VERIFY_SLOT_WAIT, Arc::clone(&self.verify_slots).acquire_owned())
            .await
            .map_err(|_| VerifyError::Busy)?
            .map_err(|_| VerifyError::Busy)?;
        let pw = plain.to_string();
        let res = crate::paths::spawn_blocking(move || {
            let _permit = permit;
            verify(pw)
        })
        .await
        .unwrap_or_default();
        Ok(res)
    }

    pub fn ensure_dir(&self) {
        let _ = fs::create_dir_all(&self.session_dir);
        let _ = fs::set_permissions(&self.session_dir, fs::Permissions::from_mode(0o700));
    }

    /// The password was correct: forget this peer's failures and remember it
    /// as known-good for the global budget (on flash when a file is set; the
    /// write happens off the async workers).
    pub fn attempt_succeeded(&self, ip: IpAddr, authenticated: bool) {
        let changed = self
            .throttle
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .succeeded(ip, Instant::now(), now_secs(), authenticated);
        let (Some(records), Some(path)) = (changed, self.known_peers.clone()) else { return };
        let write = move || {
            if let Ok(json) = serde_json::to_vec(&records) {
                let _ = crate::state::atomic_write(&path, &json, 0o600);
            }
        };
        match tokio::runtime::Handle::try_current() {
            Ok(rt) => drop(rt.spawn_blocking(write)),
            Err(_) => write(),
        }
    }

    pub async fn create_session(&self) -> Result<SessionRecord, String> {
        self.ensure_dir();
        let token = random_hex(32)?;
        let csrf_token = random_hex(16)?;
        let now = now_secs();
        let now_mono = Instant::now();
        let rec = SessionRecord {
            token: token.clone(),
            csrf_token,
            created_at: now,
            last_seen: now,
            created_mono: now_mono,
            last_seen_mono: now_mono,
            last_persisted_mono: now_mono,
        };
        let mut evicted_any = false;
        {
            let mut sessions = self.sessions.lock().await;
            let expired: Vec<String> = sessions
                .iter()
                .filter(|(_, r)| is_session_expired_mono(r, now_mono))
                .map(|(k, _)| k.clone())
                .collect();
            for tok in expired {
                sessions.remove(&tok);
                self.remove_session_files(&tok);
                evicted_any = true;
            }
            while sessions.len() >= MAX_SESSIONS {
                let Some(oldest_tok) = sessions
                    .iter()
                    .min_by_key(|(_, r)| r.last_seen_mono)
                    .map(|(k, _)| k.clone())
                else {
                    break;
                };
                sessions.remove(&oldest_tok);
                self.remove_session_files(&oldest_tok);
                evicted_any = true;
            }
            sessions.insert(token, rec.clone());
        }
        if evicted_any {
            self.notify_revoked();
        }
        self.persist_session(&rec);
        Ok(rec)
    }

    pub async fn validate_token(&self, token: &str, touch: bool) -> Option<SessionRecord> {
        if !is_valid_token_syntax(token) {
            return None;
        }
        let now = now_secs();
        let now_mono = Instant::now();
        let mut sessions = self.sessions.lock().await;
        let expired = sessions
            .get(token)
            .is_some_and(|rec| is_session_expired_mono(rec, now_mono));
        if expired {
            sessions.remove(token);
            self.remove_session_files(token);
            return None;
        }
        let rec = sessions.get_mut(token)?;
        if touch {
            rec.last_seen = now;
            rec.last_seen_mono = now_mono;
            let should_persist = now_mono.saturating_duration_since(rec.last_persisted_mono)
                >= Duration::from_secs(SESSION_PERSIST_INTERVAL_SECS);
            if should_persist {
                rec.last_persisted_mono = now_mono;
            }
            let cloned = rec.clone();
            drop(sessions);
            if should_persist {
                self.persist_session(&cloned);
            }
            return Some(cloned);
        }
        Some(rec.clone())
    }

    pub async fn revoke_session(&self, token: &str) {
        if !is_valid_token_syntax(token) {
            return;
        }
        self.sessions.lock().await.remove(token);
        self.remove_session_files(token);
        self.notify_revoked();
    }

    pub async fn revoke_except(&self, keep_token: Option<&str>) {
        let mut sessions = self.sessions.lock().await;
        let to_remove: Vec<String> = sessions
            .keys()
            .filter(|k| Some(k.as_str()) != keep_token)
            .cloned()
            .collect();
        for tok in to_remove {
            sessions.remove(&tok);
            self.remove_session_files(&tok);
        }
        drop(sessions);
        self.notify_revoked();
    }

    pub async fn prune_expired(&self) {
        let now_mono = Instant::now();
        let mut sessions = self.sessions.lock().await;
        let expired: Vec<String> = sessions
            .iter()
            .filter(|(_, rec)| is_session_expired_mono(rec, now_mono))
            .map(|(k, _)| k.clone())
            .collect();
        let any_expired = !expired.is_empty();
        for tok in expired {
            sessions.remove(&tok);
            self.remove_session_files(&tok);
        }
        drop(sessions);
        if any_expired {
            self.notify_revoked();
        }

        self.throttle.lock().unwrap_or_else(|e| e.into_inner()).prune(now_mono);
    }

    fn session_path(&self, token: &str) -> PathBuf {
        self.session_dir.join(format!("{}.json", session_filename_hash(token)))
    }

    fn legacy_session_path(&self, token: &str) -> PathBuf {
        self.session_dir.join(format!("{token}.json"))
    }

    fn remove_session_files(&self, token: &str) {
        let _ = fs::remove_file(self.session_path(token));
        let _ = fs::remove_file(self.legacy_session_path(token));
    }

    fn persist_session(&self, rec: &SessionRecord) {
        let path = self.session_path(&rec.token);
        if let Ok(json) = serde_json::to_vec(rec) {
            if crate::state::atomic_write_tmpfs(&path, &json, 0o600).is_err() {
                self.ensure_dir();
                let _ = crate::state::atomic_write_tmpfs(&path, &json, 0o600);
            }
            let legacy = self.legacy_session_path(&rec.token);
            if legacy != path {
                let _ = fs::remove_file(legacy);
            }
        }
    }
}

pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_secs()
}

pub fn now_ms() -> u64 {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or(Duration::ZERO)
            .as_millis(),
    )
    .unwrap_or(u64::MAX)
}

pub fn random_hex(num_bytes: usize) -> Result<String, String> {
    let mut buf = vec![0u8; num_bytes];
    getrandom::getrandom(&mut buf).map_err(|e| format!("getrandom failed: {e}"))?;
    Ok(hex::encode(buf))
}

pub fn random_crypt_salt(len: usize) -> Result<String, String> {
    let n = len.clamp(8, 16);
    let mut buf = vec![0u8; n];
    getrandom::getrandom(&mut buf).map_err(|e| format!("getrandom failed: {e}"))?;
    Ok(buf
        .into_iter()
        .map(|b| CRYPT_B64[(b as usize) & 0x3f] as char)
        .collect())
}

pub fn is_valid_token_syntax(tok: &str) -> bool {
    (32..=64).contains(&tok.len()) && tok.bytes().all(|b| b.is_ascii_hexdigit())
}

pub fn constant_time_eq(a: &str, b: &str) -> bool {
    let ba = a.as_bytes();
    let bb = b.as_bytes();
    if ba.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in ba.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn shadow_hash_in_file(user: &str, shadow_path: &Path) -> Option<String> {
    let contents = fs::read_to_string(shadow_path).ok()?;
    contents.lines().find_map(|line| {
        let mut parts = line.split(':');
        let name = parts.next()?;
        let hash = parts.next()?;
        if name == user {
            Some(hash.trim().to_string())
        } else {
            None
        }
    })
}

/// The stored root hash field of `/etc/shadow` (`None`: no root entry or the
/// file cannot be read). For the security audit; never logged.
pub fn root_shadow_hash() -> Option<String> {
    shadow_hash_in_file("root", Path::new(&crate::paths::p("/etc/shadow")))
}

#[cfg(test)]
pub fn verify_shadow_password_in_file(plain: &str, user: &str, shadow_path: &Path) -> bool {
    let Some(stored_hash) = shadow_hash_in_file(user, shadow_path) else {
        return false;
    };
    verify_crypt_hash(plain, &stored_hash)
}

/// How a stored crypt(3) hash is protected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashScheme {
    /// `$1$` md5-crypt: verifiable, but far too cheap to guess against.
    Md5,
    /// `$5$` sha256-crypt.
    Sha256,
    /// `$6$` sha512-crypt: what this daemon writes.
    Sha512,
    /// Empty, `*` or `!`: password login disabled.
    Locked,
    /// Anything else (e.g. `$y$` yescrypt): cannot be verified here.
    Unsupported,
}

impl HashScheme {
    pub fn of(stored_hash: &str) -> Self {
        if stored_hash.is_empty() || stored_hash.starts_with('*') || stored_hash.starts_with('!') {
            HashScheme::Locked
        } else if stored_hash.starts_with("$1$") {
            HashScheme::Md5
        } else if stored_hash.starts_with("$5$") {
            HashScheme::Sha256
        } else if stored_hash.starts_with("$6$") {
            HashScheme::Sha512
        } else {
            HashScheme::Unsupported
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            HashScheme::Md5 => "md5-crypt",
            HashScheme::Sha256 => "sha256-crypt",
            HashScheme::Sha512 => "sha512-crypt",
            HashScheme::Locked => "locked",
            HashScheme::Unsupported => "unsupported",
        }
    }
}

/// Result of a password check that may also strengthen the stored hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PasswordCheck {
    #[default]
    Wrong,
    Ok,
    /// Correct, and the weak stored hash was replaced by sha512-crypt.
    OkUpgraded(HashScheme),
    /// The stored hash uses a scheme this daemon cannot verify.
    Unsupported,
}

impl PasswordCheck {
    pub fn is_ok(self) -> bool {
        matches!(self, PasswordCheck::Ok | PasswordCheck::OkUpgraded(_))
    }
}

pub fn check_shadow_password(plain: &str, user: &str) -> PasswordCheck {
    check_shadow_password_in_file(plain, user, Path::new(&crate::paths::p("/etc/shadow")))
}

/// Verify `plain` and, when it is correct but stored as md5-crypt or
/// sha256-crypt, rewrite the entry as sha512-crypt of the same password
/// (the only moment the daemon holds the plaintext). A failed rewrite never
/// fails the login.
pub fn check_shadow_password_in_file(plain: &str, user: &str, shadow_path: &Path) -> PasswordCheck {
    let Some(stored) = shadow_hash_in_file(user, shadow_path) else {
        return PasswordCheck::Wrong;
    };
    let scheme = HashScheme::of(&stored);
    if scheme == HashScheme::Unsupported {
        return PasswordCheck::Unsupported;
    }
    if !verify_crypt_hash(plain, &stored) {
        return PasswordCheck::Wrong;
    }
    if !matches!(scheme, HashScheme::Md5 | HashScheme::Sha256) {
        return PasswordCheck::Ok;
    }
    let upgraded = random_crypt_salt(16)
        .map(|salt| sha512_crypt(plain.as_bytes(), &salt, None))
        .and_then(|new_hash| replace_shadow_hash(user, Some(&stored), &new_hash, false, shadow_path));
    match upgraded {
        Ok(()) => PasswordCheck::OkUpgraded(scheme),
        Err(_) => PasswordCheck::Ok,
    }
}

/// Serialises every read-modify-write of the shadow file in this process
/// (the hash upgrade at login and the password change run on different
/// blocking threads). Each writer re-reads the file and compares the entry
/// it verified against while holding it, so neither can replace the other's
/// result with a line built from a stale read. It does not cover another
/// program rewriting the file (`passwd` over SSH); the comparison inside the
/// lock narrows that window to the single rename.
static SHADOW_RMW: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Replace `user`'s hash field. With `expect_old`, the entry is only touched
/// while it still holds that hash (no lost update against a concurrent
/// password change). `stamp_change` updates the last-changed day. The read,
/// the comparison and the write happen under `SHADOW_RMW`.
fn replace_shadow_hash(
    user: &str,
    expect_old: Option<&str>,
    new_hash: &str,
    stamp_change: bool,
    shadow_path: &Path,
) -> Result<(), String> {
    let _rmw = SHADOW_RMW.lock().unwrap_or_else(|e| e.into_inner());
    #[cfg(test)]
    shadow_rmw_test_pause();
    let orig = fs::read_to_string(shadow_path).map_err(|e| format!("Read shadow failed: {e}"))?;
    let days_since_epoch = now_secs() / 86_400;
    let mut found = false;
    let mut new_lines = Vec::new();
    for line in orig.lines() {
        let cols: Vec<&str> = line.split(':').collect();
        if cols.first().copied() == Some(user) && cols.len() >= 2 {
            if expect_old.is_some_and(|old| cols[1].trim() != old) {
                return Err(SHADOW_CHANGED.into());
            }
            found = true;
            let mut updated: Vec<String> = cols.iter().map(|s| (*s).to_string()).collect();
            updated[1] = new_hash.to_string();
            if stamp_change && updated.len() >= 3 && !updated[2].is_empty() {
                updated[2] = days_since_epoch.to_string();
            }
            new_lines.push(updated.join(":"));
        } else {
            new_lines.push(line.to_string());
        }
    }
    if !found {
        return Err("User entry not found in /etc/shadow".into());
    }
    let out = format!("{}\n", new_lines.join("\n"));
    // 0600 from creation, fsync'd file + directory: a power cut leaves either
    // the old or the new shadow, never an empty one.
    crate::state::atomic_write(shadow_path, out.as_bytes(), 0o600)
        .map_err(|e| format!("Replace shadow failed: {e}"))
}

/// Set to `0`, `off`, `false` or `no` to start without `PR_SET_NO_NEW_PRIVS`.
pub const NO_NEW_PRIVS_ENV: &str = "CELLCORE_NO_NEW_PRIVS";
/// If this file exists the daemon starts without `PR_SET_NO_NEW_PRIVS`. It is
/// the field recovery switch: `touch` it over SSH and restart the service; it
/// survives an upgrade of the package and of the init script.
pub const NO_NEW_PRIVS_OFF_FILE: &str = "/etc/cellcore/no-new-privs.off";

/// What happened to `PR_SET_NO_NEW_PRIVS` at start-up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoNewPrivs {
    Set,
    /// Not attempted; the operator switched it off (by the named means).
    SwitchedOff(&'static str),
    /// The kernel refused (errno).
    Refused(i32),
}

impl NoNewPrivs {
    pub fn log_line(self) -> String {
        match self {
            NoNewPrivs::Set => format!(
                "no_new_privs set for the daemon and the programs it runs (switch off: {NO_NEW_PRIVS_OFF_FILE} or {NO_NEW_PRIVS_ENV}=0)"
            ),
            NoNewPrivs::SwitchedOff(by) => format!("no_new_privs NOT set: switched off by {by}"),
            NoNewPrivs::Refused(errno) => format!("no_new_privs NOT set: the kernel refused it (errno {errno})"),
        }
    }
}

static NO_NEW_PRIVS_OUTCOME: std::sync::OnceLock<NoNewPrivs> = std::sync::OnceLock::new();

/// The operator's off switch, if either one is in use.
fn no_new_privs_switched_off(env: Option<&std::ffi::OsStr>, off_file: &Path) -> Option<&'static str> {
    let env_off = env
        .and_then(|v| v.to_str())
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "0" | "off" | "false" | "no"));
    if env_off {
        Some("the CELLCORE_NO_NEW_PRIVS environment variable")
    } else if off_file.exists() {
        Some("the no-new-privs.off file")
    } else {
        None
    }
}

/// Ask the kernel never to grant this process (or anything it spawns) more
/// privileges through set-uid/set-gid bits or file capabilities. The daemon
/// already runs as root with the capabilities it needs, so nothing it does is
/// affected; a compromised child can no longer use a set-uid binary as a
/// stepping stone. The flag is inherited by every program the daemon runs
/// (package manager, firmware and OTA installers) and cannot be cleared, so
/// there is an off switch (`NO_NEW_PRIVS_ENV`, `NO_NEW_PRIVS_OFF_FILE`) and
/// the outcome is kept for the daemon log (`no_new_privs_outcome`). Call
/// before any thread is created (the flag is per-thread and inherited).
pub fn apply_no_new_privs() -> NoNewPrivs {
    let env = std::env::var_os(NO_NEW_PRIVS_ENV);
    let outcome = match no_new_privs_switched_off(env.as_deref(), Path::new(&crate::paths::p(NO_NEW_PRIVS_OFF_FILE))) {
        Some(by) => NoNewPrivs::SwitchedOff(by),
        None => {
            // SAFETY: prctl(PR_SET_NO_NEW_PRIVS) takes integer arguments only.
            let rc = unsafe {
                libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1 as libc::c_ulong, 0 as libc::c_ulong, 0 as libc::c_ulong, 0 as libc::c_ulong)
            };
            if rc == 0 {
                NoNewPrivs::Set
            } else {
                NoNewPrivs::Refused(std::io::Error::last_os_error().raw_os_error().unwrap_or(0))
            }
        }
    };
    let _ = NO_NEW_PRIVS_OUTCOME.set(outcome);
    outcome
}

/// The start-up outcome, once `apply_no_new_privs` has run.
pub fn no_new_privs_outcome() -> Option<NoNewPrivs> {
    NO_NEW_PRIVS_OUTCOME.get().copied()
}

pub fn update_shadow_password(user: &str, old_plain: &str, new_plain: &str) -> Result<(), String> {
    update_shadow_password_in_file(user, old_plain, new_plain, Path::new(&crate::paths::p("/etc/shadow")))
}

pub fn update_shadow_password_in_file(
    user: &str,
    old_plain: &str,
    new_plain: &str,
    shadow_path: &Path,
) -> Result<(), String> {
    // The hash the current password was checked against; the replacement
    // below only goes ahead while the entry still holds it.
    let verified = shadow_hash_in_file(user, shadow_path).filter(|stored| {
        old_plain.len() <= MAX_PASSWORD_LEN && !stored.is_empty() && verify_crypt_hash(old_plain, stored)
    });
    let Some(verified) = verified else {
        return Err("Current password is incorrect".into());
    };
    if new_plain.len() < 8 {
        return Err("New password must be at least 8 characters".into());
    }
    if new_plain.len() > MAX_PASSWORD_LEN {
        return Err(format!("New password must be at most {MAX_PASSWORD_LEN} characters"));
    }
    if new_plain.contains('\n') || new_plain.contains('\r') || new_plain.contains('\0') {
        return Err("Invalid characters in password".into());
    }
    let salt = random_crypt_salt(16)?;
    let new_hash = sha512_crypt(new_plain.as_bytes(), &salt, None);
    match replace_shadow_hash(user, Some(&verified), &new_hash, true, shadow_path) {
        // The hash-upgrade at a concurrent login re-wrote the entry for the
        // same password: check again against what is there now, once.
        Err(e) if e == SHADOW_CHANGED => {
            let now = shadow_hash_in_file(user, shadow_path)
                .filter(|stored| verify_crypt_hash(old_plain, stored))
                .ok_or_else(|| "The password was changed by someone else just now; sign in again".to_string())?;
            replace_shadow_hash(user, Some(&now), &new_hash, true, shadow_path)
                .map_err(|e| if e == SHADOW_CHANGED { "The password was changed by someone else just now; sign in again".to_string() } else { e })
        }
        other => other,
    }
}

const SHADOW_CHANGED: &str = "Shadow entry changed concurrently";

/// Test seam: lets a test hold a writer inside the lock, between taking it
/// and reading the file.
#[cfg(test)]
static SHADOW_RMW_TEST_PAUSE_MS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
#[cfg(test)]
fn shadow_rmw_test_pause() {
    let ms = SHADOW_RMW_TEST_PAUSE_MS.load(std::sync::atomic::Ordering::Relaxed);
    if ms > 0 {
        std::thread::sleep(std::time::Duration::from_millis(ms));
    }
}

pub fn verify_crypt_hash(plain: &str, stored_hash: &str) -> bool {
    if plain.len() > MAX_PASSWORD_LEN {
        return false;
    }
    if stored_hash.is_empty() || stored_hash.starts_with('*') || stored_hash.starts_with('!') {
        return false;
    }
    let computed = if let Some(rest) = stored_hash.strip_prefix("$1$") {
        let salt = rest.split('$').next().unwrap_or("");
        let salt = &salt[..salt.len().min(8)];
        md5_crypt(plain.as_bytes(), salt)
    } else if let Some(rest) = stored_hash.strip_prefix("$5$") {
        let (rounds, salt) = parse_sha_crypt_params(rest);
        sha256_crypt(plain.as_bytes(), salt, rounds)
    } else if let Some(rest) = stored_hash.strip_prefix("$6$") {
        let (rounds, salt) = parse_sha_crypt_params(rest);
        sha512_crypt(plain.as_bytes(), salt, rounds)
    } else {
        return false;
    };
    constant_time_eq(&computed, stored_hash)
}

fn parse_sha_crypt_params(rest: &str) -> (Option<usize>, &str) {
    if let Some(after_rounds) = rest.strip_prefix("rounds=")
        && let Some((num_str, tail)) = after_rounds.split_once('$')
        && let Ok(rounds) = num_str.parse::<usize>()
    {
        let salt = tail.split('$').next().unwrap_or("");
        let salt = &salt[..salt.len().min(16)];
        return (Some(rounds), salt);
    }
    let salt = rest.split('$').next().unwrap_or("");
    let salt = &salt[..salt.len().min(16)];
    (None, salt)
}

fn b64_from_24bit(out: &mut String, b2: u8, b1: u8, b0: u8, n: usize) {
    let mut w = ((b2 as u32) << 16) | ((b1 as u32) << 8) | (b0 as u32);
    for _ in 0..n {
        out.push(CRYPT_B64[(w & 0x3f) as usize] as char);
        w >>= 6;
    }
}

pub fn md5_crypt(key: &[u8], salt: &str) -> String {
    let salt_bytes = &salt.as_bytes()[..salt.len().min(8)];

    let mut alt = Md5::new();
    alt.update(key);
    alt.update(salt_bytes);
    alt.update(key);
    let mut alt_res = alt.finalize();

    let mut ctx = Md5::new();
    ctx.update(key);
    ctx.update(b"$1$");
    ctx.update(salt_bytes);

    let mut cnt = key.len();
    while cnt > 16 {
        ctx.update(&alt_res[..]);
        cnt -= 16;
    }
    ctx.update(&alt_res[..cnt]);

    let mut len = key.len();
    while len > 0 {
        if (len & 1) != 0 {
            ctx.update([0u8]);
        } else if let Some(&first) = key.first() {
            ctx.update([first]);
        } else {
            ctx.update([0u8]);
        }
        len >>= 1;
    }
    let mut final_res = ctx.finalize();

    for i in 0..1000 {
        let mut c = Md5::new();
        if (i & 1) != 0 {
            c.update(key);
        } else {
            c.update(&final_res[..]);
        }
        if i % 3 != 0 {
            c.update(salt_bytes);
        }
        if i % 7 != 0 {
            c.update(key);
        }
        if (i & 1) != 0 {
            c.update(&final_res[..]);
        } else {
            c.update(key);
        }
        final_res = c.finalize();
    }

    let mut out = format!("$1${}$", std::str::from_utf8(salt_bytes).unwrap_or(""));
    b64_from_24bit(&mut out, final_res[0], final_res[6], final_res[12], 4);
    b64_from_24bit(&mut out, final_res[1], final_res[7], final_res[13], 4);
    b64_from_24bit(&mut out, final_res[2], final_res[8], final_res[14], 4);
    b64_from_24bit(&mut out, final_res[3], final_res[9], final_res[15], 4);
    b64_from_24bit(&mut out, final_res[4], final_res[10], final_res[5], 4);
    b64_from_24bit(&mut out, 0, 0, final_res[11], 2);
    let _ = &mut alt_res;
    out
}

pub fn sha256_crypt(key: &[u8], salt: &str, rounds_opt: Option<usize>) -> String {
    let salt_bytes = &salt.as_bytes()[..salt.len().min(16)];
    let rounds = rounds_opt.unwrap_or(5000).clamp(1000, 999_999_999);

    let mut b_ctx = Sha256::new();
    b_ctx.update(key);
    b_ctx.update(salt_bytes);
    b_ctx.update(key);
    let b_res = b_ctx.finalize();

    let mut ctx = Sha256::new();
    ctx.update(key);
    ctx.update(salt_bytes);

    let mut cnt = key.len();
    while cnt > 32 {
        ctx.update(&b_res[..]);
        cnt -= 32;
    }
    ctx.update(&b_res[..cnt]);

    let mut len = key.len();
    while len > 0 {
        if (len & 1) != 0 {
            ctx.update(&b_res[..]);
        } else {
            ctx.update(key);
        }
        len >>= 1;
    }
    let a_res = ctx.finalize();

    let mut dp_ctx = Sha256::new();
    for _ in 0..key.len() {
        dp_ctx.update(key);
    }
    let dp_res = dp_ctx.finalize();
    let p_bytes = expand_bytes(&dp_res, key.len());

    let mut ds_ctx = Sha256::new();
    for _ in 0..(16 + a_res[0] as usize) {
        ds_ctx.update(salt_bytes);
    }
    let ds_res = ds_ctx.finalize();
    let s_bytes = expand_bytes(&ds_res, salt_bytes.len());

    let mut cur = a_res;
    for r in 0..rounds {
        let mut c = Sha256::new();
        if (r & 1) != 0 {
            c.update(&p_bytes);
        } else {
            c.update(&cur[..]);
        }
        if r % 3 != 0 {
            c.update(&s_bytes);
        }
        if r % 7 != 0 {
            c.update(&p_bytes);
        }
        if (r & 1) != 0 {
            c.update(&cur[..]);
        } else {
            c.update(&p_bytes);
        }
        cur = c.finalize();
    }

    let mut out = if let Some(r_orig) = rounds_opt {
        format!(
            "$5$rounds={}${}",
            r_orig.clamp(1000, 999_999_999),
            std::str::from_utf8(salt_bytes).unwrap_or("")
        )
    } else {
        format!("$5${}", std::str::from_utf8(salt_bytes).unwrap_or(""))
    };
    out.push('$');
    b64_from_24bit(&mut out, cur[0], cur[10], cur[20], 4);
    b64_from_24bit(&mut out, cur[21], cur[1], cur[11], 4);
    b64_from_24bit(&mut out, cur[12], cur[22], cur[2], 4);
    b64_from_24bit(&mut out, cur[3], cur[13], cur[23], 4);
    b64_from_24bit(&mut out, cur[24], cur[4], cur[14], 4);
    b64_from_24bit(&mut out, cur[15], cur[25], cur[5], 4);
    b64_from_24bit(&mut out, cur[6], cur[16], cur[26], 4);
    b64_from_24bit(&mut out, cur[27], cur[7], cur[17], 4);
    b64_from_24bit(&mut out, cur[18], cur[28], cur[8], 4);
    b64_from_24bit(&mut out, cur[9], cur[19], cur[29], 4);
    b64_from_24bit(&mut out, 0, cur[31], cur[30], 3);
    out
}

pub fn sha512_crypt(key: &[u8], salt: &str, rounds_opt: Option<usize>) -> String {
    let salt_bytes = &salt.as_bytes()[..salt.len().min(16)];
    let rounds = rounds_opt.unwrap_or(5000).clamp(1000, 999_999_999);

    let mut b_ctx = Context::new(&SHA512);
    b_ctx.update(key);
    b_ctx.update(salt_bytes);
    b_ctx.update(key);
    let b_digest = b_ctx.finish();
    let b_res = b_digest.as_ref();

    let mut ctx = Context::new(&SHA512);
    ctx.update(key);
    ctx.update(salt_bytes);

    let mut cnt = key.len();
    while cnt > 64 {
        ctx.update(b_res);
        cnt -= 64;
    }
    ctx.update(&b_res[..cnt]);

    let mut len = key.len();
    while len > 0 {
        if (len & 1) != 0 {
            ctx.update(b_res);
        } else {
            ctx.update(key);
        }
        len >>= 1;
    }
    let a_digest = ctx.finish();
    let a_res = a_digest.as_ref();

    let mut dp_ctx = Context::new(&SHA512);
    for _ in 0..key.len() {
        dp_ctx.update(key);
    }
    let dp_digest = dp_ctx.finish();
    let p_bytes = expand_bytes(dp_digest.as_ref(), key.len());

    let mut ds_ctx = Context::new(&SHA512);
    for _ in 0..(16 + a_res[0] as usize) {
        ds_ctx.update(salt_bytes);
    }
    let ds_digest = ds_ctx.finish();
    let s_bytes = expand_bytes(ds_digest.as_ref(), salt_bytes.len());

    let mut cur = a_digest;
    for r in 0..rounds {
        let mut c = Context::new(&SHA512);
        if (r & 1) != 0 {
            c.update(&p_bytes);
        } else {
            c.update(cur.as_ref());
        }
        if r % 3 != 0 {
            c.update(&s_bytes);
        }
        if r % 7 != 0 {
            c.update(&p_bytes);
        }
        if (r & 1) != 0 {
            c.update(cur.as_ref());
        } else {
            c.update(&p_bytes);
        }
        cur = c.finish();
    }

    let cur = cur.as_ref();
    let mut out = if let Some(r_orig) = rounds_opt {
        format!(
            "$6$rounds={}${}",
            r_orig.clamp(1000, 999_999_999),
            std::str::from_utf8(salt_bytes).unwrap_or("")
        )
    } else {
        format!("$6${}", std::str::from_utf8(salt_bytes).unwrap_or(""))
    };
    out.push('$');
    b64_from_24bit(&mut out, cur[0], cur[21], cur[42], 4);
    b64_from_24bit(&mut out, cur[22], cur[43], cur[1], 4);
    b64_from_24bit(&mut out, cur[44], cur[2], cur[23], 4);
    b64_from_24bit(&mut out, cur[3], cur[24], cur[45], 4);
    b64_from_24bit(&mut out, cur[25], cur[46], cur[4], 4);
    b64_from_24bit(&mut out, cur[47], cur[5], cur[26], 4);
    b64_from_24bit(&mut out, cur[6], cur[27], cur[48], 4);
    b64_from_24bit(&mut out, cur[28], cur[49], cur[7], 4);
    b64_from_24bit(&mut out, cur[50], cur[8], cur[29], 4);
    b64_from_24bit(&mut out, cur[9], cur[30], cur[51], 4);
    b64_from_24bit(&mut out, cur[31], cur[52], cur[10], 4);
    b64_from_24bit(&mut out, cur[53], cur[11], cur[32], 4);
    b64_from_24bit(&mut out, cur[12], cur[33], cur[54], 4);
    b64_from_24bit(&mut out, cur[34], cur[55], cur[13], 4);
    b64_from_24bit(&mut out, cur[56], cur[14], cur[35], 4);
    b64_from_24bit(&mut out, cur[15], cur[36], cur[57], 4);
    b64_from_24bit(&mut out, cur[37], cur[58], cur[16], 4);
    b64_from_24bit(&mut out, cur[59], cur[17], cur[38], 4);
    b64_from_24bit(&mut out, cur[18], cur[39], cur[60], 4);
    b64_from_24bit(&mut out, cur[40], cur[61], cur[19], 4);
    b64_from_24bit(&mut out, cur[62], cur[20], cur[41], 4);
    b64_from_24bit(&mut out, 0, 0, cur[63], 2);
    out
}

fn expand_bytes(block: &[u8], target_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(target_len);
    let mut rem = target_len;
    while rem >= block.len() && !block.is_empty() {
        out.extend_from_slice(block);
        rem -= block.len();
    }
    if rem > 0 {
        out.extend_from_slice(&block[..rem]);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crypt_matches_openssl_vectors() {
        assert!(verify_crypt_hash(
            "Tr0ub4dor&3",
            "$1$ab12cd34$kP4uzP2AfM8LLXE0LjYsQ/"
        ));
        assert!(verify_crypt_hash(
            "Tr0ub4dor&3",
            "$5$salty123$n0w.gpR2hZ5d.soXap2oPzqwN8sVSnhk182vICsPpK8"
        ));
        assert!(verify_crypt_hash(
            "Tr0ub4dor&3",
            "$6$longsalt12345678$w9STR1y4K7vwbfZPgCjAA6oEqJoBcWiOfntdgp7s9/krQWljdCjqwySYjbzLRoIj8ly80ZNAwr8Ya42sDcKWf1"
        ));
        assert!(verify_crypt_hash(
            "Tr0ub4dor&3",
            "$6$rounds=5000$longsalt12345678$w9STR1y4K7vwbfZPgCjAA6oEqJoBcWiOfntdgp7s9/krQWljdCjqwySYjbzLRoIj8ly80ZNAwr8Ya42sDcKWf1"
        ));
        assert!(!verify_crypt_hash(
            "WrongPass!",
            "$6$longsalt12345678$w9STR1y4K7vwbfZPgCjAA6oEqJoBcWiOfntdgp7s9/krQWljdCjqwySYjbzLRoIj8ly80ZNAwr8Ya42sDcKWf1"
        ));
    }

    #[test]
    fn oversized_password_is_rejected_without_hashing() {
        // On the unpatched code a 64 KiB password costs ~4 GiB of SHA-512
        // input (O(len^2)); it must now be refused immediately.
        let huge = "A".repeat(64 * 1024);
        let started = std::time::Instant::now();
        assert!(!verify_crypt_hash(
            &huge,
            "$6$longsalt12345678$w9STR1y4K7vwbfZPgCjAA6oEqJoBcWiOfntdgp7s9/krQWljdCjqwySYjbzLRoIj8ly80ZNAwr8Ya42sDcKWf1"
        ));
        assert!(started.elapsed() < Duration::from_millis(200), "took {:?}", started.elapsed());
    }

    #[tokio::test]
    async fn parallel_attempts_cannot_bypass_rate_limit() {
        let store = AuthStore::new(std::env::temp_dir().join("qm-auth-rl-none"));
        let ip: IpAddr = "192.0.2.7".parse().unwrap();
        let mut handles = Vec::new();
        for _ in 0..40 {
            let st = store.clone();
            handles.push(tokio::spawn(async move { st.begin_attempt(ip, false).is_ok() }));
        }
        let mut allowed = 0;
        for h in handles {
            if h.await.unwrap() {
                allowed += 1;
            }
        }
        assert_eq!(allowed, RATE_MAX_FAILS as usize);
        store.attempt_succeeded(ip, false);
        assert!(store.begin_attempt(ip, false).is_ok());
    }

    fn ip_n(i: usize) -> IpAddr {
        IpAddr::from([10, 99, ((i >> 8) & 0xff) as u8, (i & 0xff) as u8])
    }

    #[test]
    fn rotating_source_addresses_cannot_reset_or_exceed_the_budget() {
        let store = AuthStore::new(std::env::temp_dir().join("qm-auth-rot-none"));
        let t0 = Instant::now();
        // 400 addresses, 5 guesses each, all within one second: only the
        // global burst is ever hashed.
        let mut admitted = 0;
        for round in 0..5 {
            for i in 0..400 {
                if store.begin_attempt_at(ip_n(i), t0 + Duration::from_millis(round)).is_ok() {
                    admitted += 1;
                }
            }
        }
        assert_eq!(admitted, GLOBAL_BURST as usize);
        // the table never grows past its cap and no live entry was evicted
        let g = store.throttle.lock().unwrap();
        assert!(g.peers.len() <= MAX_RATE_LIMIT_PEERS);
        assert!(g.peers.contains_key(&ip_n(0)), "first peer's counter must survive the rotation");
        drop(g);
        // an hour of sustained guessing from fresh addresses yields the refill rate, not more
        let mut later = 0;
        for s in 1..=3600u64 {
            if store.begin_attempt_at(ip_n(1000 + s as usize), t0 + Duration::from_secs(s)).is_ok() {
                later += 1;
            }
        }
        assert_eq!(later as u64, 3600 / GLOBAL_REFILL_SECS);
        let e = store.begin_attempt_at(ip_n(5000), t0 + Duration::from_secs(3601)).unwrap_err();
        assert_eq!(e.scope, ThrottleScope::Global);
        assert!(!e.first, "the global alert fires once per exhaustion, not per attempt");
    }

    #[test]
    fn peers_beyond_the_table_share_one_bucket() {
        let mut t = LoginThrottle::new(Instant::now());
        let t0 = Instant::now();
        for i in 0..MAX_RATE_LIMIT_PEERS {
            t.global_tokens = GLOBAL_BURST;
            t.begin(ip_n(i), t0, false).unwrap();
        }
        assert_eq!(t.peers.len(), MAX_RATE_LIMIT_PEERS);
        let mut ok = 0;
        for i in 0..50 {
            t.global_tokens = GLOBAL_BURST;
            if t.begin(ip_n(10_000 + i), t0, false).is_ok() {
                ok += 1;
            }
        }
        assert_eq!(ok, RATE_MAX_FAILS as usize, "untracked peers get one shared per-peer allowance");
        assert_eq!(t.peers.len(), MAX_RATE_LIMIT_PEERS);
    }

    #[test]
    fn lockout_grows_exponentially_and_is_forgotten_after_quiet_time() {
        let store = AuthStore::new(std::env::temp_dir().join("qm-auth-backoff-none"));
        let ip: IpAddr = "192.0.2.9".parse().unwrap();
        // keep the global budget out of the picture
        store.attempt_succeeded(ip, false);
        let mut now = Instant::now();
        let mut waits = Vec::new();
        for _ in 0..7 {
            for _ in 0..RATE_MAX_FAILS {
                store.begin_attempt_at(ip, now).unwrap();
            }
            let e = store.begin_attempt_at(ip, now).unwrap_err();
            assert_eq!(e.scope, ThrottleScope::Peer);
            assert!(e.first);
            let again = store.begin_attempt_at(ip, now + Duration::from_secs(1)).unwrap_err();
            assert!(!again.first);
            waits.push(e.retry_after_secs);
            now += Duration::from_secs(e.retry_after_secs + 1);
        }
        assert_eq!(waits, vec![60, 120, 240, 480, 960, 1800, 1800]);
        // quiet for longer than the memory: back to the first step
        now += Duration::from_secs(LOCKOUT_MEMORY_SECS + 1);
        for _ in 0..RATE_MAX_FAILS {
            store.begin_attempt_at(ip, now).unwrap();
        }
        assert_eq!(store.begin_attempt_at(ip, now).unwrap_err().retry_after_secs, 60);
    }

    #[test]
    fn a_known_good_peer_still_logs_in_while_the_global_budget_is_exhausted() {
        let store = AuthStore::new(std::env::temp_dir().join("qm-auth-trusted-none"));
        let owner: IpAddr = "192.168.224.50".parse().unwrap();
        let t0 = Instant::now();
        store.begin_attempt_at(owner, t0).unwrap();
        store.attempt_succeeded(owner, false);
        for i in 0..200 {
            let _ = store.begin_attempt_at(ip_n(i), t0);
        }
        let stranger = store.begin_attempt_at(ip_n(900), t0).unwrap_err();
        assert_eq!(stranger.scope, ThrottleScope::Global);
        assert!(store.begin_attempt_at(owner, t0).is_ok(), "owner must not be locked out by others");
        // ...but the owner's address is still held to the per-peer limit
        for _ in 1..RATE_MAX_FAILS {
            store.begin_attempt_at(owner, t0).unwrap();
        }
        assert_eq!(store.begin_attempt_at(owner, t0).unwrap_err().scope, ThrottleScope::Peer);
    }

    /// After a restart (a new store reading the same file) the owner's address
    /// is still known, so an exhausted global budget does not refuse a correct
    /// password. Without the file the same owner is throttled.
    #[test]
    fn the_owner_is_still_known_after_a_restart() {
        let dir = std::env::temp_dir().join(format!("qm-auth-known-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("known-peers.json");
        let owner: IpAddr = "192.168.224.50".parse().unwrap();
        let exhaust = |store: &AuthStore, t0: Instant| {
            for i in 0..200 {
                let _ = store.begin_attempt_at(ip_n(i), t0);
            }
            assert_eq!(store.begin_attempt_at(ip_n(900), t0).unwrap_err().scope, ThrottleScope::Global);
        };

        let first = AuthStore::new(dir.join("sessions")).with_known_peers(&file);
        first.begin_attempt_at(owner, Instant::now()).unwrap();
        first.attempt_succeeded(owner, false);
        assert_eq!(fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o600);
        // a second login the same day does not rewrite flash
        let written = fs::metadata(&file).unwrap().modified().unwrap();
        fs::write(&file, fs::read(&file).unwrap()).unwrap();
        let marker = fs::metadata(&file).unwrap().modified().unwrap();
        first.attempt_succeeded(owner, false);
        assert_eq!(fs::metadata(&file).unwrap().modified().unwrap(), marker);
        assert!(marker >= written);
        drop(first);

        let restarted = AuthStore::new(dir.join("sessions")).with_known_peers(&file);
        let t0 = Instant::now();
        exhaust(&restarted, t0);
        assert!(restarted.begin_attempt_at(owner, t0).is_ok(), "the owner's first login after a restart");

        // no file: the same owner is a stranger again
        let forgetful = AuthStore::new(dir.join("sessions"));
        exhaust(&forgetful, t0);
        assert_eq!(forgetful.begin_attempt_at(owner, t0).unwrap_err().scope, ThrottleScope::Global);

        // an entry past the trust period is dropped; a damaged file is an empty list
        let wall = now_secs();
        let old = serde_json::json!([
            { "ip": "192.168.224.50", "seen": wall - TRUSTED_PEER_SECS - 5 },
            { "ip": "192.168.224.51", "seen": wall - 3600 },
        ]);
        fs::write(&file, old.to_string()).unwrap();
        let aged = load_known_peers(&file, t0, wall);
        assert_eq!(aged.iter().map(|k| k.ip.to_string()).collect::<Vec<_>>(), vec!["192.168.224.51"]);
        assert!(aged[0].expires < t0 + Duration::from_secs(TRUSTED_PEER_SECS));
        fs::write(&file, b"{not json").unwrap();
        assert!(load_known_peers(&file, t0, wall).is_empty());
        let many: Vec<_> = (0..100).map(|i| serde_json::json!({ "ip": ip_n(i).to_string(), "seen": wall })).collect();
        fs::write(&file, serde_json::Value::from(many).to_string()).unwrap();
        assert_eq!(load_known_peers(&file, t0, wall).len(), MAX_TRUSTED_PEERS);
        let _ = fs::remove_dir_all(&dir);
    }

    /// A password re-check inside a valid session (password change, IMEI
    /// edit) is not refused because strangers used up the global budget.
    #[test]
    fn an_authenticated_recheck_ignores_the_global_budget() {
        let store = AuthStore::new(std::env::temp_dir().join("qm-auth-recheck-none"));
        let t0 = Instant::now();
        for i in 0..200 {
            let _ = store.begin_attempt_at(ip_n(i), t0);
        }
        let owner: IpAddr = "192.168.224.60".parse().unwrap();
        assert_eq!(store.begin_attempt_at(owner, t0).unwrap_err().scope, ThrottleScope::Global);
        for _ in 0..RATE_MAX_FAILS {
            store.begin_attempt(owner, true).unwrap();
        }
        assert_eq!(store.begin_attempt(owner, true).unwrap_err().scope, ThrottleScope::Peer, "still limited per address");
    }

    #[test]
    fn no_new_privs_has_an_off_switch_and_reports_its_outcome() {
        use std::ffi::OsStr;
        let dir = std::env::temp_dir().join(format!("qm-nnp-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let off = dir.join("no-new-privs.off");
        assert_eq!(no_new_privs_switched_off(None, &off), None);
        for on in ["1", "", "yes", "on"] {
            assert_eq!(no_new_privs_switched_off(Some(OsStr::new(on)), &off), None, "{on:?}");
        }
        for v in ["0", "off", "OFF", " false ", "no"] {
            assert!(no_new_privs_switched_off(Some(OsStr::new(v)), &off).is_some_and(|by| by.contains("environment")), "{v:?}");
        }
        fs::write(&off, b"").unwrap();
        assert!(no_new_privs_switched_off(None, &off).is_some_and(|by| by.contains("file")));
        assert!(no_new_privs_switched_off(Some(OsStr::new("1")), &off).is_some(), "the file wins over an explicit on");

        assert!(NoNewPrivs::Set.log_line().contains(NO_NEW_PRIVS_OFF_FILE));
        assert!(NoNewPrivs::SwitchedOff("the no-new-privs.off file").log_line().contains("NOT set"));
        assert!(NoNewPrivs::Refused(22).log_line().contains("errno 22"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn weak_hashes_are_upgraded_on_a_correct_password_only() {
        let dir = std::env::temp_dir().join(format!("qm-shadow-up-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let shadow = dir.join("shadow");
        for (weak, scheme) in [
            (md5_crypt(b"OldPassw0rd", "ab12cd34"), HashScheme::Md5),
            (sha256_crypt(b"OldPassw0rd", "salty123", None), HashScheme::Sha256),
        ] {
            fs::write(&shadow, format!("root:{weak}:19000:0:99999:7:::\ndaemon:*:0:0:99999:7:::\n")).unwrap();
            assert_eq!(check_shadow_password_in_file("nope", "root", &shadow), PasswordCheck::Wrong);
            assert!(fs::read_to_string(&shadow).unwrap().contains(&weak), "a wrong password changes nothing");
            assert_eq!(check_shadow_password_in_file("OldPassw0rd", "root", &shadow), PasswordCheck::OkUpgraded(scheme));
            let text = fs::read_to_string(&shadow).unwrap();
            assert!(text.starts_with("root:$6$"), "{text}");
            assert!(text.contains(":19000:0:99999:7:::"), "last-changed day is kept: {text}");
            assert!(text.contains("daemon:*:0:0:99999:7:::"));
            assert_eq!(check_shadow_password_in_file("OldPassw0rd", "root", &shadow), PasswordCheck::Ok);
        }
        fs::write(&shadow, "root:$y$j9T$abcdefgh$0123456789abcdefghijklmnopqrstuvwxyzABCDEFG:19000::::::\n").unwrap();
        assert_eq!(check_shadow_password_in_file("x", "root", &shadow), PasswordCheck::Unsupported);
        assert_eq!(HashScheme::of("!"), HashScheme::Locked);
        fs::write(&shadow, "root:!:19000::::::\n").unwrap();
        assert_eq!(check_shadow_password_in_file("x", "root", &shadow), PasswordCheck::Wrong);
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_verifications_are_bounded_and_length_capped() {
        let store = AuthStore::new(std::env::temp_dir().join("qm-auth-sem-none"));
        assert_eq!(
            store.verify_password_bounded(&"x".repeat(MAX_PASSWORD_LEN + 1), |_| true).await,
            Err(VerifyError::TooLong)
        );
        let active = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let peak = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut handles = Vec::new();
        for _ in 0..8 {
            let st = store.clone();
            let (a, p) = (Arc::clone(&active), Arc::clone(&peak));
            handles.push(tokio::spawn(async move {
                st.verify_password_bounded("pw", move |_| {
                    let now = a.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
                    p.fetch_max(now, std::sync::atomic::Ordering::SeqCst);
                    std::thread::sleep(Duration::from_millis(50));
                    a.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
                    true
                })
                .await
            }));
        }
        for h in handles {
            assert_eq!(h.await.unwrap(), Ok(true));
        }
        assert!(peak.load(std::sync::atomic::Ordering::SeqCst) <= MAX_CONCURRENT_VERIFY);
    }

    #[test]
    fn concurrent_hash_upgrade_and_password_change_never_lose_the_change() {
        // A login that upgrades the md5 hash and a password change race on
        // the same entry. Whatever the interleaving, the changed password
        // must be the one left in the file, and the file must stay whole.
        let dir = std::env::temp_dir().join(format!("qm-shadow-race-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        for round in 0..6u64 {
            let shadow = dir.join(format!("shadow-{round}"));
            let weak = md5_crypt(b"OldPassw0rd", "ab12cd34");
            fs::write(&shadow, format!("root:{weak}:19000:0:99999:7:::\ndaemon:*:0:0:99999:7:::\n")).unwrap();
            let (s1, s2) = (shadow.clone(), shadow.clone());
            let gate = Arc::new(std::sync::Barrier::new(2));
            let (g1, g2) = (Arc::clone(&gate), Arc::clone(&gate));
            let login = std::thread::spawn(move || {
                g1.wait();
                if round % 2 == 1 {
                    std::thread::sleep(Duration::from_millis(round));
                }
                check_shadow_password_in_file("OldPassw0rd", "root", &s1)
            });
            let change = std::thread::spawn(move || {
                g2.wait();
                if round % 2 == 0 {
                    std::thread::sleep(Duration::from_millis(round));
                }
                update_shadow_password_in_file("root", "OldPassw0rd", "NewPassw0rd!", &s2)
            });
            let login = login.join().unwrap();
            change.join().unwrap().expect("the password change must go through");
            // The login raced the change: it saw the old password (correct) or the new one (wrong).
            assert!(matches!(login, PasswordCheck::Ok | PasswordCheck::OkUpgraded(_) | PasswordCheck::Wrong), "{login:?}");
            assert!(verify_shadow_password_in_file("NewPassw0rd!", "root", &shadow), "round {round}: change was clobbered");
            assert!(!verify_shadow_password_in_file("OldPassw0rd", "root", &shadow));
            let text = fs::read_to_string(&shadow).unwrap();
            assert!(text.contains("daemon:*:0:0:99999:7:::") && text.lines().count() == 2, "{text}");
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_change_verified_against_a_replaced_hash_is_refused() {
        // The entry is replaced by another password between the check of the
        // current password and the write: compare-inside-the-lock refuses.
        let dir = std::env::temp_dir().join(format!("qm-shadow-cas-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let shadow = dir.join("shadow");
        let old = sha512_crypt(b"OldPassw0rd", "abcdefgh", None);
        let other = sha512_crypt(b"SomeoneElse1", "hgfedcba", None);
        fs::write(&shadow, format!("root:{other}:19000:0:99999:7:::\n")).unwrap();
        let e = replace_shadow_hash("root", Some(&old), "$6$x$y", true, &shadow).unwrap_err();
        assert_eq!(e, SHADOW_CHANGED);
        assert!(fs::read_to_string(&shadow).unwrap().contains(&other));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn shadow_update_caps_length_and_writes_0600() {
        use std::os::unix::fs::MetadataExt;
        let dir = std::env::temp_dir().join(format!("qm-shadow-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let shadow = dir.join("shadow");
        let hash = sha512_crypt(b"OldPassw0rd", "abcdefgh", None);
        fs::write(&shadow, format!("root:{hash}:19000:0:99999:7:::\ndaemon:*:0:0:99999:7:::\n")).unwrap();
        assert!(update_shadow_password_in_file("root", "OldPassw0rd", &"n".repeat(MAX_PASSWORD_LEN + 1), &shadow).is_err());
        update_shadow_password_in_file("root", "OldPassw0rd", "NewPassw0rd!", &shadow).unwrap();
        assert!(verify_shadow_password_in_file("NewPassw0rd!", "root", &shadow));
        assert!(fs::read_to_string(&shadow).unwrap().contains("daemon:*:0:0:99999:7:::"));
        assert_eq!(fs::metadata(&shadow).unwrap().mode() & 0o777, 0o600);
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn revocation_is_signalled_to_subscribers() {
        let dir = std::env::temp_dir().join(format!("qm-auth-rev-{}", std::process::id()));
        let store = AuthStore::new(&dir);
        let mut rx = store.subscribe_revocations();
        let a = store.create_session().await.unwrap();
        let b = store.create_session().await.unwrap();
        store.revoke_session(&a.token).await;
        assert!(rx.has_changed().unwrap());
        rx.borrow_and_update();
        assert!(store.validate_token(&a.token, false).await.is_none());
        store.revoke_except(None).await;
        assert!(rx.has_changed().unwrap());
        assert!(store.validate_token(&b.token, false).await.is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn session_cap_evicts_oldest_and_throttle_table_is_bounded() {
        let dir = std::env::temp_dir().join(format!("qm-auth-caps-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let store = AuthStore::new(&dir);

        let first = store.create_session().await.unwrap();
        tokio::time::sleep(Duration::from_millis(5)).await;
        let second = store.create_session().await.unwrap();
        for _ in 2..MAX_SESSIONS {
            let _ = store.create_session().await.unwrap();
        }
        assert_eq!(store.sessions.lock().await.len(), MAX_SESSIONS);

        // Touch `first` so `second` becomes the oldest idle session.
        tokio::time::sleep(Duration::from_millis(5)).await;
        assert!(store.validate_token(&first.token, true).await.is_some());

        let extra = store.create_session().await.unwrap();
        assert_eq!(store.sessions.lock().await.len(), MAX_SESSIONS);
        assert!(
            store.validate_token(&second.token, false).await.is_none(),
            "oldest idle session must be evicted at MAX_SESSIONS"
        );
        assert!(store.validate_token(&first.token, false).await.is_some());
        assert!(store.validate_token(&extra.token, false).await.is_some());

        // The throttle table is capped at MAX_RATE_LIMIT_PEERS (256).
        for i in 0..(MAX_RATE_LIMIT_PEERS + 20) {
            let _ = store.begin_attempt(ip_n(i), false);
        }
        assert!(store.throttle.lock().unwrap().peers.len() <= MAX_RATE_LIMIT_PEERS);
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn touch_throttles_session_file_rewrites_to_120s() {
        let dir = std::env::temp_dir().join(format!("qm-auth-throttle-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let store = AuthStore::new(&dir);
        let sess = store.create_session().await.unwrap();
        let hashed_path = dir.join(format!("{}.json", session_filename_hash(&sess.token)));
        let legacy_path = dir.join(format!("{}.json", sess.token));
        assert!(hashed_path.exists(), "session must persist under sha256[..32].json");
        assert!(!legacy_path.exists(), "plaintext token filename must not be written");

        // Remove the file to observe whether a rapid touch rewrites it.
        fs::remove_file(&hashed_path).unwrap();
        assert!(store.validate_token(&sess.token, true).await.is_some());
        assert!(!hashed_path.exists(), "rapid touch within 120s must not rewrite session file");

        // Age last_persisted_mono beyond 120s and touch again -> rewrites file.
        {
            let mut g = store.sessions.lock().await;
            let rec = g.get_mut(&sess.token).unwrap();
            rec.last_persisted_mono = Instant::now() - Duration::from_secs(SESSION_PERSIST_INTERVAL_SECS + 1);
        }
        assert!(store.validate_token(&sess.token, true).await.is_some());
        assert!(hashed_path.exists(), "touch after 120s must persist updated session file");
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn legacy_plaintext_session_file_survives_restart_and_cleans_up_on_revoke() {
        let dir = std::env::temp_dir().join(format!("qm-auth-legacy-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let tok = random_hex(32).unwrap();
        let now = now_secs();
        let legacy = dir.join(format!("{tok}.json"));
        let rec_json = serde_json::json!({
            "token": tok,
            "csrf_token": "0123456789abcdef0123456789abcdef",
            "created_at": now,
            "last_seen": now,
        });
        fs::write(&legacy, rec_json.to_string()).unwrap();

        let store = AuthStore::new(&dir);
        assert!(store.validate_token(&tok, false).await.is_some(), "legacy session file must load");
        store.revoke_session(&tok).await;
        assert!(!legacy.exists(), "revoking legacy session must remove legacy file");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn throttle_evicts_oldest_window_stale_peer_before_overflowing() {
        let t0 = Instant::now();
        let mut throttle = LoginThrottle::new(t0);
        // Fill the table with MAX_RATE_LIMIT_PEERS entries that each have level=1
        // (unlocked, past RATE_WINDOW_SECS, but still within LOCKOUT_MEMORY_SECS),
        // with staggered window_start times so ip_n(0) is the oldest.
        for i in 0..MAX_RATE_LIMIT_PEERS {
            let ws = t0 + Duration::from_secs(i as u64);
            throttle.peers.insert(
                ip_n(i),
                RateEntry {
                    window_start: ws,
                    attempts: 1,
                    level: 1,
                    locked_until: None,
                    last_seen: ws,
                },
            );
        }
        // Advance past RATE_WINDOW_SECS for all entries, but well within LOCKOUT_MEMORY_SECS.
        let now = t0 + Duration::from_secs(MAX_RATE_LIMIT_PEERS as u64 + RATE_WINDOW_SECS + 10);
        throttle.global_tokens = GLOBAL_BURST;
        let fresh = ip_n(9999);
        assert!(throttle.begin(fresh, now, false).is_ok());
        assert_eq!(throttle.peers.len(), MAX_RATE_LIMIT_PEERS);
        assert!(!throttle.peers.contains_key(&ip_n(0)), "oldest window_start entry must be evicted");
        assert!(throttle.peers.contains_key(&ip_n(1)), "newer entries must be preserved");
        assert!(throttle.peers.contains_key(&fresh), "new peer must be tracked");
    }
}
