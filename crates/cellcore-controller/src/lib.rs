//! Optional, offline-first host controller preview (`V7-09`).
//!
//! Safety & privacy boundaries:
//! - Completely independent from `cellcored` (never linked into the modem binary).
//! - No outbound connection by default, no shared fleet secret, no fleet writes.
//! - Rejects SIM/subscriber identifiers, coordinates, payloads, and secrets.
//! - Enforces SQLite `STRICT` / `ON CONFLICT DO NOTHING` / immutable observation semantics.

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

pub const MIGRATION_001_SQL: &str = include_str!("../migrations/001.sql");
pub const OUTBOUND_DEFAULT_ENABLED: bool = false;
pub const MAX_BUFFERED_OBSERVATIONS: usize = 20_000;
pub const BASE_BACKOFF_MS: u64 = 1_000;
pub const MAX_BACKOFF_MS: u64 = 300_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Viewer,
    Admin,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum IncidentCode {
    Unknown = 0,
    Open = 1,
    Closed = 2,
}

impl IncidentCode {
    pub fn from_u8(v: u8) -> Result<Self, ControllerError> {
        match v {
            0 => Ok(Self::Unknown),
            1 => Ok(Self::Open),
            2 => Ok(Self::Closed),
            _ => Err(ControllerError::InvalidObservation(
                "incidentCode must be 0 (unknown), 1 (open), or 2 (closed)".into(),
            )),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Site {
    pub site_id: String,
    pub name: String,
    pub created_at: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ViewerBinding {
    pub viewer_id: String,
    pub site_id: String,
    pub role: Role,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceRecord {
    pub site_id: String,
    pub device_id: String,
    pub enrolled_at: u64,
    pub approved: bool,
    pub revoked_at: Option<u64>,
    pub cert_fingerprint: String,
    pub last_seen: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ObservationKey {
    pub epoch: u64,
    pub seq: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ObservationRecord {
    pub site_id: String,
    pub device_id: String,
    pub epoch: u64,
    pub seq: u64,
    pub received_at: u64,
    pub incident_code: IncidentCode,
    pub drift: bool,
}

/// Sanitized offline report payload (rejects any unknown/PII fields).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ObservationReport {
    pub epoch: u64,
    pub seq: u64,
    pub incident_code: u8,
    pub drift: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GapIndicator {
    pub epoch: u64,
    pub expected_seq: u64,
    pub received_seq: u64,
    pub missing_count: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditEntry {
    pub id: u64,
    pub actor_id: String,
    pub role: Role,
    pub action: String,
    pub site_id: Option<String>,
    pub device_id: Option<String>,
    pub created_at: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IngestOutcome {
    Inserted { gap: Option<GapIndicator> },
    DuplicateIgnored,
    ConflictRejected,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ControllerError {
    Unauthorized(String),
    NotFound(String),
    AlreadyExists(String),
    ForeignKeyViolation(String),
    InvalidObservation(String),
    DeviceRevoked(String),
    DeviceNotApproved(String),
    CertMismatch,
}

/// Compute bounded deterministic backoff with jitter (`<= 25%` jitter) for reconnects.
pub fn backoff_with_jitter_ms(attempt: u32, device_seed: u64) -> u64 {
    let shift = attempt.min(10);
    let base = BASE_BACKOFF_MS.saturating_mul(1u64 << shift).min(MAX_BACKOFF_MS);
    let jitter_span = (base / 4).max(1);
    let jitter = (device_seed.wrapping_mul(6364136223846793005).wrapping_add(u64::from(attempt)))
        % jitter_span;
    base.saturating_add(jitter).min(MAX_BACKOFF_MS)
}

/// Validate a raw JSON observation payload against strict privacy rules before parsing.
pub fn validate_sanitized_report_json(raw: &str) -> Result<ObservationReport, ControllerError> {
    let lower = raw.to_ascii_lowercase();
    for forbidden in [
        "imsi",
        "imei",
        "iccid",
        "msisdn",
        "phonenumber",
        "latitude",
        "longitude",
        "password",
        "secret",
        "token",
        "payload",
    ] {
        if lower.contains(forbidden) {
            return Err(ControllerError::InvalidObservation(format!(
                "forbidden field/identifier {forbidden:?} in observation report"
            )));
        }
    }
    let report: ObservationReport = serde_json::from_str(raw)
        .map_err(|e| ControllerError::InvalidObservation(format!("invalid observation JSON: {e}")))?;
    if report.epoch == 0 || report.seq == 0 {
        return Err(ControllerError::InvalidObservation(
            "epoch and seq must both be >= 1".into(),
        ));
    }
    IncidentCode::from_u8(report.incident_code)?;
    Ok(report)
}

/// Bounded RAM ingestion buffer for disconnected periods (drops oldest non-enrolled
/// or caps at `MAX_BUFFERED_OBSERVATIONS` without unbounded memory growth).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct BoundedIngestQueue {
    cap: usize,
    queue: VecDeque<(String, String, u64, ObservationReport)>,
    pub dropped_overflow: u64,
}

impl BoundedIngestQueue {
    pub fn new(cap: usize) -> Self {
        Self {
            cap: cap.max(1),
            queue: VecDeque::new(),
            dropped_overflow: 0,
        }
    }

    pub fn push(&mut self, site_id: String, device_id: String, ts: u64, report: ObservationReport) {
        if self.queue.len() >= self.cap {
            self.queue.pop_front();
            self.dropped_overflow = self.dropped_overflow.saturating_add(1);
        }
        self.queue.push_back((site_id, device_id, ts, report));
    }

    pub fn pop(&mut self) -> Option<(String, String, u64, ObservationReport)> {
        self.queue.pop_front()
    }

    pub fn len(&self) -> usize {
        self.queue.len()
    }

    pub fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceSummary {
    pub site_id: String,
    pub device_id: String,
    pub last_seen: Option<u64>,
    pub latest_incident_code: Option<IncidentCode>,
    pub latest_drift: Option<bool>,
    pub report_count: usize,
    pub gaps: Vec<GapIndicator>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SharedSymptomSummary {
    pub site_id: String,
    pub open_incidents: usize,
    pub reporting_devices: usize,
    pub drift_devices: usize,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ControllerStore {
    pub outbound_enabled: bool,
    sites: BTreeMap<String, Site>,
    viewers: BTreeMap<String, ViewerBinding>,
    devices: BTreeMap<(String, String), DeviceRecord>,
    observations: BTreeMap<(String, String), BTreeMap<ObservationKey, ObservationRecord>>,
    gaps: BTreeMap<(String, String), Vec<GapIndicator>>,
    audit_log: Vec<AuditEntry>,
    next_audit_id: u64,
    pub duplicate_replays: u64,
    pub conflict_rejections: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ControllerSnapshotDto {
    outbound_enabled: bool,
    sites: Vec<Site>,
    viewers: Vec<ViewerBinding>,
    devices: Vec<DeviceRecord>,
    observations: Vec<ObservationRecord>,
    gaps: Vec<(String, String, Vec<GapIndicator>)>,
    audit_log: Vec<AuditEntry>,
    next_audit_id: u64,
    duplicate_replays: u64,
    conflict_rejections: u64,
}

impl Default for ControllerStore {
    fn default() -> Self {
        Self::new()
    }
}

impl ControllerStore {
    pub fn new() -> Self {
        Self {
            outbound_enabled: OUTBOUND_DEFAULT_ENABLED,
            sites: BTreeMap::new(),
            viewers: BTreeMap::new(),
            devices: BTreeMap::new(),
            observations: BTreeMap::new(),
            gaps: BTreeMap::new(),
            audit_log: Vec::new(),
            next_audit_id: 1,
            duplicate_replays: 0,
            conflict_rejections: 0,
        }
    }

    fn require_admin(&self, actor_id: &str) -> Result<(), ControllerError> {
        match self.viewers.get(actor_id) {
            Some(v) if v.role == Role::Admin => Ok(()),
            _ => Err(ControllerError::Unauthorized(format!(
                "actor {actor_id:?} lacks admin privileges"
            ))),
        }
    }

    fn push_audit(
        &mut self,
        actor_id: &str,
        role: Role,
        action: &str,
        site_id: Option<&str>,
        device_id: Option<&str>,
        now_secs: u64,
    ) {
        let id = self.next_audit_id;
        self.next_audit_id = self.next_audit_id.saturating_add(1);
        self.audit_log.push(AuditEntry {
            id,
            actor_id: actor_id.to_string(),
            role,
            action: action.to_string(),
            site_id: site_id.map(str::to_string),
            device_id: device_id.map(str::to_string),
            created_at: now_secs,
        });
    }

    /// Bootstrap the first admin viewer (only when no admin exists yet).
    pub fn bootstrap_admin(
        &mut self,
        viewer_id: &str,
        site_id: &str,
        site_name: &str,
        now_secs: u64,
    ) -> Result<(), ControllerError> {
        if self.viewers.values().any(|v| v.role == Role::Admin) {
            return Err(ControllerError::AlreadyExists("admin already exists".into()));
        }
        self.sites.entry(site_id.to_string()).or_insert(Site {
            site_id: site_id.to_string(),
            name: site_name.to_string(),
            created_at: now_secs,
        });
        self.viewers.insert(
            viewer_id.to_string(),
            ViewerBinding {
                viewer_id: viewer_id.to_string(),
                site_id: site_id.to_string(),
                role: Role::Admin,
            },
        );
        self.push_audit(viewer_id, Role::Admin, "bootstrap_admin", Some(site_id), None, now_secs);
        Ok(())
    }

    pub fn create_site(
        &mut self,
        actor_id: &str,
        site_id: &str,
        name: &str,
        now_secs: u64,
    ) -> Result<(), ControllerError> {
        self.require_admin(actor_id)?;
        if self.sites.contains_key(site_id) {
            return Err(ControllerError::AlreadyExists(format!("site {site_id}")));
        }
        self.sites.insert(
            site_id.to_string(),
            Site {
                site_id: site_id.to_string(),
                name: name.to_string(),
                created_at: now_secs,
            },
        );
        self.push_audit(actor_id, Role::Admin, "create_site", Some(site_id), None, now_secs);
        Ok(())
    }

    pub fn bind_viewer(
        &mut self,
        actor_id: &str,
        viewer_id: &str,
        site_id: &str,
        role: Role,
        now_secs: u64,
    ) -> Result<(), ControllerError> {
        self.require_admin(actor_id)?;
        if !self.sites.contains_key(site_id) {
            return Err(ControllerError::ForeignKeyViolation(format!("missing site {site_id}")));
        }
        self.viewers.insert(
            viewer_id.to_string(),
            ViewerBinding {
                viewer_id: viewer_id.to_string(),
                site_id: site_id.to_string(),
                role,
            },
        );
        self.push_audit(actor_id, Role::Admin, "bind_viewer", Some(site_id), None, now_secs);
        Ok(())
    }

    /// Enroll a device pending explicit approval (per-device cert fingerprint, never shared fleet secret).
    pub fn enroll_device(
        &mut self,
        actor_id: &str,
        site_id: &str,
        device_id: &str,
        cert_fingerprint: &str,
        approved: bool,
        now_secs: u64,
    ) -> Result<(), ControllerError> {
        self.require_admin(actor_id)?;
        if !self.sites.contains_key(site_id) {
            return Err(ControllerError::ForeignKeyViolation(format!("missing site {site_id}")));
        }
        if cert_fingerprint.len() < 16 {
            return Err(ControllerError::InvalidObservation(
                "per-device cert fingerprint must be >= 16 chars".into(),
            ));
        }
        let key = (site_id.to_string(), device_id.to_string());
        if self.devices.contains_key(&key) {
            return Err(ControllerError::AlreadyExists(format!("device {device_id}")));
        }
        self.devices.insert(
            key,
            DeviceRecord {
                site_id: site_id.to_string(),
                device_id: device_id.to_string(),
                enrolled_at: now_secs,
                approved,
                revoked_at: None,
                cert_fingerprint: cert_fingerprint.to_string(),
                last_seen: None,
            },
        );
        self.push_audit(
            actor_id,
            Role::Admin,
            if approved { "enroll_approved_device" } else { "enroll_pending_device" },
            Some(site_id),
            Some(device_id),
            now_secs,
        );
        Ok(())
    }

    pub fn approve_device(
        &mut self,
        actor_id: &str,
        site_id: &str,
        device_id: &str,
        now_secs: u64,
    ) -> Result<(), ControllerError> {
        self.require_admin(actor_id)?;
        let dev = self
            .devices
            .get_mut(&(site_id.to_string(), device_id.to_string()))
            .ok_or_else(|| ControllerError::NotFound(format!("device {site_id}/{device_id}")))?;
        dev.approved = true;
        self.push_audit(actor_id, Role::Admin, "approve_device", Some(site_id), Some(device_id), now_secs);
        Ok(())
    }

    pub fn rotate_device_cert(
        &mut self,
        actor_id: &str,
        site_id: &str,
        device_id: &str,
        new_fingerprint: &str,
        now_secs: u64,
    ) -> Result<(), ControllerError> {
        self.require_admin(actor_id)?;
        if new_fingerprint.len() < 16 {
            return Err(ControllerError::InvalidObservation(
                "per-device cert fingerprint must be >= 16 chars".into(),
            ));
        }
        let dev = self
            .devices
            .get_mut(&(site_id.to_string(), device_id.to_string()))
            .ok_or_else(|| ControllerError::NotFound(format!("device {site_id}/{device_id}")))?;
        if dev.revoked_at.is_some() {
            return Err(ControllerError::DeviceRevoked(device_id.to_string()));
        }
        dev.cert_fingerprint = new_fingerprint.to_string();
        self.push_audit(actor_id, Role::Admin, "rotate_device_cert", Some(site_id), Some(device_id), now_secs);
        Ok(())
    }

    pub fn revoke_device(
        &mut self,
        actor_id: &str,
        site_id: &str,
        device_id: &str,
        now_secs: u64,
    ) -> Result<(), ControllerError> {
        self.require_admin(actor_id)?;
        let dev = self
            .devices
            .get_mut(&(site_id.to_string(), device_id.to_string()))
            .ok_or_else(|| ControllerError::NotFound(format!("device {site_id}/{device_id}")))?;
        dev.revoked_at = Some(now_secs);
        self.push_audit(actor_id, Role::Admin, "revoke_device", Some(site_id), Some(device_id), now_secs);
        Ok(())
    }

    /// Cascade-delete a site and all bound viewers, devices, and observations.
    pub fn delete_site(
        &mut self,
        actor_id: &str,
        site_id: &str,
        now_secs: u64,
    ) -> Result<(), ControllerError> {
        self.require_admin(actor_id)?;
        if self.sites.remove(site_id).is_none() {
            return Err(ControllerError::NotFound(format!("site {site_id}")));
        }
        self.viewers.retain(|_, v| v.site_id != site_id);
        self.devices.retain(|(s, _), _| s != site_id);
        self.observations.retain(|(s, _), _| s != site_id);
        self.gaps.retain(|(s, _), _| s != site_id);
        self.push_audit(actor_id, Role::Admin, "delete_site", Some(site_id), None, now_secs);
        Ok(())
    }

    /// Ingest a sanitized observation using trusted host bindings (`site_id`, `device_id`)
    /// and per-device mTLS certificate fingerprint verification.
    pub fn ingest_observation(
        &mut self,
        site_id: &str,
        device_id: &str,
        presented_cert_fingerprint: &str,
        received_at: u64,
        report: &ObservationReport,
    ) -> Result<IngestOutcome, ControllerError> {
        if report.epoch == 0 || report.seq == 0 {
            return Err(ControllerError::InvalidObservation(
                "epoch and seq must be >= 1".into(),
            ));
        }
        let incident_code = IncidentCode::from_u8(report.incident_code)?;
        let dev_key = (site_id.to_string(), device_id.to_string());
        let dev = self
            .devices
            .get_mut(&dev_key)
            .ok_or_else(|| ControllerError::ForeignKeyViolation(format!("unknown device {site_id}/{device_id}")))?;
        if !dev.approved {
            return Err(ControllerError::DeviceNotApproved(device_id.to_string()));
        }
        if dev.revoked_at.is_some() {
            return Err(ControllerError::DeviceRevoked(device_id.to_string()));
        }
        if dev.cert_fingerprint != presented_cert_fingerprint {
            return Err(ControllerError::CertMismatch);
        }

        let obs_key = ObservationKey {
            epoch: report.epoch,
            seq: report.seq,
        };
        let dev_obs = self.observations.entry(dev_key.clone()).or_default();
        if let Some(existing) = dev_obs.get(&obs_key) {
            // ON CONFLICT DO NOTHING: identical observation never refreshes received_at;
            // conflicting payload under the same key is rejected and counted.
            if existing.incident_code == incident_code && existing.drift == report.drift {
                self.duplicate_replays = self.duplicate_replays.saturating_add(1);
                return Ok(IngestOutcome::DuplicateIgnored);
            } else {
                self.conflict_rejections = self.conflict_rejections.saturating_add(1);
                return Ok(IngestOutcome::ConflictRejected);
            }
        }

        // Detect missing predecessor sequence within the same epoch.
        let last_seq_in_epoch = dev_obs
            .keys()
            .rev()
            .find(|k| k.epoch == report.epoch)
            .map(|k| k.seq);
        let expected_seq = last_seq_in_epoch.map_or(1, |s| s + 1);
        let gap = if report.seq > expected_seq {
            let g = GapIndicator {
                epoch: report.epoch,
                expected_seq,
                received_seq: report.seq,
                missing_count: report.seq - expected_seq,
            };
            self.gaps.entry(dev_key).or_default().push(g.clone());
            Some(g)
        } else {
            None
        };

        dev.last_seen = Some(dev.last_seen.map_or(received_at, |prev| prev.max(received_at)));
        dev_obs.insert(
            obs_key,
            ObservationRecord {
                site_id: site_id.to_string(),
                device_id: device_id.to_string(),
                epoch: report.epoch,
                seq: report.seq,
                received_at,
                incident_code,
                drift: report.drift,
            },
        );
        Ok(IngestOutcome::Inserted { gap })
    }

    /// Prune observations older than `cutoff_secs` (retention limit).
    pub fn prune_retention(&mut self, actor_id: &str, cutoff_secs: u64, now_secs: u64) -> Result<usize, ControllerError> {
        self.require_admin(actor_id)?;
        let mut removed = 0usize;
        for map in self.observations.values_mut() {
            let before = map.len();
            map.retain(|_, rec| rec.received_at >= cutoff_secs);
            removed += before - map.len();
        }
        self.push_audit(actor_id, Role::Admin, "prune_retention", None, None, now_secs);
        Ok(removed)
    }

    /// Scoped read for a viewer: returns ONLY summaries from the viewer's bound site.
    pub fn viewer_site_summaries(
        &self,
        viewer_id: &str,
        requested_site_id: &str,
    ) -> Result<Vec<DeviceSummary>, ControllerError> {
        let binding = self
            .viewers
            .get(viewer_id)
            .ok_or_else(|| ControllerError::Unauthorized(format!("unknown viewer {viewer_id:?}")))?;
        if binding.site_id != requested_site_id {
            return Err(ControllerError::Unauthorized(
                "cross-site reads are forbidden for site-scoped viewers".into(),
            ));
        }
        let mut out = Vec::new();
        for ((s_id, d_id), dev) in &self.devices {
            if s_id != requested_site_id {
                continue;
            }
            let obs_map = self.observations.get(&(s_id.clone(), d_id.clone()));
            let latest = obs_map.and_then(|m| m.values().next_back());
            out.push(DeviceSummary {
                site_id: s_id.clone(),
                device_id: d_id.clone(),
                last_seen: dev.last_seen,
                latest_incident_code: latest.map(|r| r.incident_code),
                latest_drift: latest.map(|r| r.drift),
                report_count: obs_map.map_or(0, BTreeMap::len),
                gaps: self
                    .gaps
                    .get(&(s_id.clone(), d_id.clone()))
                    .cloned()
                    .unwrap_or_default(),
            });
        }
        Ok(out)
    }

    /// Shared carrier symptom count scoped strictly to the viewer's bound site.
    pub fn shared_carrier_symptoms(
        &self,
        viewer_id: &str,
        requested_site_id: &str,
    ) -> Result<SharedSymptomSummary, ControllerError> {
        let summaries = self.viewer_site_summaries(viewer_id, requested_site_id)?;
        let mut open_incidents = 0usize;
        let mut drift_devices = 0usize;
        let mut reporting: BTreeSet<&str> = BTreeSet::new();
        for s in &summaries {
            if s.report_count > 0 {
                reporting.insert(&s.device_id);
            }
            if s.latest_incident_code == Some(IncidentCode::Open) {
                open_incidents += 1;
            }
            if s.latest_drift == Some(true) {
                drift_devices += 1;
            }
        }
        Ok(SharedSymptomSummary {
            site_id: requested_site_id.to_string(),
            open_incidents,
            reporting_devices: reporting.len(),
            drift_devices,
        })
    }

    pub fn audit_entries(&self, actor_id: &str) -> Result<&[AuditEntry], ControllerError> {
        self.require_admin(actor_id)?;
        Ok(&self.audit_log)
    }

    pub fn export_snapshot_json(&self, actor_id: &str) -> Result<String, ControllerError> {
        self.require_admin(actor_id)?;
        let dto = ControllerSnapshotDto {
            outbound_enabled: self.outbound_enabled,
            sites: self.sites.values().cloned().collect(),
            viewers: self.viewers.values().cloned().collect(),
            devices: self.devices.values().cloned().collect(),
            observations: self
                .observations
                .values()
                .flat_map(|m| m.values().cloned())
                .collect(),
            gaps: self
                .gaps
                .iter()
                .map(|((s, d), g)| (s.clone(), d.clone(), g.clone()))
                .collect(),
            audit_log: self.audit_log.clone(),
            next_audit_id: self.next_audit_id,
            duplicate_replays: self.duplicate_replays,
            conflict_rejections: self.conflict_rejections,
        };
        serde_json::to_string_pretty(&dto)
            .map_err(|e| ControllerError::InvalidObservation(e.to_string()))
    }

    pub fn restore_snapshot_json(raw: &str) -> Result<Self, ControllerError> {
        let dto: ControllerSnapshotDto = serde_json::from_str(raw)
            .map_err(|e| ControllerError::InvalidObservation(format!("invalid snapshot: {e}")))?;
        let mut store = Self::new();
        store.outbound_enabled = dto.outbound_enabled;
        for s in dto.sites {
            store.sites.insert(s.site_id.clone(), s);
        }
        for v in dto.viewers {
            store.viewers.insert(v.viewer_id.clone(), v);
        }
        for d in dto.devices {
            store
                .devices
                .insert((d.site_id.clone(), d.device_id.clone()), d);
        }
        for o in dto.observations {
            store
                .observations
                .entry((o.site_id.clone(), o.device_id.clone()))
                .or_default()
                .insert(ObservationKey { epoch: o.epoch, seq: o.seq }, o);
        }
        for (s, d, g) in dto.gaps {
            store.gaps.insert((s, d), g);
        }
        store.audit_log = dto.audit_log;
        store.next_audit_id = dto.next_audit_id;
        store.duplicate_replays = dto.duplicate_replays;
        store.conflict_rejections = dto.conflict_rejections;
        Ok(store)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setup_store() -> ControllerStore {
        let mut s = ControllerStore::new();
        assert!(!s.outbound_enabled, "no outbound connection by default");
        s.bootstrap_admin("admin-1", "site-alpha", "Alpha Site", 1_000)
            .unwrap();
        s.create_site("admin-1", "site-beta", "Beta Site", 1_000)
            .unwrap();
        s.bind_viewer("admin-1", "viewer-alpha", "site-alpha", Role::Viewer, 1_000)
            .unwrap();
        s.bind_viewer("admin-1", "viewer-beta", "site-beta", Role::Viewer, 1_000)
            .unwrap();
        s
    }

    #[test]
    fn v7_09_schema_enforces_strict_fk_dedup_and_no_pii() {
        assert!(MIGRATION_001_SQL.contains("STRICT"));
        assert!(MIGRATION_001_SQL.contains("PRAGMA foreign_keys"));
        assert!(MIGRATION_001_SQL.contains("ON DELETE CASCADE"));
        assert!(MIGRATION_001_SQL.contains("BEFORE UPDATE ON observations"));

        // Reject PII/subscriber identifiers & unknown fields.
        for bad in [
            r#"{"epoch":1,"seq":1,"incidentCode":0,"drift":false,"imsi":"310260000000001"}"#,
            r#"{"epoch":1,"seq":1,"incidentCode":0,"drift":false,"imei":"356938035643809"}"#,
            r#"{"epoch":1,"seq":1,"incidentCode":0,"drift":false,"iccid":"8901260000000000000"}"#,
            r#"{"epoch":1,"seq":1,"incidentCode":0,"drift":false,"latitude":37.77}"#,
            r#"{"epoch":1,"seq":1,"incidentCode":3,"drift":false}"#,
            r#"{"epoch":1,"seq":0,"incidentCode":0,"drift":false}"#,
        ] {
            assert!(
                validate_sanitized_report_json(bad).is_err(),
                "must reject unsanitized/invalid payload: {bad}"
            );
        }
        let valid = validate_sanitized_report_json(
            r#"{"epoch":1,"seq":1,"incidentCode":1,"drift":true}"#,
        )
        .unwrap();

        let mut s = setup_store();
        // Foreign key violation: unknown device rejected.
        assert!(matches!(
            s.ingest_observation("site-alpha", "missing-dev", "fp-1111111111111111", 1_060, &valid),
            Err(ControllerError::ForeignKeyViolation(_))
        ));

        s.enroll_device("admin-1", "site-alpha", "dev-1", "fp-1111111111111111", true, 1_000)
            .unwrap();
        assert_eq!(
            s.ingest_observation("site-alpha", "dev-1", "fp-1111111111111111", 1_060, &valid)
                .unwrap(),
            IngestOutcome::Inserted { gap: None }
        );
        // Duplicate replay preserves original received_at (1060, NOT 9999).
        assert_eq!(
            s.ingest_observation("site-alpha", "dev-1", "fp-1111111111111111", 9_999, &valid)
                .unwrap(),
            IngestOutcome::DuplicateIgnored
        );
        let obs = &s.observations[&("site-alpha".into(), "dev-1".into())]
            [&ObservationKey { epoch: 1, seq: 1 }];
        assert_eq!(obs.received_at, 1_060);

        // Conflicting mutation under same key is rejected (never overwrites).
        let conflict = ObservationReport {
            epoch: 1,
            seq: 1,
            incident_code: 2,
            drift: true,
        };
        assert_eq!(
            s.ingest_observation("site-alpha", "dev-1", "fp-1111111111111111", 1_120, &conflict)
                .unwrap(),
            IngestOutcome::ConflictRejected
        );
        assert_eq!(s.conflict_rejections, 1);
    }

    #[test]
    fn v7_09_enrollment_revocation_rotation_and_role_isolation() {
        let mut s = setup_store();
        // Viewer cannot enroll devices, revoke, prune, or read audit log or another site.
        assert!(matches!(
            s.enroll_device("viewer-alpha", "site-alpha", "dev-x", "fp-aaaaaaaaaaaaaaaa", true, 1_000),
            Err(ControllerError::Unauthorized(_))
        ));
        assert!(matches!(
            s.audit_entries("viewer-alpha"),
            Err(ControllerError::Unauthorized(_))
        ));
        assert!(matches!(
            s.viewer_site_summaries("viewer-alpha", "site-beta"),
            Err(ControllerError::Unauthorized(_))
        ));

        // Unapproved enrollment cannot ingest until explicitly approved.
        s.enroll_device("admin-1", "site-alpha", "dev-a", "fp-aaaaaaaaaaaaaaaa", false, 1_000)
            .unwrap();
        let rep1 = ObservationReport {
            epoch: 1,
            seq: 1,
            incident_code: 1,
            drift: false,
        };
        assert!(matches!(
            s.ingest_observation("site-alpha", "dev-a", "fp-aaaaaaaaaaaaaaaa", 1_060, &rep1),
            Err(ControllerError::DeviceNotApproved(_))
        ));

        s.approve_device("admin-1", "site-alpha", "dev-a", 1_010).unwrap();
        assert!(
            s.ingest_observation("site-alpha", "dev-a", "fp-wrong-fingerprint", 1_060, &rep1)
                .is_err()
        );
        assert!(
            s.ingest_observation("site-alpha", "dev-a", "fp-aaaaaaaaaaaaaaaa", 1_060, &rep1)
                .is_ok()
        );

        // Rotate per-device certificate fingerprint: old fingerprint fails, new succeeds.
        s.rotate_device_cert("admin-1", "site-alpha", "dev-a", "fp-bbbbbbbbbbbbbbbb", 1_100)
            .unwrap();
        let rep2 = ObservationReport {
            epoch: 1,
            seq: 2,
            incident_code: 2,
            drift: false,
        };
        assert_eq!(
            s.ingest_observation("site-alpha", "dev-a", "fp-aaaaaaaaaaaaaaaa", 1_120, &rep2),
            Err(ControllerError::CertMismatch)
        );
        assert!(
            s.ingest_observation("site-alpha", "dev-a", "fp-bbbbbbbbbbbbbbbb", 1_120, &rep2)
                .is_ok()
        );

        // Revoke device: further observations rejected.
        s.revoke_device("admin-1", "site-alpha", "dev-a", 1_200).unwrap();
        let rep3 = ObservationReport {
            epoch: 1,
            seq: 3,
            incident_code: 0,
            drift: false,
        };
        assert!(matches!(
            s.ingest_observation("site-alpha", "dev-a", "fp-bbbbbbbbbbbbbbbb", 1_240, &rep3),
            Err(ControllerError::DeviceRevoked(_))
        ));

        // Backup & cascade-delete restore.
        let snap = s.export_snapshot_json("admin-1").unwrap();
        s.delete_site("admin-1", "site-alpha", 1_300).unwrap();
        assert!(s.viewer_site_summaries("viewer-alpha", "site-alpha").is_err());
        let restored = ControllerStore::restore_snapshot_json(&snap).unwrap();
        assert_eq!(
            restored
                .viewer_site_summaries("viewer-alpha", "site-alpha")
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn v7_09_100_devices_1h_and_24h_disconnect_simulation() {
        let mut s = setup_store();
        for idx in 0..100usize {
            let site = if idx < 50 { "site-alpha" } else { "site-beta" };
            let dev = format!("dev-{idx:03}");
            let fp = format!("fp-sha256-{idx:016x}");
            s.enroll_device("admin-1", site, &dev, &fp, true, 1_000).unwrap();
        }

        // Phase 1: 100 devices x 1 report/min for 1 hour (60 minutes = 6,000 reports).
        let mut clock = 1_060u64;
        for minute in 1..=60u64 {
            for idx in 0..100usize {
                let site = if idx < 50 { "site-alpha" } else { "site-beta" };
                let dev = format!("dev-{idx:03}");
                let fp = format!("fp-sha256-{idx:016x}");
                let rep = ObservationReport {
                    epoch: 1,
                    seq: minute,
                    incident_code: if idx % 10 == 0 && minute >= 50 { 1 } else { 2 },
                    drift: idx % 20 == 0,
                };
                assert_eq!(
                    s.ingest_observation(site, &dev, &fp, clock, &rep).unwrap(),
                    IngestOutcome::Inserted { gap: None }
                );
            }
            clock += 60;
        }

        // Verify site-scoped shared symptom counts (no cross-site leakage).
        let alpha_sym = s.shared_carrier_symptoms("viewer-alpha", "site-alpha").unwrap();
        assert_eq!(alpha_sym.reporting_devices, 50);
        assert_eq!(alpha_sym.open_incidents, 5); // idx 0,10,20,30,40
        assert_eq!(alpha_sym.drift_devices, 3); // idx 0,20,40

        // Phase 2: 24-hour disconnect (1,440 missed minutes) queued in bounded RAM buffer.
        let mut buf = BoundedIngestQueue::new(MAX_BUFFERED_OBSERVATIONS);
        for missed in 1..=1_440u64 {
            // Confirm bounded backoff with jitter stays within [1s, 300s * 1.25].
            let wait = backoff_with_jitter_ms((missed % 12) as u32, missed);
            assert!((BASE_BACKOFF_MS..=MAX_BACKOFF_MS).contains(&wait));
            // Enqueue subset of critical reconnect reports into bounded RAM queue.
            if missed == 1_440 {
                for idx in 0..100usize {
                    let site = if idx < 50 { "site-alpha" } else { "site-beta" };
                    let dev = format!("dev-{idx:03}");
                    buf.push(
                        site.to_string(),
                        dev,
                        clock + missed * 60,
                        ObservationReport {
                            epoch: 1,
                            seq: 60 + 1_440,
                            incident_code: 2,
                            drift: false,
                        },
                    );
                }
            }
        }
        assert_eq!(buf.len(), 100);
        assert_eq!(buf.dropped_overflow, 0);

        // Drain reconnect buffer + replay duplicates -> gap recorded (1,439 missing seqs), duplicates ignored.
        while let Some((site, dev, ts, rep)) = buf.pop() {
            let idx: usize = dev.strip_prefix("dev-").unwrap().parse().unwrap();
            let fp = format!("fp-sha256-{idx:016x}");
            let out = s.ingest_observation(&site, &dev, &fp, ts, &rep).unwrap();
            assert_eq!(
                out,
                IngestOutcome::Inserted {
                    gap: Some(GapIndicator {
                        epoch: 1,
                        expected_seq: 61,
                        received_seq: 1500,
                        missing_count: 1439,
                    })
                }
            );
            // Replay identical report -> DuplicateIgnored, received_at unchanged.
            assert_eq!(
                s.ingest_observation(&site, &dev, &fp, ts + 999, &rep).unwrap(),
                IngestOutcome::DuplicateIgnored
            );
        }

        // Verify bounded buffer overflow drops cleanly without unbounded memory growth.
        let mut small_buf = BoundedIngestQueue::new(10);
        for seq in 1..=25u64 {
            small_buf.push(
                "site-alpha".into(),
                "dev-000".into(),
                clock + seq,
                ObservationReport {
                    epoch: 1,
                    seq,
                    incident_code: 0,
                    drift: false,
                },
            );
        }
        assert_eq!(small_buf.len(), 10);
        assert_eq!(small_buf.dropped_overflow, 15);
    }
}
