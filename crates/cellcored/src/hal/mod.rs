//! Thin vendor Hardware Abstraction Layer (`ModemVendorHal`) and dynamic
//! AT/control port discovery for Qualcomm SDX75/X72/X65 Linux cellular modems.
//!
//! Core RF/CA/4x4-MIMO telemetry, SIM management, APN profiles, and MBN
//! switching use vendor-neutral `AF_QIPCRTR` QMI (`qmi::*`). This module
//! exposes vendor detection, AT port probing, capability reporting, and
//! vendor-specific CA query/parsing behind [`ModemVendorHal`].

pub mod fibocom;
pub mod generic;
pub mod quectel;

use std::path::Path;

use serde::{Deserialize, Serialize};

pub use fibocom::FibocomHal;
pub use generic::GenericQmiHal;
pub use quectel::QuectelHal;

/// Priority-ordered AT/control character device candidates across Qualcomm
/// SDX75/X72/X65 OpenWrt/Yocto/USB/MHI modem platforms.
pub const AT_PORT_CANDIDATES: &[&str] = &[
    "/dev/smd11",
    "/dev/smd7",
    "/dev/at_mdm0",
    "/dev/wwan0at0",
    "/dev/mhi_DUN",
    "/dev/ttyUSB2",
    "/dev/ttyUSB3",
];

/// Probe the first available AT/control port, honoring `CELLCORE_AT_PORT` override first.
pub fn probe_at_port() -> Option<String> {
    let env_override = std::env::var("CELLCORE_AT_PORT").ok();
    probe_at_port_with(env_override.as_deref(), |p| Path::new(&crate::paths::p(p)).exists())
}

/// Deterministic AT port prober (testable without real `/dev` nodes).
pub fn probe_at_port_with<F>(env_override: Option<&str>, mut exists: F) -> Option<String>
where
    F: FnMut(&str) -> bool,
{
    if let Some(raw) = env_override.map(str::trim).filter(|s| !s.is_empty()) {
        return Some(raw.to_string());
    }
    for &cand in AT_PORT_CANDIDATES {
        if exists(cand) {
            return Some(cand.to_string());
        }
    }
    None
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ModemVendor {
    Quectel,
    Fibocom,
    #[default]
    Generic,
}

/// Auto-select vendor from `QMI_DMS` manufacturer / model strings.
pub fn detect_vendor(manufacturer: &str, model: &str) -> ModemVendor {
    let mfr = manufacturer.trim().to_ascii_lowercase();
    let mdl = model.trim().to_ascii_lowercase();
    if mfr.contains("quectel")
        || mdl.starts_with("rm5")
        || mdl.starts_with("rg5")
        || mdl.starts_with("em1")
        || mdl.starts_with("eg1")
    {
        ModemVendor::Quectel
    } else if mfr.contains("fibocom")
        || mdl.starts_with("fm190")
        || mdl.starts_with("fg190")
        || mdl.starts_with("fm160")
        || mdl.starts_with("fm150")
        || mdl.starts_with("fg160")
    {
        ModemVendor::Fibocom
    } else {
        ModemVendor::Generic
    }
}

/// Vendor-neutral capability descriptor exposed via `GET /api/v1/cellular/capabilities`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ModemCapabilities {
    pub vendor: ModemVendor,
    pub model: String,
    pub firmware_rev: String,
    pub imei: String,
    pub supported_lte_bands: Vec<u16>,
    pub supported_nr5g_bands: Vec<u16>,
    pub supports_cell_lock: bool,
    pub supports_qnwcfg: bool,
    pub supports_pdc_mbn: bool,
    pub supports_ab_slots: bool,
    pub at_port: Option<String>,
}

/// Thin vendor HAL for modem capability reporting and multi-CC CA AT parsing.
pub trait ModemVendorHal: Send + Sync {
    fn vendor(&self) -> ModemVendor;

    fn supports_cell_lock(&self) -> bool;

    fn supports_qnwcfg(&self) -> bool;

    /// Event-driven vendor AT command to query full multi-CC carrier aggregation state
    /// (`AT+QCAINFO` on Quectel, `AT+GTCCINFO?` on Fibocom, `None` on generic QMI-only).
    fn ca_query_command(&self) -> Option<&'static str> {
        None
    }

    /// Parse the response of [`Self::ca_query_command`] into [`crate::parsers::CarrierComponent`]s.
    fn parse_ca_response(&self, _resp: &str) -> Vec<crate::parsers::CarrierComponent> {
        Vec::new()
    }

    /// Build a [`ModemCapabilities`] summary from live QMI DMS + system probes.
    #[allow(clippy::too_many_arguments)]
    fn capabilities(
        &self,
        model: &str,
        firmware_rev: &str,
        imei: &str,
        supported_lte_bands: Vec<u16>,
        supported_nr5g_bands: Vec<u16>,
        supports_pdc_mbn: bool,
        supports_ab_slots: bool,
        at_port: Option<String>,
    ) -> ModemCapabilities {
        ModemCapabilities {
            vendor: self.vendor(),
            model: model.to_string(),
            firmware_rev: firmware_rev.to_string(),
            imei: imei.to_string(),
            supported_lte_bands,
            supported_nr5g_bands,
            supports_cell_lock: self.supports_cell_lock(),
            supports_qnwcfg: self.supports_qnwcfg(),
            supports_pdc_mbn,
            supports_ab_slots,
            at_port,
        }
    }
}

/// Instantiate the matching [`ModemVendorHal`] from `QMI_DMS` manufacturer & model.
pub fn select_vendor_hal(manufacturer: &str, model: &str) -> Box<dyn ModemVendorHal> {
    match detect_vendor(manufacturer, model) {
        ModemVendor::Quectel => Box::new(QuectelHal),
        ModemVendor::Fibocom => Box::new(FibocomHal),
        ModemVendor::Generic => Box::new(GenericQmiHal),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probes_at_port_in_priority_order_and_respects_env_override() {
        assert_eq!(
            probe_at_port_with(Some("/dev/ttyUSB9"), |_| false).as_deref(),
            Some("/dev/ttyUSB9")
        );
        assert_eq!(
            probe_at_port_with(None, |p| p == "/dev/wwan0at0" || p == "/dev/ttyUSB2").as_deref(),
            Some("/dev/wwan0at0")
        );
        assert_eq!(
            probe_at_port_with(None, |p| p == "/dev/smd11" || p == "/dev/smd7").as_deref(),
            Some("/dev/smd11")
        );
        assert_eq!(probe_at_port_with(None, |_| false), None);
    }

    #[test]
    fn detects_vendor_from_qmi_dms_strings() {
        assert_eq!(detect_vendor("Quectel", "RM551E-GL"), ModemVendor::Quectel);
        assert_eq!(detect_vendor("", "RM520N-GL"), ModemVendor::Quectel);
        assert_eq!(detect_vendor("Fibocom Wireless Inc.", "FM190W-GL"), ModemVendor::Fibocom);
        assert_eq!(detect_vendor("", "FM160"), ModemVendor::Fibocom);
        assert_eq!(detect_vendor("Sierra Wireless", "EM9291"), ModemVendor::Generic);
    }

    #[test]
    fn capabilities_serializes_camel_case_json() {
        let hal = select_vendor_hal("Quectel", "RM551E-GL");
        let caps = hal.capabilities(
            "RM551E-GL",
            "RM551EGL00AAR02A02M8G",
            "860123456789012",
            vec![2, 12, 41, 66, 71],
            vec![25, 41, 66, 71, 77],
            true,
            true,
            Some("/dev/smd11".into()),
        );
        let v = serde_json::to_value(&caps).unwrap();
        assert_eq!(v["vendor"], "quectel");
        assert_eq!(v["supportsCellLock"], true);
        assert_eq!(v["supportsQnwcfg"], true);
        assert_eq!(v["supportsPdcMbn"], true);
        assert_eq!(v["supportsAbSlots"], true);
        assert_eq!(v["atPort"], "/dev/smd11");
    }
}
