//! Vendor-neutral pure-QMI HAL fallback for any Qualcomm SDX/MDM modem whose
//! vendor AT extensions are unknown or absent.

use super::{CellLockCommandSpec, ModemVendor, ModemVendorHal, RatLockMode};

#[derive(Debug, Default, Clone, Copy)]
pub struct GenericQmiHal;

impl ModemVendorHal for GenericQmiHal {
    fn vendor(&self) -> ModemVendor {
        ModemVendor::Generic
    }

    fn supports_cell_lock(&self) -> bool {
        false
    }

    fn supports_qnwcfg(&self) -> bool {
        false
    }

    fn cell_lock_commands(&self, _spec: &CellLockCommandSpec) -> Result<Vec<String>, String> {
        Err("PCI/ARFCN cell lock is not supported on generic QMI-only modems".into())
    }

    fn cell_unlock_commands(&self, _rat: &str) -> Result<Vec<String>, String> {
        Err("PCI/ARFCN cell unlock is not supported on generic QMI-only modems".into())
    }

    fn rat_mode_commands(&self, _mode: RatLockMode) -> Result<Vec<String>, String> {
        Err("use QMI NAS_SET_SYSTEM_SELECTION_PREFERENCE on generic QMI-only modems".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generic_qmi_hal_reports_unsupported_vendor_at_cleanly() {
        let hal = GenericQmiHal;
        assert_eq!(hal.vendor(), ModemVendor::Generic);
        assert!(!hal.supports_cell_lock());
        assert!(!hal.supports_qnwcfg());
        assert!(hal.qnwcfg_command("nr5g_mimo_info", None).is_none());
        assert!(hal.ca_query_command().is_none());
        assert!(hal.parse_ca_response("+QCAINFO: \"PCC\",501390,12,\"NR5G BAND 41\",589").is_empty());
        assert!(hal.cell_unlock_commands("ALL").is_err());
        assert!(hal.rat_mode_commands(RatLockMode::Auto).is_err());
    }
}
