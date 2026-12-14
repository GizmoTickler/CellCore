//! Vendor-neutral pure-QMI HAL fallback for any Qualcomm SDX/MDM modem whose
//! vendor AT extensions are unknown or absent.

use super::{ModemVendor, ModemVendorHal};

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
        assert!(hal.ca_query_command().is_none());
        assert!(hal.parse_ca_response("+QCAINFO: \"PCC\",501390,12,\"NR5G BAND 41\",589").is_empty());
    }
}
