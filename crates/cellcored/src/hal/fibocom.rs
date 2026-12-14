//! Fibocom (`FM190W-GL`, `FG190W`, `FM160`) vendor HAL implementation.

use super::{ModemVendor, ModemVendorHal};

#[derive(Debug, Default, Clone, Copy)]
pub struct FibocomHal;

impl ModemVendorHal for FibocomHal {
    fn vendor(&self) -> ModemVendor {
        ModemVendor::Fibocom
    }

    fn supports_cell_lock(&self) -> bool {
        true
    }

    fn supports_qnwcfg(&self) -> bool {
        false
    }

    fn ca_query_command(&self) -> Option<&'static str> {
        Some("AT+GTCCINFO?")
    }

    fn parse_ca_response(&self, resp: &str) -> Vec<crate::parsers::CarrierComponent> {
        crate::parsers::parse_fibocom_gtccinfo_carriers(resp)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fibocom_hal_reports_capabilities_and_ca_query() {
        let hal = FibocomHal;
        assert_eq!(hal.vendor(), ModemVendor::Fibocom);
        assert!(hal.supports_cell_lock());
        assert!(!hal.supports_qnwcfg());
        assert_eq!(hal.ca_query_command(), Some("AT+GTCCINFO?"));
    }
}
