//! Quectel (`RM551E-GL`, `RM550V`, `RM520N-GL`) vendor HAL implementation.

use super::{ModemVendor, ModemVendorHal};

#[derive(Debug, Default, Clone, Copy)]
pub struct QuectelHal;

impl ModemVendorHal for QuectelHal {
    fn vendor(&self) -> ModemVendor {
        ModemVendor::Quectel
    }

    fn supports_cell_lock(&self) -> bool {
        true
    }

    fn supports_qnwcfg(&self) -> bool {
        true
    }

    fn ca_query_command(&self) -> Option<&'static str> {
        Some("AT+QCAINFO")
    }

    fn parse_ca_response(&self, resp: &str) -> Vec<crate::parsers::CarrierComponent> {
        crate::parsers::parse_carrier_aggregation(resp)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quectel_hal_reports_capabilities_and_ca_query() {
        let hal = QuectelHal;
        assert_eq!(hal.vendor(), ModemVendor::Quectel);
        assert!(hal.supports_cell_lock());
        assert!(hal.supports_qnwcfg());
        assert_eq!(hal.ca_query_command(), Some("AT+QCAINFO"));
    }
}
