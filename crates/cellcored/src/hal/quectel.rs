//! Quectel (`RM551E-GL`, `RM550V`, `RM520N-GL`) vendor HAL implementation.

use super::{CellLockCommandSpec, ModemVendor, ModemVendorHal, RatLockMode};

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

    fn cell_lock_commands(&self, spec: &CellLockCommandSpec) -> Result<Vec<String>, String> {
        let rat = spec.rat.trim().to_ascii_uppercase();
        if rat == "LTE" || rat == "4G" {
            let save = if spec.persistent { ",1" } else { "" };
            Ok(vec![format!(
                "AT+QNWLOCK=\"common/4g\",1,{},{}{save}",
                spec.arfcn, spec.pci
            )])
        } else if rat == "NR5G" || rat == "NR5G-SA" || rat == "5G" {
            let scs = spec.scs_khz.unwrap_or(30);
            let band = spec
                .band
                .ok_or_else(|| "Quectel 5G cell lock requires explicit NR band number".to_string())?;
            let save = if spec.persistent { ",1" } else { "" };
            Ok(vec![format!(
                "AT+QNWLOCK=\"common/5g\",{},{},{},{}{save}",
                spec.pci, spec.arfcn, scs, band
            )])
        } else {
            Err(format!("unsupported cell lock RAT '{rat}' for Quectel"))
        }
    }

    fn cell_unlock_commands(&self, rat: &str) -> Result<Vec<String>, String> {
        match rat.trim().to_ascii_uppercase().as_str() {
            "LTE" | "4G" => Ok(vec!["AT+QNWLOCK=\"common/4g\",0".into()]),
            "NR5G" | "NR5G-SA" | "5G" => Ok(vec!["AT+QNWLOCK=\"common/5g\",0".into()]),
            "ALL" | "" => Ok(vec![
                "AT+QNWLOCK=\"common/4g\",0".into(),
                "AT+QNWLOCK=\"common/5g\",0".into(),
            ]),
            other => Err(format!("unsupported cell unlock RAT '{other}' for Quectel")),
        }
    }

    fn rat_mode_commands(&self, mode: RatLockMode) -> Result<Vec<String>, String> {
        let val = match mode {
            RatLockMode::Auto => "AUTO",
            RatLockMode::LteOnly => "LTE",
            RatLockMode::Nr5gSaOnly => "NR5G",
            RatLockMode::Nr5gNsaLte => "LTE:NR5G",
        };
        Ok(vec![format!("AT+QNWPREFCFG=\"mode_pref\",{val}")])
    }

    fn qnwcfg_command(&self, key: &str, value: Option<&str>) -> Option<String> {
        let k = key.trim();
        if k.is_empty() {
            return None;
        }
        match value {
            Some(v) => Some(format!("AT+QNWCFG=\"{k}\",{v}")),
            None => Some(format!("AT+QNWCFG=\"{k}\"")),
        }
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
    fn quectel_hal_builds_4g_5g_cell_lock_rat_and_qnwcfg() {
        let hal = QuectelHal;
        assert!(hal.supports_cell_lock());
        assert!(hal.supports_qnwcfg());

        let lte_lock = hal
            .cell_lock_commands(&CellLockCommandSpec {
                rat: "LTE".into(),
                pci: 120,
                arfcn: 66786,
                scs_khz: None,
                band: None,
                persistent: true,
            })
            .unwrap();
        assert_eq!(lte_lock, vec!["AT+QNWLOCK=\"common/4g\",1,66786,120,1"]);

        let nr_lock = hal
            .cell_lock_commands(&CellLockCommandSpec {
                rat: "NR5G".into(),
                pci: 589,
                arfcn: 521310,
                scs_khz: Some(30),
                band: Some(41),
                persistent: true,
            })
            .unwrap();
        assert_eq!(nr_lock, vec!["AT+QNWLOCK=\"common/5g\",589,521310,30,41,1"]);

        assert_eq!(
            hal.cell_unlock_commands("ALL").unwrap(),
            vec!["AT+QNWLOCK=\"common/4g\",0", "AT+QNWLOCK=\"common/5g\",0"]
        );
        assert_eq!(
            hal.rat_mode_commands(RatLockMode::Nr5gNsaLte).unwrap(),
            vec!["AT+QNWPREFCFG=\"mode_pref\",LTE:NR5G"]
        );
        assert_eq!(
            hal.qnwcfg_command("event_a3_offset", Some("0")).as_deref(),
            Some("AT+QNWCFG=\"event_a3_offset\",0")
        );
        assert_eq!(hal.ca_query_command(), Some("AT+QCAINFO"));
    }
}
