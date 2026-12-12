//! Fibocom (`FM190W-GL`, `FG190W`, `FM160`) vendor HAL implementation.

use super::{CellLockCommandSpec, ModemVendor, ModemVendorHal, RatLockMode};

#[derive(Debug, Default, Clone, Copy)]
pub struct FibocomHal;

impl FibocomHal {
    /// Build a Fibocom `AT+GTACT` band/RAT configuration command.
    pub fn gtact_command(rat_code: u8, lte_bands: &[u16], nr_bands: &[u16]) -> String {
        let mut parts: Vec<String> = vec![rat_code.to_string(), "".into(), "".into()];
        for &b in lte_bands {
            parts.push(format!("{}", 100 + b));
        }
        for &b in nr_bands {
            parts.push(format!("{}", 500 + b));
        }
        format!("AT+GTACT={}", parts.join(","))
    }
}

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

    fn cell_lock_commands(&self, spec: &CellLockCommandSpec) -> Result<Vec<String>, String> {
        let rat = spec.rat.trim().to_ascii_uppercase();
        if rat == "LTE" || rat == "4G" {
            // Fibocom AT+GTCELLLOCK=1,0,<type:0=EARFCN+PCI>,<earfcn>,<pci>
            Ok(vec![format!(
                "AT+GTCELLLOCK=1,0,0,{},{}",
                spec.arfcn, spec.pci
            )])
        } else if rat == "NR5G" || rat == "NR5G-SA" || rat == "5G" {
            // Fibocom AT+GTCELLLOCK=1,1,<type:0=ARFCN+PCI>,<arfcn>,<pci>,<scs_idx>
            let scs_idx = match spec.scs_khz.unwrap_or(30) {
                15 => 0,
                30 => 1,
                60 => 2,
                120 => 3,
                _ => 1,
            };
            Ok(vec![format!(
                "AT+GTCELLLOCK=1,1,0,{},{},{scs_idx}",
                spec.arfcn, spec.pci
            )])
        } else {
            Err(format!("unsupported cell lock RAT '{rat}' for Fibocom"))
        }
    }

    fn cell_unlock_commands(&self, rat: &str) -> Result<Vec<String>, String> {
        match rat.trim().to_ascii_uppercase().as_str() {
            "LTE" | "4G" => Ok(vec!["AT+GTCELLLOCK=0,0".into()]),
            "NR5G" | "NR5G-SA" | "5G" => Ok(vec!["AT+GTCELLLOCK=0,1".into()]),
            "ALL" | "" => Ok(vec![
                "AT+GTCELLLOCK=0,0".into(),
                "AT+GTCELLLOCK=0,1".into(),
            ]),
            other => Err(format!("unsupported cell unlock RAT '{other}' for Fibocom")),
        }
    }

    fn rat_mode_commands(&self, mode: RatLockMode) -> Result<Vec<String>, String> {
        // Fibocom AT+GTRAT=<rat>: 10 = AUTO, 3 = LTE, 14 = NR5G-SA, 17 = LTE+NR5G
        let code = match mode {
            RatLockMode::Auto => 10,
            RatLockMode::LteOnly => 3,
            RatLockMode::Nr5gSaOnly => 14,
            RatLockMode::Nr5gNsaLte => 17,
        };
        Ok(vec![format!("AT+GTRAT={code}")])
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
    fn fibocom_hal_builds_cell_lock_gtrats_and_gtact() {
        let hal = FibocomHal;
        assert!(hal.supports_cell_lock());
        assert!(!hal.supports_qnwcfg());

        let lte_lock = hal
            .cell_lock_commands(&CellLockCommandSpec {
                rat: "LTE".into(),
                pci: 204,
                arfcn: 1950,
                scs_khz: None,
                band: None,
                persistent: false,
            })
            .unwrap();
        assert_eq!(lte_lock, vec!["AT+GTCELLLOCK=1,0,0,1950,204"]);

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
        assert_eq!(nr_lock, vec!["AT+GTCELLLOCK=1,1,0,521310,589,1"]);

        assert_eq!(
            hal.cell_unlock_commands("NR5G").unwrap(),
            vec!["AT+GTCELLLOCK=0,1"]
        );
        assert_eq!(
            hal.rat_mode_commands(RatLockMode::Nr5gSaOnly).unwrap(),
            vec!["AT+GTRAT=14"]
        );
        assert_eq!(
            FibocomHal::gtact_command(17, &[2, 66], &[41, 71]),
            "AT+GTACT=17,,,102,166,541,571"
        );
        assert_eq!(hal.ca_query_command(), Some("AT+GTCCINFO?"));
    }
}
