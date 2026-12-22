//! QMI Network Access Service (`NAS`, `0x03`) client helpers and indication parsers.

use std::{
    collections::HashMap,
    sync::{OnceLock, RwLock},
    time::Duration,
};

use serde::Serialize;

use super::{
    QmiClient, QmiError,
    codec::{TlvWriter, check_result_tlv, find_tlv, read_u8, read_u16_le, read_u32_le, read_u64_le},
};

pub const NAS_INDICATION_REGISTER: u16 = 0x0003;
pub const NAS_PERFORM_NETWORK_SCAN: u16 = 0x0021;
pub const NAS_GET_SERVING_SYSTEM: u16 = 0x0024;
#[allow(dead_code)]
pub const NAS_SERVING_SYSTEM_IND: u16 = 0x0024;
pub const NAS_GET_RF_BAND_INFO: u16 = 0x0031;
pub const NAS_SET_SYSTEM_SELECTION_PREFERENCE: u16 = 0x0033;
pub const NAS_GET_SYSTEM_SELECTION_PREFERENCE: u16 = 0x0034;
pub const NAS_GET_CELL_LOCATION_INFO: u16 = 0x0043;
pub const NAS_GET_SYS_INFO: u16 = 0x004D;
pub const NAS_SYS_INFO_IND: u16 = 0x004E;
pub const NAS_GET_SIGNAL_INFO: u16 = 0x004F;
pub const NAS_SIG_INFO_IND: u16 = 0x0051;
pub const NAS_RF_BAND_INFO_IND: u16 = 0x0066;
pub const NAS_LTE_CPHY_CA_IND: u16 = 0x0080;
pub const NAS_GET_TX_RX_INFO: u16 = 0x005A;
pub const NAS_CONFIG_SIG_INFO2: u16 = 0x006C;
pub const NAS_GET_LTE_CPHY_CA_INFO: u16 = 0x00AC;
pub const NAS_GET_RRC_STATE: u16 = 0x00D2;
pub const NAS_GET_CQI_INFO: u16 = 0x0133;

pub const RADIO_IF_LTE: u8 = 0x08;
pub const RADIO_IF_NR5G: u8 = 0x0C;

/// Mode preference bitmask bits for `QMI_NAS_{GET,SET}_SYSTEM_SELECTION_PREFERENCE` (TLV `0x11`).
pub const MODE_PREF_GSM: u16 = 0x0004;
pub const MODE_PREF_UMTS: u16 = 0x0008;
pub const MODE_PREF_LTE: u16 = 0x0010;
pub const MODE_PREF_NR5G: u16 = 0x0040;

/// Decode a canonical `libqmi` `QmiNasActiveBand` enum value into `(prefix, 3GPP band number)`.
///
/// Covers all canonical E-UTRA (LTE, `120..=168`) and 5G NR (`250..=316`) enum values
/// from `libqmi` `qmi-enums-nas.h`. For example, `259 -> Some(("n", 41))` (`n41`),
/// `161 -> Some(("B", 66))` (`B66`), `268 -> Some(("n", 77))` (`n77`).
pub fn decode_active_band(raw: u16) -> Option<(&'static str, u16)> {
    match raw {
        // Canonical libqmi QMI_NAS_ACTIVE_BAND_EUTRAN_* (120..=168)
        120 => Some(("B", 1)),
        121 => Some(("B", 2)),
        122 => Some(("B", 3)),
        123 => Some(("B", 4)),
        124 => Some(("B", 5)),
        125 => Some(("B", 6)),
        126 => Some(("B", 7)),
        127 => Some(("B", 8)),
        128 => Some(("B", 9)),
        129 => Some(("B", 10)),
        130 => Some(("B", 11)),
        131 => Some(("B", 12)),
        132 => Some(("B", 13)),
        133 => Some(("B", 14)),
        134 => Some(("B", 17)),
        135 => Some(("B", 33)),
        136 => Some(("B", 34)),
        137 => Some(("B", 35)),
        138 => Some(("B", 36)),
        139 => Some(("B", 37)),
        140 => Some(("B", 38)),
        141 => Some(("B", 39)),
        142 => Some(("B", 40)),
        143 => Some(("B", 18)),
        144 => Some(("B", 19)),
        145 => Some(("B", 20)),
        146 => Some(("B", 21)),
        147 => Some(("B", 24)),
        148 => Some(("B", 25)),
        149 => Some(("B", 41)),
        150 => Some(("B", 42)),
        151 => Some(("B", 43)),
        152 => Some(("B", 23)),
        153 => Some(("B", 26)),
        154 => Some(("B", 32)),
        155 => Some(("B", 125)),
        156 => Some(("B", 126)),
        157 => Some(("B", 127)),
        158 => Some(("B", 28)),
        159 => Some(("B", 29)),
        160 => Some(("B", 30)),
        161 => Some(("B", 66)),
        162 => Some(("B", 250)),
        163 => Some(("B", 46)),
        164 => Some(("B", 27)),
        165 => Some(("B", 31)),
        166 => Some(("B", 47)),
        167 => Some(("B", 48)),
        168 => Some(("B", 71)),
        // Extended Qualcomm E-UTRA enum values beyond 168
        169 => Some(("B", 70)),
        170 => Some(("B", 65)),
        171 => Some(("B", 67)),
        172 => Some(("B", 68)),
        173 => Some(("B", 69)),
        174 => Some(("B", 72)),
        175 => Some(("B", 73)),
        176 => Some(("B", 74)),
        177 => Some(("B", 75)),
        178 => Some(("B", 76)),
        179 => Some(("B", 85)),
        180 => Some(("B", 87)),
        181 => Some(("B", 88)),

        // Canonical libqmi QMI_NAS_ACTIVE_BAND_NR5G_* (250..=316)
        250 => Some(("n", 1)),
        251 => Some(("n", 2)),
        252 => Some(("n", 3)),
        253 => Some(("n", 5)),
        254 => Some(("n", 7)),
        255 => Some(("n", 8)),
        256 => Some(("n", 20)),
        257 => Some(("n", 28)),
        258 => Some(("n", 38)),
        259 => Some(("n", 41)),
        260 => Some(("n", 50)),
        261 => Some(("n", 51)),
        262 => Some(("n", 66)),
        263 => Some(("n", 70)),
        264 => Some(("n", 71)),
        265 => Some(("n", 74)),
        266 => Some(("n", 75)),
        267 => Some(("n", 76)),
        268 => Some(("n", 77)),
        269 => Some(("n", 78)),
        270 => Some(("n", 79)),
        271 => Some(("n", 80)),
        272 => Some(("n", 81)),
        273 => Some(("n", 82)),
        274 => Some(("n", 83)),
        275 => Some(("n", 84)),
        276 => Some(("n", 85)),
        277 => Some(("n", 257)),
        278 => Some(("n", 258)),
        279 => Some(("n", 259)),
        280 => Some(("n", 260)),
        281 => Some(("n", 261)),
        282 => Some(("n", 12)),
        283 => Some(("n", 25)),
        284 => Some(("n", 34)),
        285 => Some(("n", 39)),
        286 => Some(("n", 40)),
        287 => Some(("n", 65)),
        288 => Some(("n", 86)),
        289 => Some(("n", 48)),
        290 => Some(("n", 14)),
        291 => Some(("n", 13)),
        292 => Some(("n", 18)),
        293 => Some(("n", 26)),
        294 => Some(("n", 30)),
        295 => Some(("n", 29)),
        296 => Some(("n", 53)),
        297 => Some(("n", 46)),
        298 => Some(("n", 91)),
        299 => Some(("n", 92)),
        300 => Some(("n", 93)),
        301 => Some(("n", 94)),
        315 => Some(("n", 100)),
        316 => Some(("n", 101)),
        _ => None,
    }
}

/// Format a QMI NAS active band enum (or direct 3GPP band number on firmware quirks)
/// as a human-readable band label (`"n41"`, `"B66"`, `"n77"`, etc.).
pub fn decode_active_band_label(radio_if: u8, raw: u16) -> String {
    if let Some((prefix, num)) = decode_active_band(raw) {
        return format!("{prefix}{num}");
    }
    match radio_if {
        RADIO_IF_NR5G => format!("n{raw}"),
        RADIO_IF_LTE => format!("B{raw}"),
        _ => format!("{raw}"),
    }
}

/// Decode `QmiNasDLBandwidth` enum value (TLV `0x12` of `NAS_GET_RF_BAND_INFO`)
/// into MHz. Also accepts direct MHz values (`>= 25`) when reported verbatim.
pub fn decode_dl_bandwidth_mhz(raw: u32) -> Option<f64> {
    match raw {
        0 => Some(1.4),
        1 => Some(3.0),
        2 => Some(5.0),
        3 => Some(10.0),
        4 => Some(15.0),
        5 => Some(20.0),
        6 => Some(5.0),
        7 => Some(10.0),
        8 => Some(15.0),
        9 => Some(20.0),
        10 => Some(25.0),
        11 => Some(30.0),
        12 => Some(40.0),
        13 => Some(50.0),
        14 => Some(60.0),
        15 => Some(80.0),
        16 => Some(90.0),
        17 => Some(100.0),
        18 => Some(200.0),
        19 => Some(400.0),
        20 => Some(0.2),
        21 => Some(1.6),
        22 => Some(5.0),
        25 | 30 | 35 | 40 | 45 | 50 | 60 | 70 | 80 | 90 | 100 | 200 | 400 => Some(f64::from(raw)),
        _ => None,
    }
}

/// Split a 36-bit 5G NR Global Cell Identity (NCI) into `(gNB ID, sector/cell ID)`.
/// `gnb_id_bits` is clamped to `22..=32` (3GPP TS 38.300; default `28` bits -> 8-bit sector ID).
pub fn decode_nr_nci(global_cell_id: u64, gnb_id_bits: u8) -> (u64, u32) {
    let nci = global_cell_id & ((1u64 << 36) - 1);
    let bits = gnb_id_bits.clamp(22, 32);
    let cell_bits = 36 - bits;
    let gnb_id = nci >> cell_bits;
    let sector_id = (nci & ((1u64 << cell_bits) - 1)) as u32;
    (gnb_id, sector_id)
}

/// Split a 28-bit E-UTRAN Cell Identity (ECI) into `(20-bit eNB ID, 8-bit sector ID)`.
pub fn decode_lte_eci(global_cell_id: u32) -> (u32, u8) {
    let eci = global_cell_id & 0x0FFF_FFFF;
    (eci >> 8, (eci & 0xFF) as u8)
}

/// Static MCC-MNC fallback carrier lookup used when `QMI_NAS` serving system
/// (`0x0024`) returns an empty PLMN description string.
pub fn plmn_operator_name(mcc: &str, mnc: &str) -> Option<&'static str> {
    let mcc = mcc.trim();
    let mnc = mnc.trim();
    match (mcc, mnc) {
        // United States
        ("310", "260" | "240" | "160" | "200" | "210" | "220" | "230" | "250" | "270" | "310" | "490" | "660" | "800")
        | ("311", "490")
        | ("312", "250") => Some("T-Mobile"),
        ("310", "410" | "280" | "150" | "170" | "380" | "560" | "680" | "950")
        | ("311", "180") => Some("AT&T"),
        ("313", "100") => Some("FirstNet"),
        ("311", "480" | "481" | "482" | "483" | "484" | "485" | "486" | "487" | "488" | "489")
        | ("310", "004" | "010" | "012" | "013") => Some("Verizon"),
        ("313", "340") => Some("Dish Wireless"),
        ("311", "580" | "588") => Some("UScellular"),
        // Canada
        ("302", "720") => Some("Rogers"),
        ("302", "610" | "640") => Some("Bell"),
        ("302", "220" | "221") => Some("Telus"),
        ("302", "490") => Some("Freedom Mobile"),
        // United Kingdom
        ("234", "30" | "33" | "34") => Some("EE"),
        ("234", "15") => Some("Vodafone UK"),
        ("234", "10") => Some("O2 UK"),
        ("234", "20") => Some("Three UK"),
        // Europe
        ("262", "01" | "1") => Some("Telekom"),
        ("262", "02" | "2") => Some("Vodafone"),
        ("262", "03" | "3" | "07" | "7") => Some("o2"),
        ("208", "01" | "1") => Some("Orange"),
        ("208", "10") => Some("SFR"),
        ("208", "15") => Some("Free"),
        ("208", "20") => Some("Bouygues"),
        ("204", "08" | "8") => Some("KPN"),
        ("204", "04" | "4") => Some("Vodafone NL"),
        ("204", "16") => Some("Odido"),
        ("222", "01" | "1") => Some("TIM"),
        ("222", "10") => Some("Vodafone IT"),
        ("222", "88") => Some("WindTre"),
        ("214", "01" | "1") => Some("Vodafone ES"),
        ("214", "03" | "3") => Some("Orange ES"),
        ("214", "07" | "7") => Some("Movistar"),
        ("228", "01" | "1") => Some("Swisscom"),
        ("228", "02" | "2") => Some("Sunrise"),
        ("228", "03" | "3") => Some("Salt"),
        // APAC
        ("440", "10") => Some("NTT DOCOMO"),
        ("440", "20") => Some("SoftBank"),
        ("440", "50" | "51") => Some("au"),
        ("440", "11") => Some("Rakuten"),
        ("505", "01" | "1") => Some("Telstra"),
        ("505", "02" | "2") => Some("Optus"),
        ("505", "03" | "3") => Some("Vodafone AU"),
        ("530", "01" | "1") => Some("One NZ"),
        ("530", "05" | "5") => Some("Spark"),
        ("530", "24") => Some("2degrees"),
        _ => None,
    }
}

/// Serving PLMN identity returned by `QMI_NAS_GET_SERVING_SYSTEM` (`0x0024`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ServingSystemPlmn {
    pub mcc: u16,
    pub mnc: u16,
    pub mnc_3_digits: bool,
    pub description: String,
}

impl ServingSystemPlmn {
    pub fn mcc_str(&self) -> String {
        if self.mcc == 0 {
            String::new()
        } else {
            format!("{:03}", self.mcc)
        }
    }

    pub fn mnc_str(&self) -> String {
        if self.mcc == 0 {
            String::new()
        } else if self.mnc_3_digits || self.mnc >= 100 {
            format!("{:03}", self.mnc)
        } else {
            format!("{:02}", self.mnc)
        }
    }

    pub fn resolved_operator(&self) -> Option<String> {
        let desc = self.description.trim();
        if !desc.is_empty() {
            return Some(desc.to_string());
        }
        let mcc = self.mcc_str();
        let mnc = self.mnc_str();
        if mcc.is_empty() {
            return None;
        }
        plmn_operator_name(&mcc, &mnc)
            .map(str::to_string)
            .or_else(|| Some(format!("PLMN {mcc}-{mnc}")))
    }
}

/// Parse `QMI_NAS_GET_SERVING_SYSTEM` (`0x0024`) TLV `0x12` (`current_plmn`)
/// and optional TLV `0x1D` (`mnc_includes_pcs_digit`).
pub fn parse_serving_system_plmn_tlvs(tlvs: &[(u8, Vec<u8>)]) -> Option<ServingSystemPlmn> {
    let raw = find_tlv(tlvs, 0x12)?;
    if raw.len() < 5 {
        return None;
    }
    let mcc = u16::from_le_bytes([raw[0], raw[1]]);
    let mnc = u16::from_le_bytes([raw[2], raw[3]]);
    if mcc == 0 || mcc == 0xFFFF {
        return None;
    }
    let desc_len = raw[4] as usize;
    let desc_end = (5 + desc_len).min(raw.len());
    let description = String::from_utf8_lossy(&raw[5..desc_end])
        .trim_end_matches('\0')
        .trim()
        .to_string();
    // TLV 0x1D (current_plmn_name / mnc_includes_pcs_digit): first byte or byte 2 indicates 3-digit MNC.
    let mnc_3_digits = find_tlv(tlvs, 0x1D)
        .and_then(|v| match v.len() {
            1 => Some(v[0] != 0),
            n if n >= 3 => Some(v[2] != 0),
            _ => None,
        })
        .unwrap_or(mnc >= 100);
    Some(ServingSystemPlmn {
        mcc,
        mnc,
        mnc_3_digits,
        description,
    })
}

pub async fn get_serving_system_plmn(client: &dyn QmiClient) -> Result<Option<ServingSystemPlmn>, QmiError> {
    let tlvs = client
        .rpc(NAS_GET_SERVING_SYSTEM, Vec::new(), Duration::from_secs(3))
        .await?;
    match check_result_tlv(&tlvs) {
        Ok(()) => Ok(parse_serving_system_plmn_tlvs(&tlvs)),
        Err(QmiError::Protocol { .. }) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Decode a 3-byte 3GPP BCD-encoded PLMN (`[mcc2|mcc1, mnc3|mcc3, mnc2|mnc1]`) into `(mcc, mnc)`.
pub fn decode_bcd_plmn(plmn: [u8; 3]) -> (String, String) {
    let d = |n: u8| -> Option<char> {
        (n <= 9).then(|| char::from(b'0' + n))
    };
    let mut mcc = String::with_capacity(3);
    for nib in [plmn[0] & 0x0F, plmn[0] >> 4, plmn[1] & 0x0F] {
        if let Some(c) = d(nib) {
            mcc.push(c);
        }
    }
    let mut mnc = String::with_capacity(3);
    for nib in [plmn[2] & 0x0F, plmn[2] >> 4] {
        if let Some(c) = d(nib) {
            mnc.push(c);
        }
    }
    let mnc3 = plmn[1] >> 4;
    if let Some(c) = d(mnc3) {
        mnc.push(c);
    }
    (mcc, mnc)
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SysInfoSnapshot {
    pub lte_srv_status: Option<u8>,
    pub lte_ps_attached: bool,
    pub nr5g_srv_status: Option<u8>,
    pub nr5g_ps_attached: bool,
    pub endc_available: Option<bool>,
    pub restrict_dcnr: Option<bool>,
    pub registered: bool,
    pub rat: &'static str,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SignalInfoSnapshot {
    pub lte_rssi_dbm: Option<i8>,
    pub lte_rsrq_db: Option<i8>,
    pub lte_rsrp_dbm: Option<i16>,
    pub lte_snr_db: Option<f32>,
    pub nr5g_rsrp_dbm: Option<i16>,
    pub nr5g_rsrq_db: Option<i16>,
    pub nr5g_snr_db: Option<f32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RfBandEntry {
    pub radio_if: u8,
    pub band: u16,
    pub arfcn: u32,
    pub bandwidth_raw: Option<u32>,
}

impl RfBandEntry {
    /// Human-readable 3GPP band label (`"n41"`, `"B66"`, etc.) decoded via canonical `QmiNasActiveBand`.
    pub fn band_label(&self) -> String {
        decode_active_band_label(self.radio_if, self.band)
    }

    /// 3GPP band number (`41` for `259`, `66` for `161`, etc.).
    pub fn band_number(&self) -> Option<u16> {
        decode_active_band(self.band)
            .map(|(_, num)| num)
            .or_else(|| (self.band > 0).then_some(self.band))
    }

    /// Decoded downlink channel bandwidth in MHz.
    pub fn bandwidth_mhz(&self) -> Option<f64> {
        self.bandwidth_raw.and_then(decode_dl_bandwidth_mhz)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LteNeighborCell {
    pub pci: u16,
    pub earfcn: u32,
    pub rsrp_dbm: Option<f32>,
    pub rsrq_db: Option<f32>,
    pub rssi_dbm: Option<f32>,
    pub srxlev: Option<i16>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LteCaSccInfo {
    pub pci: u16,
    pub earfcn: u32,
    pub band: u16,
    /// `0` = deconfigured, `1` = configured/deactivated, `2` = activated.
    pub state: u8,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LteCellLocation {
    pub ue_in_idle: bool,
    pub plmn: [u8; 3],
    pub tac: u16,
    pub global_cell_id: u32,
    pub earfcn: u32,
    pub pci: u16,
    pub band: Option<u16>,
    pub timing_advance: Option<u32>,
    pub sccs: Vec<LteCaSccInfo>,
    pub intra_neighbors: Vec<LteNeighborCell>,
    pub inter_neighbors: Vec<LteNeighborCell>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Nr5gNeighborCell {
    pub pci: u16,
    pub nr_arfcn: u32,
    pub rsrp_dbm: Option<f32>,
    pub rsrq_db: Option<f32>,
    pub sinr_db: Option<f32>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Nr5gCellLocation {
    pub plmn: [u8; 3],
    pub tac: u32,
    pub global_cell_id: u64,
    pub pci: u16,
    pub nr_arfcn: u32,
    pub band: Option<u16>,
    pub ssb_index: Option<u8>,
    pub rsrp_dbm: Option<f32>,
    pub rsrq_db: Option<f32>,
    pub sinr_db: Option<f32>,
    pub neighbors: Vec<Nr5gNeighborCell>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CellLocationInfo {
    pub lte: Option<LteCellLocation>,
    pub nr5g: Option<Nr5gCellLocation>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RxChainInfo {
    pub chain: u8,
    pub tuned: bool,
    pub rssi_dbm: Option<f32>,
    pub rsrp_dbm: Option<f32>,
    pub rsrq_db: Option<f32>,
    pub sinr_db: Option<f32>,
    pub ecio_db: Option<f32>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TxRxInfo {
    pub radio_if: u8,
    pub rx_chains: [Option<RxChainInfo>; 4],
    pub in_traffic: bool,
    pub tx_power_dbm: Option<f32>,
}

fn parse_ps_domain(tlv: &[u8]) -> bool {
    // LTE / NR5G sys_info common prefix: [srv_domain_valid: u8, srv_domain: u8, ...]
    tlv.len() >= 2 && tlv[0] == 1 && (tlv[1] & 0x02) != 0
}

pub fn parse_sys_info_tlvs(tlvs: &[(u8, Vec<u8>)]) -> SysInfoSnapshot {
    let lte_srv_status = find_tlv(tlvs, 0x14).and_then(|v| v.first().copied());
    let nr5g_srv_status = find_tlv(tlvs, 0x4A).and_then(|v| v.first().copied());
    let lte_ps_attached = find_tlv(tlvs, 0x19).is_some_and(parse_ps_domain);
    let nr5g_ps_attached = find_tlv(tlvs, 0x4B).is_some_and(parse_ps_domain);
    let endc_available = read_u8(tlvs, 0x4E).map(|v| v != 0);
    let restrict_dcnr = read_u8(tlvs, 0x4F).map(|v| v != 0);

    let lte_ok = lte_srv_status == Some(2) && lte_ps_attached;
    let nr_ok = nr5g_srv_status == Some(2) && nr5g_ps_attached;
    let registered = lte_ok || nr_ok;
    let rat = match (lte_ok, nr_ok, endc_available.unwrap_or(false)) {
        (true, true, _) => "NR5G-NSA+SA",
        (false, true, _) => "NR5G-SA",
        (true, false, true) => "NR5G-NSA",
        (true, false, false) => "LTE",
        _ => "none",
    };

    SysInfoSnapshot {
        lte_srv_status,
        lte_ps_attached,
        nr5g_srv_status,
        nr5g_ps_attached,
        endc_available,
        restrict_dcnr,
        registered,
        rat,
    }
}

pub fn parse_signal_info_tlvs(tlvs: &[(u8, Vec<u8>)]) -> SignalInfoSnapshot {
    let mut out = SignalInfoSnapshot::default();
    if let Some(lte) = find_tlv(tlvs, 0x14)
        && lte.len() >= 6
    {
        out.lte_rssi_dbm = Some(lte[0] as i8);
        out.lte_rsrq_db = Some(lte[1] as i8);
        let rsrp = i16::from_le_bytes([lte[2], lte[3]]);
        if rsrp > -32000 {
            out.lte_rsrp_dbm = Some(rsrp);
        }
        let snr = i16::from_le_bytes([lte[4], lte[5]]);
        if snr > -32000 {
            out.lte_snr_db = Some(snr as f32 / 10.0);
        }
    }
    if let Some(nr) = find_tlv(tlvs, 0x17)
        && nr.len() >= 4
    {
        let rsrp = i16::from_le_bytes([nr[0], nr[1]]);
        if rsrp > -32000 {
            out.nr5g_rsrp_dbm = Some(rsrp);
        }
        let snr = i16::from_le_bytes([nr[2], nr[3]]);
        if snr > -32000 {
            out.nr5g_snr_db = Some(snr as f32 / 10.0);
        }
    }
    if let Some(rsrq_raw) = find_tlv(tlvs, 0x18)
        && rsrq_raw.len() >= 2
    {
        let rsrq = i16::from_le_bytes([rsrq_raw[0], rsrq_raw[1]]);
        if rsrq > -32000 {
            out.nr5g_rsrq_db = Some(rsrq);
        }
    }
    out
}

fn is_known_active_band(radio_if: u8, band: u16) -> bool {
    matches!(
        (radio_if, decode_active_band(band)),
        (RADIO_IF_LTE, Some(("B", 1..=88))) | (RADIO_IF_NR5G, Some(("n", 1..=261)))
    )
}

enum ExtBandTlv {
    Entries(Vec<RfBandEntry>),
    RatBw(Vec<(u8, u32)>),
}

/// Strictly parse extended RF band/bandwidth list TLVs (`0x13`, `0x14`, `0x15`) from
/// `QMI_NAS_GET_RF_BAND_INFO` (`0x0031`). Rejects the entire TLV if ANY entry has an
/// unsupported RAT, zero ARFCN, unknown/fallback band ID, or invalid bandwidth enum.
fn parse_ext_band_list_tlv(raw: &[u8]) -> Option<ExtBandTlv> {
    if raw.len() < 2 {
        return None;
    }
    let count = raw[0] as usize;
    if !(1..=16).contains(&count) {
        return None;
    }
    if raw.len() == 1 + count * 11 {
        // [count: u8, (radio_if: u8, band: u16, arfcn: u32, bw: u32)*]
        let mut entries = Vec::with_capacity(count);
        let mut pos = 1;
        for _ in 0..count {
            let radio_if = raw[pos];
            let band = u16::from_le_bytes([raw[pos + 1], raw[pos + 2]]);
            let arfcn = u32::from_le_bytes([raw[pos + 3], raw[pos + 4], raw[pos + 5], raw[pos + 6]]);
            let bw = u32::from_le_bytes([raw[pos + 7], raw[pos + 8], raw[pos + 9], raw[pos + 10]]);
            if (radio_if != RADIO_IF_LTE && radio_if != RADIO_IF_NR5G)
                || arfcn == 0
                || !is_known_active_band(radio_if, band)
                || decode_dl_bandwidth_mhz(bw).is_none()
            {
                return None;
            }
            entries.push(RfBandEntry {
                radio_if,
                band,
                arfcn,
                bandwidth_raw: Some(bw),
            });
            pos += 11;
        }
        Some(ExtBandTlv::Entries(entries))
    } else if raw.len() == 1 + count * 7 {
        // [count: u8, (radio_if: u8, band: u16, arfcn: u32)*]
        let mut entries = Vec::with_capacity(count);
        let mut pos = 1;
        for _ in 0..count {
            let radio_if = raw[pos];
            let band = u16::from_le_bytes([raw[pos + 1], raw[pos + 2]]);
            let arfcn = u32::from_le_bytes([raw[pos + 3], raw[pos + 4], raw[pos + 5], raw[pos + 6]]);
            if (radio_if != RADIO_IF_LTE && radio_if != RADIO_IF_NR5G)
                || arfcn == 0
                || !is_known_active_band(radio_if, band)
            {
                return None;
            }
            entries.push(RfBandEntry {
                radio_if,
                band,
                arfcn,
                bandwidth_raw: None,
            });
            pos += 7;
        }
        Some(ExtBandTlv::Entries(entries))
    } else if raw.len() == 1 + count * 5 {
        // [count: u8, (radio_if: u8, bw: u32)*]
        let mut bws = Vec::with_capacity(count);
        let mut pos = 1;
        for _ in 0..count {
            let radio_if = raw[pos];
            let bw = u32::from_le_bytes([raw[pos + 1], raw[pos + 2], raw[pos + 3], raw[pos + 4]]);
            if (radio_if != RADIO_IF_LTE && radio_if != RADIO_IF_NR5G)
                || decode_dl_bandwidth_mhz(bw).is_none()
            {
                return None;
            }
            bws.push((radio_if, bw));
            pos += 5;
        }
        Some(ExtBandTlv::RatBw(bws))
    } else if raw.len() == 1 + count * 4 {
        // [count: u8, (nr5g_bw: u32)*]
        let mut bws = Vec::with_capacity(count);
        let mut pos = 1;
        for _ in 0..count {
            let bw = u32::from_le_bytes([raw[pos], raw[pos + 1], raw[pos + 2], raw[pos + 3]]);
            decode_dl_bandwidth_mhz(bw)?;
            bws.push((RADIO_IF_NR5G, bw));
            pos += 4;
        }
        Some(ExtBandTlv::RatBw(bws))
    } else {
        None
    }
}

pub fn parse_rf_band_info_tlvs(tlvs: &[(u8, Vec<u8>)]) -> Vec<RfBandEntry> {
    let mut bw_by_rat: HashMap<u8, Vec<u32>> = HashMap::new();
    let parse_rat_bw_list = |raw: &[u8], dst: &mut HashMap<u8, Vec<u32>>| {
        if raw.is_empty() {
            return;
        }
        let count = raw[0] as usize;
        let mut pos = 1;
        for _ in 0..count {
            if pos + 5 > raw.len() {
                break;
            }
            dst.entry(raw[pos]).or_default().push(u32::from_le_bytes([
                raw[pos + 1],
                raw[pos + 2],
                raw[pos + 3],
                raw[pos + 4],
            ]));
            pos += 5;
        }
    };

    if let Some(bw) = find_tlv(tlvs, 0x12) {
        parse_rat_bw_list(bw, &mut bw_by_rat);
    }

    // Extended NR5G RF bandwidth list TLVs (0x13, 0x14, 0x15) emitted by newer SDX65/X72/X75 firmware.
    let mut extra_entries: Vec<RfBandEntry> = Vec::new();
    for tag in [0x13u8, 0x14, 0x15] {
        let Some(raw) = find_tlv(tlvs, tag) else {
            continue;
        };
        match parse_ext_band_list_tlv(raw) {
            Some(ExtBandTlv::Entries(entries)) => extra_entries.extend(entries),
            Some(ExtBandTlv::RatBw(bws)) => {
                for (radio_if, bw) in bws {
                    bw_by_rat.entry(radio_if).or_default().push(bw);
                }
            }
            None => {}
        }
    }

    let mut rat_cursors: HashMap<u8, usize> = HashMap::new();
    let mut next_bw = |radio_if: u8| -> Option<u32> {
        let list = bw_by_rat.get(&radio_if)?;
        let idx = rat_cursors.entry(radio_if).or_insert(0);
        let val = list.get(*idx).or_else(|| list.last()).copied();
        *idx += 1;
        val
    };

    let mut out = Vec::new();
    if let Some(ext) = find_tlv(tlvs, 0x11)
        && !ext.is_empty()
    {
        let count = ext[0] as usize;
        let mut pos = 1;
        for _ in 0..count {
            if pos + 7 > ext.len() {
                break;
            }
            let radio_if = ext[pos];
            let band = u16::from_le_bytes([ext[pos + 1], ext[pos + 2]]);
            let arfcn = u32::from_le_bytes([ext[pos + 3], ext[pos + 4], ext[pos + 5], ext[pos + 6]]);
            let bandwidth_raw = next_bw(radio_if);
            out.push(RfBandEntry {
                radio_if,
                band,
                arfcn,
                bandwidth_raw,
            });
            pos += 7;
        }
    } else if let Some(basic) = find_tlv(tlvs, 0x01)
        && !basic.is_empty()
    {
        let count = basic[0] as usize;
        let mut pos = 1;
        for _ in 0..count {
            if pos + 5 > basic.len() {
                break;
            }
            let radio_if = basic[pos];
            let band = u16::from_le_bytes([basic[pos + 1], basic[pos + 2]]);
            let arfcn = u16::from_le_bytes([basic[pos + 3], basic[pos + 4]]) as u32;
            let bandwidth_raw = next_bw(radio_if);
            out.push(RfBandEntry {
                radio_if,
                band,
                arfcn,
                bandwidth_raw,
            });
            pos += 5;
        }
    }

    // Merge any additional entries/bandwidths discovered in extended TLVs 0x13/0x14/0x15.
    for mut entry in extra_entries {
        if entry.bandwidth_raw.is_none() {
            entry.bandwidth_raw = next_bw(entry.radio_if);
        }
        if let Some(existing) = out
            .iter_mut()
            .find(|e| e.radio_if == entry.radio_if && e.arfcn == entry.arfcn)
        {
            if existing.bandwidth_raw.is_none() {
                existing.bandwidth_raw = entry.bandwidth_raw;
            }
        } else {
            out.push(entry);
        }
    }
    out
}

#[cfg_attr(not(test), allow(dead_code))]
pub async fn register_sys_info_ind(client: &dyn QmiClient) -> Result<(), QmiError> {
    let mut w = TlvWriter::new();
    w.push_u8(0x18, 0x01);
    let tlvs = client
        .rpc(NAS_INDICATION_REGISTER, w.finish(), Duration::from_secs(3))
        .await?;
    check_result_tlv(&tlvs)
}

pub async fn get_sys_info(client: &dyn QmiClient) -> Result<SysInfoSnapshot, QmiError> {
    let tlvs = client
        .rpc(NAS_GET_SYS_INFO, Vec::new(), Duration::from_secs(3))
        .await?;
    check_result_tlv(&tlvs)?;
    Ok(parse_sys_info_tlvs(&tlvs))
}

pub async fn get_signal_info(client: &dyn QmiClient) -> Result<SignalInfoSnapshot, QmiError> {
    let tlvs = client
        .rpc(NAS_GET_SIGNAL_INFO, Vec::new(), Duration::from_secs(3))
        .await?;
    check_result_tlv(&tlvs)?;
    Ok(parse_signal_info_tlvs(&tlvs))
}

pub async fn get_rf_band_info(client: &dyn QmiClient) -> Result<Vec<RfBandEntry>, QmiError> {
    let tlvs = client
        .rpc(NAS_GET_RF_BAND_INFO, Vec::new(), Duration::from_secs(3))
        .await?;
    match check_result_tlv(&tlvs) {
        Ok(()) => Ok(parse_rf_band_info_tlvs(&tlvs)),
        Err(QmiError::Protocol { .. }) => Ok(Vec::new()),
        Err(e) => Err(e),
    }
}

fn tenths_i16(raw: i16) -> Option<f32> {
    (raw > -32000 && raw < 32000).then(|| raw as f32 / 10.0)
}

fn tenths_i32(raw: i32) -> Option<f32> {
    (-2000..=1000).contains(&raw).then(|| raw as f32 / 10.0)
}

fn parse_lte_neighbor_cell(chunk: &[u8], earfcn: u32) -> Option<LteNeighborCell> {
    if chunk.len() < 10 {
        return None;
    }
    let pci = u16::from_le_bytes([chunk[0], chunk[1]]);
    let rsrq = tenths_i16(i16::from_le_bytes([chunk[2], chunk[3]]));
    let rsrp = tenths_i16(i16::from_le_bytes([chunk[4], chunk[5]]));
    let rssi = tenths_i16(i16::from_le_bytes([chunk[6], chunk[7]]));
    let srxlev_raw = i16::from_le_bytes([chunk[8], chunk[9]]);
    let srxlev = (srxlev_raw > -32000 && srxlev_raw < 32000).then_some(srxlev_raw);
    Some(LteNeighborCell {
        pci,
        earfcn,
        rsrp_dbm: rsrp,
        rsrq_db: rsrq,
        rssi_dbm: rssi,
        srxlev,
    })
}

/// Parse `NAS_GET_CELL_LOCATION_INFO` (`0x0043`) response TLVs into LTE & NR5G
/// serving cell, Timing Advance, CA SCCs, and intra/inter-frequency neighbor lists.
pub fn parse_cell_location_info_tlvs(tlvs: &[(u8, Vec<u8>)]) -> CellLocationInfo {
    let mut out = CellLocationInfo::default();

    // TLV 0x13: Intrafrequency LTE Info v2
    if let Some(v) = find_tlv(tlvs, 0x13)
        && v.len() >= 19
    {
        let ue_in_idle = v[0] != 0;
        let plmn = [v[1], v[2], v[3]];
        let tac = u16::from_le_bytes([v[4], v[5]]);
        let global_cell_id = u32::from_le_bytes([v[6], v[7], v[8], v[9]]);
        let base_earfcn = u16::from_le_bytes([v[10], v[11]]) as u32;
        let earfcn = read_u32_le(tlvs, 0x1F).unwrap_or(base_earfcn);
        let pci = u16::from_le_bytes([v[12], v[13]]);
        let cells_len = v[18] as usize;
        let mut intra_neighbors = Vec::with_capacity(cells_len.min(32));
        let mut pos = 19usize;
        for _ in 0..cells_len {
            if pos + 10 > v.len() {
                break;
            }
            if let Some(cell) = parse_lte_neighbor_cell(&v[pos..pos + 10], earfcn) {
                intra_neighbors.push(cell);
            }
            pos += 10;
        }

        // TLV 0x14: Interfrequency LTE Info
        let mut inter_neighbors = Vec::new();
        if let Some(inter) = find_tlv(tlvs, 0x14)
            && inter.len() >= 2
        {
            let freqs_len = inter[1] as usize;
            let mut ipos = 2usize;
            for _ in 0..freqs_len {
                if ipos + 6 > inter.len() {
                    break;
                }
                let f_earfcn = u16::from_le_bytes([inter[ipos], inter[ipos + 1]]) as u32;
                let c_len = inter[ipos + 5] as usize;
                ipos += 6;
                for _ in 0..c_len {
                    if ipos + 10 > inter.len() {
                        break;
                    }
                    if let Some(cell) = parse_lte_neighbor_cell(&inter[ipos..ipos + 10], f_earfcn) {
                        inter_neighbors.push(cell);
                    }
                    ipos += 10;
                }
            }
        }

        // TLV 0x23: LTE CA SCC list ([count: u8, (pci: u16, earfcn: u32, band: u16, state: u8)*])
        let mut sccs = Vec::new();
        if let Some(scc_raw) = find_tlv(tlvs, 0x23)
            && !scc_raw.is_empty()
        {
            let count = scc_raw[0] as usize;
            let mut spos = 1usize;
            for _ in 0..count {
                if spos + 9 > scc_raw.len() {
                    break;
                }
                sccs.push(LteCaSccInfo {
                    pci: u16::from_le_bytes([scc_raw[spos], scc_raw[spos + 1]]),
                    earfcn: u32::from_le_bytes([
                        scc_raw[spos + 2],
                        scc_raw[spos + 3],
                        scc_raw[spos + 4],
                        scc_raw[spos + 5],
                    ]),
                    band: u16::from_le_bytes([scc_raw[spos + 6], scc_raw[spos + 7]]),
                    state: scc_raw[spos + 8],
                });
                spos += 9;
            }
        }

        let timing_advance = read_u32_le(tlvs, 0x1C);
        let band = read_u16_le(tlvs, 0x29);

        out.lte = Some(LteCellLocation {
            ue_in_idle,
            plmn,
            tac,
            global_cell_id,
            earfcn,
            pci,
            band,
            timing_advance,
            sccs,
            intra_neighbors,
            inter_neighbors,
        });
    }

    // TLV 0x26: NR5G serving cell info
    // [plmn: 3, tac: 3, global_cell_id: u64, pci: u16, rsrq: i16, rsrp: i16, snr: i16, nr_arfcn: u32, (opt band: u16), (opt ssb_index: u8)]
    if let Some(nr) = find_tlv(tlvs, 0x26)
        && nr.len() >= 26
    {
        let plmn = [nr[0], nr[1], nr[2]];
        let tac = ((nr[3] as u32) << 16) | ((nr[4] as u32) << 8) | (nr[5] as u32);
        let global_cell_id = u64::from_le_bytes([
            nr[6], nr[7], nr[8], nr[9], nr[10], nr[11], nr[12], nr[13],
        ]);
        let pci = u16::from_le_bytes([nr[14], nr[15]]);
        let rsrq_db = tenths_i16(i16::from_le_bytes([nr[16], nr[17]]));
        let rsrp_dbm = tenths_i16(i16::from_le_bytes([nr[18], nr[19]]));
        let sinr_db = tenths_i16(i16::from_le_bytes([nr[20], nr[21]]));
        let nr_arfcn = u32::from_le_bytes([nr[22], nr[23], nr[24], nr[25]]);
        let inline_band = (nr.len() >= 28).then(|| u16::from_le_bytes([nr[26], nr[27]]));
        let band = read_u16_le(tlvs, 0x28).or(inline_band).filter(|&b| b > 0);
        let ssb_index = nr.get(28).copied().filter(|&s| s <= 63);

        // TLV 0x27: NR5G neighbor cells ([count: u8, (pci: u16, nr_arfcn: u32, rsrp: i16, rsrq: i16, sinr: i16)*])
        let mut neighbors = Vec::new();
        if let Some(nb) = find_tlv(tlvs, 0x27)
            && !nb.is_empty()
        {
            let count = nb[0] as usize;
            let mut npos = 1usize;
            for _ in 0..count {
                if npos + 12 > nb.len() {
                    break;
                }
                neighbors.push(Nr5gNeighborCell {
                    pci: u16::from_le_bytes([nb[npos], nb[npos + 1]]),
                    nr_arfcn: u32::from_le_bytes([
                        nb[npos + 2],
                        nb[npos + 3],
                        nb[npos + 4],
                        nb[npos + 5],
                    ]),
                    rsrp_dbm: tenths_i16(i16::from_le_bytes([nb[npos + 6], nb[npos + 7]])),
                    rsrq_db: tenths_i16(i16::from_le_bytes([nb[npos + 8], nb[npos + 9]])),
                    sinr_db: tenths_i16(i16::from_le_bytes([nb[npos + 10], nb[npos + 11]])),
                });
                npos += 12;
            }
        }

        out.nr5g = Some(Nr5gCellLocation {
            plmn,
            tac,
            global_cell_id,
            pci,
            nr_arfcn,
            band,
            ssb_index,
            rsrp_dbm,
            rsrq_db,
            sinr_db,
            neighbors,
        });
    }

    out
}

pub async fn get_cell_location_info(client: &dyn QmiClient) -> Result<CellLocationInfo, QmiError> {
    let tlvs = client
        .rpc(NAS_GET_CELL_LOCATION_INFO, Vec::new(), Duration::from_secs(3))
        .await?;
    check_result_tlv(&tlvs)?;
    Ok(parse_cell_location_info_tlvs(&tlvs))
}

fn parse_rx_chain_tlv(chain: u8, v: &[u8]) -> Option<RxChainInfo> {
    // Standard QMI NAS rx_info_type_v01:
    // [is_radio_tuned: u8, rx_pwr: i32, ecio: i32, rscp: i32, rsrp: i32, (opt rsrq: i32), (opt sinr: i32)]
    if v.len() < 17 {
        return None;
    }
    let tuned = v[0] != 0;
    let rx_pwr = i32::from_le_bytes([v[1], v[2], v[3], v[4]]);
    let ecio = i32::from_le_bytes([v[5], v[6], v[7], v[8]]);
    let rscp = i32::from_le_bytes([v[9], v[10], v[11], v[12]]);
    let rsrp_raw = i32::from_le_bytes([v[13], v[14], v[15], v[16]]);
    let rsrp_dbm = tenths_i32(rsrp_raw).or_else(|| tenths_i32(rscp));
    let rsrq_db = (v.len() >= 21)
        .then(|| i32::from_le_bytes([v[17], v[18], v[19], v[20]]))
        .and_then(tenths_i32);
    let sinr_db = (v.len() >= 25)
        .then(|| i32::from_le_bytes([v[21], v[22], v[23], v[24]]))
        .and_then(tenths_i32);
    Some(RxChainInfo {
        chain,
        tuned,
        rssi_dbm: if tuned { tenths_i32(rx_pwr) } else { None },
        rsrp_dbm: if tuned { rsrp_dbm } else { None },
        rsrq_db: if tuned { rsrq_db } else { None },
        sinr_db: if tuned { sinr_db } else { None },
        ecio_db: if tuned { tenths_i32(ecio) } else { None },
    })
}

/// Parse `NAS_GET_TX_RX_INFO` (`0x005A`) response TLVs into per-chain `RX0..RX3`
/// metrics and TX power (`dBm`, converted from tenths).
pub fn parse_tx_rx_info_tlvs(radio_if: u8, tlvs: &[(u8, Vec<u8>)]) -> TxRxInfo {
    let mut out = TxRxInfo {
        radio_if,
        ..Default::default()
    };
    for (idx, tag) in [(0usize, 0x10u8), (1, 0x11), (2, 0x14), (3, 0x15)] {
        if let Some(v) = find_tlv(tlvs, tag) {
            out.rx_chains[idx] = parse_rx_chain_tlv(idx as u8, v);
        }
    }
    if let Some(tx) = find_tlv(tlvs, 0x12)
        && tx.len() >= 5
    {
        out.in_traffic = tx[0] != 0;
        let raw_tx = i32::from_le_bytes([tx[1], tx[2], tx[3], tx[4]]);
        out.tx_power_dbm = if out.in_traffic {
            tenths_i32(raw_tx)
        } else {
            None
        };
    }
    out
}

pub async fn get_tx_rx_info(client: &dyn QmiClient, radio_if: u8) -> Result<TxRxInfo, QmiError> {
    let mut w = TlvWriter::new();
    w.push_u8(0x01, radio_if);
    let tlvs = client
        .rpc(NAS_GET_TX_RX_INFO, w.finish(), Duration::from_secs(3))
        .await?;
    check_result_tlv(&tlvs)?;
    Ok(parse_tx_rx_info_tlvs(radio_if, &tlvs))
}

// ---------------------------------------------------------------------------
// RRC State (`0x00D2`), CQI Info (`0x0133`), and LTE CPHY CA Info (`0x00AC`)
// ---------------------------------------------------------------------------

/// Vendor-neutral 3GPP RRC state decoded from `QMI_NAS_GET_RRC_STATE` (`0x00D2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum NasRrcState {
    Idle,
    Inactive,
    Connected,
}

impl NasRrcState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "IDLE",
            Self::Inactive => "INACTIVE",
            Self::Connected => "CONNECTED",
        }
    }
}

/// LTE & NR5G RRC state snapshot from `QMI_NAS_GET_RRC_STATE` (`0x00D2`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RrcStateSnapshot {
    pub lte: Option<NasRrcState>,
    pub nr5g: Option<NasRrcState>,
}

impl RrcStateSnapshot {
    pub fn effective(&self, prefer_nr: bool) -> Option<NasRrcState> {
        if prefer_nr {
            self.nr5g.or(self.lte)
        } else {
            self.lte.or(self.nr5g)
        }
    }

    pub fn is_connected(&self) -> bool {
        self.nr5g == Some(NasRrcState::Connected) || self.lte == Some(NasRrcState::Connected)
    }
}

fn decode_nas_rrc_state(raw: u32) -> Option<NasRrcState> {
    // Qualcomm QMI NAS `nas_rrc_state_enum_v01`:
    // 0 = IDLE, 1 = CONNECTED, 2 = INACTIVE.
    match raw {
        0 => Some(NasRrcState::Idle),
        1 => Some(NasRrcState::Connected),
        2 => Some(NasRrcState::Inactive),
        _ => None,
    }
}

fn read_rrc_state_u32(tlvs: &[(u8, Vec<u8>)], tag: u8) -> Option<u32> {
    let raw = find_tlv(tlvs, tag)?;
    // Require Qualcomm's exact `[rrc_state: u32]` (4-byte enum, val <= 3) so a
    // 1-byte `0x01` boolean (`valid = true`) is never misparsed as `Connected`.
    if raw.len() != 4 {
        return None;
    }
    let val = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
    (val <= 3).then_some(val)
}

/// Parse `QMI_NAS_GET_RRC_STATE` (`0x00D2`) TLVs (`0x10` LTE, `0x11` NR5G).
pub fn parse_rrc_state_tlvs(tlvs: &[(u8, Vec<u8>)]) -> Option<RrcStateSnapshot> {
    let lte = read_rrc_state_u32(tlvs, 0x10).and_then(decode_nas_rrc_state);
    let nr5g = read_rrc_state_u32(tlvs, 0x11).and_then(decode_nas_rrc_state);
    if lte.is_none() && nr5g.is_none() {
        None
    } else {
        Some(RrcStateSnapshot { lte, nr5g })
    }
}

/// Query vendor-neutral RRC state via `QMI_NAS_GET_RRC_STATE` (`0x00D2`).
/// Returns `Ok(None)` cleanly on older firmware that rejects the message with `QmiError::Protocol`.
pub async fn get_rrc_state(client: &dyn QmiClient) -> Result<Option<RrcStateSnapshot>, QmiError> {
    let tlvs = client
        .rpc(NAS_GET_RRC_STATE, Vec::new(), Duration::from_secs(3))
        .await?;
    match check_result_tlv(&tlvs) {
        Ok(()) => Ok(parse_rrc_state_tlvs(&tlvs)),
        Err(QmiError::Protocol { .. }) => Ok(None),
        Err(e) => Err(e),
    }
}

/// 3GPP TS 38.214 Table 5.2.2.1-3 (4-bit CQI Table 2, 256QAM) spectral efficiency (`bits/s/Hz`).
pub fn cqi_to_spectral_efficiency_256qam(cqi: u8) -> Option<f64> {
    const TABLE: [f64; 15] = [
        0.1523, // CQI 1  (QPSK,   78/1024)
        0.3770, // CQI 2  (QPSK,  193/1024)
        0.8770, // CQI 3  (QPSK,  449/1024)
        1.4766, // CQI 4  (16QAM, 378/1024)
        1.9141, // CQI 5  (16QAM, 490/1024)
        2.4063, // CQI 6  (16QAM, 616/1024)
        2.7305, // CQI 7  (64QAM, 466/1024)
        3.3223, // CQI 8  (64QAM, 567/1024)
        3.9023, // CQI 9  (64QAM, 666/1024)
        4.5234, // CQI 10 (64QAM, 772/1024)
        5.1152, // CQI 11 (64QAM, 873/1024)
        5.5547, // CQI 12 (256QAM, 711/1024)
        6.2266, // CQI 13 (256QAM, 797/1024)
        6.9141, // CQI 14 (256QAM, 885/1024)
        7.4063, // CQI 15 (256QAM, 948/1024)
    ];
    if (1..=15).contains(&cqi) {
        Some(TABLE[usize::from(cqi - 1)])
    } else {
        None
    }
}

/// Per-component-carrier NR5G CQI report from `QMI_NAS_GET_CQI_INFO` (`0x0133`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Nr5gCcCqi {
    pub cc_index: u8,
    pub cw0_cqi: Option<u8>,
    pub cw1_cqi: Option<u8>,
}

impl Nr5gCcCqi {
    pub fn best_cqi(&self) -> Option<u8> {
        match (self.cw0_cqi, self.cw1_cqi) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        }
    }
}

/// Per-CC LTE & NR5G CQI snapshot from `QMI_NAS_GET_CQI_INFO` (`0x0133`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CqiInfoSnapshot {
    pub lte_cqi: Vec<u8>,
    pub nr5g_cc_cqi: Vec<Nr5gCcCqi>,
}

impl CqiInfoSnapshot {
    pub fn primary_cqi(&self, prefer_nr: bool) -> Option<u8> {
        let nr = self.nr5g_cc_cqi.iter().find_map(Nr5gCcCqi::best_cqi);
        let lte = self.lte_cqi.first().copied();
        if prefer_nr { nr.or(lte) } else { lte.or(nr) }
    }
}

fn valid_cqi(raw: u8) -> Option<u8> {
    (1..=15).contains(&raw).then_some(raw)
}

/// Parse `QMI_NAS_GET_CQI_INFO` (`0x0133`) TLVs (`0x10` LTE CQI, `0x11` NR5G per-CC CQI).
///
/// Requires exact struct validation: `count` in `1..=8`, exact `1 + count` or `1 + count * 2`
/// byte length, with every CQI value in `1..=15` (rejects the entire TLV if any CQI is outside
/// `1..=15` or the length does not match).
pub fn parse_cqi_info_tlvs(tlvs: &[(u8, Vec<u8>)]) -> Option<CqiInfoSnapshot> {
    let mut lte_cqi = Vec::new();
    if let Some(raw) = find_tlv(tlvs, 0x10)
        && raw.len() >= 2
    {
        let count = raw[0] as usize;
        let payload = &raw[1..];
        if (1..=8).contains(&count) && payload.iter().all(|&b| valid_cqi(b).is_some()) {
            if raw.len() == 1 + count {
                lte_cqi.extend_from_slice(payload);
            } else if raw.len() == 1 + count * 2 {
                for i in 0..count {
                    lte_cqi.push(payload[i * 2].max(payload[i * 2 + 1]));
                }
            }
        }
    }

    let mut nr5g_cc_cqi = Vec::new();
    if let Some(raw) = find_tlv(tlvs, 0x11)
        && raw.len() >= 2
    {
        let count = raw[0] as usize;
        let payload = &raw[1..];
        if (1..=8).contains(&count) && payload.iter().all(|&b| valid_cqi(b).is_some()) {
            if raw.len() == 1 + count * 2 {
                // [nr5g_cc_cqi_len: u8, (cw0_cqi: u8, cw1_cqi: u8)*]
                for i in 0..count {
                    nr5g_cc_cqi.push(Nr5gCcCqi {
                        cc_index: i as u8,
                        cw0_cqi: Some(payload[i * 2]),
                        cw1_cqi: Some(payload[i * 2 + 1]),
                    });
                }
            } else if raw.len() == 1 + count {
                // [nr5g_cc_cqi_len: u8, (cw0_cqi: u8)*]
                for (i, &cw0) in payload.iter().enumerate() {
                    nr5g_cc_cqi.push(Nr5gCcCqi {
                        cc_index: i as u8,
                        cw0_cqi: Some(cw0),
                        cw1_cqi: None,
                    });
                }
            }
        }
    }

    if lte_cqi.is_empty() && nr5g_cc_cqi.is_empty() {
        None
    } else {
        Some(CqiInfoSnapshot {
            lte_cqi,
            nr5g_cc_cqi,
        })
    }
}

/// Query per-CC LTE/NR5G CQI via `QMI_NAS_GET_CQI_INFO` (`0x0133`).
/// Returns `Ok(None)` cleanly if unsupported (`QmiError::Protocol`).
pub async fn get_cqi_info(client: &dyn QmiClient) -> Result<Option<CqiInfoSnapshot>, QmiError> {
    let tlvs = client
        .rpc(NAS_GET_CQI_INFO, Vec::new(), Duration::from_secs(3))
        .await?;
    match check_result_tlv(&tlvs) {
        Ok(()) => Ok(parse_cqi_info_tlvs(&tlvs)),
        Err(QmiError::Protocol { .. }) => Ok(None),
        Err(e) => Err(e),
    }
}

/// LTE / EN-DC Primary Cell from `QMI_NAS_GET_LTE_CPHY_CA_INFO` (`0x00AC`).
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LteCphyCaPcell {
    pub pci: u16,
    pub earfcn: u32,
    pub dl_bandwidth_mhz: Option<f64>,
    pub band: u16,
}

/// LTE / EN-DC Secondary Cell from `QMI_NAS_GET_LTE_CPHY_CA_INFO` (`0x00AC`).
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LteCphyCaScell {
    pub pci: u16,
    pub earfcn: u32,
    pub dl_bandwidth_mhz: Option<f64>,
    pub band: u16,
    /// `0` = deconfigured, `1` = configured/deactivated, `2` = configured/activated.
    pub state: u8,
    pub scell_index: Option<u8>,
}

/// LTE / EN-DC CPHY CA summary from `QMI_NAS_GET_LTE_CPHY_CA_INFO` (`0x00AC`).
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LteCphyCaInfo {
    pub agg_dl_bandwidth_mhz: Option<f64>,
    pub pcell: Option<LteCphyCaPcell>,
    pub scells: Vec<LteCphyCaScell>,
}

/// Parse `QMI_NAS_GET_LTE_CPHY_CA_INFO` (`0x00AC`) TLVs (`0x10`..`0x16`).
pub fn parse_lte_cphy_ca_info_tlvs(tlvs: &[(u8, Vec<u8>)]) -> Option<LteCphyCaInfo> {
    let agg_dl_bandwidth_mhz = read_u32_le(tlvs, 0x10).and_then(decode_dl_bandwidth_mhz);

    // Prefer extended 32-bit EARFCN PCell TLV 0x15 over legacy 16-bit EARFCN TLV 0x12.
    let pcell = if let Some(v) = find_tlv(tlvs, 0x15)
        && v.len() >= 12
    {
        let pci = u16::from_le_bytes([v[0], v[1]]);
        let earfcn = u32::from_le_bytes([v[2], v[3], v[4], v[5]]);
        let bw_raw = u32::from_le_bytes([v[6], v[7], v[8], v[9]]);
        let band = u16::from_le_bytes([v[10], v[11]]);
        Some(LteCphyCaPcell {
            pci,
            earfcn,
            dl_bandwidth_mhz: decode_dl_bandwidth_mhz(bw_raw),
            band,
        })
    } else if let Some(v) = find_tlv(tlvs, 0x12)
        && v.len() >= 10
    {
        let pci = u16::from_le_bytes([v[0], v[1]]);
        let earfcn = u32::from(u16::from_le_bytes([v[2], v[3]]));
        let bw_raw = u32::from_le_bytes([v[4], v[5], v[6], v[7]]);
        let band = u16::from_le_bytes([v[8], v[9]]);
        Some(LteCphyCaPcell {
            pci,
            earfcn,
            dl_bandwidth_mhz: decode_dl_bandwidth_mhz(bw_raw),
            band,
        })
    } else {
        None
    };

    // Prefer extended multi-SCell TLV 0x16 (17 B/entry) > legacy multi-SCell TLV 0x14 (15 B/entry) > single SCell TLV 0x11 (14 B).
    let mut scells = Vec::new();
    if let Some(v) = find_tlv(tlvs, 0x16)
        && !v.is_empty()
    {
        let count = v[0] as usize;
        let mut pos = 1usize;
        for _ in 0..count {
            if pos + 17 > v.len() {
                break;
            }
            let pci = u16::from_le_bytes([v[pos], v[pos + 1]]);
            let earfcn = u32::from_le_bytes([v[pos + 2], v[pos + 3], v[pos + 4], v[pos + 5]]);
            let bw_raw = u32::from_le_bytes([v[pos + 6], v[pos + 7], v[pos + 8], v[pos + 9]]);
            let band = u16::from_le_bytes([v[pos + 10], v[pos + 11]]);
            let state = u32::from_le_bytes([v[pos + 12], v[pos + 13], v[pos + 14], v[pos + 15]])
                .min(255) as u8;
            let scell_index = Some(v[pos + 16]);
            scells.push(LteCphyCaScell {
                pci,
                earfcn,
                dl_bandwidth_mhz: decode_dl_bandwidth_mhz(bw_raw),
                band,
                state,
                scell_index,
            });
            pos += 17;
        }
    } else if let Some(v) = find_tlv(tlvs, 0x14)
        && !v.is_empty()
    {
        let count = v[0] as usize;
        let mut pos = 1usize;
        for _ in 0..count {
            if pos + 15 > v.len() {
                break;
            }
            let pci = u16::from_le_bytes([v[pos], v[pos + 1]]);
            let earfcn = u32::from(u16::from_le_bytes([v[pos + 2], v[pos + 3]]));
            let bw_raw = u32::from_le_bytes([v[pos + 4], v[pos + 5], v[pos + 6], v[pos + 7]]);
            let band = u16::from_le_bytes([v[pos + 8], v[pos + 9]]);
            let state = u32::from_le_bytes([v[pos + 10], v[pos + 11], v[pos + 12], v[pos + 13]])
                .min(255) as u8;
            let scell_index = Some(v[pos + 14]);
            scells.push(LteCphyCaScell {
                pci,
                earfcn,
                dl_bandwidth_mhz: decode_dl_bandwidth_mhz(bw_raw),
                band,
                state,
                scell_index,
            });
            pos += 15;
        }
    } else if let Some(v) = find_tlv(tlvs, 0x11)
        && v.len() >= 14
    {
        let pci = u16::from_le_bytes([v[0], v[1]]);
        let earfcn = u32::from(u16::from_le_bytes([v[2], v[3]]));
        let bw_raw = u32::from_le_bytes([v[4], v[5], v[6], v[7]]);
        let band = u16::from_le_bytes([v[8], v[9]]);
        let state = u32::from_le_bytes([v[10], v[11], v[12], v[13]]).min(255) as u8;
        let scell_index = read_u8(tlvs, 0x13);
        scells.push(LteCphyCaScell {
            pci,
            earfcn,
            dl_bandwidth_mhz: decode_dl_bandwidth_mhz(bw_raw),
            band,
            state,
            scell_index,
        });
    }

    if agg_dl_bandwidth_mhz.is_none() && pcell.is_none() && scells.is_empty() {
        None
    } else {
        Some(LteCphyCaInfo {
            agg_dl_bandwidth_mhz,
            pcell,
            scells,
        })
    }
}

/// Query LTE / EN-DC CPHY carrier aggregation info via `QMI_NAS_GET_LTE_CPHY_CA_INFO` (`0x00AC`).
/// Returns `Ok(None)` cleanly if unsupported (`QmiError::Protocol`).
pub async fn get_lte_cphy_ca_info(client: &dyn QmiClient) -> Result<Option<LteCphyCaInfo>, QmiError> {
    let tlvs = client
        .rpc(NAS_GET_LTE_CPHY_CA_INFO, Vec::new(), Duration::from_secs(3))
        .await?;
    match check_result_tlv(&tlvs) {
        Ok(()) => Ok(parse_lte_cphy_ca_info_tlvs(&tlvs)),
        Err(QmiError::Protocol { .. }) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Configure Hexagon DSP RF delta thresholds (`NAS_CONFIG_SIG_INFO2`, `0x006C`)
/// so the modem pushes `NAS_SIG_INFO_IND` (`0x0051`) only when RSRP or SINR
/// shifts by at least `rsrp_delta_db` / `snr_delta_db` dB.
pub async fn config_sig_info2(
    client: &dyn QmiClient,
    rsrp_delta_db: u8,
    snr_delta_db: u8,
) -> Result<(), QmiError> {
    let rsrp_tenths = u16::from(rsrp_delta_db.max(1)).saturating_mul(10);
    let snr_tenths = u16::from(snr_delta_db.max(1)).saturating_mul(10);
    let mut w = TlvWriter::new();
    w.push_u16(0x25, snr_tenths); // LTE SNR delta (0.1 dB)
    w.push_u16(0x29, rsrp_tenths); // LTE RSRP delta (0.1 dB)
    w.push_u16(0x34, snr_tenths); // NR5G SNR delta (0.1 dB)
    w.push_u16(0x36, rsrp_tenths); // NR5G RSRP delta (0.1 dB)
    let tlvs = client
        .rpc(NAS_CONFIG_SIG_INFO2, w.finish(), Duration::from_secs(3))
        .await?;
    check_result_tlv(&tlvs)
}

impl SignalInfoSnapshot {
    /// Fill what this report leaves out from an earlier one: an indication may
    /// carry only the RAT that changed.
    pub fn or(self, prev: &Self) -> Self {
        Self {
            lte_rssi_dbm: self.lte_rssi_dbm.or(prev.lte_rssi_dbm),
            lte_rsrq_db: self.lte_rsrq_db.or(prev.lte_rsrq_db),
            lte_rsrp_dbm: self.lte_rsrp_dbm.or(prev.lte_rsrp_dbm),
            lte_snr_db: self.lte_snr_db.or(prev.lte_snr_db),
            nr5g_rsrp_dbm: self.nr5g_rsrp_dbm.or(prev.nr5g_rsrp_dbm),
            nr5g_rsrq_db: self.nr5g_rsrq_db.or(prev.nr5g_rsrq_db),
            nr5g_snr_db: self.nr5g_snr_db.or(prev.nr5g_snr_db),
        }
    }
}

/// Parse a DSP-pushed `NAS_SIG_INFO_IND` (`0x0051`) indication payload.
pub fn parse_sig_info_ind(tlvs: &[(u8, Vec<u8>)]) -> SignalInfoSnapshot {
    parse_signal_info_tlvs(tlvs)
}

/// Enable `NAS_SYS_INFO_IND` (`0x004E`), `NAS_SIG_INFO_IND` (`0x0051`), plus
/// `NAS_RF_BAND_INFO_IND` (`0x0066`) and `NAS_LTE_CPHY_CA_IND` (`0x0080`) when
/// supported by firmware, via `NAS_INDICATION_REGISTER` (`0x0003`), then arm
/// delta reporting via `NAS_CONFIG_SIG_INFO2` (`0x006C`). `Ok(Some(_))` is why
/// the modem refused the band/CA updates while accepting the baseline ones.
pub async fn register_sig_indications(
    client: &dyn QmiClient,
    rsrp_delta_db: u8,
    snr_delta_db: u8,
) -> Result<Option<QmiError>, QmiError> {
    let mut w = TlvWriter::new();
    w.push_u8(0x18, 0x01); // sys_info
    w.push_u8(0x19, 0x01); // sig_info
    w.push_u8(0x20, 0x01); // rf_band_info (0x0066)
    w.push_u8(0x27, 0x01); // lte_cphy_ca_ind (0x0080)
    let refused = client
        .rpc(NAS_INDICATION_REGISTER, w.finish(), Duration::from_secs(3))
        .await
        .and_then(|tlvs| check_result_tlv(&tlvs))
        .err();
    if refused.is_some() {
        // Fallback to baseline sys_info + sig_info if firmware rejects extended TLVs.
        let mut w_min = TlvWriter::new();
        w_min.push_u8(0x18, 0x01);
        w_min.push_u8(0x19, 0x01);
        let tlvs = client
            .rpc(NAS_INDICATION_REGISTER, w_min.finish(), Duration::from_secs(3))
            .await?;
        check_result_tlv(&tlvs)?;
    }
    config_sig_info2(client, rsrp_delta_db, snr_delta_db).await?;
    Ok(refused)
}

// ---------------------------------------------------------------------------
// System Selection Preference (`0x0033` / `0x0034`) & Network Scan (`0x0021`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum RatModePref {
    Auto,
    LteOnly,
    Nr5gSaOnly,
    Nr5gNsaLte,
}

impl RatModePref {
    pub const fn to_mode_mask(self) -> u16 {
        match self {
            Self::Auto => MODE_PREF_GSM | MODE_PREF_UMTS | MODE_PREF_LTE | MODE_PREF_NR5G,
            Self::LteOnly => MODE_PREF_LTE,
            Self::Nr5gSaOnly => MODE_PREF_NR5G,
            Self::Nr5gNsaLte => MODE_PREF_LTE | MODE_PREF_NR5G,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemSelectionPreference {
    pub mode_pref: Option<u16>,
    pub lte_band_pref: Option<u64>,
    pub ext_lte_band_pref: Vec<u16>,
    pub nr5g_band_pref: Vec<u16>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nr5g_nsa_band_pref: Vec<u16>,
    pub ue_usage_setting: Option<u32>,
    /// `0` = power cycle only, `1` = persistent across power cycles.
    pub change_duration: u8,
}

/// Map CellCore API `modePref` string (`"AUTO"`, `"LTE"`, `"NR5G"`, `"LTE:NR5G"`)
/// to a QMI NAS `mode_pref` bitmask (TLV `0x11`).
pub fn mode_pref_from_str(mode: &str) -> Option<u16> {
    match mode.trim().to_ascii_uppercase().as_str() {
        "AUTO" => Some(RatModePref::Auto.to_mode_mask()),
        "LTE" => Some(RatModePref::LteOnly.to_mode_mask()),
        "NR5G" => Some(RatModePref::Nr5gSaOnly.to_mode_mask()),
        "LTE:NR5G" | "NR5G:LTE" => Some(RatModePref::Nr5gNsaLte.to_mode_mask()),
        _ => None,
    }
}

/// Convert a QMI NAS `mode_pref` bitmask (TLV `0x11`) into a canonical CellCore
/// `modePref` label (`"AUTO"`, `"LTE"`, `"NR5G"`, or `"LTE:NR5G"`).
pub fn mode_pref_to_str(mask: u16) -> String {
    let has_lte = (mask & MODE_PREF_LTE) != 0;
    let has_nr = (mask & MODE_PREF_NR5G) != 0;
    let has_legacy = (mask & (MODE_PREF_GSM | MODE_PREF_UMTS)) != 0;
    match (has_legacy, has_lte, has_nr) {
        (true, true, true) => "AUTO".into(),
        (false, true, true) => "LTE:NR5G".into(),
        (false, true, false) => "LTE".into(),
        (false, false, true) => "NR5G".into(),
        _ => "AUTO".into(),
    }
}

/// Build a vendor-neutral `QMI_NAS_SET_SYSTEM_SELECTION_PREFERENCE` (`0x0033`) payload
/// from validated 3GPP LTE / NR5G-NSA / NR5G-SA band lists and optional mode preference.
pub fn build_band_lock_preference(
    lte_bands: &[u16],
    nsa_nr5g_bands: &[u16],
    sa_nr5g_bands: &[u16],
    mode_pref: Option<&str>,
    nr5g_disable_mode: Option<i32>,
    persistent: bool,
) -> SystemSelectionPreference {
    let mut mode_mask = mode_pref.and_then(mode_pref_from_str);
    // When NR5G SA is disabled (1) and no NSA bands are enabled, narrow NR5G bit out.
    if nr5g_disable_mode == Some(1)
        && nsa_nr5g_bands.is_empty()
        && let Some(m) = mode_mask
    {
        let stripped = m & !MODE_PREF_NR5G;
        if stripped != 0 {
            mode_mask = Some(stripped);
        }
    }
    let mut nr5g_sa: Vec<u16> = sa_nr5g_bands.to_vec();
    if nr5g_sa.is_empty() && !nsa_nr5g_bands.is_empty() && nr5g_disable_mode != Some(1) {
        nr5g_sa = nsa_nr5g_bands.to_vec();
    }
    SystemSelectionPreference {
        mode_pref: mode_mask,
        lte_band_pref: (!lte_bands.is_empty()).then(|| encode_band_bitmask_u64(lte_bands)),
        ext_lte_band_pref: lte_bands.to_vec(),
        nr5g_band_pref: nr5g_sa,
        nr5g_nsa_band_pref: nsa_nr5g_bands.to_vec(),
        ue_usage_setting: None,
        change_duration: if persistent { 1 } else { 0 },
    }
}

fn encode_band_bitmask_u64(bands: &[u16]) -> u64 {
    let mut mask = 0u64;
    for &b in bands {
        if (1..=64).contains(&b) {
            mask |= 1u64 << (b - 1);
        }
    }
    mask
}

fn decode_band_bitmask_u64(mask: u64) -> Vec<u16> {
    let mut out = Vec::new();
    for bit in 0u16..64 {
        if (mask & (1u64 << bit)) != 0 {
            out.push(bit + 1);
        }
    }
    out
}

fn encode_ext_band_mask_4xu64(bands: &[u16]) -> [u8; 32] {
    let mut words = [0u64; 4];
    for &b in bands {
        if (1..=256).contains(&b) {
            let idx = (b - 1) as usize;
            words[idx / 64] |= 1u64 << (idx % 64);
        }
    }
    let mut out = [0u8; 32];
    for (i, w) in words.iter().enumerate() {
        out[i * 8..(i + 1) * 8].copy_from_slice(&w.to_le_bytes());
    }
    out
}

fn encode_ext_band_mask_bytes(bands: &[u16]) -> Vec<u8> {
    let has_fr2 = bands.iter().any(|&b| b > 256 && b <= 512);
    if !has_fr2 {
        return encode_ext_band_mask_4xu64(bands).to_vec();
    }
    let mut words = [0u64; 8];
    for &b in bands {
        if (1..=512).contains(&b) {
            let idx = (b - 1) as usize;
            words[idx / 64] |= 1u64 << (idx % 64);
        }
    }
    let mut out = Vec::with_capacity(64);
    for w in words {
        out.extend_from_slice(&w.to_le_bytes());
    }
    out
}

fn decode_ext_band_mask_bytes(raw: &[u8]) -> Vec<u16> {
    let mut out = Vec::new();
    for (word_idx, chunk) in raw.as_chunks::<8>().0.iter().enumerate() {
        let word = u64::from_le_bytes(*chunk);
        for bit in 0u16..64 {
            if (word & (1u64 << bit)) != 0 {
                out.push((word_idx as u16) * 64 + bit + 1);
            }
        }
    }
    out
}

pub fn parse_system_selection_preference_tlvs(tlvs: &[(u8, Vec<u8>)]) -> SystemSelectionPreference {
    let mode_pref = read_u16_le(tlvs, 0x11);
    let lte_band_pref = read_u64_le(tlvs, 0x15);
    let ext_lte_band_pref = find_tlv(tlvs, 0x29)
        .map(decode_ext_band_mask_bytes)
        .unwrap_or_else(|| lte_band_pref.map(decode_band_bitmask_u64).unwrap_or_default());
    let nr5g_nsa_band_pref = find_tlv(tlvs, 0x2F)
        .map(decode_ext_band_mask_bytes)
        .unwrap_or_default();
    let nr5g_band_pref = find_tlv(tlvs, 0x2E)
        .or_else(|| find_tlv(tlvs, 0x2F))
        .map(decode_ext_band_mask_bytes)
        .unwrap_or_default();
    let ue_usage_setting = read_u32_le(tlvs, 0x23);
    SystemSelectionPreference {
        mode_pref,
        lte_band_pref,
        ext_lte_band_pref,
        nr5g_band_pref,
        nr5g_nsa_band_pref,
        ue_usage_setting,
        change_duration: 1,
    }
}

pub async fn get_system_selection_preference(
    client: &dyn QmiClient,
) -> Result<SystemSelectionPreference, QmiError> {
    let tlvs = client
        .rpc(NAS_GET_SYSTEM_SELECTION_PREFERENCE, Vec::new(), Duration::from_secs(3))
        .await?;
    check_result_tlv(&tlvs)?;
    Ok(parse_system_selection_preference_tlvs(&tlvs))
}

pub async fn set_system_selection_preference(
    client: &dyn QmiClient,
    pref: &SystemSelectionPreference,
) -> Result<(), QmiError> {
    let mut w = TlvWriter::new();
    if let Some(mode) = pref.mode_pref {
        w.push_u16(0x11, mode);
    }
    if let Some(lte_mask) = pref.lte_band_pref {
        w.push_u64(0x15, lte_mask);
    } else if !pref.ext_lte_band_pref.is_empty() {
        w.push_u64(0x15, encode_band_bitmask_u64(&pref.ext_lte_band_pref));
    }
    w.push_u8(0x17, pref.change_duration);
    if let Some(usage) = pref.ue_usage_setting {
        w.push_u32(0x23, usage);
    }
    if !pref.ext_lte_band_pref.is_empty() {
        let mask = encode_ext_band_mask_bytes(&pref.ext_lte_band_pref);
        w.push_bytes(0x29, &mask)?;
    }
    if !pref.nr5g_band_pref.is_empty() {
        let mask = encode_ext_band_mask_bytes(&pref.nr5g_band_pref);
        // TLV 0x2E: NR5G SA band preference (256-bit / 512-bit mask)
        w.push_bytes(0x2E, &mask)?;
    }
    if !pref.nr5g_nsa_band_pref.is_empty() {
        let mask = encode_ext_band_mask_bytes(&pref.nr5g_nsa_band_pref);
        // TLV 0x2F: NR5G NSA band preference (256-bit / 512-bit mask)
        w.push_bytes(0x2F, &mask)?;
    }
    let tlvs = client
        .rpc(NAS_SET_SYSTEM_SELECTION_PREFERENCE, w.finish(), Duration::from_secs(10))
        .await?;
    check_result_tlv(&tlvs)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkScanEntry {
    pub mcc: u16,
    pub mnc: u16,
    pub status: u8,
    pub description: String,
    pub rat: Option<&'static str>,
}

fn scan_rat_str(raw: u8) -> &'static str {
    match raw {
        0x04 => "GSM",
        0x05 => "UMTS",
        0x08 => "LTE",
        0x0C => "NR5G",
        _ => "UNKNOWN",
    }
}

pub fn parse_network_scan_tlvs(tlvs: &[(u8, Vec<u8>)]) -> Vec<NetworkScanEntry> {
    let mut rats: HashMap<(u16, u16), &'static str> = HashMap::new();
    // TLV 0x11: 3GPP Network RAT list ([count: u16 LE, (mcc: u16, mnc: u16, rat: u8)*])
    if let Some(rraw) = find_tlv(tlvs, 0x11)
        && rraw.len() >= 2
    {
        let count = u16::from_le_bytes([rraw[0], rraw[1]]) as usize;
        let mut pos = 2usize;
        for _ in 0..count {
            if pos + 5 > rraw.len() {
                break;
            }
            let mcc = u16::from_le_bytes([rraw[pos], rraw[pos + 1]]);
            let mnc = u16::from_le_bytes([rraw[pos + 2], rraw[pos + 3]]);
            let rat = scan_rat_str(rraw[pos + 4]);
            rats.insert((mcc, mnc), rat);
            pos += 5;
        }
    }

    let mut out = Vec::new();
    // TLV 0x10: 3GPP Network Info ([count: u16 LE, (mcc: u16, mnc: u16, status: u8, desc_len: u8, desc)*])
    if let Some(raw) = find_tlv(tlvs, 0x10)
        && raw.len() >= 2
    {
        let count = u16::from_le_bytes([raw[0], raw[1]]) as usize;
        let mut pos = 2usize;
        for _ in 0..count {
            if pos + 6 > raw.len() {
                break;
            }
            let mcc = u16::from_le_bytes([raw[pos], raw[pos + 1]]);
            let mnc = u16::from_le_bytes([raw[pos + 2], raw[pos + 3]]);
            let status = raw[pos + 4];
            let desc_len = raw[pos + 5] as usize;
            pos += 6;
            if pos + desc_len > raw.len() {
                break;
            }
            let description = String::from_utf8_lossy(&raw[pos..pos + desc_len])
                .trim_end_matches('\0')
                .trim()
                .to_string();
            pos += desc_len;
            out.push(NetworkScanEntry {
                mcc,
                mnc,
                status,
                description,
                rat: rats.get(&(mcc, mnc)).copied(),
            });
        }
    }
    out
}

/// Async non-disruptive PLMN network scan (`NAS_PERFORM_NETWORK_SCAN`, `0x0021`).
pub async fn perform_network_scan(client: &dyn QmiClient) -> Result<Vec<NetworkScanEntry>, QmiError> {
    let mut w = TlvWriter::new();
    // TLV 0x10: Network Type bitmask (LTE = 0x04, NR5G = 0x10, UMTS = 0x02, GSM = 0x01)
    w.push_u8(0x10, 0x17);
    let tlvs = client
        .rpc(NAS_PERFORM_NETWORK_SCAN, w.finish(), Duration::from_secs(45))
        .await?;
    check_result_tlv(&tlvs)?;
    Ok(parse_network_scan_tlvs(&tlvs))
}

/// Rich QMI NAS/DMS telemetry snapshot published by the dataplane QRTR loop
/// and consumed directly by `telemetry::poller` (eliminating AT fallback
/// chatter while preserving 4x4 MIMO `rx_chains`, CA `sccs`, `ssb_index`,
/// `timing_advance`, decoded `gnb_id`/`enb_id`/`sector_id`, and `neighbors`).
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct QrtrExtendedRadio {
    pub updated_at_ms: u64,
    pub device_mfr: Option<String>,
    pub device_model: Option<String>,
    pub device_rev: Option<String>,
    pub device_imei: Option<String>,
    pub operator_name: Option<String>,
    pub supported_lte_bands: Vec<u16>,
    pub supported_nr5g_bands: Vec<u16>,
    pub cell_location: Option<CellLocationInfo>,
    pub tx_rx: Option<TxRxInfo>,
    pub dl_bandwidth_mhz: Option<f64>,
    pub gnb_id: Option<u64>,
    pub enb_id: Option<u32>,
    pub sector_id: Option<u32>,
    pub ssb_index: Option<u8>,
    pub timing_advance: Option<u32>,
    pub rx_chains: [Option<RxChainInfo>; 4],
    pub lte_sccs: Vec<LteCaSccInfo>,
    pub lte_intra_neighbors: Vec<LteNeighborCell>,
    pub lte_inter_neighbors: Vec<LteNeighborCell>,
    pub nr5g_neighbors: Vec<Nr5gNeighborCell>,
    pub rrc_state: Option<RrcStateSnapshot>,
    pub cqi_info: Option<CqiInfoSnapshot>,
    pub lte_cphy_ca: Option<LteCphyCaInfo>,
}

static EXTENDED_RADIO: OnceLock<RwLock<QrtrExtendedRadio>> = OnceLock::new();

pub fn publish_extended_radio(ext: QrtrExtendedRadio) {
    let lock = EXTENDED_RADIO.get_or_init(|| RwLock::new(QrtrExtendedRadio::default()));
    if let Ok(mut g) = lock.write() {
        *g = ext;
    }
}

pub fn latest_extended_radio() -> QrtrExtendedRadio {
    EXTENDED_RADIO
        .get()
        .and_then(|lock| lock.read().ok().map(|g| g.clone()))
        .unwrap_or_default()
}

/// Convert `QMI_NAS_GET_CELL_LOCATION_INFO` (`0x0043`) neighbor cells cached in
/// [`QrtrExtendedRadio`] into API [`crate::parsers::NeighborCellInfo`] entries.
pub fn qrtr_neighbors_to_info(ext: &QrtrExtendedRadio) -> Vec<crate::parsers::NeighborCellInfo> {
    let mut out = Vec::with_capacity(
        ext.nr5g_neighbors.len() + ext.lte_intra_neighbors.len() + ext.lte_inter_neighbors.len(),
    );
    for n in &ext.nr5g_neighbors {
        out.push(crate::parsers::NeighborCellInfo {
            rat: "NR5G".into(),
            r#type: "intra".into(),
            arfcn: Some(i64::from(n.nr_arfcn)),
            pci: Some(i32::from(n.pci)),
            rsrp: n.rsrp_dbm.map(f64::from),
            rsrq: n.rsrq_db.map(f64::from),
            sinr: n.sinr_db.map(f64::from),
            srxlev: None,
            raw: format!("QMI_NAS_0x0043 NR5G pci={} arfcn={}", n.pci, n.nr_arfcn),
        });
    }
    for n in &ext.lte_intra_neighbors {
        out.push(crate::parsers::NeighborCellInfo {
            rat: "LTE".into(),
            r#type: "intra".into(),
            arfcn: Some(i64::from(n.earfcn)),
            pci: Some(i32::from(n.pci)),
            rsrp: n.rsrp_dbm.map(f64::from),
            rsrq: n.rsrq_db.map(f64::from),
            sinr: None,
            srxlev: n.srxlev.map(f64::from),
            raw: format!("QMI_NAS_0x0043 LTE intra pci={} earfcn={}", n.pci, n.earfcn),
        });
    }
    for n in &ext.lte_inter_neighbors {
        out.push(crate::parsers::NeighborCellInfo {
            rat: "LTE".into(),
            r#type: "inter".into(),
            arfcn: Some(i64::from(n.earfcn)),
            pci: Some(i32::from(n.pci)),
            rsrp: n.rsrp_dbm.map(f64::from),
            rsrq: n.rsrq_db.map(f64::from),
            sinr: None,
            srxlev: n.srxlev.map(f64::from),
            raw: format!("QMI_NAS_0x0043 LTE inter pci={} earfcn={}", n.pci, n.earfcn),
        });
    }
    out
}

/// Return QRTR `0x0043` neighbor cells when the QRTR snapshot and extended radio
/// cache are both fresh (<= 30 s), allowing `GET /api/v1/cellular/scan` to serve
/// neighbors with zero `AT+QENG="neighbourcell"` serial I/O.
pub fn fresh_qrtr_neighbors(
    dp: &crate::dataplane::DataplaneSnapshot,
    ext: &QrtrExtendedRadio,
    now_epoch_secs: u64,
    now_mono_ms: u64,
) -> Option<Vec<crate::parsers::NeighborCellInfo>> {
    const FRESH_SECS: u64 = 30;
    let dp_fresh = dp.qrtr.available
        && dp.updated_at > 0
        && now_epoch_secs.saturating_sub(dp.updated_at) <= FRESH_SECS
        && (dp.nas_sys.is_some() || dp.nas_signal.is_some());
    let ext_fresh = ext.updated_at_ms > 0
        && now_mono_ms.saturating_sub(ext.updated_at_ms) <= FRESH_SECS * 1000
        && ext.cell_location.is_some();
    if dp_fresh && ext_fresh {
        Some(qrtr_neighbors_to_info(ext))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::qmi::{
        codec::{TlvWriter, make_result_ok_tlv, parse_tlvs},
        test_support::MockQmiClient,
    };

    #[tokio::test]
    async fn decodes_nr5g_sa_sys_signal_and_band() {
        let mock = MockQmiClient::new(|msg_id, _| {
            let mut w = TlvWriter::new();
            match msg_id {
                NAS_GET_SYS_INFO => {
                    w.push_bytes(0x4A, &[2, 2, 1]).unwrap();
                    w.push_bytes(0x4B, &[1, 2, 0, 0]).unwrap();
                    w.push_u8(0x4E, 0);
                }
                NAS_GET_SIGNAL_INFO => {
                    // NR5G RSRP = -82 dBm, SNR = 23.5 dB (235 tenths), RSRQ = -11 dB
                    let mut nr = Vec::new();
                    nr.extend_from_slice(&(-82i16).to_le_bytes());
                    nr.extend_from_slice(&235i16.to_le_bytes());
                    w.push_bytes(0x17, &nr).unwrap();
                    w.push_bytes(0x18, &(-11i16).to_le_bytes()).unwrap();
                }
                NAS_GET_RF_BAND_INFO => {
                    // 1 entry: NR5G(12), band 41, arfcn 521310
                    let mut ext = vec![1u8, 12];
                    ext.extend_from_slice(&41u16.to_le_bytes());
                    ext.extend_from_slice(&521310u32.to_le_bytes());
                    w.push_bytes(0x11, &ext).unwrap();
                    let mut bw = vec![1u8, 12];
                    bw.extend_from_slice(&90u32.to_le_bytes());
                    w.push_bytes(0x12, &bw).unwrap();
                }
                other => return Err(QmiError::Malformed(format!("unexpected {other:#x}"))),
            }
            let mut out = parse_tlvs(&make_result_ok_tlv())?;
            out.extend(parse_tlvs(&w.finish())?);
            Ok(out)
        });

        let sys = get_sys_info(&mock).await.unwrap();
        assert!(sys.registered);
        assert!(sys.nr5g_ps_attached);
        assert_eq!(sys.rat, "NR5G-SA");

        let sig = get_signal_info(&mock).await.unwrap();
        assert_eq!(sig.nr5g_rsrp_dbm, Some(-82));
        assert_eq!(sig.nr5g_rsrq_db, Some(-11));
        assert_eq!(sig.nr5g_snr_db, Some(23.5));

        let bands = get_rf_band_info(&mock).await.unwrap();
        assert_eq!(bands.len(), 1);
        assert_eq!(bands[0].band, 41);
        assert_eq!(bands[0].arfcn, 521310);
        assert_eq!(bands[0].bandwidth_raw, Some(90));
    }

    #[tokio::test]
    async fn decodes_multi_cc_band_bw_per_occurrence_and_registers_sys_info_ind() {
        let mock = MockQmiClient::new(|msg_id, req_tlvs| {
            let mut w = TlvWriter::new();
            match msg_id {
                NAS_INDICATION_REGISTER => {
                    let parsed = parse_tlvs(req_tlvs)?;
                    assert_eq!(read_u8(&parsed, 0x18), Some(1));
                }
                NAS_GET_RF_BAND_INFO => {
                    // 3 NR5G entries: n41 (90), n66 (20), n25 (15)
                    let mut ext = vec![3u8];
                    for (band, arfcn) in [(41u16, 521310u32), (66u16, 426530u32), (25u16, 393410u32)] {
                        ext.push(12);
                        ext.extend_from_slice(&band.to_le_bytes());
                        ext.extend_from_slice(&arfcn.to_le_bytes());
                    }
                    w.push_bytes(0x11, &ext).unwrap();

                    let mut bw = vec![3u8];
                    for mhz in [90u32, 20u32, 15u32] {
                        bw.push(12);
                        bw.extend_from_slice(&mhz.to_le_bytes());
                    }
                    w.push_bytes(0x12, &bw).unwrap();
                }
                other => return Err(QmiError::Malformed(format!("unexpected {other:#x}"))),
            }
            let mut out = parse_tlvs(&make_result_ok_tlv())?;
            out.extend(parse_tlvs(&w.finish())?);
            Ok(out)
        });

        register_sys_info_ind(&mock).await.unwrap();
        let bands = get_rf_band_info(&mock).await.unwrap();
        assert_eq!(bands.len(), 3);
        assert_eq!(bands[0].bandwidth_raw, Some(90));
        assert_eq!(bands[1].bandwidth_raw, Some(20));
        assert_eq!(bands[2].bandwidth_raw, Some(15));
    }

    #[tokio::test]
    async fn decodes_cell_location_info_lte_and_nr5g() {
        let mock = MockQmiClient::new(|msg_id, _| {
            assert_eq!(msg_id, NAS_GET_CELL_LOCATION_INFO);
            let mut w = TlvWriter::new();

            // TLV 0x13: LTE intrafrequency info (1 neighbor cell)
            let mut lte = Vec::new();
            lte.push(0); // ue_in_idle = false
            lte.extend_from_slice(&[0x13, 0x00, 0x62]); // PLMN 310-260
            lte.extend_from_slice(&0x1234u16.to_le_bytes()); // TAC
            lte.extend_from_slice(&0x01A2_B3C4u32.to_le_bytes()); // global_cell_id
            lte.extend_from_slice(&1950u16.to_le_bytes()); // base EARFCN
            lte.extend_from_slice(&100u16.to_le_bytes()); // PCI
            lte.extend_from_slice(&[5, 2, 1, 3]); // priorities/thresholds
            lte.push(1); // 1 intra neighbor
            lte.extend_from_slice(&101u16.to_le_bytes()); // neighbor PCI
            lte.extend_from_slice(&(-115i16).to_le_bytes()); // RSRQ -11.5 dB
            lte.extend_from_slice(&(-945i16).to_le_bytes()); // RSRP -94.5 dBm
            lte.extend_from_slice(&(-650i16).to_le_bytes()); // RSSI -65.0 dBm
            lte.extend_from_slice(&35i16.to_le_bytes()); // srxlev
            w.push_bytes(0x13, &lte).unwrap();

            // TLV 0x14: LTE interfrequency info (1 freq, 1 neighbor)
            let mut inter = vec![0u8, 1u8];
            inter.extend_from_slice(&5230u16.to_le_bytes()); // EARFCN u16
            inter.extend_from_slice(&[1, 2, 3, 1]); // thresholds + 1 cell
            inter.extend_from_slice(&202u16.to_le_bytes());
            lte_cell_bytes(&mut inter, -120, -1010, -710, 20);
            w.push_bytes(0x14, &inter).unwrap();

            // TLV 0x1C: LTE Timing Advance = 42
            w.push_u32(0x1C, 42);
            // TLV 0x1F: extended EARFCN = 66786
            w.push_u32(0x1F, 66786);
            // TLV 0x29: LTE band = 66
            w.push_u16(0x29, 66);

            // TLV 0x23: 1 activated LTE CA SCC
            let mut scc = vec![1u8];
            scc.extend_from_slice(&303u16.to_le_bytes());
            scc.extend_from_slice(&900u32.to_le_bytes());
            scc.extend_from_slice(&2u16.to_le_bytes());
            scc.push(2); // activated
            w.push_bytes(0x23, &scc).unwrap();

            // TLV 0x26: NR5G serving cell info
            let mut nr = Vec::new();
            nr.extend_from_slice(&[0x13, 0x00, 0x62]); // PLMN
            nr.extend_from_slice(&[0xB0, 0xFB, 0x00]); // 24-bit TAC
            nr.extend_from_slice(&0x0001_060F_4137_u64.to_le_bytes()); // 36-bit NCI
            nr.extend_from_slice(&258u16.to_le_bytes()); // PCI
            nr.extend_from_slice(&(-105i16).to_le_bytes()); // RSRQ -10.5 dB
            nr.extend_from_slice(&(-885i16).to_le_bytes()); // RSRP -88.5 dBm
            nr.extend_from_slice(&185i16.to_le_bytes()); // SINR 18.5 dB
            nr.extend_from_slice(&521310u32.to_le_bytes()); // NR-ARFCN
            nr.extend_from_slice(&41u16.to_le_bytes()); // band n41
            nr.push(4); // SSB beam index
            w.push_bytes(0x26, &nr).unwrap();

            // TLV 0x27: 1 NR5G neighbor
            let mut nb = vec![1u8];
            nb.extend_from_slice(&589u16.to_le_bytes());
            nb.extend_from_slice(&501390u32.to_le_bytes());
            nb.extend_from_slice(&(-960i16).to_le_bytes());
            nb.extend_from_slice(&(-120i16).to_le_bytes());
            nb.extend_from_slice(&115i16.to_le_bytes());
            w.push_bytes(0x27, &nb).unwrap();

            let mut out = parse_tlvs(&make_result_ok_tlv())?;
            out.extend(parse_tlvs(&w.finish())?);
            Ok(out)
        });

        let info = get_cell_location_info(&mock).await.unwrap();
        let lte = info.lte.expect("LTE cell present");
        assert!(!lte.ue_in_idle);
        assert_eq!(lte.tac, 0x1234);
        assert_eq!(lte.global_cell_id, 0x01A2_B3C4);
        assert_eq!(lte.earfcn, 66786);
        assert_eq!(lte.pci, 100);
        assert_eq!(lte.band, Some(66));
        assert_eq!(lte.timing_advance, Some(42));
        assert_eq!(lte.sccs.len(), 1);
        assert_eq!(lte.sccs[0].band, 2);
        assert_eq!(lte.sccs[0].state, 2);
        assert_eq!(lte.intra_neighbors.len(), 1);
        assert_eq!(lte.intra_neighbors[0].pci, 101);
        assert_eq!(lte.intra_neighbors[0].rsrp_dbm, Some(-94.5));
        assert_eq!(lte.inter_neighbors.len(), 1);
        assert_eq!(lte.inter_neighbors[0].pci, 202);

        let nr = info.nr5g.expect("NR5G cell present");
        assert_eq!(nr.tac, 0x00B0_FB00);
        assert_eq!(nr.global_cell_id, 0x0001_060F_4137);
        assert_eq!(nr.pci, 258);
        assert_eq!(nr.nr_arfcn, 521310);
        assert_eq!(nr.band, Some(41));
        assert_eq!(nr.ssb_index, Some(4));
        assert_eq!(nr.rsrp_dbm, Some(-88.5));
        assert_eq!(nr.rsrq_db, Some(-10.5));
        assert_eq!(nr.sinr_db, Some(18.5));
        assert_eq!(nr.neighbors.len(), 1);
        assert_eq!(nr.neighbors[0].pci, 589);
        assert_eq!(nr.neighbors[0].rsrp_dbm, Some(-96.0));
    }

    fn lte_cell_bytes(buf: &mut Vec<u8>, rsrq: i16, rsrp: i16, rssi: i16, srxlev: i16) {
        buf.extend_from_slice(&rsrq.to_le_bytes());
        buf.extend_from_slice(&rsrp.to_le_bytes());
        buf.extend_from_slice(&rssi.to_le_bytes());
        buf.extend_from_slice(&srxlev.to_le_bytes());
    }

    #[tokio::test]
    async fn decodes_tx_rx_info_4x4_mimo_and_tx_power() {
        let mock = MockQmiClient::new(|msg_id, req_tlvs| {
            assert_eq!(msg_id, NAS_GET_TX_RX_INFO);
            let parsed = parse_tlvs(req_tlvs)?;
            assert_eq!(read_u8(&parsed, 0x01), Some(RADIO_IF_NR5G));

            let mut w = TlvWriter::new();
            let make_rx = |tuned: u8, rssi: i32, ecio: i32, rscp: i32, rsrp: i32, rsrq: i32, sinr: i32| {
                let mut b = vec![tuned];
                b.extend_from_slice(&rssi.to_le_bytes());
                b.extend_from_slice(&ecio.to_le_bytes());
                b.extend_from_slice(&rscp.to_le_bytes());
                b.extend_from_slice(&rsrp.to_le_bytes());
                b.extend_from_slice(&rsrq.to_le_bytes());
                b.extend_from_slice(&sinr.to_le_bytes());
                b
            };
            w.push_bytes(0x10, &make_rx(1, -610, -55, -890, -890, -105, 195)).unwrap();
            w.push_bytes(0x11, &make_rx(1, -625, -60, -905, -905, -110, 180)).unwrap();
            w.push_bytes(0x14, &make_rx(1, -640, -65, -920, -920, -115, 165)).unwrap();
            w.push_bytes(0x15, &make_rx(0, -1400, 0, -1400, -1400, 0, 0)).unwrap();

            // TLV 0x12: TX in_traffic = 1, tx_power = 18.5 dBm (185 tenths)
            let mut tx = vec![1u8];
            tx.extend_from_slice(&185i32.to_le_bytes());
            w.push_bytes(0x12, &tx).unwrap();

            let mut out = parse_tlvs(&make_result_ok_tlv())?;
            out.extend(parse_tlvs(&w.finish())?);
            Ok(out)
        });

        let info = get_tx_rx_info(&mock, RADIO_IF_NR5G).await.unwrap();
        assert_eq!(info.radio_if, RADIO_IF_NR5G);
        assert!(info.in_traffic);
        assert_eq!(info.tx_power_dbm, Some(18.5));
        let rx0 = info.rx_chains[0].as_ref().unwrap();
        assert!(rx0.tuned);
        assert_eq!(rx0.rssi_dbm, Some(-61.0));
        assert_eq!(rx0.rsrp_dbm, Some(-89.0));
        assert_eq!(rx0.rsrq_db, Some(-10.5));
        assert_eq!(rx0.sinr_db, Some(19.5));
        assert_eq!(rx0.ecio_db, Some(-5.5));
        assert_eq!(info.rx_chains[2].as_ref().unwrap().rsrp_dbm, Some(-92.0));
        let rx3 = info.rx_chains[3].as_ref().unwrap();
        assert!(!rx3.tuned);
        assert_eq!(rx3.rsrp_dbm, None);
    }

    #[tokio::test]
    async fn registers_sig_indications_configures_deltas_and_parses_ind() {
        let mock = MockQmiClient::new(|msg_id, req_tlvs| {
            let parsed = parse_tlvs(req_tlvs)?;
            match msg_id {
                NAS_INDICATION_REGISTER => {
                    assert_eq!(read_u8(&parsed, 0x18), Some(1));
                    assert_eq!(read_u8(&parsed, 0x19), Some(1));
                    assert_eq!(read_u8(&parsed, 0x20), Some(1));
                }
                0x006C => {
                    // LTE SNR, LTE RSRP, NR5G SNR, NR5G RSRP: u16 each, 0.1 dB.
                    for tag in [0x25, 0x29, 0x34, 0x36] {
                        assert_eq!(read_u16_le(&parsed, tag), Some(20), "TLV {tag:#x}");
                    }
                }
                other => return Err(QmiError::Malformed(format!("unexpected {other:#x}"))),
            }
            parse_tlvs(&make_result_ok_tlv())
        });

        assert!(register_sig_indications(&mock, 2, 2).await.unwrap().is_none());

        let mut w = TlvWriter::new();
        let mut nr = Vec::new();
        nr.extend_from_slice(&(-84i16).to_le_bytes());
        nr.extend_from_slice(&210i16.to_le_bytes());
        w.push_bytes(0x17, &nr).unwrap();
        w.push_bytes(0x18, &(-10i16).to_le_bytes()).unwrap();
        let ind_tlvs = parse_tlvs(&w.finish()).unwrap();
        let sig = parse_sig_info_ind(&ind_tlvs);
        assert_eq!(sig.nr5g_rsrp_dbm, Some(-84));
        assert_eq!(sig.nr5g_snr_db, Some(21.0));
        assert_eq!(sig.nr5g_rsrq_db, Some(-10));
    }

    #[test]
    fn decodes_canonical_libqmi_active_bands_us_eu_apac() {
        // US + EU + APAC 5G NR bands
        assert_eq!(decode_active_band_label(RADIO_IF_NR5G, 250), "n1");
        assert_eq!(decode_active_band_label(RADIO_IF_NR5G, 251), "n2");
        assert_eq!(decode_active_band_label(RADIO_IF_NR5G, 252), "n3");
        assert_eq!(decode_active_band_label(RADIO_IF_NR5G, 253), "n5");
        assert_eq!(decode_active_band_label(RADIO_IF_NR5G, 254), "n7");
        assert_eq!(decode_active_band_label(RADIO_IF_NR5G, 255), "n8");
        assert_eq!(decode_active_band_label(RADIO_IF_NR5G, 256), "n20");
        assert_eq!(decode_active_band_label(RADIO_IF_NR5G, 257), "n28");
        assert_eq!(decode_active_band_label(RADIO_IF_NR5G, 258), "n38");
        assert_eq!(decode_active_band_label(RADIO_IF_NR5G, 259), "n41");
        assert_eq!(decode_active_band_label(RADIO_IF_NR5G, 262), "n66");
        assert_eq!(decode_active_band_label(RADIO_IF_NR5G, 264), "n71");
        assert_eq!(decode_active_band_label(RADIO_IF_NR5G, 268), "n77");
        assert_eq!(decode_active_band_label(RADIO_IF_NR5G, 269), "n78");
        assert_eq!(decode_active_band_label(RADIO_IF_NR5G, 270), "n79");
        assert_eq!(decode_active_band_label(RADIO_IF_NR5G, 277), "n257");
        assert_eq!(decode_active_band_label(RADIO_IF_NR5G, 278), "n258");
        assert_eq!(decode_active_band_label(RADIO_IF_NR5G, 280), "n260");
        assert_eq!(decode_active_band_label(RADIO_IF_NR5G, 281), "n261");
        assert_eq!(decode_active_band_label(RADIO_IF_NR5G, 282), "n12");
        assert_eq!(decode_active_band_label(RADIO_IF_NR5G, 283), "n25");
        assert_eq!(decode_active_band_label(RADIO_IF_NR5G, 289), "n48");

        // US + EU + APAC E-UTRA (LTE) bands
        assert_eq!(decode_active_band_label(RADIO_IF_LTE, 120), "B1");
        assert_eq!(decode_active_band_label(RADIO_IF_LTE, 121), "B2");
        assert_eq!(decode_active_band_label(RADIO_IF_LTE, 122), "B3");
        assert_eq!(decode_active_band_label(RADIO_IF_LTE, 123), "B4");
        assert_eq!(decode_active_band_label(RADIO_IF_LTE, 124), "B5");
        assert_eq!(decode_active_band_label(RADIO_IF_LTE, 126), "B7");
        assert_eq!(decode_active_band_label(RADIO_IF_LTE, 127), "B8");
        assert_eq!(decode_active_band_label(RADIO_IF_LTE, 131), "B12");
        assert_eq!(decode_active_band_label(RADIO_IF_LTE, 132), "B13");
        assert_eq!(decode_active_band_label(RADIO_IF_LTE, 133), "B14");
        assert_eq!(decode_active_band_label(RADIO_IF_LTE, 145), "B20");
        assert_eq!(decode_active_band_label(RADIO_IF_LTE, 148), "B25");
        assert_eq!(decode_active_band_label(RADIO_IF_LTE, 149), "B41");
        assert_eq!(decode_active_band_label(RADIO_IF_LTE, 158), "B28");
        assert_eq!(decode_active_band_label(RADIO_IF_LTE, 160), "B30");
        assert_eq!(decode_active_band_label(RADIO_IF_LTE, 161), "B66");
        assert_eq!(decode_active_band_label(RADIO_IF_LTE, 167), "B48");
        assert_eq!(decode_active_band_label(RADIO_IF_LTE, 168), "B71");

        // DL bandwidth enum decoding
        assert_eq!(decode_dl_bandwidth_mhz(5), Some(20.0));
        assert_eq!(decode_dl_bandwidth_mhz(16), Some(90.0));
        assert_eq!(decode_dl_bandwidth_mhz(17), Some(100.0));
        assert_eq!(decode_dl_bandwidth_mhz(100), Some(100.0));

        // Cell ID & BCD PLMN decoding
        assert_eq!(decode_lte_eci(0x01A2_B3C4), (0x01A2B3, 0xC4));
        assert_eq!(decode_nr_nci(0x0001_060F_4137, 28), (0x01060F41, 0x37));
        assert_eq!(decode_bcd_plmn([0x13, 0x00, 0x62]), ("310".into(), "260".into()));
    }

    #[tokio::test]
    async fn system_selection_preference_and_network_scan_roundtrip() {
        let mock = MockQmiClient::new(|msg_id, req| {
            let mut w = TlvWriter::new();
            match msg_id {
                NAS_SET_SYSTEM_SELECTION_PREFERENCE => {
                    let parsed = parse_tlvs(req)?;
                    assert_eq!(read_u16_le(&parsed, 0x11), Some(RatModePref::Nr5gSaOnly.to_mode_mask()));
                    assert_eq!(read_u8(&parsed, 0x17), Some(1));
                    assert!(find_tlv(&parsed, 0x2E).is_some());
                }
                NAS_GET_SYSTEM_SELECTION_PREFERENCE => {
                    w.push_u16(0x11, RatModePref::Nr5gNsaLte.to_mode_mask());
                    w.push_u64(0x15, encode_band_bitmask_u64(&[2, 12, 41]));
                    w.push_bytes(0x29, &encode_ext_band_mask_4xu64(&[2, 12, 41, 66, 71])).unwrap();
                    w.push_bytes(0x2E, &encode_ext_band_mask_4xu64(&[25, 41, 71])).unwrap();
                    w.push_u32(0x23, 1);
                }
                NAS_PERFORM_NETWORK_SCAN => {
                    let mut info = Vec::new();
                    info.extend_from_slice(&1u16.to_le_bytes());
                    info.extend_from_slice(&310u16.to_le_bytes());
                    info.extend_from_slice(&260u16.to_le_bytes());
                    info.push(0x01); // current/available
                    info.push(8);
                    info.extend_from_slice(b"T-Mobile");
                    w.push_bytes(0x10, &info).unwrap();

                    let mut rats = Vec::new();
                    rats.extend_from_slice(&1u16.to_le_bytes());
                    rats.extend_from_slice(&310u16.to_le_bytes());
                    rats.extend_from_slice(&260u16.to_le_bytes());
                    rats.push(RADIO_IF_NR5G);
                    w.push_bytes(0x11, &rats).unwrap();
                }
                other => return Err(QmiError::Malformed(format!("unexpected {other:#x}"))),
            }
            let mut out = parse_tlvs(&make_result_ok_tlv())?;
            out.extend(parse_tlvs(&w.finish())?);
            Ok(out)
        });

        let pref = SystemSelectionPreference {
            mode_pref: Some(RatModePref::Nr5gSaOnly.to_mode_mask()),
            lte_band_pref: None,
            ext_lte_band_pref: vec![],
            nr5g_band_pref: vec![41, 71],
            nr5g_nsa_band_pref: vec![],
            ue_usage_setting: Some(1),
            change_duration: 1,
        };
        set_system_selection_preference(&mock, &pref).await.unwrap();

        let got = get_system_selection_preference(&mock).await.unwrap();
        assert_eq!(got.mode_pref, Some(MODE_PREF_LTE | MODE_PREF_NR5G));
        assert_eq!(got.ext_lte_band_pref, vec![2, 12, 41, 66, 71]);
        assert_eq!(got.nr5g_band_pref, vec![25, 41, 71]);
        assert_eq!(got.ue_usage_setting, Some(1));

        let scan = perform_network_scan(&mock).await.unwrap();
        assert_eq!(scan.len(), 1);
        assert_eq!(scan[0].mcc, 310);
        assert_eq!(scan[0].mnc, 260);
        assert_eq!(scan[0].description, "T-Mobile");
        assert_eq!(scan[0].rat, Some("NR5G"));
    }

    #[tokio::test]
    async fn serving_system_plmn_and_fallback_operator_lookup() {
        let mock = MockQmiClient::new(|msg_id, _| {
            assert_eq!(msg_id, NAS_GET_SERVING_SYSTEM);
            let mut w = TlvWriter::new();
            let mut plmn = Vec::new();
            plmn.extend_from_slice(&310u16.to_le_bytes());
            plmn.extend_from_slice(&260u16.to_le_bytes());
            plmn.push(8);
            plmn.extend_from_slice(b"T-Mobile");
            w.push_bytes(0x12, &plmn).unwrap();
            w.push_u8(0x1D, 1);
            let mut out = parse_tlvs(&make_result_ok_tlv())?;
            out.extend(parse_tlvs(&w.finish())?);
            Ok(out)
        });
        let plmn = get_serving_system_plmn(&mock).await.unwrap().expect("PLMN parsed");
        assert_eq!(plmn.mcc_str(), "310");
        assert_eq!(plmn.mnc_str(), "260");
        assert_eq!(plmn.resolved_operator().as_deref(), Some("T-Mobile"));

        // Empty description falls back to MCC-MNC table.
        let mut w = TlvWriter::new();
        let mut raw = Vec::new();
        raw.extend_from_slice(&311u16.to_le_bytes());
        raw.extend_from_slice(&480u16.to_le_bytes());
        raw.push(0);
        w.push_bytes(0x12, &raw).unwrap();
        let parsed = parse_serving_system_plmn_tlvs(&parse_tlvs(&w.finish()).unwrap()).unwrap();
        assert_eq!(parsed.resolved_operator().as_deref(), Some("Verizon"));
        assert_eq!(plmn_operator_name("310", "410"), Some("AT&T"));
        assert_eq!(plmn_operator_name("262", "01"), Some("Telekom"));
        assert_eq!(plmn_operator_name("999", "99"), None);
    }

    #[test]
    fn tx_rx_info_clears_tx_power_when_rrc_idle() {
        let mut w = TlvWriter::new();
        // TLV 0x12: in_traffic = 0 (RRC idle), stale raw tx_power = 185 (18.5 dBm)
        let mut tx = vec![0u8];
        tx.extend_from_slice(&185i32.to_le_bytes());
        w.push_bytes(0x12, &tx).unwrap();
        let tlvs = parse_tlvs(&w.finish()).unwrap();
        let info = parse_tx_rx_info_tlvs(RADIO_IF_NR5G, &tlvs);
        assert!(!info.in_traffic);
        assert_eq!(info.tx_power_dbm, None);
    }

    #[tokio::test]
    async fn build_and_encode_vendor_neutral_band_lock_0x0033() {
        let pref = build_band_lock_preference(
            &[2, 12, 66, 71],
            &[41, 71],
            &[25, 41, 71, 260],
            Some("LTE:NR5G"),
            Some(0),
            true,
        );
        assert_eq!(pref.mode_pref, Some(MODE_PREF_LTE | MODE_PREF_NR5G));
        assert_eq!(pref.change_duration, 1);

        let mock = MockQmiClient::new(|msg_id, req| {
            assert_eq!(msg_id, NAS_SET_SYSTEM_SELECTION_PREFERENCE);
            let parsed = parse_tlvs(req)?;
            assert_eq!(read_u16_le(&parsed, 0x11), Some(MODE_PREF_LTE | MODE_PREF_NR5G));
            assert_eq!(read_u8(&parsed, 0x17), Some(1));
            let lte_ext = find_tlv(&parsed, 0x29).expect("TLV 0x29 LTE ext mask");
            assert_eq!(decode_ext_band_mask_bytes(lte_ext), vec![2, 12, 66, 71]);
            let nr_sa = find_tlv(&parsed, 0x2E).expect("TLV 0x2E NR SA mask");
            assert_eq!(decode_ext_band_mask_bytes(nr_sa), vec![25, 41, 71, 260]);
            let nr_nsa = find_tlv(&parsed, 0x2F).expect("TLV 0x2F NR NSA mask");
            assert_eq!(decode_ext_band_mask_bytes(nr_nsa), vec![41, 71]);
            parse_tlvs(&make_result_ok_tlv())
        });
        set_system_selection_preference(&mock, &pref).await.unwrap();
        assert_eq!(mode_pref_to_str(MODE_PREF_LTE | MODE_PREF_NR5G), "LTE:NR5G");
        assert_eq!(mode_pref_to_str(MODE_PREF_NR5G), "NR5G");
        assert_eq!(mode_pref_to_str(MODE_PREF_LTE), "LTE");
        assert_eq!(mode_pref_to_str(RatModePref::Auto.to_mode_mask()), "AUTO");
    }

    #[tokio::test]
    async fn decodes_rrc_state_cqi_lte_cphy_ca_and_extended_rf_band_tlvs() {
        let mock = MockQmiClient::new(|msg_id, _| {
            let mut w = TlvWriter::new();
            match msg_id {
                NAS_GET_RRC_STATE => {
                    w.push_u32(0x10, 0); // LTE IDLE
                    w.push_u32(0x11, 1); // NR5G CONNECTED
                }
                NAS_GET_CQI_INFO => {
                    // LTE CQI list: 1 entry (CQI 11)
                    w.push_bytes(0x10, &[1, 11]).unwrap();
                    // NR5G per-CC CQI list: 2 CCs, 2 codewords/CC: CC0=(14,13), CC1=(12,11)
                    w.push_bytes(0x11, &[2, 14, 13, 12, 11]).unwrap();
                }
                NAS_GET_LTE_CPHY_CA_INFO => {
                    w.push_u32(0x10, 5); // 20 MHz agg
                    // TLV 0x15: PCell ext (pci=100, earfcn=66786, bw=5 (20MHz), band=161 (B66))
                    let mut pc = Vec::new();
                    pc.extend_from_slice(&100u16.to_le_bytes());
                    pc.extend_from_slice(&66786u32.to_le_bytes());
                    pc.extend_from_slice(&5u32.to_le_bytes());
                    pc.extend_from_slice(&161u16.to_le_bytes());
                    w.push_bytes(0x15, &pc).unwrap();
                    // TLV 0x16: 1 SCell ext (pci=102, earfcn=900, bw=4 (15MHz), band=121 (B2), state=2, idx=1)
                    let mut sc = vec![1u8];
                    sc.extend_from_slice(&102u16.to_le_bytes());
                    sc.extend_from_slice(&900u32.to_le_bytes());
                    sc.extend_from_slice(&4u32.to_le_bytes());
                    sc.extend_from_slice(&121u16.to_le_bytes());
                    sc.extend_from_slice(&2u32.to_le_bytes());
                    sc.push(1);
                    w.push_bytes(0x16, &sc).unwrap();
                }
                NAS_GET_RF_BAND_INFO => {
                    // TLV 0x11: 1 NR5G PCC n41 (259) @ 501390
                    let mut ext = vec![1u8, RADIO_IF_NR5G];
                    ext.extend_from_slice(&259u16.to_le_bytes());
                    ext.extend_from_slice(&501390u32.to_le_bytes());
                    w.push_bytes(0x11, &ext).unwrap();
                    // TLV 0x14: NR5G BW-only list [1, 17 (100 MHz)]
                    let mut bw14 = vec![1u8];
                    bw14.extend_from_slice(&17u32.to_le_bytes());
                    w.push_bytes(0x14, &bw14).unwrap();
                    // TLV 0x15: extra NR5G SCC n41 (259) @ 521310, bw=16 (90 MHz)
                    let mut ext15 = vec![1u8, RADIO_IF_NR5G];
                    ext15.extend_from_slice(&259u16.to_le_bytes());
                    ext15.extend_from_slice(&521310u32.to_le_bytes());
                    ext15.extend_from_slice(&16u32.to_le_bytes());
                    w.push_bytes(0x15, &ext15).unwrap();
                }
                other => return Err(QmiError::Malformed(format!("unexpected {other:#x}"))),
            }
            let mut out = parse_tlvs(&make_result_ok_tlv())?;
            out.extend(parse_tlvs(&w.finish())?);
            Ok(out)
        });

        let rrc = get_rrc_state(&mock).await.unwrap().expect("RRC state");
        assert_eq!(rrc.lte, Some(NasRrcState::Idle));
        assert_eq!(rrc.nr5g, Some(NasRrcState::Connected));
        assert_eq!(rrc.effective(true), Some(NasRrcState::Connected));
        assert_eq!(rrc.effective(false), Some(NasRrcState::Idle));
        assert!(rrc.is_connected());

        let cqi = get_cqi_info(&mock).await.unwrap().expect("CQI info");
        assert_eq!(cqi.lte_cqi, vec![11]);
        assert_eq!(cqi.nr5g_cc_cqi.len(), 2);
        assert_eq!(cqi.nr5g_cc_cqi[0].cw0_cqi, Some(14));
        assert_eq!(cqi.nr5g_cc_cqi[0].cw1_cqi, Some(13));
        assert_eq!(cqi.nr5g_cc_cqi[1].cw0_cqi, Some(12));
        assert_eq!(cqi.nr5g_cc_cqi[1].cw1_cqi, Some(11));
        assert_eq!(cqi.primary_cqi(true), Some(14));
        assert_eq!(cqi_to_spectral_efficiency_256qam(0), None);
        assert_eq!(cqi_to_spectral_efficiency_256qam(1), Some(0.1523));
        assert_eq!(cqi_to_spectral_efficiency_256qam(14), Some(6.9141));
        assert_eq!(cqi_to_spectral_efficiency_256qam(15), Some(7.4063));
        assert_eq!(cqi_to_spectral_efficiency_256qam(16), None);

        let ca = get_lte_cphy_ca_info(&mock).await.unwrap().expect("LTE CPHY CA");
        assert_eq!(ca.agg_dl_bandwidth_mhz, Some(20.0));
        let pc = ca.pcell.expect("pcell");
        assert_eq!(pc.pci, 100);
        assert_eq!(pc.earfcn, 66786);
        assert_eq!(pc.dl_bandwidth_mhz, Some(20.0));
        assert_eq!(ca.scells.len(), 1);
        assert_eq!(ca.scells[0].pci, 102);
        assert_eq!(ca.scells[0].earfcn, 900);
        assert_eq!(ca.scells[0].dl_bandwidth_mhz, Some(15.0));
        assert_eq!(ca.scells[0].state, 2);

        let bands = get_rf_band_info(&mock).await.unwrap();
        assert_eq!(bands.len(), 2);
        assert_eq!(bands[0].arfcn, 501390);
        assert_eq!(bands[0].bandwidth_mhz(), Some(100.0));
        assert_eq!(bands[1].arfcn, 521310);
        assert_eq!(bands[1].bandwidth_mhz(), Some(90.0));

        // Empty / truncated TLVs must never panic and must degrade cleanly.
        assert_eq!(parse_rrc_state_tlvs(&[]), None);
        assert_eq!(parse_rrc_state_tlvs(&[(0x10, vec![]), (0x11, vec![99])]), None);
        assert_eq!(parse_cqi_info_tlvs(&[]), None);
        assert_eq!(parse_cqi_info_tlvs(&[(0x10, vec![0]), (0x11, vec![4, 0])]), None);
        assert_eq!(parse_lte_cphy_ca_info_tlvs(&[]), None);
        assert_eq!(
            parse_lte_cphy_ca_info_tlvs(&[(0x15, vec![1, 2]), (0x16, vec![3, 1, 2])]),
            None
        );
        assert!(parse_rf_band_info_tlvs(&[(0x13, vec![5, 1]), (0x14, vec![]), (0x15, vec![2])]).is_empty());

        // Unsupported QMI protocol error returns Ok(None) cleanly instead of failing.
        let unsupported = MockQmiClient::new(|_, _| {
            let mut w = TlvWriter::new();
            // Result TLV 0x02: failure (result=1, error=0x0047 Not Supported)
            w.push_bytes(0x02, &[0x01, 0x00, 0x47, 0x00]).unwrap();
            parse_tlvs(&w.finish())
        });
        assert_eq!(get_rrc_state(&unsupported).await.unwrap(), None);
        assert_eq!(get_cqi_info(&unsupported).await.unwrap(), None);
        assert_eq!(get_lte_cphy_ca_info(&unsupported).await.unwrap(), None);
    }

    #[test]
    fn rrc_state_rejects_one_byte_valid_boolean_and_accepts_u32_enum() {
        // Generic 1-byte `0x01` (`valid = true`) in TLV 0x10/0x11 must NEVER decode as Connected.
        assert_eq!(
            parse_rrc_state_tlvs(&[(0x10, vec![0x01]), (0x11, vec![0x01])]),
            None
        );
        // Wrong lengths (2, 3, 5 bytes) and out-of-range u32 values (> 3) are rejected.
        assert_eq!(
            parse_rrc_state_tlvs(&[
                (0x10, vec![1, 0]),
                (0x11, vec![1, 0, 0, 0, 0]),
            ]),
            None
        );
        assert_eq!(
            parse_rrc_state_tlvs(&[(0x11, 4u32.to_le_bytes().to_vec())]),
            None
        );
        // Unknown/unmapped enum value 3 does not produce Connected.
        assert_eq!(
            parse_rrc_state_tlvs(&[(0x11, 3u32.to_le_bytes().to_vec())]),
            None
        );
        // Exact 4-byte u32 values 0 (Idle), 1 (Connected), 2 (Inactive) decode cleanly.
        let snap = parse_rrc_state_tlvs(&[
            (0x10, 2u32.to_le_bytes().to_vec()),
            (0x11, 1u32.to_le_bytes().to_vec()),
        ])
        .expect("valid 4-byte RRC state");
        assert_eq!(snap.lte, Some(NasRrcState::Inactive));
        assert_eq!(snap.nr5g, Some(NasRrcState::Connected));
    }

    #[test]
    fn cqi_info_enforces_exact_length_count_and_value_bounds() {
        // 1-byte boolean `0x01` must be rejected (never treated as CQI=1).
        assert_eq!(
            parse_cqi_info_tlvs(&[(0x10, vec![1]), (0x11, vec![1])]),
            None
        );
        // Count 0 or > 8 rejected.
        assert_eq!(parse_cqi_info_tlvs(&[(0x10, vec![0])]), None);
        assert_eq!(
            parse_cqi_info_tlvs(&[(0x11, vec![9, 10, 10, 10, 10, 10, 10, 10, 10, 10])]),
            None
        );
        // Any CQI outside 1..=15 (including 0 or 16) rejects the entire TLV.
        assert_eq!(
            parse_cqi_info_tlvs(&[(0x11, vec![2, 14, 13, 12, 0])]),
            None
        );
        assert_eq!(
            parse_cqi_info_tlvs(&[(0x10, vec![2, 11, 16])]),
            None
        );
        // Mismatched length (neither 1 + count nor 1 + count * 2) rejects the entire TLV.
        assert_eq!(
            parse_cqi_info_tlvs(&[(0x11, vec![2, 14, 13, 12])]),
            None
        );
        assert_eq!(
            parse_cqi_info_tlvs(&[(0x11, vec![1, 14, 13, 12])]),
            None
        );
        // Single-codeword 1 + count format with all values in 1..=15 succeeds.
        let single = parse_cqi_info_tlvs(&[(0x11, vec![2, 15, 13])]).expect("valid 1+count");
        assert_eq!(single.nr5g_cc_cqi.len(), 2);
        assert_eq!(single.nr5g_cc_cqi[0].cw0_cqi, Some(15));
        assert_eq!(single.nr5g_cc_cqi[0].cw1_cqi, None);
        assert_eq!(single.nr5g_cc_cqi[1].cw0_cqi, Some(13));
    }

    #[test]
    fn ext_rf_band_list_tlv_rejects_invalid_rat_zero_arfcn_and_unknown_bands() {
        // Base valid PCC in TLV 0x11: NR5G n41 (259) @ 501390 + valid TLV 0x12 BW 100 MHz (17).
        let mut base = Vec::new();
        let mut tlv11 = vec![1u8, RADIO_IF_NR5G];
        tlv11.extend_from_slice(&259u16.to_le_bytes());
        tlv11.extend_from_slice(&501390u32.to_le_bytes());
        base.push((0x11u8, tlv11));
        let mut tlv12 = vec![1u8, RADIO_IF_NR5G];
        tlv12.extend_from_slice(&17u32.to_le_bytes());
        base.push((0x12u8, tlv12));

        // 1. Invalid radio_if (0x05) in TLV 0x15 must be rejected cleanly.
        let mut bad_rat = vec![1u8, 0x05];
        bad_rat.extend_from_slice(&259u16.to_le_bytes());
        bad_rat.extend_from_slice(&521310u32.to_le_bytes());
        bad_rat.extend_from_slice(&16u32.to_le_bytes());
        assert!(parse_ext_band_list_tlv(&bad_rat).is_none());

        // 2. Zero ARFCN in TLV 0x15 must be rejected cleanly.
        let mut zero_arfcn = vec![1u8, RADIO_IF_NR5G];
        zero_arfcn.extend_from_slice(&259u16.to_le_bytes());
        zero_arfcn.extend_from_slice(&0u32.to_le_bytes());
        zero_arfcn.extend_from_slice(&16u32.to_le_bytes());
        assert!(parse_ext_band_list_tlv(&zero_arfcn).is_none());

        // 3. Unknown/raw fallback band ID (999) or mismatched RAT/band (LTE + n41=259) rejected.
        let mut unknown_band = vec![1u8, RADIO_IF_NR5G];
        unknown_band.extend_from_slice(&999u16.to_le_bytes());
        unknown_band.extend_from_slice(&521310u32.to_le_bytes());
        assert!(parse_ext_band_list_tlv(&unknown_band).is_none());

        let mut mismatched_rat_band = vec![1u8, RADIO_IF_LTE];
        mismatched_rat_band.extend_from_slice(&259u16.to_le_bytes());
        mismatched_rat_band.extend_from_slice(&521310u32.to_le_bytes());
        assert!(parse_ext_band_list_tlv(&mismatched_rat_band).is_none());

        // 4. Whole TLV is rejected if the second entry is invalid (no partial phantom SCCs).
        let mut partial_bad = vec![2u8, RADIO_IF_NR5G];
        partial_bad.extend_from_slice(&259u16.to_le_bytes());
        partial_bad.extend_from_slice(&521310u32.to_le_bytes());
        partial_bad.push(RADIO_IF_NR5G);
        partial_bad.extend_from_slice(&999u16.to_le_bytes());
        partial_bad.extend_from_slice(&525000u32.to_le_bytes());
        assert!(parse_ext_band_list_tlv(&partial_bad).is_none());

        // 5. Garbage 5-byte TLV 0x13 must NOT pollute bw_by_rat for valid PCC.
        let mut garbage_bw = vec![1u8];
        garbage_bw.extend_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
        assert!(parse_ext_band_list_tlv(&garbage_bw).is_none());

        let mut tlvs = base;
        tlvs.push((0x13, garbage_bw));
        tlvs.push((0x14, unknown_band));
        tlvs.push((0x15, partial_bad));
        let parsed = parse_rf_band_info_tlvs(&tlvs);
        assert_eq!(parsed.len(), 1, "phantom SCCs must never be injected");
        assert_eq!(parsed[0].arfcn, 501390);
        assert_eq!(parsed[0].bandwidth_mhz(), Some(100.0));
    }
}
