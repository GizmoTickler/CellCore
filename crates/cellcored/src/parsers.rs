use std::{collections::BTreeMap, fs, path::Path};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ServingCellInfo {
    pub state: String,
    pub rat: String,
    pub duplex_mode: String,
    pub mcc: String,
    pub mnc: String,
    pub cell_id: String,
    pub pci: Option<i32>,
    pub tac: String,
    pub arfcn: Option<i64>,
    pub band: String,
    pub ul_bandwidth_mhz: Option<f64>,
    pub dl_bandwidth_mhz: Option<f64>,
    pub rsrp: Option<f64>,
    pub rsrq: Option<f64>,
    pub sinr: Option<f64>,
    pub tx_power: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scs_khz: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nsa_nr5g_pci: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nsa_nr5g_arfcn: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nsa_nr5g_band: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nsa_nr5g_rsrp: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nsa_nr5g_sinr: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nsa_nr5g_rsrq: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nsa_nr5g_bw_mhz: Option<f64>,
    pub srxlev: Option<f64>,
    pub raw: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct MimoSignalData {
    pub rsrp: Vec<Option<f64>>,
    pub rsrq: Vec<Option<f64>>,
    pub sinr: Vec<Option<f64>>,
    /// The RAT the readings are for; `None` when no reply named one (no
    /// cell). Never guessed.
    pub rat: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct CarrierComponent {
    pub role: String,
    pub arfcn: i64,
    pub bandwidth_code: i32,
    pub bandwidth_mhz: Option<f64>,
    pub band: String,
    pub pci: Option<i32>,
    pub pcell_state: Option<i32>,
    pub ul_configured: bool,
    pub ul_arfcn: Option<i64>,
    pub ul_bandwidth_mhz: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rsrp: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rsrq: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rssi: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sinr: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dl_mimo_layers: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ul_mimo_layers: Option<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct WwanBearerInfo {
    pub iface: String,
    pub cid: i32,
    pub ip_type: String,
    pub status: String,
    pub apn: String,
    pub ipv4: Option<String>,
    pub ipv4_gateway: Option<String>,
    pub ipv4_dns1: Option<String>,
    pub ipv4_dns2: Option<String>,
    pub ipv6: Option<String>,
    pub ipv6_gateway: Option<String>,
    pub ipv6_dns1: Option<String>,
    pub ipv6_dns2: Option<String>,
    pub ipv6_prefix_length: Option<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct TimeAdvanceInfo {
    pub nr5g_raw: Option<i64>,
    pub nr5g_steps: Option<i64>,
    pub nr5g_meters: Option<i64>,
    pub lte_ta: Option<i64>,
    pub lte_meters: Option<i64>,
    pub active_meters: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TempSensor {
    pub sensor: String,
    pub celsius: f64,
    pub domain: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MbnProfile {
    pub index: i32,
    pub selected: bool,
    pub activated: bool,
    pub name: String,
    pub version: String,
    pub date: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QmapLanIpInfo {
    pub pool_start: String,
    pub pool_end: String,
    pub gateway_ip: String,
    pub netmask: String,
    pub raw: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MpdnRule {
    pub slot: i32,
    pub apn_slot: i32,
    pub vlan_id: i32,
    pub mode: String,
    pub mac: String,
    pub raw: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NeighborCellInfo {
    pub rat: String,
    pub r#type: String,
    pub arfcn: Option<i64>,
    pub pci: Option<i32>,
    pub rsrp: Option<f64>,
    pub rsrq: Option<f64>,
    pub sinr: Option<f64>,
    pub srxlev: Option<f64>,
    pub raw: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QscanEntry {
    pub rat: String,
    pub mcc: String,
    pub mnc: String,
    pub arfcn: Option<i64>,
    pub pci: Option<i32>,
    pub rsrp: Option<f64>,
    pub rsrq: Option<f64>,
    pub srxlev: Option<f64>,
    pub scs: String,
    pub band: String,
    pub cell_id: String,
    pub tac: String,
    pub bandwidth: String,
    pub raw: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegStateInfo {
    pub stat: Option<i32>,
    pub label: String,
    pub tac: String,
    pub cell_id: String,
}

pub fn clean_at_lines_iter(resp: &str) -> impl Iterator<Item = &str> {
    resp.lines()
        .map(|l| l.trim().trim_end_matches('\r'))
        .filter(|l| {
            !l.is_empty()
                && *l != "OK"
                && *l != "ERROR"
                && !l.starts_with("+CME ERROR")
                && !l.starts_with("+CMS ERROR")
                && !is_at_echo(l)
        })
}

pub fn clean_at_lines(resp: &str) -> Vec<String> {
    clean_at_lines_iter(resp).map(str::to_string).collect()
}

fn is_at_echo(line: &str) -> bool {
    let b = line.as_bytes();
    if b.len() < 2 || !b[..2].eq_ignore_ascii_case(b"AT") {
        return false;
    }
    b.len() == 2 || matches!(b[2], b'+' | b'E' | b'e')
}

fn unquote_str(v: Option<&str>) -> &str {
    let Some(raw) = v else {
        return "";
    };
    let s = raw.trim();
    if s == "-" || s.eq_ignore_ascii_case("null") || s.eq_ignore_ascii_case("N/A") {
        return "";
    }
    s.strip_prefix('"')
        .and_then(|t| t.strip_suffix('"'))
        .unwrap_or(s)
        .trim()
}

pub fn unquote(v: Option<&str>) -> String {
    unquote_str(v).to_string()
}

fn to_i32(v: Option<&str>) -> Option<i32> {
    let s = unquote_str(v);
    if s.is_empty() {
        return None;
    }
    s.parse::<i32>().ok()
}

fn to_i64(v: Option<&str>) -> Option<i64> {
    let s = unquote_str(v);
    if s.is_empty() {
        return None;
    }
    s.parse::<i64>().ok()
}

fn to_f64(v: Option<&str>) -> Option<f64> {
    let s = unquote_str(v);
    if s.is_empty() {
        return None;
    }
    s.parse::<f64>().ok().filter(|n| n.is_finite())
}

pub struct SplitCsvFields<'a> {
    rest: Option<&'a str>,
}

impl<'a> Iterator for SplitCsvFields<'a> {
    type Item = &'a str;

    fn next(&mut self) -> Option<Self::Item> {
        let s = self.rest?;
        let mut in_quotes = false;
        for (idx, b) in s.bytes().enumerate() {
            match b {
                b'"' => in_quotes = !in_quotes,
                b',' if !in_quotes => {
                    self.rest = Some(&s[idx + 1..]);
                    return Some(s[..idx].trim());
                }
                _ => {}
            }
        }
        self.rest = None;
        Some(s.trim())
    }
}

pub fn split_csv_fields_iter(line: &str) -> SplitCsvFields<'_> {
    SplitCsvFields { rest: Some(line) }
}

pub fn split_csv_fields(line: &str) -> Vec<String> {
    split_csv_fields_iter(line).map(str::to_string).collect()
}

struct CsvFields<'a> {
    buf: [&'a str; 24],
    len: usize,
}

impl<'a> CsvFields<'a> {
    fn parse(line: &'a str) -> Self {
        let mut buf = [""; 24];
        let mut len = 0;
        for field in split_csv_fields_iter(line) {
            if len < buf.len() {
                buf[len] = field;
                len += 1;
            } else {
                break;
            }
        }
        Self { buf, len }
    }

    fn first(&self) -> Option<&'a str> {
        (self.len > 0).then(|| self.buf[0])
    }

    fn get(&self, idx: usize) -> Option<&'a str> {
        (idx < self.len).then(|| self.buf[idx])
    }

    fn len(&self) -> usize {
        self.len
    }
}

pub fn parse_scalar_at_value(resp: &str, prefix: &str) -> String {
    for line in clean_at_lines_iter(resp) {
        if !prefix.is_empty() {
            if let Some(rest) = line.strip_prefix(prefix) {
                let cleaned = rest.trim_start_matches([':', ' ', '\t']);
                return unquote(Some(cleaned));
            }
            continue;
        }
        return unquote(Some(line));
    }
    String::new()
}

/// The subscriber number from `AT+CNUM`: `+CNUM: [<alpha>],<number>,<type>`,
/// the first line that carries a number. Empty when the SIM stores none.
pub fn parse_cnum_number(resp: &str) -> String {
    clean_at_lines_iter(resp)
        .filter_map(|line| line.strip_prefix("+CNUM:"))
        .find_map(|rest| {
            let num = unquote_str(split_csv_fields_iter(rest.trim()).nth(1));
            (!num.is_empty()).then(|| num.to_string())
        })
        .unwrap_or_default()
}

pub fn decode_nr_bw_mhz(code: Option<i32>, arfcn: Option<i64>, from_qeng: bool) -> Option<f64> {
    let c = code?;
    let is_fr1 = arfcn.is_some_and(|a| a > 0 && a < 2_054_166);
    if from_qeng && is_fr1 && c == 14 {
        return Some(90.0);
    }
    let mhz = match c {
        0 => 5.0,
        1 => 10.0,
        2 => 15.0,
        3 => 20.0,
        4 => 25.0,
        5 => 30.0,
        6 => 40.0,
        7 => 50.0,
        8 => 60.0,
        9 => 70.0,
        10 => 80.0,
        11 => 90.0,
        12 => 100.0,
        13 => 200.0,
        14 => 400.0,
        _ => return None,
    };
    if is_fr1 && mhz > 100.0 {
        return None;
    }
    Some(mhz)
}

pub fn decode_lte_bw_mhz(code: Option<i32>) -> Option<f64> {
    match code? {
        0 | 6 => Some(1.4),
        1 | 15 => Some(3.0),
        2 | 25 => Some(5.0),
        3 | 50 => Some(10.0),
        4 | 75 => Some(15.0),
        5 | 100 => Some(20.0),
        _ => None,
    }
}

fn decode_scs_khz(code: Option<i32>) -> Option<u32> {
    match code? {
        0 => Some(15),
        1 => Some(30),
        2 => Some(60),
        3 => Some(120),
        4 => Some(240),
        _ => None,
    }
}

pub fn parse_carrier_aggregation(resp: &str) -> Vec<CarrierComponent> {
    let mut out = Vec::new();
    for line in clean_at_lines_iter(resp) {
        let Some(body) = line.strip_prefix("+QCAINFO:") else {
            continue;
        };
        let f = CsvFields::parse(body);
        let role = unquote_str(f.first()).to_ascii_uppercase();
        if role != "PCC" && role != "SCC" {
            continue;
        }
        let Some(arfcn) = to_i64(f.get(1)) else {
            continue;
        };
        let Some(bw_code) = to_i32(f.get(2)) else {
            continue;
        };
        let band_raw = unquote_str(f.get(3));
        let band_upper = band_raw.to_ascii_uppercase();
        let is_nr = band_upper.contains("NR5G")
            || (band_upper.starts_with('N')
                && band_upper[1..].bytes().all(|b| b.is_ascii_digit())
                && band_upper.len() > 1);
        let bandwidth_mhz = if is_nr {
            decode_nr_bw_mhz(Some(bw_code), Some(arfcn), false)
        } else {
            decode_lte_bw_mhz(Some(bw_code))
        };

        let (pcell_state, pci, ul_configured, ul_arfcn, ul_bandwidth_mhz, rsrp, rsrq, rssi, sinr) = if is_nr {
            let pcell_state = if role == "SCC" {
                to_i32(f.get(4))
            } else {
                None
            };
            let pci = if role == "PCC" {
                to_i32(f.get(4))
            } else {
                to_i32(f.get(5))
            };
            let ul_flag = if role == "SCC" {
                to_i32(f.get(6))
            } else {
                None
            };
            let ul_bw_code = if role == "SCC" {
                to_i32(f.get(7))
            } else {
                None
            };
            let ul_arfcn = if role == "SCC" {
                to_i64(f.get(8))
            } else {
                None
            };
            let ul_bandwidth_mhz = if role == "SCC" && ul_bw_code.is_some() {
                decode_nr_bw_mhz(ul_bw_code, ul_arfcn.or(Some(arfcn)), false)
            } else {
                None
            };
            (pcell_state, pci, role == "PCC" || ul_flag == Some(1), ul_arfcn, ul_bandwidth_mhz, None, None, None, None)
        } else {
            // Quectel LTE +QCAINFO: "PCC"|"SCC",<earfcn>,<bw>,<band>,<state>,<pcid>,<rsrp>,<rsrq>,<rssi>,<sinr>
            let (pcell_state, pci) = if f.len() >= 6 {
                (to_i32(f.get(4)), to_i32(f.get(5)))
            } else {
                (None, to_i32(f.get(4)))
            };
            let filt = |v: Option<f64>| v.filter(|&x| x != -140.0 && x != -32768.0);
            (
                pcell_state,
                pci,
                role == "PCC",
                None,
                None,
                filt(to_f64(f.get(6))),
                filt(to_f64(f.get(7))),
                filt(to_f64(f.get(8))),
                filt(to_f64(f.get(9))),
            )
        };

        let compact_band = compact_band_name(band_raw);
        out.push(CarrierComponent {
            role,
            arfcn,
            bandwidth_code: bw_code,
            bandwidth_mhz,
            band: compact_band,
            pci,
            pcell_state,
            ul_configured,
            ul_arfcn,
            ul_bandwidth_mhz,
            rsrp,
            rsrq,
            rssi,
            sinr,
            dl_mimo_layers: None,
            ul_mimo_layers: None,
        });
    }
    out
}

/// Parse Fibocom `AT+GTCCINFO?` serving + secondary carrier aggregation lines.
///
/// Expected serving-cell block lines (`1` = PCC, `2` = SCC before any `neighbor cell:` header):
/// `<mode>,<rat>,<mcc>,<mnc>,<tac>,<cell_id>,<arfcn>,<pci>,<band>,<bw>[,...]`
/// where `rat == 9` (or `"NR5G"`) is 5G NR and `rat == 4` (or `"LTE"`) is LTE.
pub fn parse_fibocom_gtccinfo_carriers(resp: &str) -> Vec<CarrierComponent> {
    let mut out = Vec::new();
    let mut in_neighbor_section = false;
    for line in clean_at_lines_iter(resp) {
        let lower = line.to_ascii_lowercase();
        if lower.contains("neighbor") || lower.contains("neighbour") {
            in_neighbor_section = true;
            continue;
        }
        if lower.contains("service cell") || lower.starts_with("+gtccinfo:") {
            in_neighbor_section = false;
            if let Some(rest) = line
                .strip_prefix("+GTCCINFO:")
                .or_else(|| line.strip_prefix("+gtccinfo:"))
            {
                let trimmed = rest.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if let Some(cc) = parse_fibocom_gtccinfo_line(trimmed) {
                    out.push(cc);
                }
            }
            continue;
        }
        if in_neighbor_section {
            continue;
        }
        if let Some(cc) = parse_fibocom_gtccinfo_line(line) {
            out.push(cc);
        }
    }
    out
}

fn parse_fibocom_gtccinfo_line(line: &str) -> Option<CarrierComponent> {
    let f = CsvFields::parse(line);
    if f.len() < 10 {
        return None;
    }
    let mode = to_i32(f.first())?;
    let role = match mode {
        1 => "PCC".to_string(),
        2 => "SCC".to_string(),
        _ => return None,
    };
    let rat_raw = unquote_str(f.get(1));
    let is_nr = rat_raw == "9" || rat_raw.eq_ignore_ascii_case("NR5G");
    let is_lte = rat_raw == "4" || rat_raw.eq_ignore_ascii_case("LTE");
    if !is_nr && !is_lte {
        return None;
    }
    let arfcn = to_i64(f.get(6))?;
    let pci = to_i32(f.get(7));
    let band_num = to_i32(f.get(8))?;
    let band = if is_nr {
        let b = if band_num >= 500 { band_num - 500 } else { band_num };
        format!("n{b}")
    } else {
        let b = if (100..500).contains(&band_num) {
            band_num - 100
        } else {
            band_num
        };
        format!("B{b}")
    };
    let bw_raw = to_i32(f.get(9)).unwrap_or(0);
    let bandwidth_mhz = if is_nr {
        match bw_raw {
            5 | 10 | 15 | 20 | 25 | 30 | 40 | 50 | 60 | 70 | 80 | 90 | 100 | 200 | 400 => {
                Some(f64::from(bw_raw))
            }
            other => decode_nr_bw_mhz(Some(other), Some(arfcn), false),
        }
    } else {
        match bw_raw {
            5 | 10 | 15 | 20 => Some(f64::from(bw_raw)),
            other => decode_lte_bw_mhz(Some(other)),
        }
    };
    Some(CarrierComponent {
        role: role.clone(),
        arfcn,
        bandwidth_code: bw_raw,
        bandwidth_mhz,
        band,
        pci,
        pcell_state: if role == "SCC" { Some(2) } else { None },
        ul_configured: role == "PCC",
        ..Default::default()
    })
}

fn compact_band_name(band_raw: &str) -> String {
    let up = band_raw.trim().to_ascii_uppercase();
    if let Some(rest) = up.strip_prefix("NR5G BAND ") {
        return format!("n{}", rest.trim());
    }
    if let Some(rest) = up.strip_prefix("LTE BAND ") {
        return format!("B{}", rest.trim());
    }
    if band_raw.trim().is_empty() {
        "-".into()
    } else {
        band_raw.trim().to_string()
    }
}

pub fn parse_serving_cell(
    qeng_resp: &str,
    carriers: &[CarrierComponent],
) -> Option<ServingCellInfo> {
    let pcc = carriers.iter().find(|c| c.role == "PCC");
    let mut header_only: Option<ServingCellInfo> = None;
    let mut endc_anchor: Option<ServingCellInfo> = None;

    for line in clean_at_lines_iter(qeng_resp) {
        let Some(body) = line.strip_prefix("+QENG:") else {
            continue;
        };
        let f = CsvFields::parse(body);
        let kind = unquote_str(f.first()).to_ascii_lowercase();
        if kind == "servingcell" {
            let state = {
                let s = unquote(f.get(1));
                if s.is_empty() { "UNKNOWN".into() } else { s }
            };
            let rat = unquote_str(f.get(2)).to_ascii_uppercase();
            if rat == "NR5G-SA" {
                let arfcn = to_i64(f.get(9));
                let band_num = unquote_str(f.get(10));
                let dl_code = to_i32(f.get(11));
                let pci = to_i32(f.get(7));
                let raw_dl_bw = decode_nr_bw_mhz(dl_code, arfcn, true);
                let resolved_bw = pcc.and_then(|c| c.bandwidth_mhz).or(raw_dl_bw);
                return Some(ServingCellInfo {
                    state,
                    rat,
                    duplex_mode: non_empty_or(unquote(f.get(3)), "-"),
                    mcc: unquote(f.get(4)),
                    mnc: unquote(f.get(5)),
                    cell_id: unquote(f.get(6)),
                    pci,
                    tac: unquote(f.get(8)),
                    arfcn,
                    band: if band_num.is_empty() {
                        pcc.map(|c| c.band.clone()).unwrap_or_else(|| "-".into())
                    } else {
                        format!("n{band_num}")
                    },
                    ul_bandwidth_mhz: resolved_bw,
                    dl_bandwidth_mhz: resolved_bw,
                    rsrp: to_f64(f.get(12)),
                    rsrq: to_f64(f.get(13)),
                    sinr: to_f64(f.get(14)),
                    tx_power: None,
                    scs_khz: decode_scs_khz(to_i32(f.get(15))),
                    srxlev: to_f64(f.get(16)),
                    raw: line.to_string(),
                    ..Default::default()
                });
            }
            if rat == "LTE" {
                let band_num = unquote_str(f.get(9));
                return Some(ServingCellInfo {
                    state,
                    rat,
                    duplex_mode: non_empty_or(unquote(f.get(3)), "-"),
                    mcc: unquote(f.get(4)),
                    mnc: unquote(f.get(5)),
                    cell_id: unquote(f.get(6)),
                    pci: to_i32(f.get(7)),
                    tac: unquote(f.get(12)),
                    arfcn: to_i64(f.get(8)),
                    band: if band_num.is_empty() {
                        "-".into()
                    } else {
                        format!("B{band_num}")
                    },
                    ul_bandwidth_mhz: decode_lte_bw_mhz(to_i32(f.get(10))),
                    dl_bandwidth_mhz: decode_lte_bw_mhz(to_i32(f.get(11))),
                    rsrp: to_f64(f.get(13)),
                    rsrq: to_f64(f.get(14)),
                    sinr: to_f64(f.get(16)),
                    tx_power: None,
                    srxlev: to_f64(f.get(17)),
                    raw: line.to_string(),
                    ..Default::default()
                });
            }
            if rat.is_empty() {
                // Multi-line EN-DC (or SEARCH) header; defer returning so following `+QENG: "LTE",...` / `"NR5G-NSA",...` lines populate.
                header_only = Some(ServingCellInfo {
                    state,
                    rat: "UNKNOWN".into(),
                    duplex_mode: non_empty_or(unquote(f.get(3)), "-"),
                    mcc: unquote(f.get(4)),
                    mnc: unquote(f.get(5)),
                    cell_id: unquote(f.get(6)),
                    pci: to_i32(f.get(7)),
                    tac: unquote(f.get(8)),
                    arfcn: to_i64(f.get(9)),
                    band: non_empty_or(unquote(f.get(10)), "-"),
                    ul_bandwidth_mhz: None,
                    dl_bandwidth_mhz: None,
                    rsrp: to_f64(f.get(12)),
                    rsrq: to_f64(f.get(13)),
                    sinr: to_f64(f.get(14)),
                    tx_power: None,
                    srxlev: None,
                    raw: line.to_string(),
                    ..Default::default()
                });
                continue;
            }
            return Some(ServingCellInfo {
                state,
                rat,
                duplex_mode: non_empty_or(unquote(f.get(3)), "-"),
                mcc: unquote(f.get(4)),
                mnc: unquote(f.get(5)),
                cell_id: unquote(f.get(6)),
                pci: to_i32(f.get(7)),
                tac: unquote(f.get(8)),
                arfcn: to_i64(f.get(9)),
                band: non_empty_or(unquote(f.get(10)), "-"),
                ul_bandwidth_mhz: None,
                dl_bandwidth_mhz: None,
                rsrp: to_f64(f.get(12)),
                rsrq: to_f64(f.get(13)),
                sinr: to_f64(f.get(14)),
                tx_power: None,
                srxlev: None,
                raw: line.to_string(),
                ..Default::default()
            });
        }
        if kind == "lte" {
            let band_num = unquote_str(f.get(7));
            endc_anchor = Some(ServingCellInfo {
                state: header_only
                    .as_ref()
                    .map(|h| h.state.clone())
                    .unwrap_or_else(|| "CONNECT".into()),
                rat: "LTE (EN-DC)".into(),
                duplex_mode: non_empty_or(unquote(f.get(1)), "-"),
                mcc: unquote(f.get(2)),
                mnc: unquote(f.get(3)),
                cell_id: unquote(f.get(4)),
                pci: to_i32(f.get(5)),
                tac: unquote(f.get(10)),
                arfcn: to_i64(f.get(6)),
                band: if band_num.is_empty() {
                    "-".into()
                } else {
                    format!("B{band_num}")
                },
                ul_bandwidth_mhz: decode_lte_bw_mhz(to_i32(f.get(8))),
                dl_bandwidth_mhz: decode_lte_bw_mhz(to_i32(f.get(9))),
                rsrp: to_f64(f.get(11)),
                rsrq: to_f64(f.get(12)),
                sinr: to_f64(f.get(14)),
                tx_power: None,
                srxlev: to_f64(f.get(16)),
                raw: line.to_string(),
                ..Default::default()
            });
            continue;
        }
        if kind == "nr5g-nsa" {
            let nr_pci = to_i32(f.get(3));
            let nr_rsrp = to_f64(f.get(4));
            let nr_sinr = to_f64(f.get(5));
            let nr_rsrq = to_f64(f.get(6));
            let nr_arfcn = to_i64(f.get(7));
            let nr_band_num = unquote_str(f.get(8));
            let nr_bw = decode_nr_bw_mhz(to_i32(f.get(9)), nr_arfcn, true);
            let nr_scs = decode_scs_khz(to_i32(f.get(10)));
            let nr_band = (!nr_band_num.is_empty()).then(|| format!("n{nr_band_num}"));

            let info = endc_anchor.get_or_insert_with(|| ServingCellInfo {
                state: header_only
                    .as_ref()
                    .map(|h| h.state.clone())
                    .unwrap_or_else(|| "CONNECT".into()),
                rat: "NR5G-NSA".into(),
                mcc: unquote(f.get(1)),
                mnc: unquote(f.get(2)),
                pci: nr_pci,
                arfcn: nr_arfcn,
                band: nr_band.clone().unwrap_or_else(|| "-".into()),
                dl_bandwidth_mhz: nr_bw,
                ul_bandwidth_mhz: nr_bw,
                rsrp: nr_rsrp,
                sinr: nr_sinr,
                rsrq: nr_rsrq,
                raw: line.to_string(),
                ..Default::default()
            });
            info.nsa_nr5g_pci = nr_pci;
            info.nsa_nr5g_arfcn = nr_arfcn;
            info.nsa_nr5g_band = nr_band;
            info.nsa_nr5g_rsrp = nr_rsrp;
            info.nsa_nr5g_sinr = nr_sinr;
            info.nsa_nr5g_rsrq = nr_rsrq;
            info.nsa_nr5g_bw_mhz = nr_bw;
            if let Some(s) = nr_scs {
                info.scs_khz = Some(s);
            }
        }
    }
    endc_anchor.or(header_only)
}

fn non_empty_or(val: String, fallback: &str) -> String {
    if val.is_empty() {
        fallback.into()
    } else {
        val
    }
}

pub fn parse_mimo_signal(qrsrp_resp: &str, qrsrq_resp: &str, qsinr_resp: &str) -> MimoSignalData {
    let parse_tuples = |resp: &str, prefix: &str| -> Vec<(Vec<Option<f64>>, String)> {
        clean_at_lines_iter(resp)
            .filter(|l| l.starts_with(prefix))
            .map(|line| {
                let rest = line[prefix.len()..].trim_start_matches([':', ' ', '\t']);
                let f = CsvFields::parse(rest);
                let vals = (0..4)
                    .map(|i| {
                        to_f64(f.get(i))
                            .filter(|&n| n != -140.0 && n != -32768.0 && n != 255.0)
                    })
                    .collect();
                let rat = unquote(f.get(4));
                (vals, rat)
            })
            .collect()
    };

    let pick_best = |tuples: Vec<(Vec<Option<f64>>, String)>, preferred_rat: Option<&str>| -> (Vec<Option<f64>>, String) {
        let is_nr = |r: &str| r.to_ascii_uppercase().contains("NR5G");
        let has_valid = |v: &[Option<f64>]| v.iter().any(Option::is_some);

        if let Some(pref) = preferred_rat {
            let want_nr = is_nr(pref);
            if let Some(hit) = tuples
                .iter()
                .find(|(v, r)| is_nr(r) == want_nr && has_valid(v))
            {
                return hit.clone();
            }
        }
        // In EN-DC when both `,LTE` and `,NR5G` lines are present, prefer `,NR5G` when valid.
        if let Some(nr) = tuples.iter().find(|(v, r)| is_nr(r) && has_valid(v)) {
            return nr.clone();
        }
        if let Some(valid) = tuples.iter().find(|(v, _)| has_valid(v)) {
            return valid.clone();
        }
        if let Some(nr_any) = tuples.iter().find(|(_, r)| is_nr(r)) {
            return nr_any.clone();
        }
        tuples
            .into_iter()
            .next()
            .unwrap_or_else(|| (vec![None, None, None, None], String::new()))
    };

    let (rsrp, r1) = pick_best(parse_tuples(qrsrp_resp, "+QRSRP"), None);
    let pref = (!r1.is_empty()).then_some(r1.as_str());
    let (rsrq, r2) = pick_best(parse_tuples(qrsrq_resp, "+QRSRQ"), pref);
    let (sinr, r3) = pick_best(parse_tuples(qsinr_resp, "+QSINR"), pref);
    let rat = [r1, r2, r3].into_iter().find(|s| !s.is_empty());
    MimoSignalData {
        rsrp,
        rsrq,
        sinr,
        rat,
    }
}

fn format_ipv6_rfc5952(hextets: &[u16; 8]) -> String {
    let (mut best_start, mut best_len) = (0usize, 0usize);
    let (mut cur_start, mut cur_len) = (0usize, 0usize);
    let mut in_run = false;
    for (i, &h) in hextets.iter().enumerate() {
        if h == 0 {
            if !in_run {
                cur_start = i;
                cur_len = 1;
                in_run = true;
            } else {
                cur_len += 1;
            }
            if cur_len > best_len {
                best_start = cur_start;
                best_len = cur_len;
            }
        } else {
            in_run = false;
        }
    }
    if best_len < 2 {
        return hextets
            .iter()
            .map(|h| format!("{h:x}"))
            .collect::<Vec<_>>()
            .join(":");
    }
    let left = hextets[..best_start]
        .iter()
        .map(|h| format!("{h:x}"))
        .collect::<Vec<_>>()
        .join(":");
    let right = hextets[best_start + best_len..]
        .iter()
        .map(|h| format!("{h:x}"))
        .collect::<Vec<_>>()
        .join(":");
    format!("{left}::{right}")
}

pub fn decode_3gpp_address(raw: Option<&str>) -> (String, Option<u8>) {
    let s = unquote(raw);
    if s.is_empty() {
        return (String::new(), None);
    }
    if s.contains(':') {
        let mut parts = s.splitn(2, '/');
        let addr = parts.next().unwrap_or("").trim().to_string();
        let plen = parts.next().and_then(|p| p.trim().parse::<u8>().ok());
        return (addr, plen);
    }
    let octets_opt: Option<Vec<u8>> = s.split('.').map(|p| p.parse::<u8>().ok()).collect();
    let Some(octets) = octets_opt else {
        return (s, None);
    };
    if octets.len() == 4 {
        return (
            format!("{}.{}.{}.{}", octets[0], octets[1], octets[2], octets[3]),
            None,
        );
    }
    if octets.len() == 8 {
        let mut prefix = 0u8;
        'outer4: for &b in &octets[4..8] {
            for bit in (0..8).rev() {
                if (b >> bit) & 1 == 1 {
                    prefix += 1;
                } else {
                    break 'outer4;
                }
            }
        }
        return (
            format!("{}.{}.{}.{}", octets[0], octets[1], octets[2], octets[3]),
            if prefix > 0 { Some(prefix) } else { None },
        );
    }
    if octets.len() == 16 || octets.len() == 32 {
        let mut hextets = [0u16; 8];
        for i in 0..8 {
            hextets[i] = ((octets[i * 2] as u16) << 8) | (octets[i * 2 + 1] as u16);
        }
        let plen = if octets.len() == 32 {
            let mut bits = 0u8;
            'outer6: for &b in &octets[16..32] {
                for bit in (0..8).rev() {
                    if (b >> bit) & 1 == 1 {
                        bits += 1;
                    } else {
                        break 'outer6;
                    }
                }
            }
            if bits > 0 { Some(bits) } else { None }
        } else {
            None
        };
        return (format_ipv6_rfc5952(&hextets), plen);
    }
    (s, None)
}

pub fn parse_active_wwan(qmap_wwan_resp: &str, cgcontrdp_resp: &str) -> Vec<WwanBearerInfo> {
    let mut by_cid: BTreeMap<i32, WwanBearerInfo> = BTreeMap::new();

    for line in clean_at_lines_iter(cgcontrdp_resp) {
        let Some(body) = line.strip_prefix("+CGCONTRDP:") else {
            continue;
        };
        let f = CsvFields::parse(body);
        let cid = to_i32(f.first()).unwrap_or(1);
        let apn = unquote(f.get(2));
        let (loc_addr, loc_plen) = decode_3gpp_address(f.get(3));
        let (gw_addr, _) = decode_3gpp_address(f.get(4));
        let (dns1_addr, _) = decode_3gpp_address(f.get(5));
        let (dns2_addr, _) = decode_3gpp_address(f.get(6));

        let entry = by_cid.entry(cid).or_insert_with(|| WwanBearerInfo {
            iface: "rmnet_data1".into(),
            cid,
            ip_type: "IPV4V6".into(),
            status: "CONNECTED".into(),
            apn: apn.clone(),
            ..Default::default()
        });
        if loc_addr.contains(':') {
            entry.ipv6 = Some(loc_addr);
            entry.ipv6_prefix_length = loc_plen;
            if !gw_addr.is_empty() {
                entry.ipv6_gateway = Some(gw_addr);
            }
            if !dns1_addr.is_empty() {
                entry.ipv6_dns1 = Some(dns1_addr);
            }
            if !dns2_addr.is_empty() {
                entry.ipv6_dns2 = Some(dns2_addr);
            }
        } else if !loc_addr.is_empty() {
            entry.ipv4 = Some(loc_addr);
            if !gw_addr.is_empty() {
                entry.ipv4_gateway = Some(gw_addr);
            }
            if !dns1_addr.is_empty() {
                entry.ipv4_dns1 = Some(dns1_addr);
            }
            if !dns2_addr.is_empty() {
                entry.ipv4_dns2 = Some(dns2_addr);
            }
        }
        if entry.apn.is_empty() && !apn.is_empty() {
            entry.apn = apn;
        }
    }

    for line in clean_at_lines_iter(qmap_wwan_resp) {
        let Some(body) = line.strip_prefix("+QMAP:") else {
            continue;
        };
        let f = CsvFields::parse(body);
        if !unquote_str(f.first()).eq_ignore_ascii_case("WWAN") {
            continue;
        }
        let state_num = to_i32(f.get(1));
        let cid = to_i32(f.get(2)).unwrap_or(1);
        let ip_type = unquote_str(f.get(3)).to_ascii_uppercase();
        let addr = unquote(f.get(4));
        let iface = unquote(f.get(5));

        let entry = by_cid.entry(cid).or_insert_with(|| WwanBearerInfo {
            iface: if iface.is_empty() {
                "rmnet_data1".into()
            } else {
                iface.clone()
            },
            cid,
            ip_type: if ip_type == "IPV4" || ip_type == "IPV6" {
                ip_type.clone()
            } else {
                "IPV4V6".into()
            },
            status: if state_num == Some(1) {
                "CONNECTED".into()
            } else {
                "DISCONNECTED".into()
            },
            apn: String::new(),
            ..Default::default()
        });
        if iface.starts_with("rmnet") {
            entry.iface = iface;
        }
        if state_num == Some(1) {
            entry.status = "CONNECTED".into();
        }
        if ip_type == "IPV4" && !addr.is_empty() && addr != "0.0.0.0" {
            entry.ipv4 = Some(addr);
        } else if ip_type == "IPV6" && !addr.is_empty() && addr != "::" {
            entry.ipv6 = Some(addr);
        }
    }

    by_cid.into_values().collect()
}

pub fn overlay_native_bearer(
    bearers: &mut Vec<WwanBearerInfo>,
    overlay: crate::dataplane::NativeBearerOverlay,
) {
    let has_v4 = overlay.ipv4.as_deref().is_some_and(|s| !s.is_empty());
    let has_v6 = overlay.ipv6.as_deref().is_some_and(|s| !s.is_empty());
    if !has_v4 && !has_v6 && !overlay.connected {
        return;
    }

    if bearers.is_empty() {
        bearers.push(WwanBearerInfo {
            iface: overlay.iface.clone(),
            cid: i32::from(overlay.profile_index),
            ip_type: match (has_v4, has_v6) {
                (true, true) => "IPV4V6".into(),
                (true, false) => "IPV4".into(),
                _ => "IPV6".into(),
            },
            status: if overlay.connected { "CONNECTED" } else { "DISCONNECTED" }.into(),
            apn: String::new(),
            ..Default::default()
        });
    }

    let b = &mut bearers[0];
    b.iface = overlay.iface;
    if overlay.connected {
        b.status = "CONNECTED".into();
    }
    if has_v4 {
        b.ipv4 = overlay.ipv4;
        if let Some(gw) = overlay.ipv4_gateway.filter(|s| !s.is_empty()) {
            b.ipv4_gateway = Some(gw);
        }
        if let Some(d1) = overlay.ipv4_dns1.filter(|s| !s.is_empty()) {
            b.ipv4_dns1 = Some(d1);
        }
        if let Some(d2) = overlay.ipv4_dns2.filter(|s| !s.is_empty()) {
            b.ipv4_dns2 = Some(d2);
        }
    }
    if has_v6 {
        b.ipv6 = overlay.ipv6;
        if let Some(plen) = overlay.ipv6_prefix_length {
            b.ipv6_prefix_length = Some(plen);
        }
        if let Some(gw) = overlay.ipv6_gateway.filter(|s| !s.is_empty()) {
            b.ipv6_gateway = Some(gw);
        }
        if let Some(d1) = overlay.ipv6_dns1.filter(|s| !s.is_empty()) {
            b.ipv6_dns1 = Some(d1);
        }
        if let Some(d2) = overlay.ipv6_dns2.filter(|s| !s.is_empty()) {
            b.ipv6_dns2 = Some(d2);
        }
    }
    if b.ipv4.is_some() && b.ipv6.is_some() {
        b.ip_type = "IPV4V6".into();
    }
}

pub fn parse_nr5g_mimo_info(resp: &str) -> Vec<(i32, i64, u8, u8)> {
    let mut out = Vec::new();
    for line in clean_at_lines_iter(resp) {
        if !line.to_ascii_lowercase().contains("nr5g_mimo_info") {
            continue;
        }
        let body = line.strip_prefix("+QNWCFG:").unwrap_or(line);
        let f = CsvFields::parse(body);
        let Some(pci) = to_i32(f.get(1)) else { continue };
        let Some(arfcn) = to_i64(f.get(2)) else { continue };
        let Some(dl) = to_i32(f.get(3)).and_then(|v| u8::try_from(v).ok()) else { continue };
        let ul = to_i32(f.get(4))
            .and_then(|v| u8::try_from(v).ok())
            .unwrap_or(0);
        out.push((pci, arfcn, dl, ul));
    }
    out
}

pub fn merge_nr5g_mimo_layers(carriers: &mut [CarrierComponent], info: &[(i32, i64, u8, u8)]) {
    for &(pci, arfcn, dl, ul) in info {
        let idx = carriers
            .iter()
            .position(|c| c.dl_mimo_layers.is_none() && c.arfcn == arfcn && c.pci == Some(pci))
            .or_else(|| carriers.iter().position(|c| c.dl_mimo_layers.is_none() && c.arfcn == arfcn));
        if let Some(i) = idx {
            carriers[i].dl_mimo_layers = Some(dl);
            carriers[i].ul_mimo_layers = Some(ul);
        }
    }
}

pub fn parse_ssb_beam_id(resp: &str) -> Option<i32> {
    for line in clean_at_lines_iter(resp) {
        if !line.to_ascii_lowercase().contains("ssb_beam_id") {
            continue;
        }
        let body = line.strip_prefix("+QNWCFG:").unwrap_or(line);
        let f = CsvFields::parse(body);
        if f.len() >= 3
            && let Some(valid) = to_i32(f.get(1))
            && valid == 0
        {
            continue;
        }
        let mut candidate = None;
        for s in split_csv_fields_iter(body).skip(1) {
            if let Some(v) = to_i32(Some(s)).filter(|&v| (0..=64).contains(&v)) {
                candidate = Some(v);
            }
        }
        if candidate.is_some() {
            return candidate;
        }
    }
    None
}

pub fn parse_nr5g_pathloss(resp: &str) -> Option<f64> {
    for line in clean_at_lines_iter(resp) {
        if !line.to_ascii_lowercase().contains("nr5g_pathloss") {
            continue;
        }
        let body = line.strip_prefix("+QNWCFG:").unwrap_or(line);
        let mut cand = None;
        for s in split_csv_fields_iter(body).skip(1) {
            if let Some(v) = to_f64(Some(s)).filter(|&v| v.is_finite() && (20.0..=180.0).contains(&v)) {
                cand = Some(v);
            }
        }
        if cand.is_some() {
            return cand;
        }
    }
    None
}

#[cfg(test)]
pub fn parse_time_advance(lte_resp: &str, nr5g_resp: &str) -> TimeAdvanceInfo {
    parse_time_advance_for_rat(lte_resp, nr5g_resp, None)
}

pub fn parse_time_advance_for_rat(
    lte_resp: &str,
    nr5g_resp: &str,
    serving_rat: Option<&str>,
) -> TimeAdvanceInfo {
    let mut info = TimeAdvanceInfo::default();
    for line in clean_at_lines_iter(nr5g_resp) {
        if !line.contains("nr5g_time_advance") {
            continue;
        }
        let f = CsvFields::parse(line.strip_prefix("+QNWCFG:").unwrap_or(line));
        let valid = to_i32(f.get(1));
        let raw = to_i64(f.get(2));
        if valid == Some(1)
            && let Some(r) = raw
            && (0..20_000_000).contains(&r)
        {
            info.nr5g_raw = Some(r);
            info.nr5g_meters = Some((r as f64 * 0.07624).round() as i64);
            info.nr5g_steps = Some((r as f64 / 512.0).round() as i64);
            break;
        }
    }
    for line in clean_at_lines_iter(lte_resp) {
        if !line.contains("lte_time_advance") {
            continue;
        }
        let f = CsvFields::parse(line.strip_prefix("+QNWCFG:").unwrap_or(line));
        let valid = if f.len() >= 3 {
            to_i32(f.get(1))
        } else {
            Some(1)
        };
        let ta = if f.len() >= 3 {
            to_i64(f.get(2))
        } else {
            to_i64(f.get(1))
        };
        if valid == Some(1)
            && let Some(t) = ta
            && (0..65_535).contains(&t)
        {
            info.lte_ta = Some(t);
            info.lte_meters = Some((t as f64 * 78.12).round() as i64);
            break;
        }
    }
    let is_nr_sa = serving_rat.is_some_and(|r| r.contains("NR5G-SA"));
    info.active_meters = if is_nr_sa {
        info.nr5g_meters
    } else {
        info.nr5g_meters.or(info.lte_meters)
    };
    info
}

pub fn parse_3gpp_rel(resp: &str) -> String {
    for line in clean_at_lines_iter(resp) {
        let stripped = line.strip_prefix("+QNWCFG:").unwrap_or(line);
        let token = unquote_str(split_csv_fields_iter(stripped).nth(1));
        let fallback;
        let candidate = if token.is_empty() {
            fallback = line.replace("\"3gpp_rel\"", "");
            fallback.as_str()
        } else {
            token
        };
        let digits: String = candidate
            .trim()
            .trim_start_matches(['R', 'r'])
            .chars()
            .take_while(|c| c.is_ascii_digit())
            .collect();
        if !digits.is_empty() {
            return format!("3GPP Rel-{digits}");
        }
    }
    "N/A".into()
}

pub fn infer_lan_netmask(pool_start: &str, pool_end: &str, gateway_ip: &str) -> String {
    let parse_v4 = |ip: &str| -> Option<u32> {
        let octs: Vec<u32> = ip.split('.').map(|o| o.parse::<u32>().ok()).collect::<Option<_>>()?;
        if octs.len() != 4 || octs.iter().any(|&x| x > 255) {
            return None;
        }
        Some((octs[0] << 24) | (octs[1] << 16) | (octs[2] << 8) | octs[3])
    };
    let nums: Vec<u32> = [pool_start, pool_end, gateway_ip]
        .into_iter()
        .filter_map(parse_v4)
        .collect();
    if nums.len() < 2 {
        return String::new();
    }
    let min_ip = *nums.iter().min().unwrap_or(&0);
    let max_ip = *nums.iter().max().unwrap_or(&0);
    let xor = min_ip ^ max_ip;
    let host_bits = if xor == 0 {
        8
    } else {
        (32 - xor.leading_zeros()).max(2)
    };
    let prefix = 32 - host_bits;
    let mask = if prefix == 0 {
        0u32
    } else {
        !0u32 << (32 - prefix)
    };
    format!(
        "{}.{}.{}.{} (/{prefix})",
        (mask >> 24) & 255,
        (mask >> 16) & 255,
        (mask >> 8) & 255,
        mask & 255
    )
}

pub fn parse_qmap_lan_ip(resp: &str) -> Option<QmapLanIpInfo> {
    for line in clean_at_lines_iter(resp) {
        if !line.to_ascii_uppercase().contains("LANIP") {
            continue;
        }
        let body = line.strip_prefix("+QMAP:").unwrap_or(line);
        let ips: Vec<String> = split_csv_fields_iter(body)
            .skip(1)
            .map(|s| unquote_str(Some(s)))
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
        if ips.len() >= 4 {
            let raw = ips.join(", ");
            return Some(QmapLanIpInfo {
                pool_start: ips[0].clone(),
                pool_end: ips[1].clone(),
                gateway_ip: ips[2].clone(),
                netmask: ips[3].clone(),
                raw,
            });
        }
        if ips.len() == 3 {
            let mask = infer_lan_netmask(&ips[0], &ips[1], &ips[2]);
            let raw = ips.join(", ");
            return Some(QmapLanIpInfo {
                pool_start: ips[0].clone(),
                pool_end: ips[1].clone(),
                gateway_ip: ips[2].clone(),
                netmask: mask,
                raw,
            });
        }
        if !ips.is_empty() {
            let raw = ips.join(", ");
            return Some(QmapLanIpInfo {
                pool_start: ips.first().cloned().unwrap_or_default(),
                pool_end: ips.get(1).cloned().unwrap_or_default(),
                gateway_ip: ips.first().cloned().unwrap_or_default(),
                netmask: String::new(),
                raw,
            });
        }
    }
    None
}

pub fn parse_mpdn_rules(resp: &str) -> Vec<MpdnRule> {
    let mut rules = Vec::new();
    for line in clean_at_lines_iter(resp) {
        if !line.to_ascii_uppercase().contains("MPDN_RULE") {
            continue;
        }
        let body = line.strip_prefix("+QMAP:").unwrap_or(line);
        let f = CsvFields::parse(body);
        let Some(slot) = to_i32(f.get(1)) else {
            continue;
        };
        let Some(apn_slot) = to_i32(f.get(2)) else {
            continue;
        };
        let vlan_id = to_i32(f.get(3)).unwrap_or(0);
        let mode = non_empty_or(unquote(f.get(4)), "0");
        let cand = unquote(f.get(6).or_else(|| f.get(5)));
        let mac = if is_valid_mac(&cand) {
            cand
        } else {
            String::new()
        };
        rules.push(MpdnRule {
            slot,
            apn_slot,
            vlan_id,
            mode,
            mac,
            raw: line.to_string(),
        });
    }
    rules
}

pub fn is_valid_mac(s: &str) -> bool {
    let parts: Vec<&str> = s.split([':', '-']).collect();
    parts.len() == 6
        && parts
            .iter()
            .all(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_hexdigit()))
}

pub fn classify_thermal_domain(sensor: &str) -> &'static str {
    let s = sensor.to_ascii_lowercase();
    if s.contains("cpu") || s.contains("apss") || s.contains("nspss") {
        "CPU Cluster"
    } else if s.contains("mdm") || s.contains("modem") || s.contains("ddr") || s.contains("q6") {
        "Baseband & DSP"
    } else if s.contains("rf")
        || s.contains("pa")
        || s.contains("qtm")
        || s.contains("sdr")
        || s.contains("fbrx")
        || s.contains("xo")
    {
        "RF Transceiver"
    } else {
        "PHY & Chassis"
    }
}

pub fn parse_temp_sensors(resp: &str) -> Vec<TempSensor> {
    let mut out = Vec::new();
    for line in clean_at_lines_iter(resp) {
        let Some(body) = line.strip_prefix("+QTEMP:") else {
            continue;
        };
        let f = CsvFields::parse(body);
        let sensor = unquote(f.first());
        if let Some(celsius) = to_f64(f.get(1))
            && !sensor.is_empty()
            && celsius > -40.0
            && celsius < 150.0
        {
            let domain = classify_thermal_domain(&sensor).to_string();
            out.push(TempSensor {
                sensor,
                celsius,
                domain,
            });
        }
    }
    out
}

pub fn parse_sysfs_thermal_entry(sensor: &str, raw_millic: &str) -> Option<TempSensor> {
    let name = sensor.trim();
    if name.is_empty() || name.eq_ignore_ascii_case("zeroc") {
        return None;
    }
    let millic: i64 = raw_millic.trim().parse().ok()?;
    // Reject Qualcomm unpopulated/open-circuit NTC sentinels (-273°C, -40.96°C) and bogus highs.
    if millic <= -35_000 || millic > 150_000 {
        return None;
    }
    let celsius = (millic as f64 / 100.0).round() / 10.0;
    Some(TempSensor {
        sensor: name.to_string(),
        celsius,
        domain: classify_thermal_domain(name).to_string(),
    })
}

/// Most bytes [`read_sysfs_scalar`] returns; a result this long may be cut.
pub const SYSFS_SCALAR_MAX: usize = 256;

/// Read a small pseudo-file (`/sys` attribute, `/proc/sys` value) with one
/// `read` call. `fs::read_to_string` issues at least one more to see EOF,
/// which doubles the syscalls of every per-tick poll.
pub fn read_sysfs_scalar(path: &Path) -> Option<String> {
    use std::io::Read;
    let mut f = fs::File::open(path).ok()?;
    let mut buf = [0u8; SYSFS_SCALAR_MAX];
    let n = loop {
        match f.read(&mut buf) {
            Ok(n) => break n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
    };
    std::str::from_utf8(&buf[..n]).ok().map(str::to_string)
}

/// Read a `/proc` text file in large chunks until EOF (normally one data
/// read plus the EOF read), capped at `max` bytes. `fs::read_to_string`
/// grows from a 32-byte probe on files that report size 0, which costs
/// several times the reads for `/proc/net/dev` and `/proc/meminfo`.
/// Read a single-record pseudo-file (`/proc/meminfo`, `/proc/uptime`) with
/// one `read` call when it fits `cap` bytes; the kernel hands such a file
/// over whole. A file that fills the buffer is read to its end.
pub fn read_proc_once(path: &str, cap: usize) -> Option<String> {
    use std::io::Read;
    let mut f = fs::File::open(path).ok()?;
    let mut out = vec![0u8; cap.max(64)];
    let n = loop {
        match f.read(&mut out) {
            Ok(n) => break n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
    };
    let filled = n == out.len();
    out.truncate(n);
    if filled {
        f.read_to_end(&mut out).ok()?;
    }
    String::from_utf8(out).ok()
}

/// How long the list of thermal zones (their paths and `type` names, which
/// do not change at runtime) is reused before the directory is listed again.
const THERMAL_ZONE_RESCAN_SECS: u64 = 600;

/// Thermal zones found under one sysfs base directory. Only `temp` is read
/// per sample; the directory listing and the `type` files are read when the
/// cache is empty, was built for another base, or is older than
/// [`THERMAL_ZONE_RESCAN_SECS`].
#[derive(Default)]
pub struct ThermalZoneCache {
    base: String,
    /// (`.../temp` path, zone type).
    zones: Vec<(std::path::PathBuf, String)>,
    scanned_at: Option<std::time::Instant>,
}

impl ThermalZoneCache {
    fn rescan(&mut self, base: &str, now: std::time::Instant) {
        self.base = base.to_string();
        self.zones.clear();
        self.scanned_at = Some(now);
        let Ok(rd) = fs::read_dir(Path::new(base)) else {
            return;
        };
        for ent in rd.flatten() {
            let fname = ent.file_name();
            let Some(name) = fname.to_str() else { continue };
            if !name.starts_with("thermal_zone") {
                continue;
            }
            let dir = ent.path();
            let Some(sensor) = read_sysfs_scalar(&dir.join("type")) else {
                continue;
            };
            self.zones.push((dir.join("temp"), sensor.trim().to_string()));
        }
    }

    /// List the zones again if the cached list is missing, for another base
    /// or too old. Reads directory entries and `type` names only, never a
    /// sensor.
    fn ensure_scanned(&mut self, base: &str, now: std::time::Instant) {
        // An empty list is retried sooner: zones can register after boot.
        let max_age = if self.zones.is_empty() { 30 } else { THERMAL_ZONE_RESCAN_SECS };
        let stale = self.base != base
            || self.scanned_at.is_none_or(|t| now.saturating_duration_since(t).as_secs() >= max_age);
        if stale {
            self.rescan(base, now);
        }
    }

    pub fn read(&mut self, base: &str, now: std::time::Instant) -> Vec<TempSensor> {
        self.ensure_scanned(base, now);
        let mut out = Vec::with_capacity(self.zones.len());
        for (temp_path, sensor) in &self.zones {
            let Some(temp_raw) = read_sysfs_scalar(temp_path) else {
                continue;
            };
            if let Some(t) = parse_sysfs_thermal_entry(sensor, &temp_raw) {
                out.push(t);
            }
        }
        out.sort_by(|a, b| a.sensor.cmp(&b.sensor));
        out
    }
}

static THERMAL_ZONES: std::sync::Mutex<ThermalZoneCache> = std::sync::Mutex::new(ThermalZoneCache {
    base: String::new(),
    zones: Vec::new(),
    scanned_at: None,
});

/// Whether sysfs has thermal zones at all. Cheap (no sensor is read): on the
/// SDX75 reading all 35 `temp` files takes about 0.2 s, listing them does not.
pub fn sysfs_thermal_zones_present() -> bool {
    let base = crate::paths::p("/sys/class/thermal");
    let mut cache = THERMAL_ZONES.lock().unwrap_or_else(|e| e.into_inner());
    cache.ensure_scanned(&base, std::time::Instant::now());
    !cache.zones.is_empty()
}

pub fn read_sysfs_thermals() -> Vec<TempSensor> {
    let base = crate::paths::p("/sys/class/thermal");
    THERMAL_ZONES
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .read(&base, std::time::Instant::now())
}

pub fn parse_mbn_list(resp: &str) -> Vec<MbnProfile> {
    let mut out = Vec::new();
    for line in clean_at_lines_iter(resp) {
        let Some(body) = line.strip_prefix("+QMBNCFG:") else {
            continue;
        };
        let f = CsvFields::parse(body);
        if !unquote_str(f.first()).eq_ignore_ascii_case("list") {
            continue;
        }
        let Some(index) = to_i32(f.get(1)) else {
            continue;
        };
        let selected = to_i32(f.get(2)) == Some(1);
        let activated = to_i32(f.get(3)) == Some(1);
        let name = unquote(f.get(4));
        if !name.is_empty() {
            out.push(MbnProfile {
                index,
                selected,
                activated,
                name,
                version: unquote(f.get(5)),
                date: unquote(f.get(6)),
            });
        }
    }
    out
}

pub fn parse_qspn_operator(resp: &str) -> String {
    for line in clean_at_lines_iter(resp) {
        let Some(body) = line.strip_prefix("+QSPN:") else {
            continue;
        };
        let f = CsvFields::parse(body);
        let full = unquote(f.first());
        if !full.is_empty() {
            return full;
        }
        let short = unquote(f.get(1));
        if !short.is_empty() {
            return short;
        }
    }
    String::new()
}

pub fn parse_reg_state(resp: &str) -> RegStateInfo {
    for line in clean_at_lines_iter(resp) {
        let body = line
            .strip_prefix("+C5GREG:")
            .or_else(|| line.strip_prefix("+CEREG:"))
            .or_else(|| line.strip_prefix("+CGREG:"))
            .or_else(|| line.strip_prefix("+CREG:"));
        let Some(body) = body else {
            continue;
        };
        let f = CsvFields::parse(body);
        let f0 = to_i32(f.first());
        let f1 = to_i32(f.get(1));
        let stat = match (f0, f1) {
            (Some(n), Some(s)) if (0..=2).contains(&n) && (0..=11).contains(&s) => Some(s),
            _ => f0,
        };
        let label = match stat {
            Some(0) => "Not Registered".into(),
            Some(1) => "Registered (Home)".into(),
            Some(2) => "Searching".into(),
            Some(3) => "Denied".into(),
            Some(4) => "Unknown".into(),
            Some(5) => "Registered (Roaming)".into(),
            Some(s) => format!("State {s}"),
            None => "Unknown".into(),
        };
        return RegStateInfo {
            stat,
            label,
            tac: unquote(f.get(2)),
            cell_id: unquote(f.get(3)),
        };
    }
    RegStateInfo {
        stat: None,
        label: "Unknown".into(),
        tac: String::new(),
        cell_id: String::new(),
    }
}

pub fn parse_neighbor_cells(resp: &str) -> Vec<NeighborCellInfo> {
    let mut out = Vec::new();
    for line in clean_at_lines_iter(resp) {
        let Some(body) = line.strip_prefix("+QENG:") else {
            continue;
        };
        let f = CsvFields::parse(body);
        let kind = unquote_str(f.first()).to_ascii_lowercase();
        if !kind.contains("neighbourcell") && !kind.contains("neighborcell") {
            continue;
        }
        let rat = non_empty_or(
            unquote_str(f.get(1)).to_ascii_uppercase(),
            if kind.contains("nr") { "NR5G" } else { "LTE" },
        );
        out.push(NeighborCellInfo {
            rat,
            r#type: if kind.contains("inter") {
                "inter".into()
            } else {
                "intra".into()
            },
            arfcn: to_i64(f.get(2)),
            pci: to_i32(f.get(3)),
            rsrp: to_f64(f.get(4)).filter(|&v| v != -140.0),
            rsrq: to_f64(f.get(5)).filter(|&v| v != -140.0),
            sinr: to_f64(f.get(6)),
            srxlev: to_f64(f.get(7)),
            raw: line.to_string(),
        });
    }
    out
}

pub fn parse_qscan_entries(resp: &str) -> Vec<QscanEntry> {
    let mut out = Vec::new();
    for line in clean_at_lines_iter(resp) {
        let Some(body) = line.strip_prefix("+QSCAN:") else {
            continue;
        };
        let f = CsvFields::parse(body);
        let rat = unquote_str(f.first()).to_ascii_uppercase();
        if rat.is_empty() {
            continue;
        }
        out.push(QscanEntry {
            rat,
            mcc: unquote(f.get(1)),
            mnc: unquote(f.get(2)),
            arfcn: to_i64(f.get(3)),
            pci: to_i32(f.get(4)),
            rsrp: to_f64(f.get(5)).filter(|&v| v != -140.0 && v != -32768.0),
            rsrq: to_f64(f.get(6)).filter(|&v| v != -140.0 && v != -32768.0),
            srxlev: to_f64(f.get(7)),
            scs: unquote(f.get(8)),
            cell_id: unquote(f.get(10)),
            tac: unquote(f.get(11)),
            bandwidth: unquote(f.get(12)),
            band: unquote(f.get(13)),
            raw: line.to_string(),
        });
    }
    out
}

pub fn parse_qnw_band_list(resp: &str, key: &str) -> Vec<String> {
    let needle = format!("\"{key}\"");
    for line in clean_at_lines_iter(resp) {
        if !line.to_ascii_lowercase().contains(&needle.to_ascii_lowercase()) {
            continue;
        }
        let body = line.strip_prefix("+QNWPREFCFG:").unwrap_or(line);
        let val = unquote_str(split_csv_fields_iter(body).nth(1));
        return val
            .split(':')
            .map(|x| x.trim().trim_start_matches('0'))
            .filter(|x| !x.is_empty() && x.bytes().all(|b| b.is_ascii_digit()))
            .map(|s| s.to_string())
            .collect();
    }
    Vec::new()
}

pub fn validate_imei_luhn(imei: &str) -> bool {
    if imei.len() != 15 || !imei.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let mut sum = 0u32;
    for (idx, b) in imei.bytes().enumerate() {
        let mut d = (b - b'0') as u32;
        if idx % 2 == 1 {
            d *= 2;
            if d > 9 {
                d -= 9;
            }
        }
        sum += d;
    }
    sum.is_multiple_of(10)
}

pub fn mask_secret_id(val: &str) -> String {
    let t = val.trim();
    if t.is_empty() {
        return "--".into();
    }
    // Count characters, not bytes: slicing at a byte offset inside a
    // multi-byte character panics (and panic=abort kills the daemon).
    let chars: Vec<char> = t.chars().collect();
    if chars.len() <= 4 {
        return "••••".into();
    }
    let tail: String = chars[chars.len() - 4..].iter().collect();
    format!("{}{tail}", "•".repeat(chars.len() - 4))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cnum_gives_the_number_field_only() {
        // RM551E-GL with an empty alpha tag: the number is the second field, not the tail.
        assert_eq!(parse_cnum_number("+CNUM: \"\",\"+15551234567\",145\nOK"), "+15551234567");
        assert_eq!(parse_cnum_number("AT+CNUM\r\n+CNUM: ,\"15551234567\",129\r\n\r\nOK"), "15551234567");
        assert_eq!(parse_cnum_number("+CNUM: \"Line 1\",\"15551234567\",129"), "15551234567");
        // The first line that has a number wins.
        assert_eq!(parse_cnum_number("+CNUM: \"\",\"\",129\n+CNUM: \"\",\"15550000000\",129"), "15550000000");
        assert_eq!(parse_cnum_number("OK"), "");
        assert_eq!(parse_cnum_number("+CME ERROR: 10"), "");
    }

    #[test]
    fn parses_live_sdx75_responses() {
        let qcainfo = r#"+QCAINFO: "PCC",521310,11,"NR5G BAND 41",589"#;
        let carriers = parse_carrier_aggregation(qcainfo);
        assert_eq!(carriers.len(), 1);
        assert_eq!(carriers[0].band, "n41");
        assert_eq!(carriers[0].bandwidth_mhz, Some(90.0));
        assert_eq!(carriers[0].pci, Some(589));

        let qeng = r#"+QENG: "servingcell","NOCONN","NR5G-SA","TDD",310,260,10250D138,589,B0FB00,521310,41,14,-95,-10,14,1,42"#;
        let sc = parse_serving_cell(qeng, &carriers).expect("serving cell");
        assert_eq!(sc.band, "n41");
        assert_eq!(sc.dl_bandwidth_mhz, Some(90.0));
        assert_eq!(sc.pci, Some(589));
        assert_eq!(sc.scs_khz, Some(30));
        assert_eq!(sc.tx_power, None);

        let lanip = parse_qmap_lan_ip(r#"+QMAP: "LANIP",192.168.224.100,192.168.227.99,192.168.224.1"#).unwrap();
        assert_eq!(lanip.gateway_ip, "192.168.224.1");
        assert_eq!(lanip.netmask, "255.255.252.0 (/22)");

        assert_eq!(parse_3gpp_rel(r#"+QNWCFG: "3gpp_rel",R17,R17"#), "3GPP Rel-17");

        let ta = parse_time_advance("", r#"+QNWCFG: "nr5g_time_advance",1,49552"#);
        assert_eq!(ta.nr5g_steps, Some(97));
        assert_eq!(ta.nr5g_meters, Some(3778));

        let ta_nr_sa = parse_time_advance_for_rat(r#"+QNWCFG: "lte_time_advance",1,0"#, r#"+QNWCFG: "nr5g_time_advance",0,0"#, Some("NR5G-SA"));
        assert_eq!(ta_nr_sa.active_meters, None);

        let (v6, plen) = decode_3gpp_address(Some(
            "38.7.251.145.22.0.36.104.0.0.0.0.0.0.0.2.255.255.255.255.255.255.255.255.0.0.0.0.0.0.0.0",
        ));
        assert_eq!(v6, "2607:fb91:1600:2468::2");
        assert_eq!(plen, Some(64));

        assert!(validate_imei_luhn("490154203237518"));
        assert!(!validate_imei_luhn("490154203237519"));
        assert_eq!(mask_secret_id("490154203237518"), "•••••••••••7518");
    }

    #[test]
    fn parses_lte_qcainfo_nr5g_mimo_layers_compound_mimo_sysfs_thermals_and_native_bearer() {
        let lte_ca = concat!(
            "+QCAINFO: \"PCC\",1950,100,\"LTE BAND 4\",1,100,-88,-9,-60,15\r\n",
            "+QCAINFO: \"SCC\",66986,100,\"LTE BAND 66\",2,102,-91,-11,-63,12\r\n",
            "+QCAINFO: \"SCC\",426530,3,\"NR5G BAND 66\",2,654,1,3,346500\r\n",
        );
        let mut ccs = parse_carrier_aggregation(lte_ca);
        assert_eq!(ccs.len(), 3);
        assert_eq!(ccs[0].pci, Some(100));
        assert_eq!(ccs[0].rsrp, Some(-88.0));
        assert_eq!(ccs[0].ul_arfcn, None);
        assert_eq!(ccs[1].pci, Some(102));
        assert_eq!(ccs[1].rsrp, Some(-91.0));
        assert_eq!(ccs[1].pcell_state, Some(2));
        assert_eq!(ccs[1].ul_arfcn, None);
        assert_eq!(ccs[2].pci, Some(654));
        assert!(ccs[2].ul_configured);
        assert_eq!(ccs[2].ul_arfcn, Some(346500));
        assert_eq!(ccs[2].ul_bandwidth_mhz, Some(20.0));

        let mimo_info = parse_nr5g_mimo_info("+QNWCFG: \"nr5g_mimo_info\",654,426530,2,1\r\nOK");
        merge_nr5g_mimo_layers(&mut ccs, &mimo_info);
        assert_eq!(ccs[2].dl_mimo_layers, Some(2));
        assert_eq!(ccs[2].ul_mimo_layers, Some(1));

        assert_eq!(parse_ssb_beam_id("+QNWCFG: \"ssb_beam_id\",1,5\r\n"), Some(5));
        assert_eq!(parse_ssb_beam_id("+QNWCFG: \"ssb_beam_id\",255\r\n"), None);
        assert_eq!(parse_nr5g_pathloss("+QNWCFG: \"nr5g_pathloss\",114\r\n"), Some(114.0));

        let compound = "+QRSRP: -102,-103,-140,-140,LTE\r\n+QRSRP: -93,-101,-92,-92,NR5G\r\n+QRSRQ: -11,-12,-10,-11,NR5G\r\n+QSINR: 15,11,17,20,NR5G\r\nOK";
        let sig = parse_mimo_signal(compound, compound, compound);
        assert_eq!(sig.rat.as_deref(), Some("NR5G"));
        assert_eq!(sig.rsrp, vec![Some(-93.0), Some(-101.0), Some(-92.0), Some(-92.0)]);
        assert_eq!(sig.sinr, vec![Some(15.0), Some(11.0), Some(17.0), Some(20.0)]);

        // Reverse EN-DC order (NR5G before LTE) must keep NR5G rather than letting LTE overwrite it.
        let compound_rev = "+QRSRP: -93,-101,-92,-92,NR5G\r\n+QRSRP: -102,-103,-140,-140,LTE\r\n+QRSRQ: -10,-11,-10,-11,NR5G\r\n+QRSRQ: -13,-14,-140,-140,LTE\r\n+QSINR: 18,16,19,21,NR5G\r\n+QSINR: 8,7,-32768,-32768,LTE\r\nOK";
        let sig_rev = parse_mimo_signal(compound_rev, compound_rev, compound_rev);
        assert_eq!(sig_rev.rat.as_deref(), Some("NR5G"));
        assert_eq!(sig_rev.rsrp, vec![Some(-93.0), Some(-101.0), Some(-92.0), Some(-92.0)]);
        assert_eq!(sig_rev.sinr, vec![Some(18.0), Some(16.0), Some(19.0), Some(21.0)]);

        // LTE anchor where modem emits sentinel -140/-32768 NR5G line must fall back cleanly to valid LTE!
        let lte_with_dead_nr = "+QRSRP: -95,-98,-101,-103,LTE\r\n+QRSRP: -140,-140,-140,-140,NR5G\r\n+QRSRQ: -9,-10,-11,-11,LTE\r\n+QRSRQ: -32768,-32768,-32768,-32768,NR5G\r\n+QSINR: 14,12,10,9,LTE\r\n+QSINR: -32768,-32768,-32768,-32768,NR5G\r\nOK";
        let sig_lte = parse_mimo_signal(lte_with_dead_nr, lte_with_dead_nr, lte_with_dead_nr);
        assert_eq!(sig_lte.rat.as_deref(), Some("LTE"));
        assert_eq!(sig_lte.rsrp, vec![Some(-95.0), Some(-98.0), Some(-101.0), Some(-103.0)]);
        assert_eq!(sig_lte.sinr, vec![Some(14.0), Some(12.0), Some(10.0), Some(9.0)]);

        // No cell: no reply names a RAT, and none is guessed.
        let nocell = parse_mimo_signal("OK", "+CME ERROR: 30", "");
        assert_eq!(nocell.rat, None);

        let sbx = crate::paths::TestSandbox::new("sysfs-therm");
        sbx.write("/sys/class/thermal/thermal_zone0/type", "sdr0-pa1\n");
        sbx.write("/sys/class/thermal/thermal_zone0/temp", "41250\n");
        sbx.write("/sys/class/thermal/thermal_zone1/type", "dead-zone\n");
        sbx.write("/sys/class/thermal/thermal_zone1/temp", "-273000\n");
        let therms = read_sysfs_thermals();
        assert_eq!(therms.len(), 1);
        assert_eq!(therms[0].sensor, "sdr0-pa1");
        assert_eq!(therms[0].celsius, 41.3);
        assert_eq!(therms[0].domain, "RF Transceiver");

        let mut bearers = vec![];
        overlay_native_bearer(
            &mut bearers,
            crate::dataplane::NativeBearerOverlay {
                iface: "rmnet_data1".into(),
                profile_index: 1,
                connected: true,
                ipv4: Some("192.0.0.2".into()),
                ipv4_gateway: Some("192.0.0.1".into()),
                ipv4_dns1: Some("192.0.0.30".into()),
                ipv6: Some("2607:fb91:1689:832::2".into()),
                ipv6_prefix_length: Some(64),
                ..Default::default()
            },
        );
        assert_eq!(bearers.len(), 1);
        assert_eq!(bearers[0].ipv4.as_deref(), Some("192.0.0.2"));
        assert_eq!(bearers[0].ipv4_gateway.as_deref(), Some("192.0.0.1"));
        assert_eq!(bearers[0].ipv4_dns1.as_deref(), Some("192.0.0.30"));
        assert_eq!(bearers[0].ipv6.as_deref(), Some("2607:fb91:1689:832::2"));
        assert_eq!(bearers[0].ip_type, "IPV4V6");
    }

    #[test]
    fn mask_secret_id_handles_non_ascii() {
        assert_eq!(mask_secret_id("8901260\u{e9}12345"), "•••••••••2345");
        assert_eq!(mask_secret_id("ab\u{e9}\u{e9}9"), "•b\u{e9}\u{e9}9");
        assert_eq!(mask_secret_id("\u{1F4F6}\u{1F4F6}\u{1F4F6}\u{1F4F6}\u{1F4F6}"), "•\u{1F4F6}\u{1F4F6}\u{1F4F6}\u{1F4F6}");
        assert_eq!(mask_secret_id("  "), "--");
    }

    #[test]
    fn serving_cell_parses_multiline_endc_and_search() {
        let endc = "+QENG: \"servingcell\",\"NOCONN\"\r\n\
                    +QENG: \"LTE\",\"FDD\",310,260,1A2B3C,100,1950,4,5,5,A1B2,-90,-10,-62,15\r\n\
                    +QENG: \"NR5G-NSA\",310,260,589,-93,14,-10,521310,41,12\r\nOK";
        let sc = parse_serving_cell(endc, &[]).expect("en-dc lte anchor");
        assert_eq!(sc.state, "NOCONN");
        assert_eq!(sc.rat, "LTE (EN-DC)");
        assert_eq!(sc.band, "B4");
        assert_eq!(sc.rsrp, Some(-90.0));
        assert_eq!(sc.rsrq, Some(-10.0));
        assert_eq!(sc.nsa_nr5g_pci, Some(589));
        assert_eq!(sc.nsa_nr5g_arfcn, Some(521310));
        assert_eq!(sc.nsa_nr5g_band.as_deref(), Some("n41"));
        assert_eq!(sc.nsa_nr5g_rsrp, Some(-93.0));
        assert_eq!(sc.nsa_nr5g_sinr, Some(14.0));
        assert_eq!(sc.nsa_nr5g_rsrq, Some(-10.0));
        assert_eq!(sc.nsa_nr5g_bw_mhz, Some(100.0));

        let search = "+QENG: \"servingcell\",\"SEARCH\"\r\nOK";
        let s2 = parse_serving_cell(search, &[]).expect("search state");
        assert_eq!(s2.state, "SEARCH");
        assert_eq!(s2.rat, "UNKNOWN");
        assert_eq!(s2.band, "-");
    }

    #[test]
    fn wwan_bearer_always_emits_nullable_address_keys() {
        let b = WwanBearerInfo {
            iface: "rmnet_data0".into(),
            cid: 1,
            ip_type: "IPV4V6".into(),
            status: "DISCONNECTED".into(),
            apn: "fast.t-mobile.com".into(),
            ..Default::default()
        };
        let v = serde_json::to_value(&b).unwrap();
        let obj = v.as_object().unwrap();
        for key in [
            "ipv4",
            "ipv4Gateway",
            "ipv4Dns1",
            "ipv4Dns2",
            "ipv6",
            "ipv6Gateway",
            "ipv6Dns1",
            "ipv6Dns2",
            "ipv6PrefixLength",
        ] {
            assert!(obj.contains_key(key), "missing key {key} in {v}");
            assert!(obj[key].is_null(), "expected null for {key}, got {}", obj[key]);
        }
    }

    #[test]
    fn thermal_zone_list_is_cached_and_only_temp_is_reread() {
        let sbx = crate::paths::TestSandbox::new("thermal-cache");
        sbx.write("/sys/class/thermal/thermal_zone0/type", "sdr0-pa1\n");
        sbx.write("/sys/class/thermal/thermal_zone0/temp", "41250\n");
        sbx.write("/sys/class/thermal/cooling_device0/type", "ignored\n");
        let base = crate::paths::p("/sys/class/thermal");
        let t0 = std::time::Instant::now();
        let at = |s: u64| t0 + std::time::Duration::from_secs(s);
        let mut cache = ThermalZoneCache::default();

        let first = cache.read(&base, at(0));
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].celsius, 41.3);

        // A new temperature is seen at once; the zone's name is not read
        // again (a changed `type` file is ignored until the rescan).
        sbx.write("/sys/class/thermal/thermal_zone0/temp", "55000\n");
        sbx.write("/sys/class/thermal/thermal_zone0/type", "renamed\n");
        sbx.write("/sys/class/thermal/thermal_zone1/type", "late-zone\n");
        sbx.write("/sys/class/thermal/thermal_zone1/temp", "30000\n");
        let second = cache.read(&base, at(15));
        assert_eq!(second.len(), 1);
        assert_eq!((second[0].sensor.as_str(), second[0].celsius), ("sdr0-pa1", 55.0));

        // After the rescan period the directory is listed again.
        let third = cache.read(&base, at(THERMAL_ZONE_RESCAN_SECS));
        let names: Vec<&str> = third.iter().map(|t| t.sensor.as_str()).collect();
        assert_eq!(names, ["late-zone", "renamed"]);

        // A different base (another sandbox / mount) never reuses the list.
        let other = crate::paths::TestSandbox::new("thermal-cache-other");
        let other_base = crate::paths::p("/sys/class/thermal");
        assert_ne!(other_base, base);
        assert!(cache.read(&other_base, at(THERMAL_ZONE_RESCAN_SECS + 1)).is_empty());
        // An empty list is retried soon: zones can register after boot.
        other.write("/sys/class/thermal/thermal_zone0/type", "xo-therm\n");
        other.write("/sys/class/thermal/thermal_zone0/temp", "25000\n");
        assert!(cache.read(&other_base, at(THERMAL_ZONE_RESCAN_SECS + 10)).is_empty());
        assert_eq!(cache.read(&other_base, at(THERMAL_ZONE_RESCAN_SECS + 40)).len(), 1);
    }

    #[test]
    fn pseudo_file_readers_return_whole_contents() {
        let sbx = crate::paths::TestSandbox::new("pseudo-read");
        sbx.write("/sys/class/net/eth0/speed", "2500\n");
        let p = crate::paths::p("/sys/class/net/eth0/speed");
        assert_eq!(read_sysfs_scalar(Path::new(&p)).as_deref(), Some("2500\n"));
        assert_eq!(read_sysfs_scalar(Path::new(&crate::paths::p("/sys/missing"))), None);

        // Fits the buffer: one read. Larger: read to its end all the same.
        sbx.write("/proc/meminfo", "MemTotal: 610960 kB\nMemAvailable: 122908 kB\n");
        assert_eq!(
            read_proc_once(&crate::paths::p("/proc/meminfo"), 4096).as_deref(),
            Some("MemTotal: 610960 kB\nMemAvailable: 122908 kB\n")
        );
        let big: String = (0..2000).map(|i| format!("iface{i}: 1 2 3 4 5 6 7 8 9 10 11 12\n")).collect();
        assert!(big.len() > 3 * 8192);
        sbx.write("/proc/net/dev", &big);
        let path = crate::paths::p("/proc/net/dev");
        assert_eq!(read_proc_once(&path, 4096).as_deref(), Some(big.as_str()));
        assert_eq!(read_proc_once(&crate::paths::p("/proc/missing"), 1024), None);
    }

    #[test]
    fn thermal_zone_presence_is_answered_without_reading_a_sensor() {
        let sbx = crate::paths::TestSandbox::new("thermal-present");
        assert!(!sysfs_thermal_zones_present());
        sbx.write("/sys/class/thermal/thermal_zone0/type", "cpuss-0\n");
        // No `temp` file at all: listing the zone must not need it.
        let mut cache = ThermalZoneCache::default();
        let base = crate::paths::p("/sys/class/thermal");
        cache.ensure_scanned(&base, std::time::Instant::now());
        assert_eq!(cache.zones.len(), 1);
        assert!(cache.read(&base, std::time::Instant::now()).is_empty());
    }

    #[test]
    fn parses_quectel_4cc_nr5g_sa_with_bw_code_zero_and_ul_ca_plus_fibocom_gtccinfo() {
        let qcainfo_4cc = concat!(
            "+QCAINFO: \"PCC\",501390,12,\"NR5G BAND 41\",589\r\n",
            "+QCAINFO: \"SCC\",426530,0,\"NR5G BAND 66\",2,654,1,0,346500\r\n",
            "+QCAINFO: \"SCC\",393410,0,\"NR5G BAND 25\",2,654,0,-,-\r\n",
            "+QCAINFO: \"SCC\",521310,11,\"NR5G BAND 41\",2,589,0,-,-\r\n",
            "OK\r\n",
        );
        let ccs = parse_carrier_aggregation(qcainfo_4cc);
        assert_eq!(ccs.len(), 4);
        assert_eq!(ccs[0].role, "PCC");
        assert_eq!(ccs[0].band, "n41");
        assert_eq!(ccs[0].arfcn, 501390);
        assert_eq!(ccs[0].bandwidth_mhz, Some(100.0));
        assert_eq!(ccs[0].pci, Some(589));
        assert!(ccs[0].ul_configured);

        assert_eq!(ccs[1].role, "SCC");
        assert_eq!(ccs[1].band, "n66");
        assert_eq!(ccs[1].arfcn, 426530);
        assert_eq!(ccs[1].bandwidth_code, 0);
        assert_eq!(ccs[1].bandwidth_mhz, Some(5.0));
        assert_eq!(ccs[1].pcell_state, Some(2));
        assert_eq!(ccs[1].pci, Some(654));
        assert!(ccs[1].ul_configured);
        assert_eq!(ccs[1].ul_arfcn, Some(346500));
        assert_eq!(ccs[1].ul_bandwidth_mhz, Some(5.0));

        assert_eq!(ccs[2].role, "SCC");
        assert_eq!(ccs[2].band, "n25");
        assert_eq!(ccs[2].bandwidth_code, 0);
        assert_eq!(ccs[2].bandwidth_mhz, Some(5.0));
        assert!(!ccs[2].ul_configured);

        assert_eq!(ccs[3].role, "SCC");
        assert_eq!(ccs[3].band, "n41");
        assert_eq!(ccs[3].bandwidth_code, 11);
        assert_eq!(ccs[3].bandwidth_mhz, Some(90.0));

        let total_bw: f64 = ccs.iter().filter_map(|c| c.bandwidth_mhz).sum();
        assert!(total_bw >= 200.0, "expected >= 200 MHz, got {total_bw}");
        let ul_ca_count = ccs.iter().filter(|c| c.ul_configured).count();
        assert_eq!(ul_ca_count, 2);

        // LTE RB counts remain distinct from NR5G bandwidth codes.
        assert_eq!(decode_lte_bw_mhz(Some(6)), Some(1.4));
        assert_eq!(decode_lte_bw_mhz(Some(100)), Some(20.0));
        assert_eq!(decode_nr_bw_mhz(Some(0), Some(426530), false), Some(5.0));
        assert_eq!(decode_nr_bw_mhz(Some(12), Some(501390), false), Some(100.0));

        // Fibocom AT+GTCCINFO? serving + SCC lines (ignoring neighbor section).
        let gtcc = concat!(
            "+GTCCINFO:\r\n",
            "service cell:\r\n",
            "1,9,310,260,B0FB00,10250D138,501390,589,541,100,30,1,-84,-10,22\r\n",
            "2,9,310,260,B0FB00,10250D138,521310,589,541,90,30,1,-86,-11,20\r\n",
            "neighbor cell:\r\n",
            "2,9,310,260,B0FB00,10250D139,393410,111,525,15,15,1,-102,-14,8\r\n",
            "OK\r\n",
        );
        let fibo = parse_fibocom_gtccinfo_carriers(gtcc);
        assert_eq!(fibo.len(), 2);
        assert_eq!(fibo[0].role, "PCC");
        assert_eq!(fibo[0].band, "n41");
        assert_eq!(fibo[0].bandwidth_mhz, Some(100.0));
        assert_eq!(fibo[1].role, "SCC");
        assert_eq!(fibo[1].band, "n41");
        assert_eq!(fibo[1].bandwidth_mhz, Some(90.0));
    }
}
