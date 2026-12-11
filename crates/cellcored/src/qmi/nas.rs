//! QMI Network Access Service (`NAS`, `0x03`) client helpers and indication parsers.

use std::{collections::HashMap, time::Duration};

use serde::Serialize;

use super::{
    QmiClient, QmiError,
    codec::{TlvWriter, check_result_tlv, find_tlv, read_u8, read_u16_le, read_u32_le},
};

pub const NAS_INDICATION_REGISTER: u16 = 0x0003;
#[allow(dead_code)]
pub const NAS_GET_SERVING_SYSTEM: u16 = 0x0024;
#[allow(dead_code)]
pub const NAS_SERVING_SYSTEM_IND: u16 = 0x0024;
pub const NAS_GET_RF_BAND_INFO: u16 = 0x0031;
pub const NAS_GET_CELL_LOCATION_INFO: u16 = 0x0043;
pub const NAS_GET_SYS_INFO: u16 = 0x004D;
pub const NAS_SYS_INFO_IND: u16 = 0x004E;
pub const NAS_GET_SIGNAL_INFO: u16 = 0x004F;
pub const NAS_SIG_INFO_IND: u16 = 0x0051;
pub const NAS_GET_TX_RX_INFO: u16 = 0x005A;
pub const NAS_CONFIG_SIG_INFO2: u16 = 0x0068;

pub const RADIO_IF_LTE: u8 = 0x08;
pub const RADIO_IF_NR5G: u8 = 0x0C;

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

pub fn parse_rf_band_info_tlvs(tlvs: &[(u8, Vec<u8>)]) -> Vec<RfBandEntry> {
    let mut bw_by_rat: HashMap<u8, Vec<u32>> = HashMap::new();
    if let Some(bw) = find_tlv(tlvs, 0x12)
        && !bw.is_empty()
    {
        let count = bw[0] as usize;
        let mut pos = 1;
        for _ in 0..count {
            if pos + 5 > bw.len() {
                break;
            }
            bw_by_rat
                .entry(bw[pos])
                .or_default()
                .push(u32::from_le_bytes([bw[pos + 1], bw[pos + 2], bw[pos + 3], bw[pos + 4]]));
            pos += 5;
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
        return out;
    }

    if let Some(basic) = find_tlv(tlvs, 0x01)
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
        if out.in_traffic {
            out.tx_power_dbm = tenths_i32(raw_tx);
        }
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

/// Configure Hexagon DSP RF delta thresholds (`NAS_CONFIG_SIG_INFO2`, `0x0068`)
/// so the modem pushes `NAS_SIG_INFO_IND` (`0x0051`) only when RSRP or SINR
/// shifts by at least `rsrp_delta_db` / `snr_delta_db` dB.
pub async fn config_sig_info2(
    client: &dyn QmiClient,
    rsrp_delta_db: u8,
    snr_delta_db: u8,
) -> Result<(), QmiError> {
    let rsrp_db = rsrp_delta_db.max(1);
    let snr_tenths = u16::from(snr_delta_db.max(1)).saturating_mul(10);
    let mut w = TlvWriter::new();
    w.push_u8(0x1D, rsrp_db); // LTE RSRP delta (dB)
    w.push_u16(0x1E, snr_tenths); // LTE SNR delta (0.1 dB)
    w.push_u16(0x25, u16::from(rsrp_db)); // NR5G RSRP delta (dB)
    w.push_u16(0x27, snr_tenths); // NR5G SNR delta (0.1 dB)
    let tlvs = client
        .rpc(NAS_CONFIG_SIG_INFO2, w.finish(), Duration::from_secs(3))
        .await?;
    check_result_tlv(&tlvs)
}

/// Parse a DSP-pushed `NAS_SIG_INFO_IND` (`0x0051`) indication payload.
pub fn parse_sig_info_ind(tlvs: &[(u8, Vec<u8>)]) -> SignalInfoSnapshot {
    parse_signal_info_tlvs(tlvs)
}

/// Enable both `NAS_SYS_INFO_IND` (`0x004E`) and `NAS_SIG_INFO_IND` (`0x0051`)
/// via `NAS_INDICATION_REGISTER` (`0x0003`), then arm delta reporting via
/// `NAS_CONFIG_SIG_INFO2` (`0x0068`).
pub async fn register_sig_indications(
    client: &dyn QmiClient,
    rsrp_delta_db: u8,
    snr_delta_db: u8,
) -> Result<(), QmiError> {
    let mut w = TlvWriter::new();
    w.push_u8(0x18, 0x01); // sys_info
    w.push_u8(0x19, 0x01); // sig_info
    let tlvs = client
        .rpc(NAS_INDICATION_REGISTER, w.finish(), Duration::from_secs(3))
        .await?;
    check_result_tlv(&tlvs)?;
    config_sig_info2(client, rsrp_delta_db, snr_delta_db).await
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
                }
                NAS_CONFIG_SIG_INFO2 => {
                    assert_eq!(read_u8(&parsed, 0x1D), Some(2));
                    assert_eq!(read_u16_le(&parsed, 0x1E), Some(20));
                    assert_eq!(read_u16_le(&parsed, 0x25), Some(2));
                    assert_eq!(read_u16_le(&parsed, 0x27), Some(20));
                }
                other => return Err(QmiError::Malformed(format!("unexpected {other:#x}"))),
            }
            parse_tlvs(&make_result_ok_tlv())
        });

        register_sig_indications(&mock, 2, 2).await.unwrap();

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
}
