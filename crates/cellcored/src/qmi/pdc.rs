//! QMI Persistent Device Configuration (`PDC`, `0x24`, Service 36) client helpers
//! for vendor-neutral MBN carrier profile listing, inspection, selection, and activation.

use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;

use super::{
    QmiClient, QmiError, QmiIndication, SVC_PDC,
    codec::{TlvWriter, check_result_tlv, find_tlv, read_u16_le, read_u32_le},
};

pub const PDC_REGISTER: u16 = 0x0020;
pub const PDC_GET_SELECTED_CONFIG: u16 = 0x0022;
pub const PDC_GET_SELECTED_CONFIG_IND: u16 = 0x0022;
pub const PDC_SET_SELECTED_CONFIG: u16 = 0x0023;
pub const PDC_SET_SELECTED_CONFIG_IND: u16 = 0x0023;
pub const PDC_LIST_CONFIGS: u16 = 0x0024;
pub const PDC_LIST_CONFIGS_IND: u16 = 0x0024;
pub const PDC_ACTIVATE_CONFIG: u16 = 0x0027;
pub const PDC_ACTIVATE_CONFIG_IND: u16 = 0x0027;
pub const PDC_GET_CONFIG_INFO: u16 = 0x0028;
pub const PDC_GET_CONFIG_INFO_IND: u16 = 0x0028;
pub const PDC_DEACTIVATE_CONFIG: u16 = 0x002B;
pub const PDC_DEACTIVATE_CONFIG_IND: u16 = 0x002B;

pub const PDC_CONFIG_TYPE_PLATFORM: u32 = 0x00;
pub const PDC_CONFIG_TYPE_SOFTWARE: u32 = 0x01;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PdcConfigSummary {
    pub config_type: u32,
    /// Raw opaque PDC config ID bytes (typically 16-byte or 20-byte hash).
    pub id: Vec<u8>,
    /// Uppercase hex string representation of `id`.
    pub id_hex: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PdcSelectedConfig {
    pub active_id: Option<Vec<u8>>,
    pub active_id_hex: Option<String>,
    pub pending_id: Option<Vec<u8>>,
    pub pending_id_hex: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PdcConfigInfo {
    pub total_size: Option<u32>,
    pub description: Option<String>,
    pub version: Option<u32>,
}

fn check_ind_error(tlvs: &[(u8, Vec<u8>)]) -> Result<(), QmiError> {
    if let Some(code) = read_u16_le(tlvs, 0x01)
        && code != 0
    {
        return Err(QmiError::Protocol { code });
    }
    Ok(())
}

fn encode_type_with_id(config_type: u32, id: &[u8]) -> Result<Vec<u8>, QmiError> {
    let id_len = u8::try_from(id.len())
        .map_err(|_| QmiError::Malformed("PDC config id exceeds 255 bytes".into()))?;
    let mut buf = Vec::with_capacity(5 + id.len());
    buf.extend_from_slice(&config_type.to_le_bytes());
    buf.push(id_len);
    buf.extend_from_slice(id);
    Ok(buf)
}

fn parse_len_prefixed_bytes(raw: &[u8]) -> Option<Vec<u8>> {
    let len = *raw.first()? as usize;
    if raw.len() < 1 + len || len == 0 {
        return None;
    }
    Some(raw[1..1 + len].to_vec())
}

/// Parse `QMI_PDC_LIST_CONFIGS_IND` (`0x0024`) TLVs into config summaries.
pub fn parse_list_configs_ind(tlvs: &[(u8, Vec<u8>)]) -> Result<Vec<PdcConfigSummary>, QmiError> {
    check_ind_error(tlvs)?;
    let Some(raw) = find_tlv(tlvs, 0x11) else {
        return Ok(Vec::new());
    };
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    let count = raw[0] as usize;
    let mut pos = 1usize;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        if pos + 5 > raw.len() {
            return Err(QmiError::Malformed("truncated PDC list_configs entry".into()));
        }
        let config_type = u32::from_le_bytes([raw[pos], raw[pos + 1], raw[pos + 2], raw[pos + 3]]);
        let id_len = raw[pos + 4] as usize;
        pos += 5;
        if pos + id_len > raw.len() {
            return Err(QmiError::Malformed("truncated PDC config id".into()));
        }
        let id = raw[pos..pos + id_len].to_vec();
        let id_hex = hex::encode_upper(&id);
        pos += id_len;
        out.push(PdcConfigSummary {
            config_type,
            id,
            id_hex,
        });
    }
    Ok(out)
}

/// Parse `QMI_PDC_GET_SELECTED_CONFIG_IND` (`0x0022`) TLVs.
pub fn parse_get_selected_config_ind(tlvs: &[(u8, Vec<u8>)]) -> Result<PdcSelectedConfig, QmiError> {
    check_ind_error(tlvs)?;
    let active_id = find_tlv(tlvs, 0x11).and_then(parse_len_prefixed_bytes);
    let pending_id = find_tlv(tlvs, 0x12).and_then(parse_len_prefixed_bytes);
    Ok(PdcSelectedConfig {
        active_id_hex: active_id.as_deref().map(hex::encode_upper),
        active_id,
        pending_id_hex: pending_id.as_deref().map(hex::encode_upper),
        pending_id,
    })
}

/// Parse `QMI_PDC_GET_CONFIG_INFO_IND` (`0x0028`) TLVs.
pub fn parse_get_config_info_ind(tlvs: &[(u8, Vec<u8>)]) -> Result<PdcConfigInfo, QmiError> {
    check_ind_error(tlvs)?;
    let total_size = read_u32_le(tlvs, 0x11);
    let description = find_tlv(tlvs, 0x12).and_then(|raw| {
        if raw.is_empty() {
            return None;
        }
        let len = raw[0] as usize;
        let slice = if raw.len() > len {
            &raw[1..=len]
        } else {
            raw
        };
        let s = String::from_utf8_lossy(slice)
            .trim_end_matches('\0')
            .trim()
            .to_string();
        (!s.is_empty()).then_some(s)
    });
    let version = read_u32_le(tlvs, 0x13);
    Ok(PdcConfigInfo {
        total_size,
        description,
        version,
    })
}

pub async fn list_configs_req(
    client: &dyn QmiClient,
    config_type: u32,
    token: u32,
) -> Result<(), QmiError> {
    let mut w = TlvWriter::new();
    // 0x12 = 1: this client asks again for the rest. Without it the modem names the first 25
    // and then answers with an empty list.
    w.push_u32(0x10, token).push_u32(0x11, config_type).push_u8(0x12, 1);
    let tlvs = client
        .rpc(PDC_LIST_CONFIGS, w.finish(), Duration::from_secs(5))
        .await?;
    check_result_tlv(&tlvs)
}

pub async fn get_selected_config_req(
    client: &dyn QmiClient,
    config_type: u32,
    token: u32,
) -> Result<(), QmiError> {
    let mut w = TlvWriter::new();
    w.push_u32(0x01, config_type).push_u32(0x10, token);
    let tlvs = client
        .rpc(PDC_GET_SELECTED_CONFIG, w.finish(), Duration::from_secs(5))
        .await?;
    check_result_tlv(&tlvs)
}

pub async fn get_config_info_req(
    client: &dyn QmiClient,
    config_type: u32,
    id: &[u8],
    token: u32,
) -> Result<(), QmiError> {
    let mut w = TlvWriter::new();
    let seq = encode_type_with_id(config_type, id)?;
    w.push_bytes(0x01, &seq)?.push_u32(0x10, token);
    let tlvs = client
        .rpc(PDC_GET_CONFIG_INFO, w.finish(), Duration::from_secs(5))
        .await?;
    check_result_tlv(&tlvs)
}

pub async fn set_selected_config(
    client: &dyn QmiClient,
    config_type: u32,
    id: &[u8],
    token: u32,
) -> Result<(), QmiError> {
    let mut w = TlvWriter::new();
    let seq = encode_type_with_id(config_type, id)?;
    w.push_bytes(0x01, &seq)?.push_u32(0x10, token);
    let tlvs = client
        .rpc(PDC_SET_SELECTED_CONFIG, w.finish(), Duration::from_secs(10))
        .await?;
    check_result_tlv(&tlvs)
}

pub async fn activate_config(
    client: &dyn QmiClient,
    config_type: u32,
    token: u32,
) -> Result<(), QmiError> {
    let mut w = TlvWriter::new();
    w.push_u32(0x01, config_type).push_u32(0x10, token);
    let tlvs = client
        .rpc(PDC_ACTIVATE_CONFIG, w.finish(), Duration::from_secs(10))
        .await?;
    check_result_tlv(&tlvs)
}

pub async fn deactivate_config(
    client: &dyn QmiClient,
    config_type: u32,
    token: u32,
) -> Result<(), QmiError> {
    let mut w = TlvWriter::new();
    w.push_u32(0x01, config_type).push_u32(0x10, token);
    let tlvs = client
        .rpc(PDC_DEACTIVATE_CONFIG, w.finish(), Duration::from_secs(10))
        .await?;
    check_result_tlv(&tlvs)
}

async fn await_pdc_indication(
    ind_rx: &mut mpsc::Receiver<QmiIndication>,
    expected_msg_id: u16,
    timeout: Duration,
) -> Result<Vec<(u8, Vec<u8>)>, QmiError> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return Err(QmiError::Timeout);
        }
        match tokio::time::timeout(deadline - now, ind_rx.recv()).await {
            Ok(Some(ind)) if ind.service == SVC_PDC && ind.msg_id == expected_msg_id => {
                return Ok(ind.tlvs);
            }
            Ok(Some(_)) => continue,
            Ok(None) => return Err(QmiError::Io("PDC indication channel closed".into())),
            Err(_) => return Err(QmiError::Timeout),
        }
    }
}

/// The modem names at most 25 configs per answer; more than this many answers is a fault.
const MAX_LIST_PAGES: usize = 16;

/// Request and await `PDC_LIST_CONFIGS` (`0x0024` + IND) for software MBN configs, page by page.
pub async fn list_configs(
    client: &dyn QmiClient,
    ind_rx: &mut mpsc::Receiver<QmiIndication>,
    config_type: u32,
    token: u32,
) -> Result<Vec<PdcConfigSummary>, QmiError> {
    let mut all: Vec<PdcConfigSummary> = Vec::new();
    for _ in 0..MAX_LIST_PAGES {
        list_configs_req(client, config_type, token).await?;
        let tlvs = await_pdc_indication(ind_rx, PDC_LIST_CONFIGS_IND, Duration::from_secs(5)).await?;
        let page = parse_list_configs_ind(&tlvs)?;
        let more = find_tlv(&tlvs, 0x12).and_then(|v| v.first()) == Some(&1);
        let before = all.len();
        for cfg in page {
            if !all.iter().any(|known| known.id == cfg.id) {
                all.push(cfg);
            }
        }
        if !more || all.len() == before {
            break;
        }
    }
    Ok(all)
}

/// Request and await `PDC_GET_SELECTED_CONFIG` (`0x0022` + IND).
pub async fn get_selected_config(
    client: &dyn QmiClient,
    ind_rx: &mut mpsc::Receiver<QmiIndication>,
    config_type: u32,
    token: u32,
) -> Result<PdcSelectedConfig, QmiError> {
    get_selected_config_req(client, config_type, token).await?;
    let tlvs =
        await_pdc_indication(ind_rx, PDC_GET_SELECTED_CONFIG_IND, Duration::from_secs(5)).await?;
    parse_get_selected_config_ind(&tlvs)
}

/// Request and await `PDC_GET_CONFIG_INFO` (`0x0028` + IND).
pub async fn get_config_info(
    client: &dyn QmiClient,
    ind_rx: &mut mpsc::Receiver<QmiIndication>,
    config_type: u32,
    id: &[u8],
    token: u32,
) -> Result<PdcConfigInfo, QmiError> {
    get_config_info_req(client, config_type, id, token).await?;
    let tlvs =
        await_pdc_indication(ind_rx, PDC_GET_CONFIG_INFO_IND, Duration::from_secs(5)).await?;
    parse_get_config_info_ind(&tlvs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::qmi::{
        codec::{make_result_ok_tlv, parse_tlvs},
        test_support::MockQmiClient,
    };

    #[tokio::test]
    async fn pdc_list_selected_info_and_activate_roundtrip() {
        let cfg_id = vec![0xAA, 0xBB, 0xCC, 0xDD];
        let mock = MockQmiClient::new(|msg_id, req| {
            let parsed = parse_tlvs(req)?;
            match msg_id {
                PDC_LIST_CONFIGS => {
                    assert_eq!(read_u32_le(&parsed, 0x10), Some(1));
                    assert_eq!(read_u32_le(&parsed, 0x11), Some(PDC_CONFIG_TYPE_SOFTWARE));
                    assert_eq!(find_tlv(&parsed, 0x12), Some(&[1u8][..]), "or only 25 are named");
                }
                PDC_GET_SELECTED_CONFIG | PDC_ACTIVATE_CONFIG | PDC_DEACTIVATE_CONFIG => {
                    assert_eq!(read_u32_le(&parsed, 0x01), Some(PDC_CONFIG_TYPE_SOFTWARE));
                }
                PDC_GET_CONFIG_INFO | PDC_SET_SELECTED_CONFIG => {
                    let tlv = find_tlv(&parsed, 0x01).unwrap();
                    assert_eq!(&tlv[..4], &PDC_CONFIG_TYPE_SOFTWARE.to_le_bytes());
                    assert_eq!(tlv[4], 4);
                    assert_eq!(&tlv[5..9], &[0xAA, 0xBB, 0xCC, 0xDD]);
                }
                other => return Err(QmiError::Malformed(format!("unexpected {other:#x}"))),
            }
            parse_tlvs(&make_result_ok_tlv())
        });

        let (tx, mut rx) = mpsc::channel(8);

        // Two pages, as the RM551E sends them: 0x12 says whether another one follows.
        for (id, more) in [(&cfg_id, 1u8), (&vec![0x01, 0x02], 0u8)] {
            let mut lw = TlvWriter::new();
            lw.push_u16(0x01, 0);
            let mut list_raw = vec![1u8];
            list_raw.extend_from_slice(&PDC_CONFIG_TYPE_SOFTWARE.to_le_bytes());
            list_raw.push(id.len() as u8);
            list_raw.extend_from_slice(id);
            lw.push_bytes(0x11, &list_raw).unwrap();
            lw.push_u8(0x12, more);
            tx.send(QmiIndication {
                service: SVC_PDC,
                tag: "PDC",
                client_port: 1,
                msg_id: PDC_LIST_CONFIGS_IND,
                tlvs: parse_tlvs(&lw.finish()).unwrap(),
            })
            .await
            .unwrap();
        }

        let listed = list_configs(&mock, &mut rx, PDC_CONFIG_TYPE_SOFTWARE, 1)
            .await
            .unwrap();
        let ids: Vec<&str> = listed.iter().map(|c| c.id_hex.as_str()).collect();
        assert_eq!(ids, ["AABBCCDD", "0102"]);

        // Push synthetic PDC_GET_SELECTED_CONFIG_IND
        let mut sw = TlvWriter::new();
        sw.push_u16(0x01, 0);
        let mut active_raw = vec![cfg_id.len() as u8];
        active_raw.extend_from_slice(&cfg_id);
        sw.push_bytes(0x11, &active_raw).unwrap();
        tx.send(QmiIndication {
            service: SVC_PDC,
            tag: "PDC",
            client_port: 1,
            msg_id: PDC_GET_SELECTED_CONFIG_IND,
            tlvs: parse_tlvs(&sw.finish()).unwrap(),
        })
        .await
        .unwrap();

        let sel = get_selected_config(&mock, &mut rx, PDC_CONFIG_TYPE_SOFTWARE, 2)
            .await
            .unwrap();
        assert_eq!(sel.active_id_hex.as_deref(), Some("AABBCCDD"));
        assert_eq!(sel.pending_id, None);

        // Push synthetic PDC_GET_CONFIG_INFO_IND
        let mut iw = TlvWriter::new();
        iw.push_u16(0x01, 0);
        iw.push_u32(0x11, 48_128);
        let desc = b"ROW_Commercial";
        let mut desc_raw = vec![desc.len() as u8];
        desc_raw.extend_from_slice(desc);
        iw.push_bytes(0x12, &desc_raw).unwrap();
        iw.push_u32(0x13, 0x0A01_0001);
        tx.send(QmiIndication {
            service: SVC_PDC,
            tag: "PDC",
            client_port: 1,
            msg_id: PDC_GET_CONFIG_INFO_IND,
            tlvs: parse_tlvs(&iw.finish()).unwrap(),
        })
        .await
        .unwrap();

        let info = get_config_info(&mock, &mut rx, PDC_CONFIG_TYPE_SOFTWARE, &cfg_id, 3)
            .await
            .unwrap();
        assert_eq!(info.total_size, Some(48_128));
        assert_eq!(info.description.as_deref(), Some("ROW_Commercial"));
        assert_eq!(info.version, Some(0x0A01_0001));

        set_selected_config(&mock, PDC_CONFIG_TYPE_SOFTWARE, &cfg_id, 4)
            .await
            .unwrap();
        activate_config(&mock, PDC_CONFIG_TYPE_SOFTWARE, 5)
            .await
            .unwrap();
        deactivate_config(&mock, PDC_CONFIG_TYPE_SOFTWARE, 6)
            .await
            .unwrap();
    }
}
