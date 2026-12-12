//! QMI Device Management Service (`DMS`, `0x02`) client helpers.

use std::time::Duration;

use serde::{Deserialize, Serialize};

use super::{
    QmiClient, QmiError,
    codec::{TlvWriter, check_result_tlv, find_tlv, read_u8, read_u64_le},
};

pub const DMS_GET_DEVICE_MFR: u16 = 0x0021;
pub const DMS_GET_DEVICE_MODEL_ID: u16 = 0x0022;
pub const DMS_GET_DEVICE_REV_ID: u16 = 0x0023;
pub const DMS_GET_DEVICE_SERIAL_NUMBERS: u16 = 0x0025;
pub const DMS_GET_OPERATING_MODE: u16 = 0x002D;
pub const DMS_SET_OPERATING_MODE: u16 = 0x002E;
pub const DMS_GET_BAND_CAPABILITY: u16 = 0x0045;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceSerialNumbers {
    pub esn: Option<String>,
    pub imei: Option<String>,
    pub meid: Option<String>,
    pub imeisv: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BandCapability {
    pub band_capability_mask: u64,
    pub lte_bands: Vec<u16>,
    pub nr5g_bands: Vec<u16>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum OperatingMode {
    Online,
    LowPower,
    FactoryTest,
    Offline,
    Resetting,
    ShuttingDown,
    PersistentLowPower,
    ModeOnlyLowPower,
    Unknown(u8),
}

impl OperatingMode {
    pub fn from_raw(v: u8) -> Self {
        match v {
            0 => Self::Online,
            1 => Self::LowPower,
            2 => Self::FactoryTest,
            3 => Self::Offline,
            4 => Self::Resetting,
            5 => Self::ShuttingDown,
            6 => Self::PersistentLowPower,
            7 => Self::ModeOnlyLowPower,
            other => Self::Unknown(other),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Online => "online",
            Self::LowPower => "low-power",
            Self::FactoryTest => "factory-test",
            Self::Offline => "offline",
            Self::Resetting => "resetting",
            Self::ShuttingDown => "shutting-down",
            Self::PersistentLowPower => "persistent-low-power",
            Self::ModeOnlyLowPower => "mode-only-low-power",
            Self::Unknown(_) => "unknown",
        }
    }
}

fn read_ascii_tlv(tlvs: &[(u8, Vec<u8>)], tag: u8) -> Option<String> {
    let bytes = find_tlv(tlvs, tag)?;
    let s = String::from_utf8_lossy(bytes)
        .trim_end_matches('\0')
        .trim()
        .to_string();
    (!s.is_empty()).then_some(s)
}

pub async fn get_device_mfr(client: &dyn QmiClient) -> Result<String, QmiError> {
    let tlvs = client
        .rpc(DMS_GET_DEVICE_MFR, Vec::new(), Duration::from_secs(3))
        .await?;
    check_result_tlv(&tlvs)?;
    read_ascii_tlv(&tlvs, 0x01)
        .ok_or_else(|| QmiError::Malformed("DMS device mfr missing TLV 0x01".into()))
}

pub async fn get_device_model_id(client: &dyn QmiClient) -> Result<String, QmiError> {
    let tlvs = client
        .rpc(DMS_GET_DEVICE_MODEL_ID, Vec::new(), Duration::from_secs(3))
        .await?;
    check_result_tlv(&tlvs)?;
    read_ascii_tlv(&tlvs, 0x01)
        .ok_or_else(|| QmiError::Malformed("DMS model id missing TLV 0x01".into()))
}

pub async fn get_device_rev_id(client: &dyn QmiClient) -> Result<String, QmiError> {
    let tlvs = client
        .rpc(DMS_GET_DEVICE_REV_ID, Vec::new(), Duration::from_secs(3))
        .await?;
    check_result_tlv(&tlvs)?;
    let bytes = find_tlv(&tlvs, 0x01)
        .ok_or_else(|| QmiError::Malformed("DMS rev id missing TLV 0x01".into()))?;
    Ok(String::from_utf8_lossy(bytes)
        .trim_end_matches('\0')
        .trim()
        .to_string())
}

pub async fn get_device_serial_numbers(
    client: &dyn QmiClient,
) -> Result<DeviceSerialNumbers, QmiError> {
    let tlvs = client
        .rpc(DMS_GET_DEVICE_SERIAL_NUMBERS, Vec::new(), Duration::from_secs(3))
        .await?;
    check_result_tlv(&tlvs)?;
    Ok(DeviceSerialNumbers {
        esn: read_ascii_tlv(&tlvs, 0x10),
        imei: read_ascii_tlv(&tlvs, 0x11),
        meid: read_ascii_tlv(&tlvs, 0x12),
        imeisv: read_ascii_tlv(&tlvs, 0x13),
    })
}

fn parse_u16_band_array(raw: &[u8]) -> Vec<u16> {
    if raw.len() < 2 {
        return Vec::new();
    }
    let count = u16::from_le_bytes([raw[0], raw[1]]) as usize;
    let mut out = Vec::with_capacity(count.min(256));
    let mut pos = 2usize;
    for _ in 0..count {
        if pos + 2 > raw.len() {
            break;
        }
        let band = u16::from_le_bytes([raw[pos], raw[pos + 1]]);
        if band > 0 {
            out.push(band);
        }
        pos += 2;
    }
    out
}

pub fn parse_band_capability_tlvs(tlvs: &[(u8, Vec<u8>)]) -> BandCapability {
    let band_capability_mask = read_u64_le(tlvs, 0x01).unwrap_or(0);
    let mut lte_bands = Vec::new();
    if let Some(lte_mask) = read_u64_le(tlvs, 0x10) {
        for bit in 0u16..64 {
            if (lte_mask & (1u64 << bit)) != 0 {
                lte_bands.push(bit + 1);
            }
        }
    }
    // TLV 0x12: Extended LTE Band Capability ([count: u16 LE, bands: u16 LE * count])
    if let Some(ext_lte) = find_tlv(tlvs, 0x12) {
        for b in parse_u16_band_array(ext_lte) {
            if !lte_bands.contains(&b) {
                lte_bands.push(b);
            }
        }
    }
    lte_bands.sort_unstable();

    // TLV 0x13: NR5G Band Capability ([count: u16 LE, bands: u16 LE * count])
    let mut nr5g_bands = Vec::new();
    if let Some(nr_raw) = find_tlv(tlvs, 0x13) {
        nr5g_bands = parse_u16_band_array(nr_raw);
    }
    nr5g_bands.sort_unstable();
    nr5g_bands.dedup();

    BandCapability {
        band_capability_mask,
        lte_bands,
        nr5g_bands,
    }
}

pub async fn get_band_capability(client: &dyn QmiClient) -> Result<BandCapability, QmiError> {
    let tlvs = client
        .rpc(DMS_GET_BAND_CAPABILITY, Vec::new(), Duration::from_secs(3))
        .await?;
    check_result_tlv(&tlvs)?;
    Ok(parse_band_capability_tlvs(&tlvs))
}

pub async fn get_operating_mode(client: &dyn QmiClient) -> Result<OperatingMode, QmiError> {
    let tlvs = client
        .rpc(DMS_GET_OPERATING_MODE, Vec::new(), Duration::from_secs(3))
        .await?;
    check_result_tlv(&tlvs)?;
    let raw = read_u8(&tlvs, 0x01)
        .ok_or_else(|| QmiError::Malformed("DMS operating mode missing TLV 0x01".into()))?;
    Ok(OperatingMode::from_raw(raw))
}

pub async fn set_operating_mode(client: &dyn QmiClient, mode: u8) -> Result<(), QmiError> {
    let mut w = TlvWriter::new();
    w.push_u8(0x01, mode);
    let tlvs = client
        .rpc(DMS_SET_OPERATING_MODE, w.finish(), Duration::from_secs(10))
        .await?;
    check_result_tlv(&tlvs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::qmi::{
        codec::{make_result_ok_tlv, parse_tlvs},
        test_support::MockQmiClient,
    };

    #[tokio::test]
    async fn rev_and_operating_mode_decode() {
        let mock = MockQmiClient::new(|msg_id, req| {
            let mut w = TlvWriter::new();
            match msg_id {
                DMS_GET_DEVICE_REV_ID => {
                    w.push_str(0x01, "RM551EGL00AAR01A01M8G_01.001.01.001\0").unwrap();
                    let mut out = parse_tlvs(&make_result_ok_tlv())?;
                    out.extend(parse_tlvs(&w.finish())?);
                    Ok(out)
                }
                DMS_GET_OPERATING_MODE => {
                    w.push_u8(0x01, 0);
                    let mut out = parse_tlvs(&make_result_ok_tlv())?;
                    out.extend(parse_tlvs(&w.finish())?);
                    Ok(out)
                }
                DMS_SET_OPERATING_MODE => {
                    let req_tlvs = parse_tlvs(req)?;
                    assert_eq!(read_u8(&req_tlvs, 0x01), Some(1));
                    parse_tlvs(&make_result_ok_tlv())
                }
                other => Err(QmiError::Malformed(format!("unexpected msg {other:#x}"))),
            }
        });
        assert_eq!(get_device_rev_id(&mock).await.unwrap(), "RM551EGL00AAR01A01M8G_01.001.01.001");
        assert_eq!(get_operating_mode(&mock).await.unwrap(), OperatingMode::Online);
        set_operating_mode(&mock, 1).await.unwrap();
    }

    #[tokio::test]
    async fn decodes_mfr_model_serials_and_band_capability() {
        let mock = MockQmiClient::new(|msg_id, _| {
            let mut w = TlvWriter::new();
            match msg_id {
                DMS_GET_DEVICE_MFR => {
                    w.push_str(0x01, "Quectel\0").unwrap();
                }
                DMS_GET_DEVICE_MODEL_ID => {
                    w.push_str(0x01, "RM551E-GL\0").unwrap();
                }
                DMS_GET_DEVICE_SERIAL_NUMBERS => {
                    w.push_str(0x11, "860123456789012\0").unwrap();
                    w.push_str(0x13, "01\0").unwrap();
                }
                DMS_GET_BAND_CAPABILITY => {
                    w.push_u64(0x01, 0x0000_0000_0000_0003);
                    // LTE B2 (bit 1), B4 (bit 3), B12 (bit 11), B41 (bit 40)
                    let lte_mask: u64 = (1 << 1) | (1 << 3) | (1 << 11) | (1 << 40);
                    w.push_u64(0x10, lte_mask);
                    // Extended LTE: B66, B71
                    let mut ext_lte = Vec::new();
                    ext_lte.extend_from_slice(&2u16.to_le_bytes());
                    ext_lte.extend_from_slice(&66u16.to_le_bytes());
                    ext_lte.extend_from_slice(&71u16.to_le_bytes());
                    w.push_bytes(0x12, &ext_lte).unwrap();
                    // NR5G: n25, n41, n66, n71, n77
                    let mut nr = Vec::new();
                    let nr_list: [u16; 5] = [25, 41, 66, 71, 77];
                    nr.extend_from_slice(&(nr_list.len() as u16).to_le_bytes());
                    for b in nr_list {
                        nr.extend_from_slice(&b.to_le_bytes());
                    }
                    w.push_bytes(0x13, &nr).unwrap();
                }
                other => return Err(QmiError::Malformed(format!("unexpected msg {other:#x}"))),
            }
            let mut out = parse_tlvs(&make_result_ok_tlv())?;
            out.extend(parse_tlvs(&w.finish())?);
            Ok(out)
        });

        assert_eq!(get_device_mfr(&mock).await.unwrap(), "Quectel");
        assert_eq!(get_device_model_id(&mock).await.unwrap(), "RM551E-GL");
        let serials = get_device_serial_numbers(&mock).await.unwrap();
        assert_eq!(serials.imei.as_deref(), Some("860123456789012"));
        assert_eq!(serials.imeisv.as_deref(), Some("01"));
        assert_eq!(serials.esn, None);

        let cap = get_band_capability(&mock).await.unwrap();
        assert_eq!(cap.band_capability_mask, 3);
        assert_eq!(cap.lte_bands, vec![2, 4, 12, 41, 66, 71]);
        assert_eq!(cap.nr5g_bands, vec![25, 41, 66, 71, 77]);
    }
}
