//! ISO 7816-4 `ES10x` APDU chaining (`STORE DATA`) and multi-fragment
//! `GET RESPONSE` (`0x61 XX`) reassembly over `QMI_UIM`.

use std::{fmt, sync::Arc};

use crate::qmi::{
    QmiClient, QmiError,
    uim::{self, GSMA_ISDR_AID, LogicalChannelGuard},
};

/// Maximum `Lc` payload bytes per `STORE DATA` APDU block (SGP.22 / GP Card Spec).
pub const MAX_APDU_DATA_LEN: usize = 240;
/// Hard upper bound on a reassembled `ES10x` response (64 KiB).
pub const MAX_RESPONSE_BYTES: usize = 64 * 1024;
/// Maximum `GET RESPONSE` (`0xC0`) continuation rounds per command.
const MAX_GET_RESPONSE_ROUNDS: usize = 512;

pub const INS_STORE_DATA: u8 = 0xE2;
pub const INS_GET_RESPONSE: u8 = 0xC0;
pub const P1_MORE_BLOCKS: u8 = 0x11;
pub const P1_LAST_BLOCK: u8 = 0x91;
/// `91 XX` (ETSI TS 102 221): done, and the card has a command for the terminal. A profile
/// switch ends this way, the command being the SIM refresh.
const SW1_OK_PROACTIVE: u8 = 0x91;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApduError {
    Qmi(QmiError),
    InvalidChannel(u8),
    PayloadTooLarge(usize),
    ResponseTooLarge(usize),
    TooManyFragments(usize),
    MalformedResponse(String),
    StatusWord { sw1: u8, sw2: u8 },
}

impl fmt::Display for ApduError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Qmi(e) => write!(f, "{e}"),
            Self::InvalidChannel(ch) => {
                write!(f, "invalid ISO 7816-4 logical channel {ch} (expected 0..=19)")
            }
            Self::PayloadTooLarge(n) => {
                write!(f, "ES10x command payload too large ({n} bytes)")
            }
            Self::ResponseTooLarge(n) => {
                write!(
                    f,
                    "ES10x response exceeded {MAX_RESPONSE_BYTES}-byte safety cap ({n} bytes)"
                )
            }
            Self::TooManyFragments(n) => {
                write!(f, "ES10x GET RESPONSE exceeded {n} continuation rounds")
            }
            Self::MalformedResponse(m) => write!(f, "malformed APDU response: {m}"),
            Self::StatusWord { sw1, sw2 } => {
                write!(f, "UICC returned ISO 7816-4 error SW={sw1:02X}{sw2:02X}")
            }
        }
    }
}

impl std::error::Error for ApduError {}

impl From<QmiError> for ApduError {
    fn from(e: QmiError) -> Self {
        Self::Qmi(e)
    }
}

/// Encode the GP / ISO 7816-4 proprietary `CLA` byte for logical channel `0..=19`:
/// - Channels `0..=3`: `0x80 | (channel & 0x03)`
/// - Channels `4..=19`: `0xC0 | ((channel - 4) & 0x0F)`
pub fn cla_for_channel(channel: u8) -> Result<u8, ApduError> {
    match channel {
        0..=3 => Ok(0x80 | (channel & 0x03)),
        4..=19 => Ok(0xC0 | ((channel - 4) & 0x0F)),
        other => Err(ApduError::InvalidChannel(other)),
    }
}

fn split_sw(resp: &[u8]) -> Result<(&[u8], u8, u8), ApduError> {
    if resp.len() < 2 {
        return Err(ApduError::MalformedResponse(format!(
            "response shorter than 2 status bytes ({} bytes)",
            resp.len()
        )));
    }
    let split = resp.len() - 2;
    Ok((&resp[..split], resp[split], resp[split + 1]))
}

fn append_bounded(out: &mut Vec<u8>, chunk: &[u8]) -> Result<(), ApduError> {
    let next = out.len().saturating_add(chunk.len());
    if next > MAX_RESPONSE_BYTES {
        return Err(ApduError::ResponseTooLarge(next));
    }
    out.extend_from_slice(chunk);
    Ok(())
}

/// Send an `ES10x` DER payload via `STORE DATA` (`INS = 0xE2`) chaining
/// (`Lc <= 240`, `P1 = 0x11` more blocks / `0x91` last block, `P2 = seq`) and
/// reassemble multi-fragment `0x61 XX` responses with `GET RESPONSE` (`0xC0`)
/// until `SW1/SW2 == 0x9000`.
pub async fn store_data(
    client: &dyn QmiClient,
    slot: u8,
    channel_id: u8,
    data: &[u8],
) -> Result<Vec<u8>, ApduError> {
    let cla = cla_for_channel(channel_id)?;
    let num_chunks = if data.is_empty() {
        1usize
    } else {
        data.len().div_ceil(MAX_APDU_DATA_LEN)
    };
    if num_chunks > 256 {
        return Err(ApduError::PayloadTooLarge(data.len()));
    }

    let mut out = Vec::new();
    let mut last_sw = (0x90u8, 0x00u8);

    for seq in 0..num_chunks {
        let is_last = seq + 1 == num_chunks;
        let p1 = if is_last {
            P1_LAST_BLOCK
        } else {
            P1_MORE_BLOCKS
        };
        let p2 = seq as u8;

        let chunk = if data.is_empty() {
            &[][..]
        } else {
            let start = seq * MAX_APDU_DATA_LEN;
            let end = (start + MAX_APDU_DATA_LEN).min(data.len());
            &data[start..end]
        };

        let mut apdu = Vec::with_capacity(5 + chunk.len());
        apdu.push(cla);
        apdu.push(INS_STORE_DATA);
        apdu.push(p1);
        apdu.push(p2);
        apdu.push(chunk.len() as u8);
        apdu.extend_from_slice(chunk);

        let raw = uim::send_apdu(client, slot, channel_id, &apdu).await?;
        let (body, sw1, sw2) = split_sw(&raw)?;

        if !is_last {
            if !(sw1 == 0x90 && sw2 == 0x00) {
                return Err(ApduError::StatusWord { sw1, sw2 });
            }
            continue;
        }

        append_bounded(&mut out, body)?;
        last_sw = (sw1, sw2);
    }

    let (mut sw1, mut sw2) = last_sw;
    let mut rounds = 0usize;
    while sw1 == 0x61 || sw1 == 0x6C {
        rounds += 1;
        if rounds > MAX_GET_RESPONSE_ROUNDS {
            return Err(ApduError::TooManyFragments(MAX_GET_RESPONSE_ROUNDS));
        }
        let get_resp = [cla, INS_GET_RESPONSE, 0x00, 0x00, sw2];
        let raw = uim::send_apdu(client, slot, channel_id, &get_resp).await?;
        let (body, next_sw1, next_sw2) = split_sw(&raw)?;
        if next_sw1 != 0x6C {
            append_bounded(&mut out, body)?;
        }
        sw1 = next_sw1;
        sw2 = next_sw2;
    }

    if (sw1 == 0x90 && sw2 == 0x00) || sw1 == SW1_OK_PROACTIVE {
        Ok(out)
    } else {
        Err(ApduError::StatusWord { sw1, sw2 })
    }
}

/// Active GSMA `ISD-R` logical channel session backed by [`LogicalChannelGuard`].
///
/// Dropping `Es10Session` without calling [`Es10Session::close`] triggers the
/// underlying guard's RAII `Drop` cleanup so UICC logical channels never leak.
pub struct Es10Session {
    guard: LogicalChannelGuard,
}

impl Es10Session {
    /// Open an `ISD-R` logical channel on `slot` (`1` or `2`).
    #[allow(dead_code)]
    pub async fn open(client: Arc<dyn QmiClient>, slot: u8) -> Result<Self, ApduError> {
        Self::open_with_guard(client, slot, None).await
    }

    /// Open an `ISD-R` logical channel on `slot` (`1` or `2`) and attach an
    /// optional owned operation mutex guard so abrupt cancellation holds the
    /// mutex until `QMI_UIM_CLOSE_LOGICAL_CHANNEL` completes.
    pub async fn open_with_guard(
        client: Arc<dyn QmiClient>,
        slot: u8,
        op_guard: Option<tokio::sync::OwnedMutexGuard<()>>,
    ) -> Result<Self, ApduError> {
        let mut guard = LogicalChannelGuard::open_raw(client, slot, GSMA_ISDR_AID).await?;
        if let Some(g) = op_guard {
            guard = guard.with_op_guard(g);
        }
        if let Some([sw1, sw2]) = guard.card_result()
            && !(sw1 == 0x90 && sw2 == 0x00)
            && sw1 != 0x61
        {
            let _ = guard.close().await;
            return Err(ApduError::StatusWord { sw1, sw2 });
        }
        if let Err(e) = cla_for_channel(guard.channel_id()) {
            let _ = guard.close().await;
            return Err(e);
        }
        Ok(Self { guard })
    }

    #[allow(dead_code)]
    pub fn slot(&self) -> u8 {
        self.guard.slot()
    }

    #[allow(dead_code)]
    pub fn channel_id(&self) -> u8 {
        self.guard.channel_id()
    }

    #[allow(dead_code)]
    pub fn select_response(&self) -> &[u8] {
        self.guard.select_response()
    }

    /// Transmit an `ES10x` DER command via chained `STORE DATA` and return the
    /// reassembled DER response payload (without trailing SW1/SW2).
    pub async fn transceive(&self, command_der: &[u8]) -> Result<Vec<u8>, ApduError> {
        if self.guard.is_closed() {
            return Err(ApduError::Qmi(QmiError::Malformed(
                "attempted to transceive on closed logical channel".into(),
            )));
        }
        store_data(
            self.guard.client(),
            self.guard.slot(),
            self.guard.channel_id(),
            command_der,
        )
        .await
    }

    /// Explicitly close the `ISD-R` logical channel and await completion.
    pub async fn close(self) -> Result<(), QmiError> {
        self.guard.close().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use std::time::Duration;

    use crate::qmi::{
        codec::{TlvWriter, find_tlv, make_result_ok_tlv, parse_tlvs},
        test_support::MockQmiClient,
        uim::{UIM_CLOSE_LOGICAL_CHANNEL, UIM_OPEN_LOGICAL_CHANNEL, UIM_SEND_APDU},
    };

    fn wrap_apdu_resp(resp: &[u8]) -> Result<Vec<(u8, Vec<u8>)>, QmiError> {
        let mut w = TlvWriter::new();
        let mut rbuf = Vec::with_capacity(2 + resp.len());
        rbuf.extend_from_slice(&(resp.len() as u16).to_le_bytes());
        rbuf.extend_from_slice(resp);
        w.push_bytes(0x10, &rbuf)?;
        let mut out = parse_tlvs(&make_result_ok_tlv())?;
        out.extend(parse_tlvs(&w.finish())?);
        Ok(out)
    }

    fn extract_req_apdu(req: &[u8]) -> Result<Vec<u8>, QmiError> {
        let parsed = parse_tlvs(req)?;
        let raw = find_tlv(&parsed, 0x02).expect("TLV 0x02 APDU");
        let len = u16::from_le_bytes([raw[0], raw[1]]) as usize;
        Ok(raw[2..2 + len].to_vec())
    }

    #[test]
    fn cla_byte_encoding_standard_and_extended_channels() {
        assert_eq!(cla_for_channel(0).unwrap(), 0x80);
        assert_eq!(cla_for_channel(1).unwrap(), 0x81);
        assert_eq!(cla_for_channel(3).unwrap(), 0x83);
        assert_eq!(cla_for_channel(4).unwrap(), 0xC0);
        assert_eq!(cla_for_channel(5).unwrap(), 0xC1);
        assert_eq!(cla_for_channel(19).unwrap(), 0xCF);
        assert_eq!(cla_for_channel(20), Err(ApduError::InvalidChannel(20)));
    }

    #[tokio::test]
    async fn multi_chunk_store_data_and_multi_fragment_get_response() {
        // 520-byte outgoing payload -> 3 blocks (240 + 240 + 40).
        let payload: Vec<u8> = (0..520u32).map(|i| (i & 0xFF) as u8).collect();
        // 400-byte incoming response split into 3 fragments (100 + 200 + 100).
        let expected_resp: Vec<u8> = (0..400u32).map(|i| ((i * 7) & 0xFF) as u8).collect();
        let rx_buf = Arc::new(Mutex::new(Vec::<u8>::new()));
        let rx_buf_clone = Arc::clone(&rx_buf);
        let resp_clone = expected_resp.clone();
        let frag_stage = Arc::new(Mutex::new(0usize));
        let frag_stage_clone = Arc::clone(&frag_stage);

        let mock = Arc::new(MockQmiClient::new(move |msg_id, req| {
            match msg_id {
                UIM_OPEN_LOGICAL_CHANNEL => {
                    let mut w = TlvWriter::new();
                    w.push_u8(0x10, 2); // channel 2 -> CLA 0x82
                    w.push_bytes(0x11, &[0x90, 0x00])?;
                    let mut out = parse_tlvs(&make_result_ok_tlv())?;
                    out.extend(parse_tlvs(&w.finish())?);
                    Ok(out)
                }
                UIM_SEND_APDU => {
                    let apdu = extract_req_apdu(req)?;
                    assert_eq!(apdu[0], 0x82, "CLA must encode channel 2");
                    match apdu[1] {
                        INS_STORE_DATA => {
                            let p1 = apdu[2];
                            let p2 = apdu[3];
                            let lc = apdu[4] as usize;
                            assert_eq!(apdu.len(), 5 + lc);
                            assert!(lc <= MAX_APDU_DATA_LEN);
                            rx_buf_clone.lock().unwrap().extend_from_slice(&apdu[5..]);
                            if p1 == P1_MORE_BLOCKS {
                                assert!(p2 < 2);
                                wrap_apdu_resp(&[0x90, 0x00])
                            } else {
                                assert_eq!(p1, P1_LAST_BLOCK);
                                assert_eq!(p2, 2);
                                // First 100 bytes + 61 C8 (200 bytes remaining)
                                let mut r = resp_clone[..100].to_vec();
                                r.extend_from_slice(&[0x61, 200]);
                                wrap_apdu_resp(&r)
                            }
                        }
                        INS_GET_RESPONSE => {
                            assert_eq!(apdu[2], 0x00);
                            assert_eq!(apdu[3], 0x00);
                            let mut st = frag_stage_clone.lock().unwrap();
                            *st += 1;
                            if *st == 1 {
                                assert_eq!(apdu[4], 200);
                                let mut r = resp_clone[100..300].to_vec();
                                r.extend_from_slice(&[0x61, 100]);
                                wrap_apdu_resp(&r)
                            } else {
                                assert_eq!(apdu[4], 100);
                                let mut r = resp_clone[300..400].to_vec();
                                r.extend_from_slice(&[0x90, 0x00]);
                                wrap_apdu_resp(&r)
                            }
                        }
                        other => panic!("unexpected INS {other:#x}"),
                    }
                }
                UIM_CLOSE_LOGICAL_CHANNEL => parse_tlvs(&make_result_ok_tlv()),
                other => Err(QmiError::Malformed(format!("unexpected msg {other:#x}"))),
            }
        }));

        let session = Es10Session::open(mock.clone(), 1).await.unwrap();
        let got = session.transceive(&payload).await.unwrap();
        assert_eq!(*rx_buf.lock().unwrap(), payload);
        assert_eq!(got, expected_resp);
        session.close().await.unwrap();
    }

    #[tokio::test]
    async fn extended_channel_uses_0xc0_cla_and_raii_closes_on_error() {
        let closed = Arc::new(tokio::sync::Notify::new());
        let closed_tx = Arc::clone(&closed);

        let mock = Arc::new(MockQmiClient::new(move |msg_id, req| match msg_id {
            UIM_OPEN_LOGICAL_CHANNEL => {
                let mut w = TlvWriter::new();
                w.push_u8(0x10, 6); // channel 6 -> extended CLA 0xC2
                w.push_bytes(0x11, &[0x90, 0x00])?;
                let mut out = parse_tlvs(&make_result_ok_tlv())?;
                out.extend(parse_tlvs(&w.finish())?);
                Ok(out)
            }
            UIM_SEND_APDU => {
                let apdu = extract_req_apdu(req)?;
                assert_eq!(apdu[0], 0xC2, "extended channel 6 -> CLA 0xC2");
                wrap_apdu_resp(&[0x6A, 0x88])
            }
            UIM_CLOSE_LOGICAL_CHANNEL => {
                let parsed = parse_tlvs(req)?;
                assert_eq!(find_tlv(&parsed, 0x11), Some(&[6u8][..]));
                closed_tx.notify_one();
                parse_tlvs(&make_result_ok_tlv())
            }
            other => Err(QmiError::Malformed(format!("unexpected msg {other:#x}"))),
        }));

        let err = {
            let session = Es10Session::open(mock.clone(), 1).await.unwrap();
            assert_eq!(session.channel_id(), 6);
            session.transceive(&[0xBF, 0x3E, 0x00]).await.unwrap_err()
            // session drops here without explicit close()
        };
        assert_eq!(err, ApduError::StatusWord { sw1: 0x6A, sw2: 0x88 });
        tokio::time::timeout(Duration::from_secs(2), closed.notified())
            .await
            .expect("RAII Drop must close logical channel on error");
    }

    #[tokio::test]
    async fn enforces_64kib_response_safety_cap() {
        let mock = Arc::new(MockQmiClient::new(|msg_id, _| match msg_id {
            UIM_SEND_APDU => {
                let mut chunk = vec![0xAA; 256];
                chunk.extend_from_slice(&[0x61, 0x00]); // infinite 256-byte continuations
                wrap_apdu_resp(&chunk)
            }
            _ => parse_tlvs(&make_result_ok_tlv()),
        }));
        let err = store_data(mock.as_ref(), 1, 1, &[0xBF, 0x2D, 0x00])
            .await
            .unwrap_err();
        assert!(matches!(err, ApduError::ResponseTooLarge(_)));
    }
}
