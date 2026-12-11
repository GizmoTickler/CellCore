use std::{
    net::SocketAddr,
    os::fd::AsRawFd,
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
    time::Duration,
};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpSocket, TcpStream},
};

use crate::{
    parsers::{parse_mimo_signal, parse_nr5g_mimo_info, parse_nr5g_pathloss},
    smd::Priority,
    state::{AppState, CarrierMimoLayer},
};

use super::*;

pub(super) static ALIGN_KEEP_AWAKE_MS: AtomicU64 = AtomicU64::new(0);
pub(super) static ALIGN_KEEP_AWAKE_SEQ: AtomicU64 = AtomicU64::new(1);
pub(super) static ALIGN_KEEP_AWAKE_INFLIGHT: AtomicBool = AtomicBool::new(false);
pub(super) static ALIGN_BEAM_ID_UNSUPPORTED: AtomicBool = AtomicBool::new(false);
pub(super) static ALIGN_COMPOUND_PHY_UNSUPPORTED: AtomicBool = AtomicBool::new(false);

const ALIGN_PHY_COMPOUND_WITH_BEAM: &str = "AT+QNWCFG=\"ssb_beam_id\";+QNWCFG=\"nr5g_pathloss\";+QNWCFG=\"nr5g_csi\";+QNWCFG=\"nr5g_tx_pwr\";+QNWCFG=\"nr5g_mimo_info\"";
const ALIGN_PHY_COMPOUND_NO_BEAM: &str = "AT+QNWCFG=\"nr5g_pathloss\";+QNWCFG=\"nr5g_csi\";+QNWCFG=\"nr5g_tx_pwr\";+QNWCFG=\"nr5g_mimo_info\"";

pub(super) fn build_align_phy_compound_cmd(query_beam: bool) -> &'static str {
    if query_beam {
        ALIGN_PHY_COMPOUND_WITH_BEAM
    } else {
        ALIGN_PHY_COMPOUND_NO_BEAM
    }
}

type AlignPhyTuple = (
    Option<i32>,
    Option<f64>,
    Option<crate::radio_tuning::CsiMetrics>,
    Option<String>,
    Vec<(i32, i64, u8, u8)>,
);

pub(super) fn parse_align_phy_compound(body: &str, query_beam: bool) -> AlignPhyTuple {
    let beam = if query_beam {
        align_serving_beam_id(body)
    } else {
        None
    };
    let pl = parse_nr5g_pathloss(body).filter(|&v| v > 1.0);
    let csi = crate::radio_tuning::parse_csi(body, "nr5g_csi");
    let tx = crate::radio_tuning::parse_nr5g_tx_pwr(body).filter(|v| {
        let t = v.trim();
        !t.is_empty() && t != "0" && t != "0.0"
    });
    let mimo_info = parse_nr5g_mimo_info(body);
    (beam, pl, csi, tx, mimo_info)
}

/// The serving SSB beam of an `AT+QNWCFG="ssb_beam_id"` reply
/// (`1,<serving_beam>,<beam_id>,<rsrp>,<rsrq>,<pci>` per beam).
pub(super) fn align_serving_beam_id(body: &str) -> Option<i32> {
    let beams = crate::radio_tuning::parse_ssb_beams(body);
    beams
        .iter()
        .find(|b| b.is_serving)
        .map(|b| b.beam_id)
        .or_else(|| beams.first().map(|b| b.serving_beam_id))
        .filter(|v| (0..=63).contains(v))
}


/// Safety re-check of the alignment task while alignment is off.
pub(super) const ALIGN_IDLE_RECHECK: Duration = Duration::from_secs(60);
pub(super) const ALIGN_KEEP_AWAKE_INTERVAL_MS: u64 = 1000;
pub(super) const ALIGN_KEEP_AWAKE_HOST: &str = "speed.cloudflare.com";
pub(super) const ALIGN_KEEP_AWAKE_PORT: u16 = 80;
pub(super) const ALIGN_KEEP_AWAKE_PATH: &str = "/__down?bytes=32768";
pub(super) const ALIGN_KEEP_AWAKE_MAX_BODY: usize = 256 * 1024;
pub(super) const ALIGN_SECONDARY_HOLD_MS: u64 = 2500;


pub(super) async fn poll_antenna_alignment(state: &AppState) {
    // Try compound signal query first to cut SMD round-trips during 400 ms alignment,
    // skipping straight to individual commands if compound RF is cached as unsupported.
    let tried_compound = !COMPOUND_RF_UNSUPPORTED.load(Ordering::Relaxed);
    let mut mimo = if tried_compound {
        let compound_cmds = vec![("AT+QRSRP;+QRSRQ;+QSINR".into(), Duration::from_secs(2))];
        match state.smd.exec_batch(compound_cmds, Priority::Telemetry).await {
            Ok(res)
                if res
                    .first()
                    .and_then(|r| r.as_ref().ok())
                    .is_some_and(|r| r.ok) =>
            {
                let body = res[0].as_ref().map(|r| r.body.as_str()).unwrap_or("");
                parse_mimo_signal(body, body, body)
            }
            _ => crate::parsers::MimoSignalData::default(),
        }
    } else {
        crate::parsers::MimoSignalData::default()
    };
    if mimo.rsrp.iter().all(|v| v.is_none()) {
        let cmds = vec![
            ("AT+QRSRP".into(), Duration::from_secs(2)),
            ("AT+QRSRQ".into(), Duration::from_secs(2)),
            ("AT+QSINR".into(), Duration::from_secs(2)),
        ];
        let Ok(res) = state.smd.exec_batch(cmds, Priority::Telemetry).await else {
            return;
        };
        let rsrp_raw = res.first().and_then(|r| r.as_ref().ok()).map(|r| r.body.as_str()).unwrap_or("");
        let rsrq_raw = res.get(1).and_then(|r| r.as_ref().ok()).map(|r| r.body.as_str()).unwrap_or("");
        let sinr_raw = res.get(2).and_then(|r| r.as_ref().ok()).map(|r| r.body.as_str()).unwrap_or("");
        mimo = parse_mimo_signal(rsrp_raw, rsrq_raw, sinr_raw);
        if tried_compound && (mimo.rsrp.iter().any(|v| v.is_some()) || rsrp_raw.contains("+QRSRP:")) {
            COMPOUND_RF_UNSUPPORTED.store(true, Ordering::Relaxed);
        }
    }

    let prev_samples = state.antenna_align.read().await.samples;
    let should_poll_phy = prev_samples == 0 || (prev_samples + 1).is_multiple_of(3);
    let (beam_id, pathloss_db, csi, tx_pwr, mimo_info_raw) = if should_poll_phy {
        let query_beam = !ALIGN_BEAM_ID_UNSUPPORTED.load(Ordering::Relaxed);
        let try_compound = !ALIGN_COMPOUND_PHY_UNSUPPORTED.load(Ordering::Relaxed);
        let mut compound_refused = false;
        let mut compound_result: Option<AlignPhyTuple> = None;

        if try_compound {
            let cmd = build_align_phy_compound_cmd(query_beam);
            if let Ok(res) = state
                .smd
                .exec_batch(vec![(cmd.into(), Duration::from_secs(3))], Priority::Telemetry)
                .await
            {
                match res.first().and_then(|r| r.as_ref().ok()) {
                    Some(r) if r.ok && r.body.contains("+QNWCFG:") => {
                        compound_result = Some(parse_align_phy_compound(&r.body, query_beam));
                    }
                    Some(_) => {
                        compound_refused = true;
                    }
                    None => {}
                }
            }
        }

        if let Some(parsed) = compound_result {
            parsed
        } else {
            let mut phy_cmds = Vec::with_capacity(5);
            if query_beam {
                // `ssb_beam_id` is the key this firmware takes (`nr5g_ssb_beam_id`
                // answers ERROR, which used to switch the beam off for good).
                phy_cmds.push(("AT+QNWCFG=\"ssb_beam_id\"".into(), Duration::from_secs(2)));
            }
            phy_cmds.push(("AT+QNWCFG=\"nr5g_pathloss\"".into(), Duration::from_secs(2)));
            phy_cmds.push(("AT+QNWCFG=\"nr5g_csi\"".into(), Duration::from_secs(2)));
            phy_cmds.push(("AT+QNWCFG=\"nr5g_tx_pwr\"".into(), Duration::from_secs(2)));
            phy_cmds.push(("AT+QNWCFG=\"nr5g_mimo_info\"".into(), Duration::from_secs(2)));
            if let Ok(phy) = state.smd.exec_batch(phy_cmds, Priority::Telemetry).await {
                let get_ok = |i: usize| -> &str {
                    phy.get(i)
                        .and_then(|r| r.as_ref().ok())
                        .filter(|r| r.ok)
                        .map(|r| r.body.as_str())
                        .unwrap_or("")
                };
                let beam_failed = query_beam
                    && phy.first().and_then(|r| r.as_ref().ok()).is_some_and(|r| !r.ok);
                let off = if query_beam {
                    if beam_failed {
                        ALIGN_BEAM_ID_UNSUPPORTED.store(true, Ordering::Relaxed);
                    }
                    1
                } else {
                    0
                };
                let any_individual_ok = phy
                    .iter()
                    .any(|r| r.as_ref().is_ok_and(|res| res.ok));
                // Only mark compound PHY unsupported when the refusal wasn't solely
                // caused by an unsupported `ssb_beam_id` sub-command.
                if compound_refused && any_individual_ok && !beam_failed {
                    ALIGN_COMPOUND_PHY_UNSUPPORTED.store(true, Ordering::Relaxed);
                }
                let pl = parse_nr5g_pathloss(get_ok(off)).filter(|&v| v > 1.0);
                let tx = crate::radio_tuning::parse_nr5g_tx_pwr(get_ok(off + 2))
                    .filter(|v| {
                        let t = v.trim();
                        !t.is_empty() && t != "0" && t != "0.0"
                    });
                (
                    if query_beam { align_serving_beam_id(get_ok(0)) } else { None },
                    pl,
                    crate::radio_tuning::parse_csi(get_ok(off + 1), "nr5g_csi"),
                    tx,
                    parse_nr5g_mimo_info(get_ok(off + 3)),
                )
            } else {
                (None, None, None, None, Vec::new())
            }
        }
    } else {
        (None, None, None, None, Vec::new())
    };

    struct CarrierMeta {
        pci: Option<i32>,
        arfcn: i64,
        band: String,
        dl_layers: Option<u8>,
        ul_layers: Option<u8>,
    }

    let modem_meta = {
        let m = state.modem.read().await;
        let serving_pci = m.serving.as_ref().and_then(|s| s.pci);
        let serving_band = m.serving.as_ref().map(|s| s.band.clone()).unwrap_or_default();
        let serving_rat = m.serving.as_ref().map(|s| s.rat.clone()).unwrap_or_default();
        let rrc_state = m.serving.as_ref().map(|s| s.state.clone()).unwrap_or_default();
        let ca_count = m.carriers.len();
        let ca_total_mhz: f64 = m.carriers.iter().filter_map(|c| c.bandwidth_mhz).sum();
        let ta_meters = m.time_advance.active_meters;
        let carriers_ref: Vec<CarrierMeta> = m
            .carriers
            .iter()
            .map(|c| CarrierMeta {
                pci: c.pci,
                arfcn: c.arfcn,
                band: c.band.clone(),
                dl_layers: c.dl_mimo_layers,
                ul_layers: c.ul_mimo_layers,
            })
            .collect();
        (serving_pci, serving_band, serving_rat, rrc_state, ca_count, ca_total_mhz, ta_meters, carriers_ref)
    };

    let mut a = state.antenna_align.write().await;
    let now_mono = mono_ms();
    let has_new_rsrp = mimo.rsrp.iter().any(|v| v.is_some());
    if has_new_rsrp {
        if a.rsrp.len() < 4 {
            a.rsrp.resize(4, None);
        }
        if a.rsrq.len() < 4 {
            a.rsrq.resize(4, None);
        }
        if a.sinr.len() < 4 {
            a.sinr.resize(4, None);
        }
        for i in 0..4 {
            let cur_r = mimo.rsrp.get(i).copied().flatten();
            let cur_q = mimo.rsrq.get(i).copied().flatten();
            let cur_s = mimo.sinr.get(i).copied().flatten();
            if let Some(r) = cur_r {
                a.rsrp[i] = Some(r);
                a.rsrq[i] = cur_q;
                a.sinr[i] = cur_s;
                a.last_chain_ms[i] = now_mono;
            } else if !a.keep_awake
                || a.last_chain_ms[i] == 0
                || now_mono.saturating_sub(a.last_chain_ms[i]) > ALIGN_SECONDARY_HOLD_MS
            {
                a.rsrp[i] = None;
                a.rsrq[i] = None;
                a.sinr[i] = None;
            }
        }
    }
    for i in 0..4 {
        if let Some(cur) = mimo.rsrp.get(i).copied().flatten() {
            a.peak_rsrp[i] = Some(a.peak_rsrp[i].map_or(cur, |p| p.max(cur)));
        }
        if let Some(cur) = mimo.sinr.get(i).copied().flatten() {
            a.peak_sinr[i] = Some(a.peak_sinr[i].map_or(cur, |p| p.max(cur)));
        }
    }

    let valid_rsrp: Vec<f64> = a.rsrp.iter().copied().flatten().collect();
    a.active_chains = valid_rsrp.len() as u8;
    if has_new_rsrp && !valid_rsrp.is_empty() {
        let mean_rsrp = ((valid_rsrp.iter().sum::<f64>() / valid_rsrp.len() as f64) * 10.0).round() / 10.0;
        a.peak_mean_rsrp = Some(a.peak_mean_rsrp.map_or(mean_rsrp, |p| p.max(mean_rsrp)));
    }
    let valid_sinr: Vec<f64> = a.sinr.iter().copied().flatten().collect();
    if mimo.sinr.iter().any(|v| v.is_some()) && !valid_sinr.is_empty() {
        let mean_sinr = ((valid_sinr.iter().sum::<f64>() / valid_sinr.len() as f64) * 10.0).round() / 10.0;
        a.peak_mean_sinr = Some(a.peak_mean_sinr.map_or(mean_sinr, |p| p.max(mean_sinr)));
    }
    a.rsrp_spread = if valid_rsrp.len() >= 2 {
        let min = valid_rsrp.iter().copied().fold(f64::INFINITY, f64::min);
        let max = valid_rsrp.iter().copied().fold(f64::NEG_INFINITY, f64::max);
        Some(((max - min) * 10.0).round() / 10.0)
    } else {
        None
    };
    a.pair01_skew = match (a.rsrp.first().copied().flatten(), a.rsrp.get(1).copied().flatten()) {
        (Some(r0), Some(r1)) => Some((((r0 - r1).abs()) * 10.0).round() / 10.0),
        _ => None,
    };
    a.pair23_skew = match (a.rsrp.get(2).copied().flatten(), a.rsrp.get(3).copied().flatten()) {
        (Some(r2), Some(r3)) => Some((((r2 - r3).abs()) * 10.0).round() / 10.0),
        _ => None,
    };

    a.serving_pci = modem_meta.0;
    a.serving_band = modem_meta.1;
    a.serving_rat = modem_meta.2;
    a.rrc_state = modem_meta.3;
    a.ca_count = modem_meta.4;
    a.ca_total_mhz = (modem_meta.5 * 10.0).round() / 10.0;
    a.ta_meters = modem_meta.6;

    if let Some(b) = beam_id {
        a.ssb_beam_id = Some(b);
    }
    if let Some(pl) = pathloss_db {
        a.nr5g_pathloss_db = Some(pl);
    }
    if let Some(c) = csi {
        a.nr5g_mcs = Some(c.mcs);
        a.nr5g_ri = Some(c.ri);
        a.nr5g_cqi = Some(c.cqi);
    }
    if let Some(tp) = tx_pwr {
        a.nr5g_tx_pwr = Some(tp);
    }
    if !mimo_info_raw.is_empty() {
        a.mimo_layers = mimo_info_raw
            .into_iter()
            .map(|(pci, arfcn, dl_layers, ul_layers)| {
                let band = modem_meta
                    .7
                    .iter()
                    .find(|c| c.arfcn == arfcn && c.pci.unwrap_or(pci) == pci)
                    .or_else(|| modem_meta.7.iter().find(|c| c.arfcn == arfcn))
                    .map(|c| c.band.clone())
                    .unwrap_or_default();
                CarrierMimoLayer {
                    pci,
                    arfcn,
                    band,
                    dl_layers,
                    ul_layers,
                }
            })
            .collect();
    } else if a.mimo_layers.is_empty() {
        a.mimo_layers = modem_meta
            .7
            .iter()
            .filter_map(|c| {
                Some(CarrierMimoLayer {
                    pci: c.pci?,
                    arfcn: c.arfcn,
                    band: c.band.clone(),
                    dl_layers: c.dl_layers?,
                    ul_layers: c.ul_layers.unwrap_or(1),
                })
            })
            .collect();
    }

    a.samples += 1;
    a.updated_at = now_secs();
    a.updated_at_ms = now_ms();
    state.broadcast_frame(&align_frame(&a));
}


pub(super) async fn connect_keepalive_stream(
    host: &str,
    port: u16,
    timeout: Duration,
) -> Result<TcpStream, String> {
    let deadline = tokio::time::Instant::now() + timeout;
    let addrs: Vec<SocketAddr> = tokio::time::timeout_at(deadline, tokio::net::lookup_host((host, port)))
        .await
        .map_err(|_| "DNS lookup timed out".to_string())?
        .map_err(|e| format!("DNS lookup failed: {e}"))?
        .collect();
    if addrs.is_empty() {
        return Err("DNS lookup returned no addresses".into());
    }
    let mark = crate::vpn::bypass_mark();
    let mut last_err = String::from("connect failed");
    for addr in addrs {
        let sock = match addr {
            SocketAddr::V4(_) => TcpSocket::new_v4(),
            SocketAddr::V6(_) => TcpSocket::new_v6(),
        }
        .map_err(|e| format!("socket: {e}"))?;
        if let Some(m) = mark {
            let mv: libc::c_int = m as libc::c_int;
            unsafe {
                libc::setsockopt(
                    sock.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_MARK,
                    &mv as *const libc::c_int as *const libc::c_void,
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
            }
        } else {
            let _ = bind_socket_to_cellular_wan(sock.as_raw_fd(), addr.ip().is_loopback());
        }
        match tokio::time::timeout_at(deadline, sock.connect(addr)).await {
            Ok(Ok(stream)) => {
                let _ = stream.set_nodelay(true);
                return Ok(stream);
            }
            Ok(Err(e)) => last_err = format!("connect {addr}: {e}"),
            Err(_) => return Err("TCP connect timed out".into()),
        }
    }
    Err(last_err)
}

pub(super) async fn http_keepalive_request(
    stream: &mut TcpStream,
    host: &str,
    path: &str,
    max_body: usize,
    deadline: tokio::time::Instant,
) -> Result<(usize, bool), String> {
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: CellCore-Align/1.0\r\nAccept: */*\r\nConnection: keep-alive\r\n\r\n"
    );
    tokio::time::timeout_at(deadline, stream.write_all(req.as_bytes()))
        .await
        .map_err(|_| "HTTP write timed out".to_string())?
        .map_err(|e| format!("HTTP write failed: {e}"))?;

    let mut hdr_buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 2048];
    let header_end = loop {
        if hdr_buf.len() >= 8192 {
            return Err("HTTP response headers too large".into());
        }
        let n = tokio::time::timeout_at(deadline, stream.read(&mut tmp))
            .await
            .map_err(|_| "HTTP header read timed out".to_string())?
            .map_err(|e| format!("HTTP header read failed: {e}"))?;
        if n == 0 {
            return Err("peer closed before headers".into());
        }
        hdr_buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = hdr_buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
    };

    let hdr_str = std::str::from_utf8(&hdr_buf[..header_end])
        .map_err(|_| "non-UTF-8 HTTP headers".to_string())?;
    let mut lines = hdr_str.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    if status_code != 200 {
        return Err(format!("unexpected HTTP status {status_code}"));
    }

    let mut content_length: Option<usize> = None;
    let mut close_conn = status_line.starts_with("HTTP/1.0");
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim();
            let val = v.trim();
            if key.eq_ignore_ascii_case("content-length") {
                content_length = val.parse::<usize>().ok();
            } else if key.eq_ignore_ascii_case("connection") {
                if val.eq_ignore_ascii_case("close") {
                    close_conn = true;
                } else if val.eq_ignore_ascii_case("keep-alive") {
                    close_conn = false;
                }
            }
        }
    }

    let already_read = hdr_buf.len().saturating_sub(header_end + 4);
    let mut drain = [0u8; 8192];
    if let Some(cl) = content_length {
        if cl > max_body {
            return Err(format!("response body {cl} exceeds limit {max_body}"));
        }
        let mut total = already_read;
        while total < cl {
            let want = (cl - total).min(drain.len());
            let n = tokio::time::timeout_at(deadline, stream.read(&mut drain[..want]))
                .await
                .map_err(|_| "HTTP body read timed out".to_string())?
                .map_err(|e| format!("HTTP body read failed: {e}"))?;
            if n == 0 {
                return Err("truncated HTTP response body".into());
            }
            total += n;
        }
        Ok((total, !close_conn))
    } else {
        let mut total = already_read;
        while total < max_body {
            let want = (max_body - total).min(drain.len());
            let n = tokio::time::timeout_at(deadline, stream.read(&mut drain[..want]))
                .await
                .map_err(|_| "HTTP body read timed out".to_string())?
                .map_err(|e| format!("HTTP body read failed: {e}"))?;
            if n == 0 {
                break;
            }
            total += n;
        }
        Ok((total, false))
    }
}

/// Pulls a small downlink burst (64 KiB) over a keep-alive HTTP/1.1 socket so
/// 5G NR basebands (X75 on NR5G-SA) wake and hold secondary RX2/RX3 chains
/// during antenna alignment. Reuses the cached socket across bursts.
pub(super) async fn http_keepalive_dl_burst(
    conn: &mut Option<TcpStream>,
    host: &str,
    port: u16,
    path: &str,
    timeout: Duration,
) -> Result<usize, String> {
    let deadline = tokio::time::Instant::now() + timeout;
    if let Some(stream) = conn.as_mut() {
        match http_keepalive_request(stream, host, path, ALIGN_KEEP_AWAKE_MAX_BODY, deadline).await {
            Ok((bytes, keep_alive)) => {
                if !keep_alive {
                    *conn = None;
                }
                return Ok(bytes);
            }
            Err(_) => {
                *conn = None;
            }
        }
    }
    let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
    if rem.is_zero() {
        return Err("keep-awake burst timed out".into());
    }
    let mut stream = connect_keepalive_stream(host, port, rem).await?;
    let (bytes, keep_alive) =
        http_keepalive_request(&mut stream, host, path, ALIGN_KEEP_AWAKE_MAX_BODY, deadline).await?;
    if keep_alive {
        *conn = Some(stream);
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compound_alignment_phy_command_and_parser_extract_all_five_fields() {
        let with_beam = build_align_phy_compound_cmd(true);
        assert!(with_beam.starts_with("AT+QNWCFG=\"ssb_beam_id\";+QNWCFG=\"nr5g_pathloss\""));
        let no_beam = build_align_phy_compound_cmd(false);
        assert!(!no_beam.contains("ssb_beam_id"));

        let body = concat!(
            "+QNWCFG: \"ssb_beam_id\",1,4,4,-88,-10,258\r\n",
            "+QNWCFG: \"nr5g_pathloss\",112.5\r\n",
            "+QNWCFG: \"nr5g_csi\",24,4,14,1\r\n",
            "+QNWCFG: \"nr5g_tx_pwr\",1,18,12,26,15\r\n",
            "+QNWCFG: \"nr5g_mimo_info\",258,521310,4,1\r\n",
        );
        let (beam, pl, csi, tx, mimo) = parse_align_phy_compound(body, true);
        assert_eq!(beam, Some(4));
        assert_eq!(pl, Some(112.5));
        let csi = csi.expect("csi parsed");
        assert_eq!((csi.mcs, csi.ri, csi.cqi), (24, 4, 14));
        assert!(tx.as_deref().unwrap_or("").contains("18 / 26 dBm"));
        assert_eq!(mimo, vec![(258, 521310, 4, 1)]);
    }
}

