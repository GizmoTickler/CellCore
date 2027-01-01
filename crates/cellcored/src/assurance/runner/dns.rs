//! A single connected UDP query. Only direct A/AAAA answers count. Do not
//! follow aliases, retry via TCP, or use the returned address as a target.
use super::{Profile, UdpSocket};

pub(super) fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && name.parse::<std::net::IpAddr>().is_err()
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn question(name: &str, id: [u8; 2], v6: bool) -> Vec<u8> {
    let mut q = vec![id[0], id[1], 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.') {
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.extend_from_slice(&[0, 0, if v6 { 28 } else { 1 }, 0, 1]);
    q
}

fn answer(q: &[u8], data: &[u8]) -> Option<bool> {
    let hdr = data.get(..12)?;
    if hdr[..2] != q[..2]
        || hdr[2] & 0xfa != 0x80
        || hdr[3] & 0x40 != 0
        || hdr[4..6] != [0, 1]
        || data.get(12..q.len())? != &q[12..]
    {
        return None;
    }
    // This small direct-answer profile does not interpret authority or
    // additional records. Never treat a partially parsed packet as proof.
    if hdr[8..12] != [0; 4] {
        return None;
    }
    let count = u16::from_be_bytes([hdr[6], hdr[7]]);
    let mut tail = data.get(q.len()..)?;
    match hdr[3] & 15 {
        2 | 3 | 5 => return (count == 0 && tail.is_empty()).then_some(false),
        0 => (),
        _ => return None,
    }
    if count == 0 {
        return tail.is_empty().then_some(false);
    }
    let owner = &q[12..q.len() - 4];
    let size = if q[q.len() - 3] == 28 { 16 } else { 4 };
    for _ in 0..count {
        let rr = tail
            .strip_prefix(&[0xc0, 0x0c])
            .or_else(|| tail.strip_prefix(owner))?;
        if rr.get(..4)? != &q[q.len() - 4..] || rr.get(8..10)? != [0, size] {
            return None;
        }
        tail = rr.get(10 + size as usize..)?;
    }
    tail.is_empty().then_some(true)
}

pub(super) async fn query(
    socket: &UdpSocket,
    profile: Profile<'_>,
    wire_limit: u32,
) -> Option<bool> {
    let a = profile.approval;
    let mut id = [0; 2];
    getrandom::getrandom(&mut id).ok()?;
    let q = question(profile.name, id, a.target.peer.is_ipv6());
    let cap = a.response_bytes.min(512) as usize;
    let budget = wire_limit.min(a.wire_bytes) as usize;
    if cap < q.len() || q.len() + cap > budget {
        return None;
    }
    if socket.send(&q).await.ok()? != q.len() {
        return None;
    }
    let mut data = [0u8; 513];
    let n = socket.recv(&mut data[..=cap]).await.ok()?;
    if n > cap {
        return None;
    }
    answer(&q, &data[..n])
}

#[test]
fn v7_03_dns_rejects_truncated_mismatched_and_negative_answers() {
    for v6 in [false, true] {
        let q = question("check.example", [7, 8], v6);
        let mut data = q.clone();
        data[2] = 0x81;
        data[3] = 0x83;
        assert_eq!(answer(&q, &data), Some(false));
        data[3] = 0x80;
        data[7] = 1;
        data.extend_from_slice(&[0xc0, 12]);
        data.extend_from_slice(&q[q.len() - 4..]);
        let size = if v6 { 16 } else { 4 };
        data.extend_from_slice(&[0, 0, 0, 10, 0, size]);
        data.extend_from_slice(&[1; 16][..size as usize]);
        assert_eq!(answer(&q, &data), Some(true));
        let mut multi = data.clone();
        multi[7] = 2;
        assert_eq!(answer(&q, &multi), None);
        multi.extend_from_slice(&data[q.len()..]);
        assert_eq!(answer(&q, &multi), Some(true));
        multi[7] = 1;
        assert_eq!(answer(&q, &multi), None);
        for offset in [9, 11] {
            let mut missing = data.clone();
            missing[offset] = 1;
            assert_eq!(answer(&q, &missing), None);
        }
        for n in 0..data.len() {
            assert_eq!(answer(&q, &data[..n]), None);
        }
        for (offset, bit) in [(0, 1), (2, 2), (13, 1), (q.len() + 1, 1), (q.len() + 3, 1)] {
            let mut changed = data.clone();
            changed[offset] ^= bit;
            assert_eq!(answer(&q, &changed), None);
        }
    }
}
