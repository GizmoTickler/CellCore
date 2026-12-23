//! Addresses for the devices behind a VLAN slice: a DHCP server and IPv6 announcements on the
//! VLAN, with what the slice's own carrier session brought.

use std::{
    collections::HashMap,
    net::{Ipv4Addr, SocketAddrV4},
    sync::{Mutex, MutexGuard, OnceLock},
    time::{Duration, Instant},
};

use serde::Serialize;
use tokio::{net::UdpSocket, sync::watch, task::JoinHandle};

use super::{
    dhcp_lan::{self, DhcpServerState, IpptLiveContext, NetworkConfig},
    lan_ra,
};
use crate::{auth::now_secs, netlink};

/// Devices on a slice hear about other DNS servers or another address when they renew.
const LEASE_SECS: u32 = 3_600;
const STOP_WAIT: Duration = Duration::from_secs(1);

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Dhcp {
    /// Our address on the VLAN.
    pub ip: Ipv4Addr,
    pub prefix: u8,
    /// The carrier's address goes to one device, `None` for the first that asks.
    pub passthrough: Option<Option<String>>,
    pub carrier_ip: Option<Ipv4Addr>,
    pub dns: Vec<Ipv4Addr>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SliceDevice {
    pub mac: String,
    pub ip: String,
    pub hostname: String,
    pub expires_at: u64,
}

#[derive(Debug, Clone, Default)]
struct Seen {
    devices: Vec<SliceDevice>,
    error: Option<String>,
}

struct Running {
    iface: String,
    dhcp: watch::Sender<Option<Dhcp>>,
    ra: watch::Sender<Option<lan_ra::Announcement>>,
    tasks: [JoinHandle<()>; 2],
}

fn running() -> MutexGuard<'static, HashMap<String, Running>> {
    static R: OnceLock<Mutex<HashMap<String, Running>>> = OnceLock::new();
    R.get_or_init(Mutex::default).lock().unwrap_or_else(|e| e.into_inner())
}

fn seen() -> MutexGuard<'static, HashMap<String, Seen>> {
    static S: OnceLock<Mutex<HashMap<String, Seen>>> = OnceLock::new();
    S.get_or_init(Mutex::default).lock().unwrap_or_else(|e| e.into_inner())
}

/// Serve the devices on `iface`. Called again with other values, it goes on with those.
pub(super) fn serve(id: &str, iface: &str, dhcp: Option<Dhcp>, ra: Option<lan_ra::Announcement>) {
    let mut all = running();
    let r = all.entry(id.to_string()).or_insert_with(|| {
        let (dhcp_tx, dhcp_rx) = watch::channel(None);
        let (ra_tx, ra_rx) = watch::channel(None);
        Running {
            iface: iface.to_string(),
            dhcp: dhcp_tx,
            ra: ra_tx,
            tasks: [
                tokio::spawn(serve_dhcp(id.to_string(), iface.to_string(), dhcp_rx)),
                tokio::spawn(lan_ra::announce_on(iface.to_string(), ra_rx)),
            ],
        }
    });
    debug_assert_eq!(r.iface, iface, "stop() comes before another interface");
    r.dhcp.send_if_modified(|cur| std::mem::replace(cur, dhcp.clone()) != dhcp);
    r.ra.send_if_modified(|cur| std::mem::replace(cur, ra.clone()) != ra);
}

/// While there is no session: serve a slice that never had one, leave a running one as it is.
pub(super) fn serve_if_new(id: &str, iface: &str, dhcp: Option<Dhcp>) {
    if !running().contains_key(id) {
        serve(id, iface, dhcp, None);
    }
}

/// Stop serving, and let devices know that the prefix is gone while the VLAN still exists.
pub(super) async fn stop(id: &str) {
    let Some(Running { dhcp, ra, tasks, .. }) = running().remove(id) else { return };
    drop((dhcp, ra));
    for mut t in tasks {
        if tokio::time::timeout(STOP_WAIT, &mut t).await.is_err() {
            t.abort();
        }
    }
    seen().remove(id);
}

/// Devices with an address on this slice, and what keeps the DHCP server from running.
pub(super) fn devices(id: &str) -> (Vec<SliceDevice>, Option<String>) {
    let now = now_secs();
    seen()
        .get(id)
        .map(|s| (s.devices.iter().filter(|d| d.expires_at > now).cloned().collect(), s.error.clone()))
        .unwrap_or_default()
}

fn server_config(iface: &str, d: &Dhcp) -> NetworkConfig {
    let (start, end) = dhcp_lan::default_pool_for_lan_v4(d.ip, d.prefix);
    let mut cfg = NetworkConfig {
        lan_iface: iface.to_string(),
        lan_ip: d.ip.to_string(),
        lan_prefix: d.prefix,
        ..Default::default()
    };
    cfg.dhcp.enabled = d.passthrough.is_none();
    cfg.dhcp.start_ip = start.to_string();
    cfg.dhcp.end_ip = end.to_string();
    cfg.dhcp.lease_secs = LEASE_SECS;
    if let Some(mac) = &d.passthrough {
        cfg.ippt.enabled = true;
        cfg.ippt.mac = mac.clone().unwrap_or_else(|| "auto".into());
    }
    cfg
}

fn take_over(st: &mut DhcpServerState, d: &Dhcp) {
    st.carrier_dns.clone_from(&d.dns);
    st.live_ippt = IpptLiveContext { wan_ipv4: d.carrier_ip, wan_dns: d.dns.clone(), ..Default::default() };
}

async fn serve_dhcp(id: String, iface: String, mut rx: watch::Receiver<Option<Dhcp>>) {
    let mut st = DhcpServerState::default();
    let mut sock: Option<UdpSocket> = None;
    let mut buf = [0u8; 1500];
    loop {
        if rx.has_changed().is_err() {
            return;
        }
        let Some(want) = rx.borrow_and_update().clone() else {
            sock = None;
            let _ = rx.changed().await;
            continue;
        };
        if sock.is_none() {
            let opened = dhcp_lan::bind_dhcp_socket(&iface);
            seen().entry(id.clone()).or_default().error = opened.as_ref().err().cloned();
            sock = opened.ok();
        }
        let Some(s) = sock.as_ref() else {
            let _ = tokio::time::timeout(Duration::from_secs(15), rx.changed()).await;
            continue;
        };
        let received = tokio::select! {
            r = s.recv_from(&mut buf) => r,
            _ = rx.changed() => continue,
        };
        let n = match received {
            Ok((n, _)) => n,
            Err(_) => {
                sock = None;
                tokio::time::sleep(Duration::from_secs(1)).await;
                continue;
            }
        };
        let Some(req) = dhcp_lan::parse_dhcp_packet(&buf[..n]).filter(|r| r.op == 1) else { continue };
        st.follow_clock(now_secs(), Instant::now());
        take_over(&mut st, &want);
        let cfg = server_config(&iface, &want);
        let mac = dhcp_lan::format_mac(req.chaddr);
        for _ in 0..3 {
            let Some(ip) = dhcp_lan::unproven_offer(&req, &cfg, &st, now_secs()) else { break };
            if !dhcp_lan::used_by_another(s, &iface, ip, &mac).await {
                break;
            }
            st.avoid.insert(ip, now_secs() + dhcp_lan::AVOID_SECS);
        }
        let (reply, passthrough) = dhcp_lan::handle_dhcp_packet(&req, &cfg, &mut st, now_secs());
        seen().entry(id.clone()).or_default().devices = st
            .leases
            .values()
            .map(|l| SliceDevice {
                mac: l.mac.clone(),
                ip: l.ip.clone(),
                hostname: dhcp_lan::clean_hostname(&l.hostname),
                expires_at: l.expires_at,
            })
            .collect();
        if let Some((ip, mac)) = passthrough {
            let name = iface.clone();
            let _ = tokio::task::spawn_blocking(move || know_neighbour(&name, ip, mac)).await;
        }
        if let Some(rep) = reply {
            let dst = SocketAddrV4::new(dhcp_lan::reply_address(&rep), dhcp_lan::DHCP_CLIENT_PORT);
            let _ = s.send_to(&dhcp_lan::encode_dhcp_reply(&rep), dst).await;
        }
    }
}

fn know_neighbour(iface: &str, ip: Ipv4Addr, mac: [u8; 6]) {
    if let Ok(links) = netlink::list_links()
        && let Some(l) = links.iter().find(|l| l.name == iface)
    {
        let _ = netlink::replace_neigh_v4(iface, l.ifindex, ip, mac);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dataplane::dhcp_lan::{DHCPACK, DHCPDISCOVER, DHCPREQUEST, DhcpPacket, handle_dhcp_packet};

    fn ask(mac: u8, msg_type: u8, ip: Option<Ipv4Addr>) -> DhcpPacket {
        let none = Ipv4Addr::UNSPECIFIED;
        DhcpPacket {
            op: 1,
            xid: 7,
            flags: 0,
            ciaddr: none,
            yiaddr: none,
            siaddr: none,
            chaddr: [2, 0, 0, 0, 0, mac],
            msg_type,
            requested_ip: ip,
            server_id: None,
            hostname: None,
            subnet_mask: None,
            router: None,
            dns_servers: Vec::new(),
            lease_secs: None,
            domain: None,
            classless_default_gw: None,
            classless_lan: None,
        }
    }

    #[test]
    fn a_nat_slice_hands_out_its_own_subnet_and_the_slice_dns() {
        let d = Dhcp {
            ip: "10.200.10.1".parse().unwrap(),
            prefix: 24,
            passthrough: None,
            carrier_ip: Some("100.64.1.9".parse().unwrap()),
            dns: vec!["10.177.0.34".parse().unwrap()],
        };
        let cfg = server_config("eth0.100", &d);
        let mut st = DhcpServerState::default();
        take_over(&mut st, &d);
        let offer = handle_dhcp_packet(&ask(1, DHCPDISCOVER, None), &cfg, &mut st, 100).0.unwrap();
        assert!(offer.yiaddr.to_string().starts_with("10.200.10."), "{}", offer.yiaddr);
        assert_eq!(offer.router, Some(d.ip));
        assert_eq!(offer.dns_servers, d.dns);
        let ack = handle_dhcp_packet(&ask(1, DHCPREQUEST, Some(offer.yiaddr)), &cfg, &mut st, 100).0.unwrap();
        assert_eq!((ack.msg_type, ack.yiaddr), (DHCPACK, offer.yiaddr));
    }

    #[test]
    fn a_passthrough_slice_gives_the_carrier_address_to_one_device() {
        let wan: Ipv4Addr = "100.64.1.9".parse().unwrap();
        let mut d = Dhcp {
            ip: "169.254.100.1".parse().unwrap(),
            prefix: 32,
            passthrough: Some(None),
            carrier_ip: Some(wan),
            dns: Vec::new(),
        };
        let mut st = DhcpServerState::default();
        take_over(&mut st, &d);
        let cfg = server_config("eth0.100", &d);
        let (ack, hook) = handle_dhcp_packet(&ask(1, DHCPREQUEST, Some(wan)), &cfg, &mut st, 100);
        assert_eq!(ack.unwrap().yiaddr, wan);
        assert_eq!(hook, Some((wan, [2, 0, 0, 0, 0, 1])));
        assert!(handle_dhcp_packet(&ask(2, DHCPDISCOVER, None), &cfg, &mut st, 100).0.is_none(), "only the first device");

        // Another address from the carrier: the old one is refused at the next renewal.
        d.carrier_ip = Some("100.64.7.7".parse().unwrap());
        take_over(&mut st, &d);
        let nak = handle_dhcp_packet(&ask(1, DHCPREQUEST, Some(wan)), &cfg, &mut st, 100).0.unwrap();
        assert_ne!(nak.msg_type, DHCPACK);
    }
}
