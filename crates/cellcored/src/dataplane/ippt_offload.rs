//! Passthrough through the modem's packet hardware instead of the processor.
//!
//! The vendor's `ipacm` programs that hardware. It takes the last address the cellular interface
//! had *before* passthrough was on and another one arrived for the address to pass through. So the
//! carrier's address goes on first, then passthrough on, then a placeholder in its place. It works
//! from kernel events and gives no answer, hence the pauses; traffic flows meanwhile, through the
//! processor. `ipacm` must never be restarted: its translation table stays behind in the driver,
//! and the next process cannot create one until the gateway restarts.

use std::{net::Ipv4Addr, time::Duration};

use serde::{Deserialize, Serialize};

use super::{
    DataplaneConfig,
    ipa::{build_ipa_ippass_disable_args, build_ipa_ippass_enable_args, run_ipa_cli},
};
use crate::netlink;

/// Stands on the cellular interface while its real address belongs to the passthrough device.
pub(super) const PLACEHOLDER: Ipv4Addr = Ipv4Addr::new(169, 254, 77, 1);
const SETTLE: Duration = Duration::from_millis(300);
const LAN: &str = "br-lan";

/// What the hardware was last set up for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Armed {
    pub ip: Ipv4Addr,
    pub mac: String,
}

/// Where the traffic goes: the cellular interface and its default route.
#[derive(Clone)]
pub(super) struct Path {
    pub iface: String,
    pub table: u32,
    pub mtu: Option<u32>,
}

/// Hand the passthrough traffic to the hardware. `false`: this gateway has no such hardware tool.
pub(super) async fn arm(cfg: &DataplaneConfig, path: &Path, want: &Armed) -> Result<bool, String> {
    let mut cfg = cfg.clone();
    cfg.iface = path.iface.clone();
    if !run_ipa_cli(&build_ipa_ippass_disable_args(&cfg.ippt_dev_type, cfg.ippt_vlan, &cfg.iface)).await? {
        return Ok(false);
    }
    tokio::time::sleep(SETTLE).await;
    let res = async {
        blocking(path, want, carrier_address).await?;
        tokio::time::sleep(SETTLE).await;
        run_ipa_cli(&build_ipa_ippass_enable_args(&cfg, &want.mac)).await?;
        tokio::time::sleep(SETTLE).await;
        blocking(path, want, placeholder).await
    }
    .await;
    if res.is_err() {
        // Without the hardware, but with the way out intact.
        let _ = blocking(path, want, |p, _| start_over(p)).await;
    }
    res.map(|()| true)
}

async fn blocking(path: &Path, want: &Armed, f: fn(&Path, &Armed) -> Result<(), String>) -> Result<(), String> {
    let (path, want) = (path.clone(), want.clone());
    tokio::task::spawn_blocking(move || f(&path, &want)).await.map_err(|e| format!("passthrough offload: {e}"))?
}

fn ifindex(name: &str) -> Result<i32, String> {
    netlink::list_links()?
        .iter()
        .find(|l| l.name == name)
        .map(|l| l.ifindex)
        .ok_or_else(|| format!("{name} is not there"))
}

/// True when the interface has the placeholder and no other IPv4 address.
pub(super) fn only_placeholder(addrs: &[netlink::NetlinkAddr], ifindex: i32) -> bool {
    let mut own = addrs.iter().filter(|a| a.ifindex == ifindex && a.family == libc::AF_INET as u8 && a.scope < 253).peekable();
    own.peek().is_some() && own.all(|a| a.address == PLACEHOLDER.to_string())
}

/// With its last address, an interface loses its IPv4 routes too.
fn start_over(p: &Path) -> Result<(), String> {
    let idx = ifindex(&p.iface)?;
    netlink::flush_iface_addrs(&p.iface, idx, Some(libc::AF_INET as u8))?;
    netlink::replace_default_route_v4(&p.iface, idx, None, p.table, None, p.mtu)
}

fn carrier_address(p: &Path, w: &Armed) -> Result<(), String> {
    let idx = ifindex(&p.iface)?;
    let there = PLACEHOLDER.to_string();
    if netlink::list_addrs()?.iter().any(|a| a.ifindex == idx && a.address == there) {
        start_over(p)?;
    }
    netlink::replace_addr(&p.iface, idx, w.ip.into(), 32)?;
    // Traffic for the device must not end at the gateway.
    netlink::del_local_route_v4(&p.iface, idx, w.ip)
}

fn placeholder(p: &Path, w: &Armed) -> Result<(), String> {
    let (idx, lan) = (ifindex(&p.iface)?, ifindex(LAN)?);
    netlink::replace_addr(&p.iface, idx, PLACEHOLDER.into(), 32)?;
    netlink::del_addr_v4(&p.iface, idx, w.ip, 32)?;
    // Both are there already; `ipacm` looks at the interface and the device again when they come.
    netlink::replace_default_route_v4(&p.iface, idx, None, p.table, None, p.mtu)?;
    netlink::replace_passthrough_host_route_v4(LAN, lan, w.ip, p.table)?;
    if let Some(mac) = super::multipdn::parse_mac_bytes(&w.mac) {
        netlink::del_neigh_v4(LAN, lan, w.ip)?;
        netlink::replace_neigh_v4(LAN, lan, w.ip, mac)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_restarted_daemon_knows_a_path_that_is_still_set_up() {
        let addr = |ifindex, address: &str, family: i32| netlink::NetlinkAddr { ifindex, family: family as u8, address: address.into(), prefix_len: 32, scope: 0 };
        let (v4, v6) = (libc::AF_INET, libc::AF_INET6);
        let mut a = vec![addr(3, "192.168.224.1", v4), addr(7, "2607:fb90::1", v6)];
        assert!(!only_placeholder(&a, 7), "no IPv4 address at all");
        a.push(addr(7, "169.254.77.1", v4));
        assert!(only_placeholder(&a, 7));
        a.push(addr(7, "192.0.0.2", v4));
        assert!(!only_placeholder(&a, 7), "stopped half way");
    }

    /// `ipacm` learns from the kernel's state at each step, so the steps are checked against a
    /// real kernel: `CELLCORE_NETNS_TEST=1 unshare -Urn cargo test … --ignored`.
    #[tokio::test]
    #[ignore = "needs a private network namespace"]
    async fn the_hardware_is_told_in_the_order_it_needs() {
        assert_eq!(std::env::var("CELLCORE_NETNS_TEST").as_deref(), Ok("1"));
        let sh = |cmd: &str| {
            let o = std::process::Command::new("sh").args(["-c", cmd]).output().unwrap();
            assert!(o.status.success(), "{cmd}: {}", String::from_utf8_lossy(&o.stderr));
            String::from_utf8_lossy(&o.stdout).trim().to_string()
        };
        sh("ip link set lo up; ip link add rmnet_data1 type dummy; ip link add br-lan type dummy; ip link set rmnet_data1 up; ip link set br-lan up; ip addr add 192.168.224.1/22 dev br-lan");
        let sbx = crate::paths::TestSandbox::new("dp_ippt_offload");
        std::os::unix::fs::symlink("/proc", sbx.root.join("proc")).unwrap();
        let log = sbx.root.join("log");
        sbx.write("/usr/bin/ipa", format!(
            "#!/bin/sh\necho \"$2 $(ip -4 -o addr show rmnet_data1 | awk '{{print $4}}' | tr '\\n' ',') local=$(ip route show table local dev rmnet_data1 type local | wc -l) default=$(ip route show default | wc -l)\" >> {}\n",
            log.display()
        ));
        sh(&format!("chmod +x {}", sbx.root.join("usr/bin/ipa").display()));
        let said = || {
            let t = std::fs::read_to_string(&log).unwrap_or_default();
            let _ = std::fs::remove_file(&log);
            t.trim().replace('\n', "; ")
        };
        let after = || {
            sh("ip -4 -o addr show rmnet_data1 | awk '{print $4}'; ip route show default; ip route show table local dev rmnet_data1; ip route show dev br-lan scope link proto static; ip neigh show dev br-lan | cut -d' ' -f1-3")
        };
        let path = Path { iface: "rmnet_data1".into(), table: netlink::TABLE_MAIN, mtu: Some(1472) };
        let cfg = DataplaneConfig { ippt: true, ..Default::default() };
        let one = Armed { ip: Ipv4Addr::new(192, 0, 0, 2), mac: "02:00:00:00:77:02".into() };
        let two = Armed { ip: Ipv4Addr::new(100, 64, 9, 9), ..one.clone() };
        crate::paths::TEST_ENV
            .scope(sbx.env(), async {
                // As the session leaves it: a way out, no address.
                sh("ip route add default dev rmnet_data1 proto static scope link");
                assert_eq!(arm(&cfg, &path, &one).await, Ok(true));
                assert_eq!(said(), "disable  local=0 default=1; enable 192.0.0.2/32, local=0 default=1");
                let good = "169.254.77.1/32\ndefault proto static scope link mtu lock 1472 \nlocal 169.254.77.1 proto kernel scope host src 169.254.77.1 \n192.0.0.2 \n192.0.0.2 lladdr 02:00:00:00:77:02";
                assert_eq!(after().replace("dev rmnet_data1 ", ""), good);
                let idx = ifindex("rmnet_data1").unwrap();
                assert!(only_placeholder(&netlink::list_addrs().unwrap(), idx));

                // Another device, then another carrier address, while it is set up.
                assert_eq!(arm(&cfg, &path, &one).await, Ok(true));
                assert_eq!(said(), "disable 169.254.77.1/32, local=1 default=1; enable 192.0.0.2/32, local=0 default=1");
                assert_eq!(after().replace("dev rmnet_data1 ", ""), good);
                assert_eq!(arm(&cfg, &path, &two).await, Ok(true));
                assert_eq!(said(), "disable 169.254.77.1/32, local=1 default=1; enable 100.64.9.9/32, local=0 default=1");

                // The tool fails half way: the way out stays, and the gateway holds no address of the device.
                sbx.write("/usr/bin/ipa", "#!/bin/sh\n[ $2 = disable ]\n");
                assert!(arm(&cfg, &path, &one).await.is_err());
                assert_eq!(sh("ip -4 -o addr show rmnet_data1 | wc -l; ip route show default | wc -l"), "0\n1");

                // No such tool at all: nothing is touched.
                std::fs::remove_file(sbx.root.join("usr/bin/ipa")).unwrap();
                assert_eq!(arm(&cfg, &path, &one).await, Ok(false));
            })
            .await;
    }
}
