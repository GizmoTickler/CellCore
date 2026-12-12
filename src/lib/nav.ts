import type { Section } from "@/stores/route-store";

export interface NavTab {
  route: Section;
  label: string;
  shortLabel: string;
  short: string;
  hint: string;
  keywords: string;
}

/** 6 canonical Orbital Glass Studio v2 top-level tabs. */
export const NAV: NavTab[] = [
  {
    route: "/",
    label: "Flight Deck",
    shortLabel: "Deck",
    short: "Flight",
    hint: "Silicon schematic, PHY capacity ceiling, throughput & failover readiness",
    keywords: "overview status home flight deck throughput phy capacity failover speedtest",
  },
  {
    route: "/radio",
    label: "RF Studio",
    shortLabel: "RF",
    short: "RF Studio",
    hint: "Carrier aggregation X-ray, 4-chain MIMO scope, cell scan, bands & cell lock",
    keywords: "radio cellular bands lock scan qscan mimo carrier aggregation ca sinr rsrp tuning cipher 5qi",
  },
  {
    route: "/aim",
    label: "Antenna Aim",
    shortLabel: "Aim",
    short: "Aim",
    hint: "Zero-scroll 390x844 rooftop RF cockpit, polar compass, sightline & SINR tone",
    keywords: "antenna aim alignment compass rooftop polar bearing azimuth sightline ta haptics sunlight",
  },
  {
    route: "/network",
    label: "Dataplane & Edge",
    shortLabel: "Edge",
    short: "Dataplane",
    hint: "IPAv5.5/SFE offload, PHY feed, SIM/APN/MBN, LAN/IPPT/DMZ, DHCP & firewall",
    keywords: "network dataplane ipa sfe offload qmap rmnet sim apn mbn lan dhcp firewall port forward dmz ippt usage",
  },
  {
    route: "/tunnels",
    label: "Mesh & Zero Trust",
    shortLabel: "Mesh",
    short: "Tunnels",
    hint: "Tailscale, Cloudflare Tunnel (cloudflared) & Cloudflare WARP policy matrix",
    keywords: "tunnels vpn mesh tailscale cloudflared cloudflare warp wireguard zero trust",
  },
  {
    route: "/appliance",
    label: "Vault & OS",
    shortLabel: "Vault",
    short: "Vault & OS",
    hint: "A/B firmware slots, signed OTA, ACME/TOTP/tokens, hardening, LinkWatch & backup",
    keywords: "system admin vault os firmware slot ota acme cert totp mfa token hardening audit backup sms services cron",
  },
];

export function sectionFor(route: Section): NavTab {
  return NAV.find((n) => n.route === route) ?? NAV[0];
}
