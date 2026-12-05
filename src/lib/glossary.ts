/**
 * Plain-language explanations for the radio terms the console cannot avoid. Signal thresholds are
 * quoted from lib/signal.ts so the text and the colours never disagree.
 */
import { describeBands } from "./signal.ts";

export interface GlossaryEntry {
  /** The abbreviation as shown in the UI. */
  term: string;
  /** What it stands for. */
  name: string;
  text: string;
}

export const GLOSSARY = {
  rsrp: {
    term: "RSRP",
    name: "Signal strength",
    text: `How loud the tower is at the antenna, in dBm. Closer to zero is stronger: ${describeBands("rsrp")}`,
  },
  rsrq: {
    term: "RSRQ",
    name: "Signal quality",
    text: `How much of the received power is the tower you are using rather than other cells, in dB. ${describeBands("rsrq")}`,
  },
  sinr: {
    term: "SINR",
    name: "Signal-to-noise ratio",
    text: `How far the signal stands above interference and noise, in dB. It limits speed more than strength does: ${describeBands("sinr")}`,
  },
  pci: {
    term: "PCI",
    name: "Physical cell ID",
    text: "A number from 0 to 1007 that identifies one antenna sector of a tower. Neighbouring sectors use different numbers.",
  },
  arfcn: {
    term: "ARFCN",
    name: "Channel number",
    text: "The carrier's centre frequency written as a channel number (EARFCN for LTE, NR-ARFCN for 5G). Together with the PCI it pins one cell.",
  },
  band: {
    term: "Band",
    name: "Frequency band",
    text: "A numbered slice of spectrum (B for LTE, n for 5G). Low bands (under 1 GHz) reach far and through walls; mid bands such as n41 or n77 are much faster but shorter range.",
  },
  ca: {
    term: "CA",
    name: "Carrier aggregation",
    text: "The modem uses several carriers at once and adds their bandwidth together. More carriers usually means more speed.",
  },
  pcc: {
    term: "PCC",
    name: "Primary carrier",
    text: "The carrier that holds the connection and carries signalling. The others (SCC, secondary carriers) are added for extra bandwidth and can come and go.",
  },
  mimo: {
    term: "MIMO",
    name: "Multiple antennas",
    text: "The modem receives on four antennas (RX0 to RX3) at once. Each can carry its own data stream, so all four should have a usable signal.",
  },
  apn: {
    term: "APN",
    name: "Access point name",
    text: "The name of the carrier network the data session connects to. The wrong APN is the most common reason a SIM registers but has no internet.",
  },
  mbn: {
    term: "MBN",
    name: "Carrier configuration",
    text: "A carrier-specific settings file inside the modem (bands, VoLTE, attach behaviour). The modem normally selects it automatically from the SIM.",
  },
  nsa: {
    term: "NSA / SA",
    name: "5G modes",
    text: "NSA (non-standalone) uses an LTE anchor with 5G added for speed. SA (standalone) is 5G only, with lower latency where the carrier supports it.",
  },
  ttl: {
    term: "TTL",
    name: "Time to live",
    text: "A counter in every packet that each router lowers by one. Setting a fixed value makes traffic from devices behind the gateway look like it comes from the gateway itself.",
  },
  mtu: {
    term: "MTU",
    name: "Maximum packet size",
    text: "The largest packet the link carries without splitting it. Too large a value causes stalls on some sites; the carrier's value is usually right.",
  },
  bufferbloat: {
    term: "Latency under load",
    name: "Bufferbloat grade",
    text: "How much latency rises while the link is busy. A is barely noticeable; D or F means calls and games stutter during downloads.",
  },
  failover: {
    term: "Failover",
    name: "Backup link in use",
    text: "The upstream router has switched its traffic to this cellular link because its main connection is down. Disruptive actions ask for confirmation while this is active.",
  },
} as const satisfies Record<string, GlossaryEntry>;

export type GlossaryKey = keyof typeof GLOSSARY;
