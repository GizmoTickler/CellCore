export interface AtCommandItem {
  command: string;
  response: string;
  status: "success" | "error" | string;
  latencyMs?: number;
}

export interface ServingCellInfo {
  state: string;
  rat: string;
  duplexMode: string;
  mcc: string;
  mnc: string;
  cellId: string;
  pci: number | null;
  tac: string;
  arfcn: number | null;
  band: string;
  ulBandwidthMhz: number | null;
  dlBandwidthMhz: number | null;
  rsrp: number | null;
  rsrq: number | null;
  sinr: number | null;
  txPower: number | null;
  scsKhz?: number | null;
  nsaNr5gPci?: number | null;
  nsaNr5gArfcn?: number | null;
  nsaNr5gBand?: string | null;
  nsaNr5gRsrp?: number | null;
  nsaNr5gSinr?: number | null;
  nsaNr5gRsrq?: number | null;
  nsaNr5gBwMhz?: number | null;
  srxlev: number | null;
  raw: string;
}

export interface MimoSignalData {
  rsrp: (number | null)[];
  rsrq: (number | null)[];
  sinr: (number | null)[];
  /** null when no reply named a RAT (no cell); never guessed. */
  rat: string | null;
}

export interface CarrierComponent {
  role: "PCC" | "SCC";
  arfcn: number;
  bandwidthCode: number;
  bandwidthMhz: number | null;
  band: string;
  pci: number | null;
  pcellState?: number | null;
  ulConfigured?: boolean;
  ulArfcn?: number | null;
  ulBandwidthMhz?: number | null;
  rsrp?: number | null;
  rsrq?: number | null;
  rssi?: number | null;
  sinr?: number | null;
  dlMimoLayers?: number | null;
  ulMimoLayers?: number | null;
}

export interface WwanBearerInfo {
  iface: string;
  cid: number;
  ipType: "IPV4" | "IPV6" | "IPV4V6";
  status: string;
  apn: string;
  ipv4?: string;
  ipv4Gateway?: string;
  ipv4Dns1?: string;
  ipv4Dns2?: string;
  ipv6?: string;
  ipv6Gateway?: string;
  ipv6Dns1?: string;
  ipv6Dns2?: string;
  ipv6PrefixLength?: number | null;
}

export interface TimeAdvanceInfo {
  nr5gRaw?: number | null;
  nr5gSteps?: number | null;
  nr5gMeters?: number | null;
  lteTa?: number | null;
  lteMeters?: number | null;
  activeMeters?: number | null;
}

export interface ModemIdentity {
  manufacturer: string;
  model: string;
  revision: string;
  rel: string;
  maskedImei: string;
  maskedIccid: string;
  maskedImsi: string;
  phoneNumber: string;
  simSlot: number;
  cfun: number;
  hasPreviousImei: boolean;
}

export interface TempSensor {
  sensor: string;
  celsius: number;
  domain?: string;
}

export interface ModemSnapshot {
  updatedAt: number;
  /** Whether the modem answered the last poll; null/absent before the first one. */
  answering?: boolean | null;
  operator: string;
  serving: ServingCellInfo | null;
  carriers: CarrierComponent[];
  mimo: MimoSignalData;
  bearers: WwanBearerInfo[];
  timeAdvance: TimeAdvanceInfo;
  thermals: TempSensor[];
  identity: ModemIdentity;
  publicIp?: string | null;
  rawCommands?: Record<string, string>;
}

/** What the sign-in page may show before login: no version, PCI or ARFCN. */
export interface PublicPreviewCarrier {
  role: "PCC" | "SCC";
  band: string;
  bandwidthMhz: number | null;
}

export interface PublicPreviewResponse {
  model: string;
  operator: string;
  rat: string;
  carriers: PublicPreviewCarrier[];
  carrierCount: number;
  totalBandwidthMhz: number;
  mimo: MimoSignalData;
}

export interface MbnProfile {
  index: number;
  selected: boolean;
  activated: boolean;
  name: string;
  version: string;
  date: string;
}

export interface QuecProfileItem {
  id?: string;
  index?: number;
  name: string;
  iccid: string;
  imei?: string;
  apn: string;
  pdp_type: string;
  lte_bands?: string;
  sa_nr5g_bands?: string;
  nsa_nr5g_bands?: string;
  network_type: string;
  ttl?: string;
  mobile_provider?: string;
  mbn_profile?: string;
  paused?: string | boolean;
}

export interface MpdnRule {
  slot: number;
  apnSlot: number;
  vlanId: number;
  mode: string;
  mac: string;
  raw?: string;
}

export interface NeighborCellInfo {
  rat: string;
  type: string;
  arfcn: number | null;
  pci: number | null;
  rsrp: number | null;
  rsrq: number | null;
  sinr: number | null;
  srxlev: number | null;
  band?: string;
  raw: string;
}

export interface SignalHistoryPoint {
  ts: number;
  label: string;
  value: number;
  chains: (number | null)[];
}

export interface CarrierMimoLayer {
  pci: number;
  arfcn: number;
  band: string;
  dlLayers: number;
  ulLayers: number;
}

export interface AntennaAlignState {
  active: boolean;
  expiresAt: number;
  rsrp: (number | null)[];
  sinr: (number | null)[];
  rsrq: (number | null)[];
  peakRsrp: (number | null)[];
  peakSinr: (number | null)[];
  samples: number;
  updatedAt: number;
  keepAwake?: boolean;
  updatedAtMs?: number;
  peakMeanRsrp?: number | null;
  peakMeanSinr?: number | null;
  rsrpSpread?: number | null;
  pair01Skew?: number | null;
  pair23Skew?: number | null;
  activeChains?: number;
  servingPci?: number | null;
  servingBand?: string;
  servingRat?: string;
  rrcState?: string;
  caCount?: number;
  caTotalMhz?: number;
  ssbBeamId?: number | null;
  nr5gPathlossDb?: number | null;
  nr5gTxPwr?: string | null;
  nr5gMcs?: number | null;
  nr5gRi?: number | null;
  nr5gCqi?: number | null;
  taMeters?: number | null;
  mimoLayers?: CarrierMimoLayer[];
  marks?: Array<{
    id: string;
    deg: number;
    score: number;
    rsrp: number | null;
    sinr: number | null;
    ts: number;
  }>;
}
