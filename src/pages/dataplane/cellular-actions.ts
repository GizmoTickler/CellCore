import { applyCellularMbn, saveCellularProfile, setProfilePause } from "@/lib/api";
import { withTrial } from "@/lib/radio-trial";
import { useReconnectStore } from "@/stores/reconnect-store";
import { ingestRadioChange } from "@/stores/revert-store";
import type { MbnProfile, QuecProfileItem } from "@/types/cellcore";
import { answerNotes, type ActionNote } from "./use-form";

/** `GET /api/v1/cellular/profiles`. */
export interface CellularProfilesView {
  profiles?: QuecProfileItem[];
  warnings?: string[];
  mbnProfiles?: MbnProfile[];
  /** `null` when the modem did not say. */
  mbnAutoSel?: boolean | null;
  /** Index of the profile the gateway keeps this SIM on. */
  profileInUse?: number | null;
}

/** Every field `POST /api/v1/cellular/profiles` stores. The route replaces the whole record. */
export interface ProfileFields {
  name: string;
  iccid: string;
  imei: string;
  apn: string;
  pdpType: string;
  networkType: string;
  ttl: string;
  lteBands: string;
  saNr5gBands: string;
  nsaNr5gBands: string;
  mobileProvider: string;
  mbnProfile: string;
}

export const isPaused = (p: QuecProfileItem | null | undefined): boolean => p?.paused === "1" || p?.paused === true;

/** The daemon knows IP, IPV6 and IPV4V6; older records may say IPV4. */
export function canonicalPdp(raw: string | null | undefined): string {
  const up = (raw ?? "").trim().toUpperCase();
  return up === "IPV4" || up === "IP" ? "IP" : up === "IPV6" ? "IPV6" : "IPV4V6";
}

export const PDP_OPTIONS = [["IPV4V6", "IPv4 and IPv6"], ["IP", "IPv4 only"], ["IPV6", "IPv6 only"]] as const;
export const RAT_OPTIONS = [["LTE:NR5G", "LTE and 5G"], ["NR5G", "5G only"], ["LTE", "LTE only"], ["AUTO", "Automatic"]] as const;

/** What a stored profile holds now, ready to be edited and sent back in full. */
export function profileFields(p: QuecProfileItem | null | undefined): ProfileFields {
  return {
    name: p?.name ?? "",
    iccid: p?.iccid === "*" ? "" : p?.iccid ?? "",
    imei: p?.imei ?? "",
    apn: p?.apn ?? "",
    pdpType: canonicalPdp(p?.pdp_type),
    networkType: p?.network_type || "LTE:NR5G",
    ttl: p?.ttl || "0",
    lteBands: p?.lte_bands ?? "",
    saNr5gBands: p?.sa_nr5g_bands ?? "",
    nsaNr5gBands: p?.nsa_nr5g_bands ?? "",
    mobileProvider: p?.mobile_provider || "Other",
    mbnProfile: p?.mbn_profile ?? "",
  };
}

/**
 * Saves a profile without losing anything: all fields go out, and because the daemon resumes a
 * profile on every save, one that was paused is paused again. Returns the daemon's warnings.
 */
export async function saveProfileFields(fields: ProfileFields, existing: QuecProfileItem | null | undefined): Promise<string[]> {
  const index = existing?.index;
  const res = await saveCellularProfile({ ...(index != null ? { index } : {}), ...fields });
  if (index != null && isPaused(existing)) {
    try {
      await setProfilePause({ index, paused: true });
    } catch (e) {
      throw new Error(`The profile was saved but could not be paused again, so it is active now: ${e instanceof Error ? e.message : String(e)}`);
    }
  }
  return answerNotes(res, "warnings");
}

export type MbnAction = { action: "select"; profileName: string } | { action: "autosel"; enabled: boolean } | { action: "deactivate" };

/** Applies a carrier profile change on trial and says what the daemon did with it. */
export async function applyMbnTrial(action: MbnAction, confirmSeconds?: number): Promise<ActionNote> {
  const res = await applyCellularMbn(withTrial(action, confirmSeconds));
  ingestRadioChange(res);
  if (res.unchanged === true) return { title: "Nothing to change", detail: "The modem already uses this carrier setting.", tone: "info" };
  if (res.restarting === true) {
    useReconnectStore.getState().begin({
      title: "Restarting the modem",
      detail: "The carrier profile loads during a full restart, about 75 seconds. Keep or revert the change once the link is back.",
    });
  }
  return { title: "Carrier profile change on trial", detail: "Keep it from the banner once the link is back, or it is reverted." };
}

/** APNs of the modem profiles the carrier's firmware uses for calls, text messages and emergencies. */
export const CARRIER_OWN = /^(ims|sos|xcap|hos|admin|vzwims|vzwadmin|vzwapp|vzwemergency)$/i;
