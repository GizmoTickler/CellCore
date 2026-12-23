import { ConfirmStrip } from "./form";

/** Asks before the modem moves to the other SIM: the link drops, and nothing puts it back by itself. */
export function SimSwitchStrip({ slot, busy, onConfirm, onCancel }: { slot: number; busy: boolean; onConfirm: () => void; onCancel: () => void }) {
  return (
    <ConfirmStrip
      text={`The link drops while the modem moves to SIM ${slot}, and stays down if that card has no working plan. Nothing switches back by itself.`}
      confirmLabel={`Switch to SIM ${slot}`}
      busy={busy}
      onConfirm={onConfirm}
      onCancel={onCancel}
    />
  );
}
