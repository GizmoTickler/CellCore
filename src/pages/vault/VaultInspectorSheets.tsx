import { InspectorSheet } from "@/components/ui";
import { AcmePanel } from "./AcmePanel";
import { IdentityPanel } from "./IdentityPanel";
import { LinkwatchPanel } from "./LinkwatchPanel";
import { NotificationsPanel } from "./NotificationsPanel";
import { TokensPanel } from "./TokensPanel";
import { TotpPanel } from "./TotpPanel";

export type VaultSheetMode = "acme" | "totp" | "tokens" | "identity" | "linkwatch" | "notify";

const TITLES: Record<VaultSheetMode, string> = {
  acme: "HTTPS certificate (ACME)",
  totp: "Two-step verification",
  tokens: "API tokens",
  identity: "Password and modem identity",
  linkwatch: "LinkWatch recovery",
  notify: "Alerts and SMS",
};

export function VaultInspectorSheets({ open, mode, messages, onClose }: { open: boolean; mode: VaultSheetMode; /** Start at the text messages. */ messages?: boolean; onClose: () => void }) {
  return (
    <InspectorSheet open={open} onClose={onClose} title={TITLES[mode]} widthClass="md:w-[560px] lg:w-[620px]">
      {mode === "acme" && <AcmePanel open={open} />}
      {mode === "totp" && <TotpPanel open={open} />}
      {mode === "notify" && <NotificationsPanel open={open} messages={messages} />}
      {mode === "tokens" && <TokensPanel open={open} />}
      {mode === "identity" && <IdentityPanel open={open} />}
      {mode === "linkwatch" && <LinkwatchPanel open={open} />}
    </InspectorSheet>
  );
}
