import { useState } from "react";
import { Upload } from "lucide-react";
import { mutateWireGuard } from "@/lib/api";
import { Callout } from "@/components/ui";
import { CheckField, SelectField, TextField } from "./parts";
import { useTunnelAction } from "./use-tunnels";

export function WireGuardImportForm({ ids, usedIds }: { ids: string[]; usedIds: string[] }) {
  const { busy, run } = useTunnelAction();
  const [chosen, setChosen] = useState<string | null>(null);
  const [name, setName] = useState("");
  const [conf, setConf] = useState("");
  const [enabled, setEnabled] = useState(false);
  const [masquerade, setMasquerade] = useState(true);
  const [replaceId, setReplaceId] = useState<string | null>(null);
  const [notes, setNotes] = useState<string[]>([]);

  const id = chosen ?? ids.find((x) => !usedIds.includes(x)) ?? ids[0] ?? "wg0";
  const occupied = usedIds.includes(id);
  const allowed = !occupied || replaceId === id;

  async function submit(ev: React.FormEvent) {
    ev.preventDefault();
    const res = await run(
      "import",
      () => mutateWireGuard({ action: "import_conf", id, name: name.trim() || undefined, conf: conf.trim(), enabled, masquerade }),
      `Imported ${id}`,
      [["vpn-wireguard"]]
    );
    if (!res) return;
    setNotes(res.notes ?? []);
    setConf("");
    setName("");
    setChosen(null);
    setReplaceId(null);
  }

  return (
    <form onSubmit={(e) => void submit(e)} className="space-y-2.5">
      <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-3">
        <SelectField label="Interface" value={id} onChange={setChosen} options={ids.map((x) => [x, usedIds.includes(x) ? `${x} (in use)` : x] as const)} />
        <TextField className="sm:col-span-2" label="Name (optional)" value={name} onChange={setName} maxLength={64} placeholder="Office" />
      </div>
      <TextField
        label="Configuration file text"
        multiline
        value={conf}
        onChange={setConf}
        placeholder="[Interface] PrivateKey = …"
        hint="Paste the contents of a wg-quick .conf file, including its private key."
      />
      <CheckField label="Turn the tunnel on after importing" checked={enabled} onChange={setEnabled} />
      <CheckField label="Translate LAN addresses (NAT)" checked={masquerade} onChange={setMasquerade} />
      {notes.length > 0 && (
        <Callout tone="warn" title="Imported, but not everything in the file is used" action={<button type="button" onClick={() => setNotes([])} className="og-btn og-btn-sm">Dismiss</button>}>
          {notes.map((n) => <p key={n}>{n}</p>)}
        </Callout>
      )}
      {occupied && (
        <Callout tone="warn" title={`${id} already has a tunnel`}>
          <p className="mb-2">Importing replaces its settings, peers and private key. The old key cannot be recovered.</p>
          <CheckField label={`Replace ${id}`} checked={replaceId === id} onChange={(v) => setReplaceId(v ? id : null)} />
        </Callout>
      )}
      <div className="flex justify-end">
        <button type="submit" disabled={busy != null || !conf.trim() || !allowed} className="og-btn og-btn-primary og-btn-sm">
          <Upload className="h-3.5 w-3.5" aria-hidden />
          {busy ? "Importing…" : "Import tunnel"}
        </button>
      </div>
    </form>
  );
}
