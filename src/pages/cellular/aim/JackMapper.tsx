import { Button, Callout, Input, Modal } from "../../../components/ui";
import { fmtSigned } from "../../../lib/format.ts";
import { FormField } from "../shared";
import { CHAINS, JACK_SLOTS, type Labels, type Vec } from "./model";

const PRESET_RM551: Labels = ["Jack 1 · Far Left", "Jack 4 · Far Right", "Jack 2 · Ctr Left", "Jack 3 · Ctr Right"];
const PRESET_SEQUENTIAL: Labels = ["Jack 1 · Far Left", "Jack 2 · Ctr Left", "Jack 3 · Ctr Right", "Jack 4 · Far Right"];

/**
 * Names the four antenna jacks on the case. The modem numbers its receive chains RX0 to RX3,
 * which says nothing about which jack is which; this finds out by watching which chain moves
 * when one antenna is covered or loosened, or applies a known layout, or takes names typed in.
 */
export function JackMapper({
  open,
  onClose,
  rsrp,
  draft,
  onDraft,
  detectStep,
  detectMsg,
  onStartDetect,
  onStopDetect,
  onRebaseline,
  onPreset,
  onSave,
  saving,
}: {
  open: boolean;
  onClose: () => void;
  rsrp: Vec;
  draft: Labels;
  onDraft: (next: Labels) => void;
  /** 0..3 while guided detection is running, else null. */
  detectStep: number | null;
  detectMsg: string;
  onStartDetect: () => void;
  onStopDetect: () => void;
  onRebaseline: () => void;
  onPreset: (labels: Labels) => void;
  onSave: () => void;
  saving: boolean;
}) {
  return (
    <Modal open={open} onClose={onClose} title="Name the antenna jacks" size="lg">
      <div className="space-y-5">
        <p className="text-sm text-ink-2">
          The modem calls its four inputs RX0 to RX3. Name each one after the jack it is wired to, so the antenna table reads left to right like the case.
        </p>

        <section>
          <h3 className="mb-2 font-[550] text-ink">Find out by touch</h3>
          {detectStep != null ? (
            <Callout
              tone="info"
              role="status"
              title={`Step ${detectStep + 1} of 4: cover or loosen ${JACK_SLOTS[detectStep].title}`}
              action={
                <Button size="sm" onClick={onStopDetect}>
                  Stop
                </Button>
              }
            >
              Wrap your hand around that antenna, or unscrew it a turn, until its level moves by 5 dB or more. {detectMsg}
              <span className="mt-2 block">
                <Button variant="link" onClick={onRebaseline}>
                  Levels drifted? Start this step again
                </Button>
              </span>
            </Callout>
          ) : (
            <div className="flex flex-wrap items-center gap-3">
              <Button onClick={onStartDetect}>Start guided detection</Button>
              <span className="text-xs text-muted">Takes about a minute. It turns on "keep all four antennas measuring".</span>
            </div>
          )}
          {detectStep == null && detectMsg && <p className="mt-2 text-xs font-[550] text-good-ink">{detectMsg}</p>}
        </section>

        <section className="border-t border-rule pt-4">
          <h3 className="mb-2 font-[550] text-ink">Or use a known layout</h3>
          <div className="flex flex-wrap gap-2">
            <Button size="sm" onClick={() => onPreset(PRESET_RM551)} title="Quectel RM551E-GL: ANT0 is RX0, ANT1 is RX2, ANT2 is RX3, ANT3 is RX1">
              RM551E-GL
            </Button>
            <Button size="sm" onClick={() => onPreset(PRESET_SEQUENTIAL)} title="Jack 1 to 4 are RX0 to RX3 in order">
              In order, RX0 to RX3
            </Button>
            <Button size="sm" variant="ghost" destructive onClick={() => onPreset(["", "", "", ""])}>
              Clear names
            </Button>
          </div>
          <p className="mt-1.5 text-xs text-muted">A layout is saved as soon as you choose it.</p>
        </section>

        <section className="border-t border-rule pt-4">
          <h3 className="mb-3 font-[550] text-ink">Names</h3>
          <div className="grid grid-cols-1 gap-x-3 gap-y-4 sm:grid-cols-2">
            {CHAINS.map((c) => (
              <FormField key={c.id} label={c.id} term={c.role} htmlFor={`jack-${c.idx}`} hint={<span className="qm-fig">now {rsrp[c.idx] != null ? `${fmtSigned(rsrp[c.idx])} dBm` : "no reading"}</span>}>
                <Input
                  id={`jack-${c.idx}`}
                  value={draft[c.idx]}
                  placeholder="Jack 1 · Far Left"
                  onChange={(e) => {
                    const next: Labels = [...draft] as Labels;
                    next[c.idx] = e.target.value;
                    onDraft(next);
                  }}
                />
              </FormField>
            ))}
          </div>
        </section>

        <div className="flex flex-col-reverse gap-2 lg:flex-row lg:justify-end">
          <Button onClick={onClose}>Close</Button>
          <Button variant="primary" onClick={onSave} loading={saving}>
            Save names
          </Button>
        </div>
      </div>
    </Modal>
  );
}
