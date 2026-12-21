import { ClatCard } from "./ClatCard";
import { PdnSlicesCard } from "./PdnSlicesCard";
import { UlShaperCard } from "./UlShaperCard";

export function EdgeShaperClatPanel() {
  return (
    <div className="space-y-4">
      <UlShaperCard />
      <ClatCard />
      <PdnSlicesCard />
    </div>
  );
}
