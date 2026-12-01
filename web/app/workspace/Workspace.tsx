import type { ComponentChildren } from "preact";
import { FilterBar } from "./FilterBar";
import { Summary } from "./Summary";
import { Timeline } from "./Timeline";
import { WindowBar } from "./WindowBar";

// Workspace is what every windowed area shares: the window, the timeline, the
// filter and the window's summary, above the area's own view.
export function Workspace({ children }: { children: ComponentChildren }) {
  return (
    <div class="workspace">
      <div class="workspace-head">
        <WindowBar />
        <Timeline />
        <FilterBar />
        <Summary />
      </div>
      {children}
    </div>
  );
}
