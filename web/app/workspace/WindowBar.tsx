// The window: presets, the exact times, half a window back or on, zoom out,
// Live and Refresh. Every change is the route's, so Back undoes it.
import { useEffect } from "preact/hooks";
import { clock, pad2, parseSpan } from "../core/format";
import { loadRange, range } from "../core/range";
import { loadSites, sites, siteTerm, withSite } from "../core/sites";
import { filter, recording, refresh, setFilter, setLive, stopLive, setSpan, setWindow, shift, win, zoomOut } from "../core/workspace";
import { startRecorder, stopRecorder } from "../features/recorder/state";
import { Button, IconButton } from "../ui/Button";

const presets = ["15m", "1h", "6h", "24h", "7d"];

const toLocal = (ms: number) => {
  const d = new Date(ms);
  return `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())}T${clock(ms)}`;
};

export function WindowBar() {
  const w = win.value;
  useEffect(() => {
    void loadRange();
    void loadSites();
  }, []);
  const first = range.value?.first_ms;
  const more = ["30d", "90d"].find((v) => parseSpan(v) === w.span) ?? (first && w.live && Math.abs(w.span - (Date.now() - first)) < 60_000 ? "all" : "");
  const setFrom = (v: string) => {
    const t = new Date(v).getTime();
    if (Number.isFinite(t) && t < w.to) setWindow(w.to, w.to - t);
  };
  const setTo = (v: string) => {
    const t = new Date(v).getTime();
    if (Number.isFinite(t)) setWindow(t, w.span);
  };
  return (
    <div class="windowbar" role="group" aria-label="Time window">
      <div class="presets" role="group" aria-label="Window length">
        {presets.map((p) => (
          <button key={p} type="button" data-span={p} aria-pressed={parseSpan(p) === w.span} onClick={() => setSpan(p)}>
            {p}
          </button>
        ))}
        <select id="span-more" aria-label="Longer windows" class={more ? "on" : undefined} value={more} onChange={(e) => e.currentTarget.value && setSpan(e.currentTarget.value, first)}>
          <option value="">More</option>
          <option value="30d">30d</option>
          <option value="90d">90d</option>
          <option value="all">All</option>
        </select>
      </div>
      <div class="window-times">
        <IconButton icon="chevronLeft" label="Back half a window ([)" id="back" onClick={() => shift(-1)} />
        <input type="datetime-local" id="from" step={1} aria-label="From" value={toLocal(w.from)} onChange={(e) => setFrom(e.currentTarget.value)} />
        <span class="muted" aria-hidden="true">
          →
        </span>
        <input type="datetime-local" id="to" step={1} aria-label="To" value={toLocal(w.to)} onChange={(e) => setTo(e.currentTarget.value)} />
        <IconButton icon="chevronRight" label="On half a window (])" id="fwd" onClick={() => shift(1)} />
        <IconButton icon="zoomOut" label="Zoom out (-)" id="zoomout" onClick={zoomOut} />
      </div>
      <Button id="live" size="sm" class="toggle" aria-pressed={w.live} title="Follow now (l)" onClick={() => (w.live ? stopLive() : setLive(w.span))}>
        <span class={`live-dot${w.live ? " on" : ""}`} aria-hidden="true" />
        Live
      </Button>
      <Button id="recorder" size="sm" class="toggle" icon="recorder" aria-pressed={recording.value} title="Recorded moments (t)" onClick={() => (recording.peek() ? stopRecorder() : startRecorder())}>
        Recorder
      </Button>
      {!w.live && <IconButton icon="refresh" label="Refresh (r)" id="refresh" onClick={refresh} />}
      <SiteSwitcher />
    </div>
  );
}

// SiteSwitcher keeps the views to one site by editing the filter's site:
// term, so a link holds it and Back undoes it. With one site there's nothing to switch.
function SiteSwitcher() {
  const list = sites.value;
  const at = siteTerm(filter.value);
  if (list.length < 2 && !at) return null;
  const known = list.some((s) => s.name === at);
  return (
    <select id="site" aria-label="Site" class={at ? "on" : undefined} value={at} onChange={(e) => setFilter(withSite(filter.peek(), e.currentTarget.value))}>
      <option value="">Every site</option>
      {list.map((s) => (
        <option key={s.id} value={s.name}>
          {s.name}
        </option>
      ))}
      {at && !known && <option value={at}>{at}</option>}
    </select>
  );
}
