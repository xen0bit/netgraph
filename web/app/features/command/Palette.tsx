// The command palette (Ctrl+K): commands, a time typed in words, and things on
// the network, in one list.
import { signal } from "@preact/signals";
import { useLayoutEffect, useRef, useState } from "preact/hooks";
import { api } from "../../core/api";
import { fuzzy, parseWhen } from "../../core/palette";
import { theme } from "../../core/prefs";
import { go, route } from "../../core/route";
import { keys, storage } from "../../core/storage";
import { recording, setLive, stopLive, setWindow, win } from "../../core/workspace";
import { areas, areaOf } from "../../shell/nav";
import { openNote, openWhatIf } from "../dialogs/dialogs";
import { theMap } from "../map/state";
import { startRecorder, stopRecorder } from "../recorder/state";
import { privacyOn } from "../settings/privacy";
import { openAsk } from "./Ask";
import { type Found, openThing } from "./Search";

export const paletteOpen = signal(false);
const typed = signal("");

// togglePalette opens it empty, or closes it. The text is cleared here, not
// when the dialog draws: typing can start first.
export function togglePalette(open = !paletteOpen.peek()): void {
  if (open) typed.value = "";
  paletteOpen.value = open;
}

interface Item {
  head?: string;
  label?: string;
  sub?: string;
  key?: string;
  run?: () => void;
}

const focus = (sel: string) => () => setTimeout(() => document.querySelector<HTMLElement>(sel)?.focus(), 0);

function commands(): Item[] {
  const out: Item[] = [];
  areas.forEach((a, i) => {
    out.push({ label: `Go to ${a.label}`, key: i < 9 ? String(i + 1) : undefined, run: () => go([a.id]) });
    for (const s of a.subs) if (s.id) out.push({ label: `Go to ${a.label}: ${s.label}`, run: () => go([a.id, s.id]) });
  });
  const live = win.peek().live;
  const onMap = (f: () => void) => () => {
    if (route.peek().path[0] !== "map") go(["map"], new URLSearchParams(route.peek().query));
    setTimeout(f, 50);
  };
  let views: Array<{ name: string; path?: string[]; filter?: string; span?: number }> = [];
  try {
    views = JSON.parse(storage.get(keys.views) ?? "[]");
  } catch {
    /* none */
  }
  out.push(
    { label: live ? "Stop following Live" : "Follow Live", key: "l", run: () => (live ? stopLive() : setLive(win.peek().span)) },
    { label: recording.peek() ? "Leave the Recorder" : "Open the Recorder", key: "t", run: () => (recording.peek() ? stopRecorder() : startRecorder()) },
    { label: "Ask netgraph", key: "?", run: () => (openAsk()) },
    { label: "Find a device or address", key: "f", run: focus("#search") },
    { label: "Filter this view", key: "/", run: focus("#filter") },
    { label: "Add a note", run: () => openNote() },
    { label: "What-if: test a policy", run: () => openWhatIf() },
    { label: "Fit the map to the screen", key: "0", run: onMap(() => theMap.peek()?.fit()) },
    { label: "Re-arrange the map", run: onMap(() => theMap.peek()?.rearrange()) },
    { label: privacyOn.peek() ? "Turn off privacy mode" : "Turn on privacy mode", run: () => (privacyOn.value = !privacyOn.peek()) },
    { label: "Toggle dark mode", run: () => (theme.value = (theme.peek() || (matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light")) === "dark" ? "light" : "dark") },
    { label: "Add a machine: a sensor, an agent, an edge or a VPN", run: () => go(["fleet"], { add: "1" }) },
    ...views.map((v) => ({ label: `Open view: ${v.name}`, run: () => (go(v.path ?? ["activity"], v.filter ? { q: v.filter } : {}), v.span && setLive(v.span)) })),
  );
  return out;
}

export function Palette() {
  const open = paletteOpen.value;
  const q = typed.value;
  const setQ = (v: string) => (typed.value = v);
  const [found, setFound] = useState<Found[]>([]);
  const [active, setActive] = useState(0);
  const seq = useRef(0);
  const list = useRef<HTMLUListElement>(null);
  const dlg = useRef<HTMLDialogElement>(null);
  // In step with the render (a layout effect): a key pressed between the
  // render and a later effect would land outside the field.
  useLayoutEffect(() => {
    const d = dlg.current;
    if (!d) return;
    if (open && !d.open) {
      d.showModal();
      // Focus the field: showModal doesn't always, once the dialog has been shown.
      d.querySelector<HTMLInputElement>("#palette-q")?.focus();
    }
    else if (!open && d.open) d.close();
    if (open) {
      setFound([]);
      setActive(0);
    }
  }, [open]);
  const items: Item[] = [];
  const when = parseWhen(q.trim());
  if (when) {
    items.push({ head: "Go to a time" }, {
      label: when.label,
      sub: when.live ? "up to now" : "",
      run: () => {
        const { area } = areaOf(route.peek().path);
        if (!area.windowed) go(["map"]);
        if (when.live) setLive(when.span);
        else setWindow(when.to, when.span);
      },
    });
  }
  const matched = commands()
    .map((c) => ({ ...c, score: fuzzy(q.trim(), c.label!) }))
    .filter((c) => c.score > 0);
  if (q.trim()) matched.sort((a, b) => b.score - a.score);
  if (matched.length) items.push({ head: "Commands" }, ...matched.slice(0, q.trim() ? 8 : 60));
  if (found.length) items.push({ head: "On your network" }, ...found.map((r) => ({ label: r.label, sub: r.label !== r.key ? `${r.kind} ${r.key}` : r.kind, run: () => (r.kind === "device" ? go(["devices", "passport"], { device: r.id }) : openThing(r.id)) })));
  const first = items.findIndex((x) => !x.head);
  const cur = items[active]?.head || active >= items.length ? first : active;
  const pick = (i: number) => {
    const it = items[i];
    if (!it?.run) return;
    paletteOpen.value = false;
    it.run();
  };
  const move = (dir: number) => {
    if (!items.length) return;
    let i = cur;
    do i = (i + dir + items.length) % items.length;
    while (items[i]!.head);
    setActive(i);
    requestAnimationFrame(() => list.current?.querySelector(`[data-i="${i}"]`)?.scrollIntoView({ block: "nearest" }));
  };
  return (
    <dialog
      ref={dlg}
      id="palette"
      class="dialog palette"
      aria-label="Commands"
      onClose={() => (paletteOpen.value = false)}
      onClick={(e) => e.target === dlg.current && (paletteOpen.value = false)}
    >
      <input
        id="palette-q"
        class="input"
        role="combobox"
        list={undefined}
        aria-expanded="true"
        aria-controls="palette-list"
        aria-activedescendant={`pl-${cur}`}
        placeholder="A command, a place or a time: “yesterday 3pm”"
        value={q}
        autoFocus
        onInput={(e) => {
          const v = e.currentTarget.value;
          setQ(v);
          setFound([]);
          setActive(0);
          const n = ++seq.current;
          if (v.trim().length < 2) return;
          setTimeout(async () => {
            if (n !== seq.current) return;
            const rs = await api.get<Found[]>("search", { query: { q: v.trim(), limit: 8 } }).catch(() => null);
            if (n === seq.current && rs) setFound(rs);
          }, 180);
        }}
        onKeyDown={(e) => {
          if (e.key === "ArrowDown") (e.preventDefault(), move(1));
          else if (e.key === "ArrowUp") (e.preventDefault(), move(-1));
          else if (e.key === "Enter") (e.preventDefault(), pick(cur));
        }}
      />
      <ul id="palette-list" role="listbox" ref={list}>
        {items.map((it, i) =>
          it.head ? (
            <li key={`h${i}`} class="palette-head" role="presentation">
              {it.head}
            </li>
          ) : (
            <li key={`${it.label}${i}`} id={`pl-${i}`} role="option" data-i={i} aria-selected={i === cur} onClick={() => pick(i)}>
              <span>{it.label}</span>
              {it.sub && <span class="muted mono">{it.sub}</span>}
              {it.key && <kbd>{it.key}</kbd>}
            </li>
          ),
        )}
      </ul>
    </dialog>
  );
}
