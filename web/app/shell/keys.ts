// Keyboard shortcuts: one key each, never while typing.
import { useEffect } from "preact/hooks";
import { carried, go, route } from "../core/route";
import { recording, refresh, setLive, stopLive, setWindow, shift, win, zoomOut } from "../core/workspace";
import { openAsk } from "../features/command/Ask";
import { togglePalette } from "../features/command/Palette";
import { theMap } from "../features/map/state";
import { startRecorder, stopRecorder } from "../features/recorder/state";
import { areas } from "./nav";

const typing = (t: EventTarget | null) => t instanceof HTMLElement && (t.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(t.tagName));

export function useKeys(): void {
  useEffect(() => {
    const key = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        togglePalette();
        return;
      }
      if (e.ctrlKey || e.metaKey || e.altKey || typing(e.target) || document.querySelector("dialog[open]")) return;
      const focus = (sel: string) => {
        e.preventDefault();
        document.querySelector<HTMLElement>(sel)?.focus();
      };
      const w = win.peek();
      const windowed = areas.find((a) => a.id === (route.peek().path[0] ?? "home"))?.windowed;
      switch (e.key) {
        case "f":
          return focus("#search");
        case "/":
          return focus("#filter");
        case "?":
          e.preventDefault();
          openAsk();
          return;
        case "l":
          if (windowed) w.live ? stopLive() : setLive(w.span);
          return;
        case "t":
          if (windowed) recording.peek() ? stopRecorder() : startRecorder();
          return;
        case "[":
          if (windowed) shift(-1);
          return;
        case "]":
          if (windowed) shift(1);
          return;
        case "-":
          if (windowed) zoomOut();
          return;
        case "r":
          refresh();
          return;
        case "0":
          if (route.peek().path[0] === "map") theMap.peek()?.fit();
          return;
      }
      const n = Number(e.key);
      if (n >= 1 && n <= 9 && areas[n - 1]) go([areas[n - 1]!.id], carried());
    };
    addEventListener("keydown", key);
    return () => removeEventListener("keydown", key);
  }, []);
}
