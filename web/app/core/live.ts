// The server's live events (/api/v1/live), read with fetch rather than
// EventSource, which can't set a header and would put the token in a URL,
// where proxies log it. Open only while something listens: Live, the Pulse,
// or a page that updates as machines report. It reconnects, backing off while
// the server is away.
import { effect, signal } from "@preact/signals";
import { apiURL, authHeader, hooks } from "./api";

export interface LiveEvent {
  [k: string]: unknown;
}
type Listener = (kind: string, events: LiveEvent[]) => void;

const listeners = new Set<Listener>();
const wanted = signal(0);
export const connected = signal(false);

// listen calls fn with each frame's events while it's subscribed.
export function listen(fn: Listener): () => void {
  // peek: a listen() from inside an effect mustn't make it depend on this.
  listeners.add(fn);
  wanted.value = wanted.peek() + 1;
  return () => {
    listeners.delete(fn);
    wanted.value = wanted.peek() - 1;
  };
}

async function follow(signal: AbortSignal): Promise<void> {
  let delay = 1000;
  while (!signal.aborted) {
    try {
      const resp = await fetch(apiURL("live"), { headers: { Accept: "text/event-stream", ...authHeader() }, signal, cache: "no-store", credentials: "same-origin" });
      if (resp.status === 401) return;
      if (!resp.ok || !resp.body) throw new Error(`live: ${resp.status}`);
      delay = 1000;
      connected.value = true;
      const reader = resp.body.pipeThrough(new TextDecoderStream()).getReader();
      let buf = "";
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        buf += value;
        for (let i = buf.indexOf("\n\n"); i >= 0; i = buf.indexOf("\n\n")) {
          const frame = buf.slice(0, i);
          buf = buf.slice(i + 2);
          const kind = /^event: (.*)$/m.exec(frame)?.[1];
          const data = /^data: (.*)$/m.exec(frame)?.[1];
          if (!kind || !data) continue;
          let evs: LiveEvent[];
          try {
            evs = hooks.walk(JSON.parse(data) as LiveEvent[]);
          } catch {
            continue; // a frame it can't read costs that frame
          }
          for (const l of listeners) l(kind, evs);
        }
        // Only ever a partial frame: a server sending no frame end is not one.
        if (buf.length > 4 << 20) throw new Error("live: oversized event");
      }
    } catch {
      /* reconnect below, unless this was closed */
    }
    connected.value = false;
    if (signal.aborted) return;
    await new Promise((r) => setTimeout(r, delay));
    delay = Math.min(delay * 2, 30_000);
  }
}

let ctl: AbortController | null = null;
effect(() => {
  const want = wanted.value > 0;
  if (want && !ctl) {
    ctl = new AbortController();
    void follow(ctl.signal);
  } else if (!want && ctl) {
    ctl.abort();
    ctl = null;
    connected.value = false;
  }
});
