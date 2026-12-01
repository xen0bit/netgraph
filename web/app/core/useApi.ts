// useApi reads from the API and redraws with the answer. It asks again when
// its key changes (a path, a query, the window or filter for windowed reads,
// or Refresh), keeps the last answer while a new one is on its way, and drops
// an answer that arrives after a newer question.
import { useEffect, useRef, useState } from "preact/hooks";
import { api, type Query } from "./api";
import { filter, tick, win } from "./workspace";

export interface Loaded<T> {
  data: T | undefined;
  error: string | null;
  loading: boolean;
  reload: () => void;
}

export function useApi<T>(path: string | null, opt: { query?: Query; window?: boolean } = {}): Loaded<T> {
  const [state, setState] = useState<{ data: T | undefined; error: string | null; loading: boolean }>({ data: undefined, error: null, loading: !!path });
  const [again, setAgain] = useState(0);
  const seq = useRef(0);
  // Reading the signals here subscribes the component: a windowed read follows them.
  const w = opt.window ? win.value : null;
  const f = opt.window ? filter.value : null;
  const t = tick.value;
  const q = opt.query instanceof URLSearchParams ? opt.query.toString() : JSON.stringify(opt.query ?? {});
  const key = `${path}|${q}|${w ? `${Math.round(w.from)}-${Math.round(w.to)}` : ""}|${f ?? ""}|${t}|${again}`;
  useEffect(() => {
    if (!path) return;
    const n = ++seq.current;
    const ctl = new AbortController();
    setState((s) => ({ ...s, loading: true }));
    api
      .get<T>(path, { query: opt.query, window: opt.window, signal: ctl.signal })
      .then((data) => n === seq.current && setState({ data, error: null, loading: false }))
      .catch((e: unknown) => {
        if (n !== seq.current || ctl.signal.aborted) return;
        setState((s) => ({ ...s, error: e instanceof Error ? e.message : String(e), loading: false }));
      });
    return () => ctl.abort();
    // key holds everything the request depends on.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key]);
  return { ...state, reload: () => setAgain((a) => a + 1) };
}
