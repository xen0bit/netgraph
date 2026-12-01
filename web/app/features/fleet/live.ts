// useFleetLive asks again when the fleet changes: a machine checks in, an edge
// confirms, a session opens or ends. It also asks every half minute, for
// when the live feed is down.
import { useEffect } from "preact/hooks";
import { connected, listen } from "../../core/live";

export function useFleetLive(reload: () => void, kinds: string[] = ["client", "edge", "session"]): void {
  useEffect(() => {
    let soon: ReturnType<typeof setTimeout> | undefined;
    const off = listen((kind, evs) => {
      if (kind !== "fleet" || !evs.some((e) => kinds.includes(String(e.type)))) return;
      clearTimeout(soon);
      soon = setTimeout(reload, 300);
    });
    const t = setInterval(() => !connected.peek() && reload(), 30_000);
    return () => (off(), clearInterval(t), clearTimeout(soon));
  }, [reload]);
}
