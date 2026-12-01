// useAction runs something a person asked for, and keeps what to say about it:
// pending while it runs, then done or the error. Every form uses it, so every
// form says the same things the same way.
import { useCallback, useRef, useState } from "preact/hooks";

export interface ActionState {
  pending: boolean;
  error: string | null;
  said: string | null;
}

export function useAction<A extends unknown[]>(fn: (...args: A) => Promise<string | void>) {
  const [state, setState] = useState<ActionState>({ pending: false, error: null, said: null });
  const run = useRef(0);
  const go = useCallback(
    async (...args: A) => {
      const n = ++run.current;
      setState({ pending: true, error: null, said: null });
      try {
        const said = await fn(...args);
        if (n === run.current) setState({ pending: false, error: null, said: said || null });
      } catch (e) {
        if (n === run.current) setState({ pending: false, error: e instanceof Error ? e.message : String(e), said: null });
      }
    },
    [fn],
  );
  return [state, go] as const;
}
