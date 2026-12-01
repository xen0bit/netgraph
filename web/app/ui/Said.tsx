import type { ActionState } from "./action";

// Said is what a form says about its last action, read out when it changes.
export function Said({ state, id }: { state: ActionState; id?: string }) {
  const text = state.pending ? "Working…" : (state.error ?? state.said ?? "");
  return (
    <p id={id} class={`said${state.error ? " said-err" : ""}`} role="status" aria-live="polite">
      {text}
    </p>
  );
}
