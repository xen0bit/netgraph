import type { ComponentChildren } from "preact";
import { useId } from "preact/hooks";

// Field labels one control, with a hint under it and an error when there is one.
export function Field({
  label,
  hint,
  error,
  children,
  inline,
}: {
  label: string;
  hint?: ComponentChildren;
  error?: string | null;
  inline?: boolean;
  children: (id: string, describedBy: string | undefined) => ComponentChildren;
}) {
  const id = useId();
  const hintId = hint || error ? `${id}-hint` : undefined;
  return (
    <div class={`field${inline ? " field-inline" : ""}${error ? " field-error" : ""}`}>
      <label for={id}>{label}</label>
      {children(id, hintId)}
      {(hint || error) && (
        <div id={hintId} class="field-hint">
          {error ?? hint}
        </div>
      )}
    </div>
  );
}
