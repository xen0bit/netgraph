// Dialogs are native <dialog> elements opened modally, so focus is trapped and
// Escape closes them. confirm() and prompt() are the UI's only ways to ask:
// never the browser's own, which block the page and can't be styled or tested.
import { signal } from "@preact/signals";
import type { ComponentChildren } from "preact";
import { useLayoutEffect, useRef } from "preact/hooks";
import { Button } from "./Button";

export function Dialog({
  open,
  title,
  onClose,
  children,
  footer,
  id,
  wide,
}: {
  open: boolean;
  title: ComponentChildren;
  onClose: () => void;
  children?: ComponentChildren;
  footer?: ComponentChildren;
  id?: string;
  wide?: boolean;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  // In step with the render, not after paint: between the two, a close event
  // from the last question would end this one.
  useLayoutEffect(() => {
    const d = ref.current;
    if (!d) return;
    if (open && !d.open) d.showModal();
    if (!open && d.open) d.close();
  }, [open]);
  return (
    <dialog
      ref={ref}
      id={id}
      class={`dialog${wide ? " dialog-wide" : ""}`}
      // A dialog's close event comes a task after close(): by then the same
      // dialog may be open again for the next question, which it must not end.
      onClose={() => open && !ref.current?.open && onClose()}
      onCancel={(e) => {
        e.preventDefault();
        onClose();
      }}
    >
      <header class="dialog-head">
        <h2>{title}</h2>
      </header>
      <div class="dialog-body">{children}</div>
      {footer && <footer class="dialog-foot">{footer}</footer>}
    </dialog>
  );
}

interface Ask {
  title: string;
  body?: ComponentChildren;
  ok: string;
  danger?: boolean;
  // A prompt has a field; a confirmation doesn't.
  input?: { label: string; value?: string; placeholder?: string };
  resolve: (v: string | null) => void;
}

const asking = signal<Ask | null>(null);

function ask(a: Omit<Ask, "resolve">): Promise<string | null> {
  asking.value?.resolve(null);
  return new Promise((resolve) => {
    asking.value = { ...a, resolve };
  });
}

export async function confirm(title: string, opt: { body?: ComponentChildren; ok?: string; danger?: boolean } = {}): Promise<boolean> {
  return (await ask({ title, body: opt.body, ok: opt.ok ?? "OK", danger: opt.danger })) !== null;
}

export function prompt(title: string, input: { label: string; value?: string; placeholder?: string }, opt: { body?: ComponentChildren; ok?: string } = {}): Promise<string | null> {
  return ask({ title, body: opt.body, ok: opt.ok ?? "OK", input });
}

// AskHost draws the one confirmation or prompt open, if any.
export function AskHost() {
  const a = asking.value;
  const input = useRef<HTMLInputElement>(null);
  const done = (v: string | null) => {
    asking.value = null;
    a?.resolve(v);
  };
  return (
    <Dialog
      id="input-dialog"
      open={!!a}
      title={<span id="input-dialog-title">{a?.title}</span>}
      onClose={() => done(null)}
      footer={
        <>
          <Button onClick={() => done(null)}>Cancel</Button>
          <Button id="input-dialog-ok" variant={a?.danger ? "danger" : "primary"} type="submit" form="input-dialog-form">
            {a?.ok}
          </Button>
        </>
      }
    >
      <form
        id="input-dialog-form"
        onSubmit={(e) => {
          e.preventDefault();
          done(a?.input ? (input.current?.value ?? "") : "");
        }}
      >
        {a?.body && <div id="input-dialog-text">{a.body}</div>}
        {a?.input && (
          <label class="field">
            <span>{a.input.label}</span>
            <input ref={input} id="input-dialog-value" class="input" defaultValue={a.input.value ?? ""} placeholder={a.input.placeholder} autoFocus />
          </label>
        )}
      </form>
    </Dialog>
  );
}
