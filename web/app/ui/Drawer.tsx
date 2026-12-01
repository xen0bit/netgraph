// Drawer is a quick look beside the page: a row's details, kept in the link
// (open=…) so Back closes it. Escape closes it too.
import type { ComponentChildren } from "preact";
import { useLayoutEffect, useRef } from "preact/hooks";
import { IconButton } from "./Button";

export function Drawer({ title, onClose, children, actions }: { title: ComponentChildren; onClose: () => void; children?: ComponentChildren; actions?: ComponentChildren }) {
  const ref = useRef<HTMLElement>(null);
  // The latest onClose, for one listener held as long as the drawer is open:
  // one added again on every render leaves gaps a key press can fall into.
  const close = useRef(onClose);
  close.current = onClose;
  useLayoutEffect(() => {
    const key = (e: KeyboardEvent) => e.key === "Escape" && !document.querySelector("dialog[open]") && close.current();
    addEventListener("keydown", key);
    ref.current?.focus();
    return () => removeEventListener("keydown", key);
  }, []);
  return (
    <aside id="panel" class="drawer" aria-label="Details" tabIndex={-1} ref={ref}>
      <header class="drawer-head">
        <h2>{title}</h2>
        <IconButton id="panel-close" icon="close" label="Close the details" onClick={onClose} />
      </header>
      <div id="panel-body" class="drawer-body">
        {children}
      </div>
      {actions && <footer class="drawer-foot">{actions}</footer>}
    </aside>
  );
}
