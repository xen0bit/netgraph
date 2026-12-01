import type { ComponentChildren } from "preact";

// Page is one screen: its title, what can be done on it, and its content.
export function Page({ title, subtitle, actions, tabs, children, id }: { title: ComponentChildren; subtitle?: ComponentChildren; actions?: ComponentChildren; tabs?: ComponentChildren; children?: ComponentChildren; id?: string }) {
  return (
    <div class="page" id={id}>
      <header class="page-head">
        <div class="page-title">
          <h1>{title}</h1>
          {subtitle && <p class="muted">{subtitle}</p>}
        </div>
        {actions && <div class="page-actions">{actions}</div>}
      </header>
      {tabs}
      <div class="page-body">{children}</div>
    </div>
  );
}
