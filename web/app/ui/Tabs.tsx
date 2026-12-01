// Tabs are a tablist: arrow keys move between them, and each names the panel
// it shows. Selecting one is the caller's (usually a route change).
import type { ComponentChildren } from "preact";

export interface TabItem {
  id: string;
  label: ComponentChildren;
  count?: number;
}

export function Tabs({ items, selected, onSelect, label, idPrefix }: { items: TabItem[]; selected: string; onSelect: (id: string) => void; label: string; idPrefix: string }) {
  const move = (e: KeyboardEvent) => {
    const i = items.findIndex((t) => t.id === selected);
    let j = -1;
    if (e.key === "ArrowRight") j = (i + 1) % items.length;
    else if (e.key === "ArrowLeft") j = (i - 1 + items.length) % items.length;
    else if (e.key === "Home") j = 0;
    else if (e.key === "End") j = items.length - 1;
    const t = items[j];
    if (!t) return;
    e.preventDefault();
    onSelect(t.id);
    requestAnimationFrame(() => document.getElementById(`${idPrefix}-tab-${t.id}`)?.focus());
  };
  return (
    <div class="tabs" role="tablist" aria-label={label} onKeyDown={move}>
      {items.map((t) => (
        <button
          key={t.id}
          type="button"
          role="tab"
          id={`${idPrefix}-tab-${t.id}`}
          data-tab={t.id}
          aria-selected={t.id === selected}
          aria-controls={`${idPrefix}-panel`}
          tabIndex={t.id === selected ? 0 : -1}
          onClick={() => onSelect(t.id)}
        >
          {t.label}
          {t.count !== undefined && t.count > 0 && <span class="tab-count">{t.count}</span>}
        </button>
      ))}
    </div>
  );
}

export function TabPanel({ idPrefix, selected, children }: { idPrefix: string; selected: string; children: ComponentChildren }) {
  return (
    <div role="tabpanel" id={`${idPrefix}-panel`} aria-labelledby={`${idPrefix}-tab-${selected}`} class="tabpanel">
      {children}
    </div>
  );
}
