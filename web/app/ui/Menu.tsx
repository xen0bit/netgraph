// A small menu at a point: arrow keys move, Escape closes and gives focus
// back. One at a time; the map's right-click and a cell's actions use it.
import { signal } from "@preact/signals";
import { useLayoutEffect, useRef } from "preact/hooks";

export interface MenuItem {
  label: string;
  run?: () => void;
  // why an item can't be used, shown instead of leaving it out.
  why?: string;
}

const open = signal<{ items: MenuItem[]; x: number; y: number; back?: () => void } | null>(null);

export function showMenu(items: MenuItem[], x: number, y: number, back?: () => void): void {
  open.value = { items, x, y, back };
}

export const closeMenu = () => (open.value = null);

export function MenuHost() {
  const m = open.value;
  const ref = useRef<HTMLDivElement>(null);
  useLayoutEffect(() => {
    const el = ref.current;
    if (!el || !m) return;
    const r = el.getBoundingClientRect();
    el.style.left = `${Math.max(4, Math.min(m.x, innerWidth - r.width - 6))}px`;
    el.style.top = `${Math.max(4, Math.min(m.y, innerHeight - r.height - 6))}px`;
    el.querySelector<HTMLButtonElement>("button:not([disabled])")?.focus();
    const away = (e: PointerEvent) => !el.contains(e.target as Node) && closeMenu();
    addEventListener("pointerdown", away, true);
    return () => removeEventListener("pointerdown", away, true);
  }, [m]);
  if (!m) return null;
  return (
    <div
      ref={ref}
      id="map-menu"
      class="menu"
      role="menu"
      onKeyDown={(e) => {
        const bs = [...(ref.current?.querySelectorAll<HTMLButtonElement>("button:not([disabled])") ?? [])];
        const i = bs.indexOf(document.activeElement as HTMLButtonElement);
        if (e.key === "ArrowDown") (e.preventDefault(), bs[(i + 1) % bs.length]?.focus());
        else if (e.key === "ArrowUp") (e.preventDefault(), bs[(i - 1 + bs.length) % bs.length]?.focus());
        else if (e.key === "Escape") {
          e.stopPropagation();
          closeMenu();
          m.back?.();
        }
      }}
    >
      {m.items.map((it) => (
        <button
          key={it.label}
          type="button"
          role="menuitem"
          disabled={!it.run}
          aria-disabled={!it.run || undefined}
          title={it.why}
          onClick={() => {
            closeMenu();
            it.run?.();
          }}
        >
          {it.label}
        </button>
      ))}
    </div>
  );
}
