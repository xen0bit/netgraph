// Bars is a small bar chart: one measure, one colour, a tooltip per bar. A bar
// with onPick is a button. Heights are set through the CSSOM: the page's CSP
// allows no inline styles.
import type { ComponentChildren } from "preact";

export interface Bar {
  key: string | number;
  value: number;
  title: string;
  onPick?: () => void;
  forecast?: boolean;
}

const height = (el: HTMLElement | null, pct: number) => void (el && (el.style.height = `${pct.toFixed(1)}%`));

export function Bars({ bars, label, short, axis }: { bars: Bar[]; label: string; short?: boolean; axis?: ComponentChildren }) {
  const peak = Math.max(1, ...bars.map((b) => b.value));
  return (
    <>
      <div class={`tchart${short ? " short" : ""}`} role="group" aria-label={label}>
        {bars.map((b) => {
          const pct = b.value ? Math.max(3, (b.value / peak) * 100) : 0;
          return b.onPick ? (
            <button key={b.key} type="button" class="tbar" title={b.title} aria-label={b.title} onClick={b.onPick}>
              <span ref={(el) => height(el, pct)} />
            </button>
          ) : (
            <span key={b.key} class={`tbar still${b.forecast ? " forecast" : ""}`} title={b.title}>
              <span ref={(el) => height(el, pct)} />
            </span>
          );
        })}
      </div>
      {axis && <div class="taxis">{axis}</div>}
    </>
  );
}
