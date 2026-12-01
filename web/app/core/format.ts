// Formatting shared by every view. Values from the network are rendered as
// text by JSX, never as markup, so nothing here escapes.

export const units = { s: 1e3, m: 6e4, h: 36e5, d: 864e5, w: 6048e5 } as const;
type Unit = keyof typeof units;

export function parseSpan(s: string): number | null {
  const m = /^(\d+(?:\.\d+)?)([smhdw])$/.exec(s);
  return m ? Number(m[1]) * units[m[2] as Unit] : null;
}

export function fmtSpan(ms: number): string {
  for (const u of ["w", "d", "h", "m", "s"] as const) {
    if (ms >= units[u] && ms % units[u] === 0) return `${ms / units[u]}${u}`;
  }
  return `${Math.round(ms / 1000)}s`;
}

export function bytes(n: number | null | undefined): string {
  let v = Number(n || 0);
  if (v < 1000) return `${v}B`;
  const u = ["kB", "MB", "GB", "TB", "PB"];
  let i = -1;
  do {
    v /= 1000;
    i++;
  } while (v >= 1000 && i < u.length - 1);
  return `${v >= 100 ? v.toFixed(0) : v.toFixed(1)}${u[i]}`;
}

export const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
export const pad2 = (n: number) => String(n).padStart(2, "0");
export function clock(ms: number): string {
  const d = new Date(ms);
  return `${pad2(d.getHours())}:${pad2(d.getMinutes())}:${pad2(d.getSeconds())}`;
}
export function stamp(ms: number): string {
  const d = new Date(ms);
  return `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())} ${clock(ms)}`;
}
export function ago(ms: number): string {
  for (const [n, v] of [["day", units.d], ["hour", units.h], ["minute", units.m]] as const) {
    if (ms >= v) {
      const c = Math.floor(ms / v);
      return `${c} ${n}${c === 1 ? "" : "s"} ago`;
    }
  }
  return "moments ago";
}

// distinct labels a list so no two of its items read the same: an item whose
// label another shares gets the end of its key (a device's MAC), as two
// "haproxy" containers otherwise look like one device listed twice.
export function distinct<T>(items: T[], label: (t: T) => string, key: (t: T) => string | undefined): (t: T) => string {
  const n = new Map<string, number>();
  for (const it of items) n.set(label(it), (n.get(label(it)) ?? 0) + 1);
  return (it) => {
    const l = label(it);
    if ((n.get(l) ?? 0) < 2) return l;
    return `${l} (…${String(key(it) ?? "").slice(-5)})`;
  };
}
