// The header's search: devices, addresses, names and networks by key or name.
// Enter or a click opens the details.
import { useRef, useState } from "preact/hooks";
import { api } from "../../core/api";
import { go, route } from "../../core/route";
import { Badge } from "../../ui/Badge";
import { areaOf } from "../../shell/nav";

export interface Found {
  id: string;
  kind: string;
  key: string;
  label: string;
}

// openThing opens a thing's details where the page is, or on the map from a
// page that has no window.
export function openThing(id: string): void {
  const { area } = areaOf(route.peek().path);
  const q = new URLSearchParams(route.peek().query);
  q.set("open", id);
  go(area.windowed ? route.peek().path : ["map"], q);
}

export function Search() {
  const [q, setQ] = useState("");
  const [results, setResults] = useState<Found[] | null>(null);
  const [active, setActive] = useState(-1);
  const seq = useRef(0);
  const timer = useRef<ReturnType<typeof setTimeout> | undefined>(undefined);
  const input = useRef<HTMLInputElement>(null);
  const close = () => (setResults(null), setActive(-1));
  const pick = (i: number) => {
    const r = results?.[i];
    if (!r) return;
    close();
    setQ("");
    // Out of the box, so Escape closes the details it opened.
    input.current?.blur();
    openThing(r.id);
  };
  return (
    <div class="search">
      <input
        ref={input}
        id="search"
        class="input"
        type="search"
        role="combobox"
        list={undefined}
        aria-label="Find a device, address, name or network"
        aria-controls="search-results"
        aria-expanded={results !== null}
        aria-autocomplete="list"
        aria-activedescendant={active >= 0 ? `sr-${active}` : undefined}
        autoComplete="off"
        spellcheck={false}
        placeholder="Find (f)"
        value={q}
        onInput={(e) => {
          const v = e.currentTarget.value;
          setQ(v);
          clearTimeout(timer.current);
          const n = ++seq.current;
          if (v.trim().length < 2) return close();
          timer.current = setTimeout(async () => {
            const rs = await api.get<Found[]>("search", { query: { q: v.trim(), limit: 12 } }).catch(() => null);
            if (n !== seq.current || !rs) return;
            setResults(rs);
            setActive(rs.length ? 0 : -1);
          }, 200);
        }}
        onKeyDown={(e) => {
          if ((e.key === "ArrowDown" || e.key === "ArrowUp") && results?.length) {
            e.preventDefault();
            setActive((active + (e.key === "ArrowDown" ? 1 : -1) + results.length) % results.length);
          } else if (e.key === "Enter") {
            e.preventDefault();
            pick(Math.max(active, 0));
          } else if (e.key === "Escape") {
            close();
            input.current?.blur();
          }
        }}
        onBlur={() => setTimeout(close, 120)}
      />
      {results && (
        <ul id="search-results" role="listbox" class="suggest">
          {results.length ? (
            results.map((r, i) => (
              <li
                key={r.id}
                role="option"
                id={`sr-${i}`}
                data-i={i}
                aria-selected={i === active}
                class={i === active ? "active" : undefined}
                onMouseDown={(e) => {
                  e.preventDefault();
                  pick(i);
                }}
              >
                <Badge>{r.kind}</Badge> {r.label}
                {r.label !== r.key && <span class="muted mono"> {r.key}</span>}
              </li>
            ))
          ) : (
            <li class="muted">Nothing matches.</li>
          )}
        </ul>
      )}
    </div>
  );
}
