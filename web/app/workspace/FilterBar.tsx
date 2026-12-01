// The filter: typed text, read by the same grammar as the server's, with
// chips to take a term out, suggestions as you type (keys, fixed values, then
// what the server holds), and saved views.
import { useEffect, useRef, useState } from "preact/hooks";
import { api } from "../core/api";
import { lastToken, localSuggestions, searched, terms, type Suggestion } from "../core/filters";
import { go, legacyTabs, route } from "../core/route";
import { keys, storage } from "../core/storage";
import { filter, setFilter, setLive, win } from "../core/workspace";
import { IconButton } from "../ui/Button";
import { prompt } from "../ui/Dialog";
import { toast } from "../ui/Toast";

interface SavedView {
  name: string;
  path?: string[];
  tab?: string; // a view saved by the first UI
  filter?: string;
  span?: number;
}

function savedViews(): SavedView[] {
  try {
    const v = JSON.parse(storage.get(keys.views) ?? "[]") as unknown;
    return Array.isArray(v) ? (v as SavedView[]).filter((x) => x && typeof x.name === "string") : [];
  } catch {
    return [];
  }
}

// Labels for terms picked from the server's suggestions: a MAC reads as its name.
const labels = new Map<string, string>();

export function FilterBar() {
  const f = filter.value;
  const [text, setText] = useState(f);
  const [items, setItems] = useState<Suggestion[]>([]);
  const [active, setActive] = useState(-1);
  const [views, setViews] = useState(savedViews);
  const input = useRef<HTMLInputElement>(null);
  const seq = useRef(0);
  const typing = useRef<ReturnType<typeof setTimeout> | undefined>(undefined);
  useEffect(() => {
    if (document.activeElement !== input.current) setText(f);
  }, [f]);

  const close = () => {
    setItems([]);
    setActive(-1);
  };
  const suggest = (value: string) => {
    const { word } = lastToken(value);
    const n = ++seq.current;
    if (!word) return close();
    setItems(localSuggestions(word));
    setActive(-1);
    const i = word.indexOf(":");
    const kind = i > 0 ? searched[word.slice(0, i)] : "";
    const q = i > 0 ? word.slice(i + 1) : "";
    if (!kind || q.length < 2) return;
    setTimeout(async () => {
      if (n !== seq.current) return;
      const rs = await api.get<Array<{ kind: string; key: string; label: string }>>("search", { query: { q, limit: 12 } }).catch(() => null);
      if (n !== seq.current || !rs) return;
      setItems(
        rs
          .filter((r) => r.kind === kind)
          .slice(0, 8)
          .map((r) => ({ text: `${word.slice(0, i)}:${r.key}`, hint: r.label !== r.key ? r.key : "", label: r.label !== r.key ? r.label : "" }) as Suggestion & { label: string }),
      );
    }, 200);
  };
  const apply = (v: string) => {
    clearTimeout(typing.current);
    setFilter(v);
  };
  const accept = (it: Suggestion & { label?: string }) => {
    const { head } = lastToken(text);
    if (it.label) labels.set(it.text, it.label);
    if (it.partial) {
      setText(head + it.text);
      suggest(head + it.text);
      input.current?.focus();
      return;
    }
    close();
    apply(head + it.text);
    setText(`${head + it.text} `);
    input.current?.focus();
  };
  const list = terms(f);
  const saveView = async () => {
    const name = await prompt("Save this view", { label: "Name", placeholder: "Name" }, { body: "Keeps where you are, the filter and the window's length, in this browser. Opening it shows that length up to now.", ok: "Save" });
    if (!name) return;
    const next = [...views.filter((v) => v.name !== name), { name, path: route.value.path, filter: f, span: win.value.span }];
    storage.set(keys.views, JSON.stringify(next));
    setViews(next);
    toast(`Saved “${name}”`, "ok");
  };
  const openView = (i: number) => {
    const v = views[i];
    if (!v) return;
    const q = new URLSearchParams();
    if (v.filter) q.set("q", String(v.filter));
    const path = v.path?.map(String) ?? (v.tab ? legacyTabs[v.tab] : undefined) ?? ["activity"];
    go(path, q);
    if (Number(v.span) >= 10_000) setLive(Number(v.span));
  };
  return (
    <div class="filterbar">
      <div class="filter-box">
        <input
          ref={input}
          id="filter"
          class="input"
          type="search"
          spellcheck={false}
          autoComplete="off"
          role="combobox"
          list={undefined}
          aria-expanded={items.length > 0}
          aria-controls="filter-suggest"
          aria-autocomplete="list"
          aria-activedescendant={active >= 0 ? `fs-${active}` : undefined}
          aria-label="Filter"
          placeholder="Filter (/): device:alice-*  domain:*.example.com  ip:10.0.0.0/8  port:443  dir:in"
          value={text}
          onInput={(e) => {
            const v = e.currentTarget.value;
            setText(v);
            suggest(v);
            clearTimeout(typing.current);
            typing.current = setTimeout(() => setFilter(v), 400);
          }}
          onKeyDown={(e) => {
            if ((e.key === "ArrowDown" || e.key === "ArrowUp") && items.length) {
              e.preventDefault();
              setActive(e.key === "ArrowDown" ? (active + 1) % items.length : (active <= 0 ? items.length : active) - 1);
            } else if ((e.key === "Enter" || e.key === "Tab") && active >= 0 && items[active]) {
              e.preventDefault();
              accept(items[active]!);
            } else if (e.key === "Enter") {
              close();
              apply(text);
            } else if (e.key === "Escape") {
              if (items.length) close();
              else input.current?.blur();
            }
          }}
          onBlur={() => setTimeout(close, 120)}
        />
        {items.length > 0 && (
          <ul id="filter-suggest" role="listbox" aria-label="Filter suggestions" class="suggest">
            {items.map((it, i) => (
              <li
                key={it.text}
                id={`fs-${i}`}
                role="option"
                aria-selected={i === active}
                data-i={i}
                class={i === active ? "active" : undefined}
                onMouseDown={(e) => {
                  e.preventDefault();
                  accept(it);
                }}
              >
                <b>{(it as Suggestion & { label?: string }).label || it.text}</b>
                {it.hint && <span class="muted"> {it.hint}</span>}
              </li>
            ))}
          </ul>
        )}
      </div>
      {list.length > 0 && (
        <div id="filter-chips" class="chips" aria-label="Filter terms">
          {list.map((t, i) => (
            <span key={`${t}-${i}`} class={`chip${t.startsWith("-") ? " chip-not" : ""}`}>
              <span title={t}>{labels.get(t) ?? t}</span>
              <button type="button" aria-label={`Remove ${t}`} onClick={() => apply(list.filter((_, j) => j !== i).join(" "))}>
                ×
              </button>
            </span>
          ))}
          {list.length > 1 && (
            <button type="button" class="chip-clear" onClick={() => apply("")}>
              Clear all
            </button>
          )}
        </div>
      )}
      <div class="view-tools">
        <select id="view-select" class="input" aria-label="Saved views" value="" onChange={(e) => openView(Number(e.currentTarget.value))}>
          <option value="">Saved views</option>
          {views.map((v, i) => (
            <option key={v.name} value={i}>
              {v.name}
            </option>
          ))}
        </select>
        <IconButton id="view-save" icon="plus" label="Save this view" onClick={() => void saveView()} />
      </div>
    </div>
  );
}
