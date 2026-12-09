// DataTable is every table: sorting (here, or on the server when the table is
// capped), a column picker kept per table, CSV and JSON of what's shown, an
// export of everything, "load more", a cell's term into the filter, rows that
// open with a click or Enter, and long tables drawn as they scroll near.
import type { ComponentChildren, TargetedKeyboardEvent } from "preact";
import { useEffect, useMemo, useRef, useState } from "preact/hooks";
import { download, fileStamp, toCSV } from "../core/csv";
import { toggleTerm } from "../core/filters";
import { route, setQuery } from "../core/route";
import { keys, storage } from "../core/storage";
import { filter, setFilter } from "../core/workspace";
import { Button } from "./Button";
import { Icon } from "./icons";
import { toast } from "./Toast";

export interface Column<R> {
  label: string;
  title?: string;
  num?: boolean;
  cell: (r: R) => ComponentChildren;
  // sort is the column's sort key; a column without one doesn't sort.
  sort?: (r: R) => string | number | null | undefined;
  // server names the column for the API's sort=, for a capped table.
  server?: string;
  // term is the filter for this cell's value, if it has one.
  term?: (r: R) => string | false | null | undefined;
}

export interface TableProps<R> {
  name: string; // the table's id: #t-<name>, its sort and its columns are kept by it
  rows: R[] | undefined;
  columns: Column<R>[];
  // order is the table's own order, before a person sorts it.
  order?: (a: R, b: R) => number;
  onOpen?: (r: R) => void;
  // capped: the API's default limit and its most; past the first, "Load more".
  limit?: { asked: number; max: number; more: () => void };
  exportKind?: string;
  empty?: ComponentChildren;
  loading?: boolean;
}

// addrKey sorts addresses by their numbers: 10.0.0.9 before 10.0.0.10.
// An address at another site (10.0.0.9@2) sorts by its numbers, then its site.
export function addrKey(ip: string | undefined | null): string {
  if (!ip) return "";
  const v4 = /^(\d+)\.(\d+)\.(\d+)\.(\d+)(@\d+)?$/.exec(ip);
  if (v4) return `4${v4.slice(1, 5).map((o) => o.padStart(3, "0")).join(".")}${v4[5] ?? ""}`;
  return `6${String(ip).toLowerCase()}`;
}

// compare orders two sort keys: numbers by value, text naturally ("host2"
// before "host10"), and empty values last whichever the direction.
const collator = new Intl.Collator(undefined, { numeric: true, sensitivity: "base" });
export function compare(a: unknown, b: unknown, dir: "asc" | "desc"): number {
  const ea = a === null || a === undefined || a === "";
  const eb = b === null || b === undefined || b === "";
  if (ea || eb) return ea === eb ? 0 : ea ? 1 : -1;
  const c = typeof a === "number" && typeof b === "number" ? a - b : collator.compare(String(a), String(b));
  return dir === "desc" ? -c : c;
}

// The sort is in the link: sort=<table>.<column>.<asc|desc>, as the first UI wrote it.
export function sortOf(name: string, q: URLSearchParams): { col: number; dir: "asc" | "desc" } | null {
  const [t, c, d] = (q.get("sort") ?? "").split(".");
  if (t !== name || (d !== "asc" && d !== "desc")) return null;
  const col = Number(c);
  return Number.isInteger(col) && col >= 0 ? { col, dir: d } : null;
}

// serverSort is the query asking the server for a table's sort, when it can.
export function serverSort<R>(name: string, columns: Column<R>[], q: URLSearchParams): Record<string, string> {
  const so = sortOf(name, q);
  const col = so ? columns[so.col]?.server : undefined;
  return col && so ? { sort: (so.dir === "desc" ? "-" : "") + col } : {};
}

const chunk = 300;

function hiddenCols(name: string): Set<number> {
  try {
    return new Set(JSON.parse(storage.get(keys.cols(name)) ?? "[]") as number[]);
  } catch {
    return new Set();
  }
}

function TermButton({ term }: { term: string }) {
  const [open, setOpen] = useState(false);
  const f = filter.value;
  return (
    <span class="term">
      <button type="button" class="term-btn" data-term={term} aria-label={`Filter by ${term}`} aria-expanded={open} onClick={(e) => (e.stopPropagation(), setOpen(!open))}>
        <Icon name="search" size={12} />
      </button>
      {open && (
        <span class="term-menu" role="menu" onClick={(e) => e.stopPropagation()}>
          <button type="button" role="menuitem" onClick={() => (setFilter(toggleTerm(f, term)), setOpen(false))}>
            Only <code>{term}</code>
          </button>
          <button type="button" role="menuitem" onClick={() => (setFilter(toggleTerm(f, term, true)), setOpen(false))}>
            Leave out <code>{term}</code>
          </button>
        </span>
      )}
    </span>
  );
}

export function DataTable<R extends object>({ name, rows, columns, order, onOpen, limit, exportKind, empty, loading }: TableProps<R>) {
  const q = route.value.query;
  const so = sortOf(name, q);
  const [hidden, setHidden] = useState(() => hiddenCols(name));
  const [shown, setShown] = useState(chunk);
  const sentinel = useRef<HTMLTableRowElement>(null);
  const all = rows ?? [];
  const sorted = useMemo(() => {
    const out = [...all];
    if (order) out.sort(order);
    const key = so ? columns[so.col]?.sort : undefined;
    if (so && key) out.sort((a, b) => compare(key(a), key(b), so.dir));
    return out;
  }, [all, order, so?.col, so?.dir, columns]);
  useEffect(() => setShown(chunk), [rows]);
  useEffect(() => {
    const el = sentinel.current;
    if (!el) return;
    const io = new IntersectionObserver((es) => es.some((e) => e.isIntersecting) && setShown((n) => n + chunk), { rootMargin: "800px 0px" });
    io.observe(el);
    return () => io.disconnect();
  }, [shown, sorted.length]);

  const sortBy = (col: number) => {
    const key = columns[col]?.sort;
    if (!key) return;
    const sample = all.map(key).find((v) => v !== null && v !== undefined && v !== "");
    const first = typeof sample === "number" ? "desc" : "asc";
    let next: string | null;
    if (!so || so.col !== col) next = `${name}.${col}.${first}`;
    else if (so.dir === first) next = `${name}.${col}.${first === "asc" ? "desc" : "asc"}`;
    else next = null;
    setQuery({ sort: next });
  };
  const toggleCol = (i: number) => {
    const h = new Set(hidden);
    if (h.has(i)) h.delete(i);
    else h.add(i);
    storage.set(keys.cols(name), JSON.stringify([...h]));
    setHidden(h);
  };
  const vis = columns.map((c, i) => ({ c, i })).filter(({ i }) => !hidden.has(i));
  const capped = !!limit && all.length >= limit.asked;
  const open = (r: R) => onOpen?.(r);
  const onKey = (e: TargetedKeyboardEvent<HTMLTableRowElement>, r: R) => {
    if ((e.key === "Enter" || e.key === " ") && !(e.target as HTMLElement).closest("button, a, input, select, textarea")) {
      e.preventDefault();
      open(r);
    }
  };
  return (
    <div class="table-wrap">
      <div class="table-tools" id={`tt-${name}`}>
        <span class="count">
          {loading && !rows ? "loading…" : `${all.length} ${all.length === 1 ? "row" : "rows"}`}
          {capped && ` · the first ${limit.asked}${so && !columns[so.col]?.server ? "; sorting covers these only" : ""}`}
        </span>
        {capped && limit.asked < limit.max && (
          <Button size="sm" data-more onClick={limit.more}>
            Load more
          </Button>
        )}
        <span class="spacer" />
        <details class="columns">
          <summary>Columns</summary>
          <ul>
            {columns.map((c, i) =>
              c.label ? (
                <li key={i}>
                  <label class="check">
                    <input type="checkbox" data-col={i} checked={!hidden.has(i)} onChange={() => toggleCol(i)} /> {c.label}
                  </label>
                </li>
              ) : null,
            )}
          </ul>
        </details>
        <Button
          size="sm"
          variant="ghost"
          data-copy-json
          onClick={async () => {
            try {
              await navigator.clipboard.writeText(JSON.stringify(sorted, null, 2));
              toast(`${sorted.length} rows copied`, "ok");
            } catch (e) {
              toast(`Copy failed: ${e instanceof Error ? e.message : e}`, "err");
            }
          }}
        >
          Copy JSON
        </Button>
        {exportKind && (
          <Button size="sm" variant="ghost" data-export title="Every row in this window, every field, as CSV" onClick={() => void exportAll(exportKind)}>
            All CSV
          </Button>
        )}
        <Button size="sm" variant="ghost" data-csv disabled={!sorted.length} title="These rows, every field, as CSV" onClick={() => download(`netgraph-${name}-${fileStamp()}.csv`, toCSV(sorted as Record<string, unknown>[]), "text/csv")}>
          CSV
        </Button>
      </div>
      <div class="table-scroll">
        <table id={`t-${name}`} class="data">
          <thead>
            <tr>
              {vis.map(({ c, i }) => {
                const s = so?.col === i ? (so.dir === "asc" ? "ascending" : "descending") : undefined;
                return (
                  <th key={i} class={c.num ? "num" : undefined} title={c.title} aria-sort={s}>
                    {c.sort && c.label ? (
                      <button type="button" class="sort" data-col={i} onClick={() => sortBy(i)}>
                        {c.label}
                        {s && <span aria-hidden="true">{s === "ascending" ? " ▲" : " ▼"}</span>}
                      </button>
                    ) : (
                      c.label
                    )}
                  </th>
                );
              })}
            </tr>
          </thead>
          <tbody>
            {sorted.length === 0 ? (
              <tr>
                <td class="empty-row" colSpan={vis.length}>
                  {loading ? "Loading…" : (empty ?? "Nothing in this window.")}
                </td>
              </tr>
            ) : (
              sorted.slice(0, shown).map((r, n) => (
                <tr key={n} data-i={n} tabIndex={onOpen ? 0 : undefined} class={onOpen ? "openable" : undefined} onClick={(e) => !(e.target as HTMLElement).closest("button, a, input, select, label") && open(r)} onKeyDown={(e) => onKey(e, r)}>
                  {vis.map(({ c, i }) => {
                    const t = c.term?.(r);
                    return (
                      <td key={i} class={c.num ? "num" : undefined}>
                        {c.cell(r)}
                        {t && <TermButton term={t} />}
                      </td>
                    );
                  })}
                </tr>
              ))
            )}
            {sorted.length > shown && (
              <tr ref={sentinel} class="more-rows" data-chunk={Math.ceil(shown / chunk)}>
                <td colSpan={vis.length}>{sorted.length - shown} more rows below…</td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}

async function exportAll(kind: string): Promise<void> {
  const { api } = await import("../core/api");
  try {
    const text = await api.get<string>("export", { query: { kind, all: "1" }, window: true, text: true });
    download(`netgraph-${kind}-${fileStamp()}.csv`, text, "text/csv");
  } catch (e) {
    toast(`Export failed: ${e instanceof Error ? e.message : e}`, "err");
  }
}
