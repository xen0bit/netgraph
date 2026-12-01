// useTable reads a windowed table from the API: its rows, the server's sort
// when the table is capped, and "load more" past the API's default limit.
import { useEffect, useMemo, useState } from "preact/hooks";
import { api } from "../core/api";
import { route } from "../core/route";
import { useApi } from "../core/useApi";
import { type Column, serverSort } from "../ui/DataTable";

export function useTable<R>(path: string, name: string, columns: Column<R>[], limits?: [number, number], extraQuery?: Record<string, string>) {
  const ss = { ...serverSort(name, columns, route.value.query), ...extraQuery };
  const [extra, setExtra] = useState<{ asked: number; rows: R[] }>({ asked: limits?.[0] ?? 0, rows: [] });
  const res = useApi<R[]>(path, { window: true, query: ss });
  useEffect(() => setExtra({ asked: limits?.[0] ?? 0, rows: [] }), [res.data]);
  const rows = useMemo(() => (res.data ? [...res.data, ...extra.rows] : undefined), [res.data, extra.rows]);
  const limit = limits
    ? {
        asked: extra.asked,
        max: limits[1],
        more: async () => {
          const next = Math.min(extra.asked * 2, limits[1]);
          const add = await api.get<R[]>(path, { window: true, query: { ...ss, limit: next - extra.asked, offset: rows?.length ?? 0 } }).catch(() => null);
          if (Array.isArray(add) && add.length) setExtra({ asked: next, rows: [...extra.rows, ...add] });
        },
      }
    : undefined;
  return { rows, limit, error: res.error, loading: res.loading };
}
