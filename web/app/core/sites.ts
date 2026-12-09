// Sites: networks with their own address spaces. Outside the default site a
// private address or a made-up MAC carries its site's id (172.17.0.2@2);
// here that id gets its name back, and the filter's site: term is read and
// set as the window bar's switcher shows it.
import { signal } from "@preact/signals";
import { api } from "./api";
import { terms } from "./filters";

export interface Site {
  id: number;
  name: string;
  prefixes: string[];
  notes?: string;
  created?: number;
  sensors: string[];
  agents: string[];
  clients: string[];
}

export const sites = signal<Site[]>([]);
let at = 0;
let pending: Promise<void> | null = null;

// loadSites reads the sites, at most once a minute unless forced (after a change).
export function loadSites(force = false): Promise<void> {
  if (!force && Date.now() - at < 60_000) return Promise.resolve();
  pending ??= api
    .get<Site[]>("sites")
    .then((r) => {
      sites.value = r ?? [];
      at = Date.now();
    })
    .catch(() => undefined)
    .finally(() => {
      pending = null;
    });
  return pending;
}

// splitKey takes a key's site off: "172.17.0.2@2" is ["172.17.0.2", 2], and
// a key with none is at no particular site (0). Only a trailing @ and an id
// above 1 count, as model.SplitScopedKey reads them.
export function splitKey(key: string): [string, number] {
  const m = /^(.+)@([1-9][0-9]*)$/.exec(key);
  if (!m || m[2] === "1") return [key, 0];
  return [m[1]!, Number(m[2])];
}

// siteName names a site by id, or says its number when it isn't known.
export function siteName(id: number, list: Site[] = sites.value): string {
  return list.find((s) => s.id === id)?.name ?? `site ${id}`;
}

// showKey is a key as a person reads it: "172.17.0.2 · branch".
export function showKey(key: string | undefined, list: Site[] = sites.value): string {
  if (!key) return "";
  const [base, site] = splitKey(key);
  return site ? `${base} · ${siteName(site, list)}` : key;
}

// siteTerm is the site the filter keeps to, or "".
export function siteTerm(filter: string): string {
  const t = terms(filter).find((x) => x.startsWith("site:"));
  return t ? t.slice("site:".length) : "";
}

// withSite puts the filter at one site, or every site for "".
export function withSite(filter: string, name: string): string {
  const rest = terms(filter).filter((x) => !x.startsWith("site:"));
  return [...rest, ...(name ? [`site:${name}`] : [])].join(" ");
}
