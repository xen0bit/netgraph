// Storage can throw (private mode, a sandboxed frame, blocked cookies): the UI
// still starts without it, and what it would keep lasts for the page only.
// Every key the UI keeps goes through here, under the names the first UI used,
// so a person's preferences carry over.
import { effect, signal, type Signal } from "@preact/signals";

export const keys = {
  token: "netgraph.token",
  theme: "netgraph.theme",
  visit: "netgraph.visit",
  views: "netgraph.views",
  privacy: "netgraph.privacy",
  policyDraft: "netgraph.policy.draft",
  whatif: "netgraph.whatif.policy",
  mapPlaces: "netgraph.map.places",
  nav: "netgraph.nav",
  cols: (table: string) => `netgraph.cols.${table}`,
} as const;

export const storage = {
  get(k: string): string | null {
    try {
      return localStorage.getItem(k);
    } catch {
      return null;
    }
  },
  set(k: string, v: string): void {
    try {
      localStorage.setItem(k, v);
    } catch {
      /* private mode */
    }
  },
  remove(k: string): void {
    try {
      localStorage.removeItem(k);
    } catch {
      /* private mode */
    }
  },
};

// session is the same, for what lasts only as long as the tab.
export const session = {
  get(k: string): string | null {
    try {
      return sessionStorage.getItem(k);
    } catch {
      return null;
    }
  },
  set(k: string, v: string): void {
    try {
      sessionStorage.setItem(k, v);
    } catch {
      /* for this page only */
    }
  },
  remove(k: string): void {
    try {
      sessionStorage.removeItem(k);
    } catch {
      /* fine */
    }
  },
};

// persisted is a signal kept in storage: read once, written on every change.
export function persisted<T extends string>(key: string, fallback: T, valid: (v: string) => v is T): Signal<T> {
  const saved = storage.get(key);
  const s = signal<T>(saved !== null && valid(saved) ? saved : fallback);
  effect(() => {
    if (s.value === fallback) storage.remove(key);
    else storage.set(key, s.value);
  });
  return s;
}
