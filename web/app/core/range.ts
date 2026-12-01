// What the server holds: the first and last moment of data. A minute old is
// fresh enough for the overview strip and for an empty window's way out.
import { signal } from "@preact/signals";
import { api } from "./api";

export interface Range {
  first_ms?: number;
  last_ms?: number;
}

export const range = signal<Range | null>(null);
let at = 0;
let pending: Promise<void> | null = null;

export function loadRange(force = false): Promise<void> {
  if (!force && Date.now() - at < 60_000) return Promise.resolve();
  pending ??= api
    .get<Range>("range")
    .then((r) => {
      range.value = r;
      at = Date.now();
    })
    .catch(() => undefined)
    .finally(() => {
      pending = null;
    });
  return pending;
}
