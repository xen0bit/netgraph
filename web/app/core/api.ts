// The one way the UI talks to the server. Reads carry the window and filter on
// screen only when asked; every request shares the sign-in handling, errors
// and the privacy mode's rewriting.
import { signal } from "@preact/signals";
import { keys, storage } from "./storage";

export class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly path: string,
    message: string,
  ) {
    super(message);
  }
}

export type Query = Record<string, string | number | boolean | null | undefined> | URLSearchParams;

export interface RequestOptions {
  query?: Query;
  // window adds the window and filter on screen to the query.
  window?: boolean;
  // text returns the body as text, not JSON.
  text?: boolean;
  signal?: AbortSignal;
}

// Hooks the rest of the UI fills in, so this module depends on nothing.
export const hooks = {
  // The window and filter on screen, as query parameters.
  windowParams: (): URLSearchParams => new URLSearchParams(),
  // Asks for a token after a 401; resolves to it, or "" when the person declined.
  askToken: async (): Promise<string> => "",
  // Privacy mode: stand-ins replace names in answers, and are put back on the way out.
  walk: <T>(v: T): T => v,
  restore: (s: string): string => s,
  // Called once a token has been traded for a session.
  signedIn: (): void => {},
};

// The server's root, relative to the page: "./", or "../" for the UI at /next/.
function root(): string {
  const m = typeof document !== "undefined" ? document.querySelector<HTMLMetaElement>('meta[name="netgraph-root"]') : null;
  return m?.content || "./";
}

const decodeSeg = (p: string) => {
  try {
    return decodeURIComponent(p);
  } catch {
    return p;
  }
};
const encodeSeg = (p: string) => encodeURIComponent(p);

export function apiURL(path: string, query?: URLSearchParams): string {
  const base = typeof location !== "undefined" ? location.href : "http://localhost/";
  const u = new URL(`${root()}api/v1/${path.split("/").map((p) => encodeSeg(hooks.restore(decodeSeg(p)))).join("/")}`, base);
  if (query && [...query].length) u.search = query.toString();
  return u.toString();
}

function toParams(q: Query | undefined): URLSearchParams {
  if (q instanceof URLSearchParams) return new URLSearchParams(q);
  const out = new URLSearchParams();
  for (const [k, v] of Object.entries(q ?? {})) if (v !== undefined && v !== null && v !== "") out.set(k, String(v));
  return out;
}

let token = storage.get(keys.token) ?? "";
export const needsSignIn = signal(false);
// busy counts requests in flight; updated is when the last one succeeded.
export const busy = signal(0);
export const updated = signal<number | null>(null);

async function request<T>(method: string, path: string, body: unknown, opt: RequestOptions): Promise<T> {
  const query = toParams(opt.query);
  if (opt.window) for (const [k, v] of hooks.windowParams()) if (!query.has(k)) query.set(k, v);
  for (const [k, v] of [...query]) query.set(k, hooks.restore(v));
  let retried = false;
  busy.value = busy.peek() + 1;
  try {
    for (;;) {
      const headers: Record<string, string> = {};
      if (token) headers.Authorization = `Bearer ${token}`;
      if (body !== undefined) headers["Content-Type"] = "application/json";
      const resp = await fetch(apiURL(path, query), {
        method,
        headers,
        body: body === undefined ? undefined : hooks.restore(JSON.stringify(body)),
        signal: opt.signal,
        credentials: "same-origin",
      });
      if (resp.status === 401) {
        // Ask once; a token that was refused too is forgotten.
        const t = retried ? "" : await hooks.askToken();
        if (retried) forgetToken();
        retried = true;
        if (t) {
          token = t;
          continue;
        }
        needsSignIn.value = true;
        throw new ApiError(401, path, "Sign in to continue");
      }
      if (!resp.ok) {
        let msg = resp.statusText;
        try {
          msg = ((await resp.json()) as { error?: string }).error || msg;
        } catch {
          /* not JSON */
        }
        throw new ApiError(resp.status, path, msg);
      }
      needsSignIn.value = false;
      updated.value = Date.now();
      keepToken();
      if (resp.status === 204) return null as T;
      if (opt.text) return (await resp.text()) as T;
      const ct = resp.headers.get("content-type") ?? "";
      return (ct.includes("json") ? hooks.walk(await resp.json()) : await resp.text()) as T;
    }
  } finally {
    busy.value = busy.peek() - 1;
  }
}

export const api = {
  get: <T>(path: string, opt: RequestOptions = {}) => request<T>("GET", path, undefined, opt),
  post: <T>(path: string, body: unknown = {}, opt: RequestOptions = {}) => request<T>("POST", path, body, opt),
  put: <T>(path: string, body: unknown, opt: RequestOptions = {}) => request<T>("PUT", path, body, opt),
  patch: <T>(path: string, body: unknown, opt: RequestOptions = {}) => request<T>("PATCH", path, body, opt),
  del: <T>(path: string, opt: RequestOptions = {}, body?: unknown) => request<T>("DELETE", path, body, opt),
};

// A token offered after a 401 is used for the requests that follow, but kept
// only once one succeeds: then it's traded for a session cookie scripts can't
// read, and not held at all. If that can't happen, it stays in this browser.
let exchanging: Promise<void> | null = null;
function keepToken(): void {
  if (!token || exchanging) return;
  const used = token;
  exchanging = fetch(apiURL("session"), {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ token: used }),
    credentials: "same-origin",
  })
    .then((r) => {
      if (!r.ok) throw new Error(String(r.status));
      storage.remove(keys.token);
      if (token === used) token = "";
      hooks.signedIn();
    })
    .catch(() => storage.set(keys.token, used))
    .finally(() => {
      exchanging = null;
    });
}

function forgetToken(): void {
  token = "";
  storage.remove(keys.token);
}

export async function signOut(): Promise<void> {
  forgetToken();
  await fetch(apiURL("session"), { method: "DELETE", credentials: "same-origin" }).catch(() => undefined);
}

// authHeader is what a request outside api() sends to be who this page is.
export const authHeader = (): Record<string, string> => (token ? { Authorization: `Bearer ${token}` } : {});

// For tests.
export function _setToken(t: string): void {
  token = t;
}
