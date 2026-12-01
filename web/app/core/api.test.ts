import { afterEach, beforeEach, expect, test } from "bun:test";
import { _setToken, api, ApiError, hooks, needsSignIn } from "./api";

interface Call {
  url: URL;
  init: RequestInit;
}
let calls: Call[] = [];
let answers: Array<() => Response> = [];
const realFetch = globalThis.fetch;

beforeEach(() => {
  calls = [];
  answers = [];
  globalThis.fetch = (async (input: string | URL | Request, init: RequestInit = {}) => {
    calls.push({ url: new URL(String(input)), init });
    const a = answers.shift();
    return a ? a() : new Response("{}", { headers: { "content-type": "application/json" } });
  }) as typeof fetch;
  _setToken("");
  hooks.windowParams = () => new URLSearchParams({ from: "-1h", q: "port:443" });
  hooks.askToken = async () => "";
  needsSignIn.value = false;
});
afterEach(() => {
  globalThis.fetch = realFetch;
});

const json = (v: unknown, status = 200) => () => new Response(JSON.stringify(v), { status, headers: { "content-type": "application/json" } });

test("the window goes only where it's asked for", async () => {
  await api.get("devices");
  expect(calls[0]!.url.search).toBe("");
  await api.get("devices", { window: true, query: { limit: 5 } });
  const q = calls[1]!.url.searchParams;
  expect([q.get("from"), q.get("q"), q.get("limit")]).toEqual(["-1h", "port:443", "5"]);
  // A query the caller gives wins over the window's.
  await api.get("devices", { window: true, query: { from: "-6h" } });
  expect(calls[2]!.url.searchParams.get("from")).toBe("-6h");
});

test("the API is found relative to the page", async () => {
  await api.get("me");
  expect(calls[0]!.url.pathname).toBe("/api/v1/me");
});

test("a server's error is the error", async () => {
  answers.push(json({ error: "no such client" }, 404));
  const err = (await api.del("clients/x").catch((e: unknown) => e)) as ApiError;
  expect(err).toBeInstanceOf(ApiError);
  expect([err.status, err.message]).toEqual([404, "no such client"]);
});

test("a 401 asks once, then retries with the token, and trades it for a session", async () => {
  let asked = 0;
  hooks.askToken = async () => {
    asked++;
    return "secret";
  };
  answers.push(json({ error: "token" }, 401), json({ role: "admin" }), json({}));
  expect(await api.get<{ role: string }>("me")).toEqual({ role: "admin" });
  expect(asked).toBe(1);
  expect((calls[1]!.init.headers as Record<string, string>).Authorization).toBe("Bearer secret");
  await new Promise((r) => setTimeout(r, 0));
  expect(calls[2]!.url.pathname).toBe("/api/v1/session");
  expect(calls[2]!.init.method).toBe("POST");
});

test("a declined sign-in fails, and says so", async () => {
  answers.push(json({ error: "token" }, 401));
  const err = (await api.get("me").catch((e: unknown) => e)) as ApiError;
  expect(err.status).toBe(401);
  expect(needsSignIn.value).toBe(true);
});

test("a refused token isn't asked for again in a loop", async () => {
  let asked = 0;
  hooks.askToken = async () => {
    asked++;
    return "wrong";
  };
  answers.push(json({}, 401), json({}, 401));
  const err = (await api.get("me").catch((e: unknown) => e)) as ApiError;
  expect(err.status).toBe(401);
  expect(asked).toBe(1);
  expect(calls.length).toBe(2);
});

test("writes send JSON, and 204 is null", async () => {
  answers.push(() => new Response(null, { status: 204 }));
  expect(await api.put("clients/box", { roles: ["vpn"] })).toBeNull();
  expect(calls[0]!.init.method).toBe("PUT");
  expect(calls[0]!.init.body).toBe('{"roles":["vpn"]}');
  expect((calls[0]!.init.headers as Record<string, string>)["Content-Type"]).toBe("application/json");
});

test("privacy mode's stand-ins are put back on the way out", async () => {
  hooks.restore = (s) => s.replaceAll("device-1", "alice-laptop");
  try {
    await api.get("devices/device-1", { query: { q: "device:device-1" } });
    expect(calls[0]!.url.pathname).toBe("/api/v1/devices/alice-laptop");
    expect(calls[0]!.url.searchParams.get("q")).toBe("device:alice-laptop");
  } finally {
    hooks.restore = (s) => s;
  }
});
