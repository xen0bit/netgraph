import { expect, test } from "bun:test";
import { clientState, edgeState, onboardURL, problems, protocolOf, readOptions, suggestedEndpoint, takesMachine } from "./model";

const now = Date.parse("2026-12-01T12:00:00Z");
const ago = (m: number) => new Date(now - m * 60_000).toISOString();

test("a machine's state", () => {
  expect(clientState({ name: "a", awaiting_enrollment: true, enroll_expires: ago(-5) }, undefined, now).text).toBe("Waiting to be installed");
  expect(clientState({ name: "a", awaiting_enrollment: true, enroll_expires: ago(5) }, undefined, now).text).toBe("Link expired");
  expect(clientState({ name: "a" }, undefined, now).text).toBe("Enrolled, not yet run");
  expect(clientState({ name: "a", last_seen: ago(20) }, undefined, now).text).toBe("Quiet");
  expect(clientState({ name: "a", last_seen: ago(1), health: { agent: { restarts: 3, last_exit_at: ago(2) } } }, undefined, now)).toEqual({ text: "Restarting: Host agent", tone: "err" });
  expect(clientState({ name: "a", last_seen: ago(1), roles: ["edge"], allowed: ["agent"] }, undefined, now).text).toBe("Not allowed here: Edge");
  expect(clientState({ name: "a", last_seen: ago(1), running: { agent: "1.0.0" } }, "1.1.0", now).text).toBe("Upgrading to 1.1.0");
  expect(clientState({ name: "a", last_seen: ago(1), running: { agent: "1.1.0" } }, "1.1.0", now).tone).toBe("ok");
});

test("an edge's state and problems", () => {
  expect(edgeState({ name: "e", version: 3, confirmed_version: 2 }).text).toBe("Running 2, given 3");
  expect(problems({ name: "e", report: '{"errors":{"ssl":"bind: in use","":"rolled back"}}' })).toEqual(["ssl: bind: in use", "rolled back"]);
  expect(edgeState({ name: "e", version: 3, confirmed_version: 3, report: '{"errors":{"ssl":"x"}}' }).tone).toBe("err");
  expect(problems({ name: "e", report: "not json" })).toEqual(["not json"]);
});

test("which listeners take a machine, and where", () => {
  expect(takesMachine({ name: "w", protocol: "wireguard" })).toBe(true);
  expect(takesMachine({ name: "a", protocol: "anyconnect" })).toBe(false);
  expect(takesMachine({ name: "a", protocol: "anyconnect", managed_clients: true })).toBe(true);
  expect(takesMachine({ name: "s", protocol: "ssh", managed_clients: true })).toBe(false);
  expect(protocolOf("pq-ikev2").managed).toBe("certificate");
  expect(suggestedEndpoint({ name: "a", protocol: "anyconnect", share: { port: 443, names: ["vpn.example"] } })).toBe("vpn.example:443");
});

test("options are key = value lines", () => {
  expect(readOptions("listen = :443\n\n pool = 10.0.0.0/24 ", "a")).toEqual({ listen: ":443", pool: "10.0.0.0/24" });
  expect(() => readOptions("nonsense", "a")).toThrow('listener a: "nonsense" isn\'t key = value');
});

test("an onboarding link", () => {
  expect(onboardURL({ token: "t" }, "https://n.example")).toBe("https://n.example/e/t");
  expect(onboardURL({ token: "t", url: "https://x/e/t" }, "https://n.example")).toBe("https://x/e/t");
});
