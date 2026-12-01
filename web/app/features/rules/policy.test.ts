import { expect, test } from "bun:test";
import { addEdge, asDraft, emptyPolicy } from "./policy";

test("an edge becomes a rule ahead of the rest, through a device's own zone", () => {
  const p = emptyPolicy();
  p.rules.push({ name: "old", from: "any", to: "any", ports: [], action: "allow" });
  addEdge(p, { from: "device:aa:bb", to: "domain:x.com" }, "deny", (id) => id.split(":").pop()!);
  expect(p.zones).toEqual([{ name: "device-aabb", devices: ["device:aa:bb"] }]);
  expect(p.rules[0]).toEqual({ name: "deny bb to x.com", from: "zone:device-aabb", to: "domain:x.com", ports: [], action: "deny" });
  addEdge(p, { from: "device:aa:bb", to: "domain:x.com" }, "allow", (id) => id);
  expect(p.rules.length).toBe(2);
  expect(p.rules[0]!.action).toBe("allow");
});

test("an end a rule can't name changes nothing", () => {
  const p = emptyPolicy();
  expect(addEdge(p, { from: "device:a", to: "other:device:a" }, "deny", (x) => x)).toBeNull();
  expect(p.rules).toEqual([]);
});

test("a draft needs rules, zones and defaults", () => {
  expect(asDraft({ rules: [] })).toBeNull();
  expect(asDraft({ rules: [], zones: [], defaults: {} })?.version).toBe(1);
});
