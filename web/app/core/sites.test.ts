import { expect, test } from "bun:test";
import { type Site, showKey, siteTerm, splitKey, withSite } from "./sites";

const list: Site[] = [
  { id: 1, name: "default", prefixes: [], sensors: [], agents: [], clients: [] },
  { id: 2, name: "branch", prefixes: [], sensors: [], agents: [], clients: [] },
];

test("a key's site comes off its end", () => {
  expect(splitKey("172.17.0.2@2")).toEqual(["172.17.0.2", 2]);
  expect(splitKey("02:42:ac:11:00:02@12")).toEqual(["02:42:ac:11:00:02", 12]);
  expect(splitKey("172.17.0.2")).toEqual(["172.17.0.2", 0]);
  expect(splitKey("x@1")).toEqual(["x@1", 0]);
  expect(splitKey("user@example")).toEqual(["user@example", 0]);
  expect(splitKey("a@02")).toEqual(["a@02", 0]);
});

test("a key reads with its site's name", () => {
  expect(showKey("172.17.0.2@2", list)).toBe("172.17.0.2 · branch");
  expect(showKey("172.17.0.2@9", list)).toBe("172.17.0.2 · site 9");
  expect(showKey("93.184.216.34", list)).toBe("93.184.216.34");
});

test("the switcher edits only the site: term", () => {
  expect(siteTerm("device:tv site:branch")).toBe("branch");
  expect(siteTerm("-site:branch")).toBe("");
  expect(withSite("device:tv site:branch", "home")).toBe("device:tv site:home");
  expect(withSite("device:tv site:branch", "")).toBe("device:tv");
  expect(withSite("", "branch")).toBe("site:branch");
});
