import { expect, test } from "bun:test";
import cases from "../../../internal/model/testdata/filtertext.json";
import { filterParams, filterTerm, lastToken, localSuggestions, splitFilter, toggleTerm } from "./filters";

// The server's own cases: this page and the TUI read a filter the same way.
test("the filter grammar matches the server's", () => {
  expect(cases.length).toBeGreaterThan(10);
  for (const c of cases as unknown as Array<{ text: string; params: Record<string, string> }>) {
    expect(filterParams(c.text), c.text).toEqual(c.params);
  }
});

test("quotes and escapes", () => {
  expect(splitFilter(`device:"living room" a\\ b`)).toEqual(["device:living room", "a b"]);
});

test("suggestions", () => {
  expect(localSuggestions("po").map((s) => s.text)).toEqual(["port:"]);
  expect(localSuggestions("dir:o").map((s) => s.text)).toEqual(["dir:out"]);
  expect(lastToken("port:443 dev")).toEqual({ head: "port:443 ", word: "dev" });
});

test("a term toggles, and excluding replaces including", () => {
  expect(toggleTerm("port:443", "dir:in")).toBe("port:443 dir:in");
  expect(toggleTerm("port:443 dir:in", "dir:in")).toBe("port:443");
  expect(toggleTerm("dir:in", "dir:in", true)).toBe("-dir:in");
});

test("map ids", () => {
  expect(filterTerm("device:aa:bb:cc:00:00:01")).toBe("device:aa:bb:cc:00:00:01");
  expect(filterTerm("site:example.com")).toBe("domain:*example.com");
  expect(filterTerm("other:clients:device:aa")).toBe("device:aa dir:in");
  expect(filterTerm("fingerprint:ja4:t13d")).toBe("ja4:t13d");
  expect(filterTerm("nothing:x")).toBe("");
});
