import { expect, test } from "bun:test";
import { readWindow } from "./workspace";

test("no window in the link is Live, an hour long", () => {
  expect(readWindow(new URLSearchParams(""), 1_000_000_000)).toEqual({ live: true, span: 3_600_000, to: 1_000_000_000, from: 1_000_000_000 - 3_600_000 });
});

test("a fixed window", () => {
  expect(readWindow(new URLSearchParams("from=1000000&to=5000000"), 9e12)).toEqual({ live: false, span: 4_000_000, to: 5_000_000, from: 1_000_000 });
});

test("Live keeps its length", () => {
  const w = readWindow(new URLSearchParams("live=1&span=900000"), 2e9);
  expect([w.live, w.span, w.to]).toEqual([true, 900000, 2e9]);
});

test("a window is never shorter than ten seconds", () => {
  expect(readWindow(new URLSearchParams("from=1000&to=1001"), 0).span).toBe(10_000);
});
