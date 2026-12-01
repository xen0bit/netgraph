import { expect, test } from "bun:test";
import { ago, bytes, distinct, fmtSpan, parseSpan, plural } from "./format";

test("spans", () => {
  expect(parseSpan("15m")).toBe(15 * 6e4);
  expect(parseSpan("1.5h")).toBe(1.5 * 36e5);
  expect(parseSpan("15x")).toBeNull();
  expect(fmtSpan(36e5)).toBe("1h");
  expect(fmtSpan(7 * 864e5)).toBe("1w");
  expect(fmtSpan(90e3)).toBe("90s");
});

test("bytes", () => {
  expect(bytes(0)).toBe("0B");
  expect(bytes(999)).toBe("999B");
  expect(bytes(1500)).toBe("1.5kB");
  expect(bytes(250e6)).toBe("250MB");
  expect(bytes(undefined)).toBe("0B");
});

test("words", () => {
  expect(plural(1, "device")).toBe("1 device");
  expect(plural(2, "device")).toBe("2 devices");
  expect(ago(30e3)).toBe("moments ago");
  expect(ago(2 * 36e5)).toBe("2 hours ago");
  expect(ago(864e5)).toBe("1 day ago");
});

test("distinct labels only the ones that clash", () => {
  const items = [
    { n: "haproxy", mac: "aa:bb:cc:00:00:01" },
    { n: "haproxy", mac: "aa:bb:cc:00:00:02" },
    { n: "printer", mac: "aa:bb:cc:00:00:03" },
  ];
  const l = distinct(items, (i) => i.n, (i) => i.mac);
  expect(items.map(l)).toEqual(["haproxy (…00:01)", "haproxy (…00:02)", "printer"]);
});
