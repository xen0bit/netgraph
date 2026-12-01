import { expect, test } from "bun:test";
import golden from "./testdata/qr_golden.json";
import large from "./testdata/qr_golden_large.json";
import { qrMatrix } from "./qr.js";

// Codes from another encoder (python-qrcode, each mask forced): a code a
// phone can't read is a link nobody can open.
test("small codes match another encoder", () => {
  const codes = (golden as unknown as { codes: Array<{ text: string; mask: number; version: number; rows: string[] }> }).codes;
  expect(codes.length).toBeGreaterThan(5);
  for (const c of codes) {
    const rows = qrMatrix(c.text, c.mask)!.map((r) => r.map((d) => (d ? "1" : "0")).join(""));
    expect(rows, `${c.text} mask ${c.mask}`).toEqual(c.rows);
  }
});

test("large codes (versions 11 to 40) match, as hex rows", () => {
  const codes = (large as unknown as { codes: Array<{ text: string; mask: number; version: number; min_version: number; rows: string[] }> }).codes;
  expect(codes.length).toBeGreaterThan(5);
  for (const c of codes) {
    const rows = qrMatrix(c.text, c.mask, c.min_version)!.map((r) => {
      const bits = r.map((d) => (d ? "1" : "0")).join("") + "000".slice(0, (4 - (r.length % 4)) % 4);
      let h = "";
      for (let i = 0; i < bits.length; i += 4) h += parseInt(bits.slice(i, i + 4), 2).toString(16);
      return h;
    });
    expect(rows, `version ${c.version} mask ${c.mask}`).toEqual(c.rows);
  }
});

test("text too long for a code gets none", () => {
  expect(qrMatrix("x".repeat(5000))).toBeNull();
});
