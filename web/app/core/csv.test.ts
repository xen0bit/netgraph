import { expect, test } from "bun:test";
import { csvCell, toCSV } from "./csv";

test("a hostname that reads as a formula is defused", () => {
  expect(csvCell("name", "=HYPERLINK(\"x\")")).toBe(`"'=HYPERLINK(""x"")"`);
  expect(csvCell("name", " +cmd")).toBe("' +cmd");
  expect(csvCell("name", "-1")).toBe("'-1");
  expect(csvCell("bytes", -1)).toBe("-1");
});

test("rows, every field, times as times", () => {
  expect(toCSV([{ a: 1, ts: 0 }, { a: 2, b: ["x", "y"], first_seen: 1700000000000 }])).toBe(
    "a,ts,b,first_seen\r\n1,0,,\r\n2,,x; y,2023-11-14T22:13:20.000Z\r\n",
  );
});
