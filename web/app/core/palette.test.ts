import { expect, test } from "bun:test";
import { fuzzy, parseWhen } from "./palette";

// The palette's time reading, against a fixed clock (a Wednesday).
test("times typed in words", () => {
  const now = new Date(2026, 9, 28, 16, 30).getTime();
  const f = (ms: number) => {
    const d = new Date(ms);
    return `${d.getMonth() + 1}/${d.getDate()} ${d.getHours()}:${d.getMinutes()}`;
  };
  const got = ["yesterday 3pm", "today 09:00", "3pm", "5pm", "2 hours ago", "last 24h", "90m", "monday", "tuesday at 12am", "2026-10-25 14:00", "2026-10-25", "2026-02-30", "hello", "15", "alice-iphone", "25:00", "13pm"].map((q) => {
    const w = parseWhen(q, now);
    return `${q}=${w ? f(w.to - (w.span === 3600000 ? 1800000 : 0)) + (w.span === 3600000 ? "" : ` span ${w.span / 3600000}h`) + (w.live ? " live" : "") : "none"}`;
  });
  expect(got).toEqual([
    "yesterday 3pm=10/27 15:0",
    "today 09:00=10/28 9:0",
    "3pm=10/28 15:0",
    "5pm=10/27 17:0",
    "2 hours ago=10/28 14:30",
    "last 24h=10/28 16:30 span 24h live",
    "90m=10/28 16:30 span 1.5h live",
    "monday=10/27 0:0 span 24h",
    "tuesday at 12am=10/27 0:0",
    "2026-10-25 14:00=10/25 14:0",
    "2026-10-25=10/26 0:0 span 24h",
    "2026-02-30=none",
    "hello=none",
    "15=none",
    "alice-iphone=none",
    "25:00=none",
    "13pm=none",
  ]);
});

test("fuzzy matching prefers starts of words", () => {
  expect(fuzzy("gd", "Go to Devices")).toBeGreaterThan(fuzzy("gd", "Ignored"));
  expect(fuzzy("xyz", "Go to Devices")).toBe(0);
});
