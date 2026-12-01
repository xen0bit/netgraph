import { describe, expect, test } from "bun:test";
import { areas } from "../shell/nav";
import { format, legacyTabs, parse } from "./route";

describe("routes", () => {
  test("a path and its query round-trip", () => {
    const r = parse("#/fleet/machines/my%20box?from=-1h&q=port%3A443");
    expect(r.path).toEqual(["fleet", "machines", "my box"]);
    expect(r.query.get("q")).toBe("port:443");
    expect(parse(format(r))).toEqual(r);
  });

  test("no hash is home", () => {
    expect(parse("").path).toEqual([]);
    expect(parse("#/").path).toEqual([]);
  });

  test("a bad escape is kept, not thrown", () => {
    expect(parse("#/devices/%E0%A4%A").path).toEqual(["devices", "%E0%A4%A"]);
  });

  // Links from the first UI still lead where they did.
  test("first-UI links", () => {
    expect(parse("#tab=clients").path).toEqual(["fleet"]);
    expect(parse("#tab=flows&from=2026-11-01T00:00:00Z&to=2026-11-02T00:00:00Z&q=port:443&sort=bytes").path).toEqual(["activity"]);
    const r = parse("#tab=flows&from=a&to=b&q=port:443&sort=bytes&junk=1");
    expect([...r.query.keys()].sort()).toEqual(["from", "q", "sort", "to"]);
    expect(parse("#from=a&to=b&open=device:aa").path).toEqual(["map"]);
    expect(parse("#tab=sensors").path).toEqual(["fleet", "sensors"]);
    expect(parse("#tab=nonsense").path).toEqual(["home"]);
  });

  // Every first-UI tab names an area and view this UI has.
  test("every first-UI tab leads somewhere real", () => {
    for (const [tab, path] of Object.entries(legacyTabs)) {
      const area = areas.find((a) => a.id === path[0]);
      expect(area, tab).toBeDefined();
      if (path[1]) expect(area!.subs.some((s) => s.id === path[1]), tab).toBe(true);
    }
  });
});
