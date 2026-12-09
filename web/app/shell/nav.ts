// The areas of the UI, grouped by what a person came to do. One table: the
// sidebar, the routes, the palette and the old UI's links all read it.
import type { Role } from "../core/auth";
import type { IconName } from "../ui/icons";

export interface Sub {
  id: string;
  label: string;
  // The first UI's tab for it, until this view is drawn here.
  classic?: string;
  // plain views don't answer for a window, in an area whose others do.
  plain?: boolean;
}

export interface Area {
  id: string;
  label: string;
  icon: IconName;
  // "end" areas sit at the foot of the sidebar.
  group: "" | "Observe" | "Investigate" | "Control" | "Infrastructure" | "end";
  subs: Sub[];
  // windowed areas show the time window and filter.
  windowed?: boolean;
  // role is the least role that sees the area at all.
  role?: Role;
  // primary areas stay in the phone's bottom bar; the rest go under More.
  primary?: boolean;
}

export const areas: Area[] = [
  { id: "home", label: "Home", icon: "home", group: "", primary: true, subs: [{ id: "", label: "Home", classic: "home" }] },
  { id: "map", label: "Map", icon: "map", group: "Observe", windowed: true, primary: true, subs: [{ id: "", label: "Map", classic: "graph" }] },
  {
    id: "activity",
    label: "Activity",
    icon: "activity",
    group: "Observe",
    windowed: true,
    primary: true,
    subs: [
      { id: "", label: "Connections", classic: "flows" },
      { id: "destinations", label: "Destinations", classic: "destinations" },
      { id: "dns", label: "DNS", classic: "dns" },
      { id: "live", label: "Live", classic: "pulse", plain: true },
      { id: "facts", label: "Facts", classic: "facts" },
      { id: "internet", label: "Internet", classic: "quality" },
    ],
  },
  {
    id: "devices",
    label: "Devices",
    icon: "devices",
    group: "Observe",
    windowed: true,
    subs: [
      { id: "", label: "Devices", classic: "devices" },
      { id: "assets", label: "Assets" },
      { id: "programs", label: "Programs", classic: "processes" },
      { id: "presence", label: "Presence", classic: "presence" },
      { id: "confirm", label: "To confirm", classic: "links", plain: true },
      { id: "passport", label: "Passport", classic: "passport", plain: true },
    ],
  },
  {
    id: "wireless",
    label: "Wireless",
    icon: "wireless",
    group: "Observe",
    windowed: true,
    subs: [
      { id: "", label: "Networks", classic: "wifi" },
      { id: "airspace", label: "Airspace", classic: "airspace" },
    ],
  },
  {
    id: "findings",
    label: "Findings",
    icon: "findings",
    group: "Investigate",
    windowed: true,
    primary: true,
    subs: [
      { id: "", label: "Inbox", classic: "findings", plain: true },
      { id: "anomalies", label: "Anomalies", classic: "anomalies" },
      { id: "incidents", label: "Incidents", classic: "incidents", plain: true },
      { id: "insights", label: "Insights", classic: "insights" },
    ],
  },
  {
    id: "rules",
    label: "Rules",
    icon: "rules",
    group: "Control",
    windowed: true,
    subs: [
      { id: "", label: "Policy builder", classic: "policy" },
      { id: "saved", label: "Saved policies", classic: "manage", plain: true },
      { id: "blocklists", label: "Blocklists", classic: "manage", plain: true },
      { id: "profiles", label: "Profiles", classic: "manage", plain: true },
      { id: "decisions", label: "Decisions", classic: "manage" },
      { id: "dns", label: "DNS", classic: "settings", plain: true },
    ],
  },
  {
    id: "vpn",
    label: "VPN",
    icon: "vpn",
    group: "Control",
    windowed: true,
    subs: [
      { id: "", label: "Sessions", classic: "sessions" },
      { id: "users", label: "Users", classic: "vpnusers", plain: true },
      { id: "listeners", label: "Listeners", classic: "edges", plain: true },
    ],
  },
  {
    id: "fleet",
    label: "Fleet",
    icon: "fleet",
    group: "Infrastructure",
    subs: [
      { id: "", label: "Machines", classic: "clients" },
      { id: "edges", label: "Edges", classic: "edges" },
      { id: "sensors", label: "Sensors", classic: "sensors" },
      { id: "agents", label: "Agents", classic: "agents" },
      { id: "sites", label: "Sites" },
    ],
  },
  { id: "settings", label: "Settings", icon: "settings", group: "end", subs: [{ id: "", label: "Settings", classic: "settings" }] },
];

export function areaOf(path: string[]): { area: Area; sub: Sub } {
  const area = areas.find((a) => a.id === (path[0] ?? "home")) ?? areas[0]!;
  const sub = area.subs.find((s) => s.id === (path[1] ?? "")) ?? area.subs[0]!;
  return { area, sub };
}
