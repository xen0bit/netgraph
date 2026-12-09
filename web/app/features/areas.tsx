// Which views are drawn in this UI, by area and view id.
import { Connections } from "./activity/Connections";
import { Destinations } from "./activity/Destinations";
import { DNS } from "./activity/DNS";
import { Facts } from "./activity/Facts";
import type { Views } from "./AreaPage";
import { Home } from "./home/Home";
import { Settings } from "./settings/Settings";
import { Airspace, Networks } from "./wireless/Wireless";
import { Live } from "./activity/Live";
import { Internet } from "./activity/Internet";
import { Confirm, Passport, PresenceView } from "./devices/More";
import type { ComponentType } from "preact";
import { Machines } from "./fleet/Machines";
import { MachinePage } from "./fleet/Machine";
import { EdgePage, Edges } from "./fleet/Edges";
import { ListenerEditor } from "./fleet/Listeners";
import { Agents, Sensors } from "./fleet/Sensors";
import { Sites } from "./fleet/Sites";
import { AllListeners } from "./vpn/AllListeners";
import { Sessions } from "./vpn/Sessions";
import { Users } from "./vpn/Users";
import { Builder } from "./rules/Builder";
import { Blocklists, Decisions, Profiles, Saved } from "./rules/Lists";
import { DNSRules } from "./rules/DNSRules";
import { Devices } from "./devices/Devices";
import { Assets } from "./devices/Assets";
import { Programs } from "./devices/Programs";
import { MapView } from "./map/MapView";
import { Anomalies, Inbox, Incidents, Insights } from "./findings/Findings";

export const built: Record<string, Views> = {
  map: { "": MapView },
  home: { "": Home },
  fleet: { "": Machines, edges: Edges, sensors: Sensors, agents: Agents, sites: Sites },
  vpn: { "": () => <Sessions />, users: Users, listeners: AllListeners },
  rules: { "": Builder, saved: Saved, blocklists: Blocklists, profiles: Profiles, decisions: Decisions, dns: DNSRules },
  findings: { "": Inbox, anomalies: Anomalies, incidents: Incidents, insights: Insights },
  activity: { "": Connections, destinations: Destinations, dns: DNS, facts: Facts, live: Live, internet: Internet },
  devices: { "": Devices, assets: Assets, programs: Programs, presence: PresenceView, confirm: Confirm, passport: Passport },
  wireless: { "": Networks, airspace: Airspace },
  settings: { "": Settings },
};

// Pages of one thing, by area and the path's second part: #/fleet/machines/<name>.
export const pages: Record<string, Record<string, ComponentType<{ name: string }>>> = {
  fleet: { machines: MachinePage, edges: EdgePage },
  vpn: { listeners: ({ name }) => <ListenerEditor edge={name} /> },
};
