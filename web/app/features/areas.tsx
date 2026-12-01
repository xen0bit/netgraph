// Which views are drawn in this UI, by area and view id.
import { Connections } from "./activity/Connections";
import { Destinations } from "./activity/Destinations";
import { DNS } from "./activity/DNS";
import { Facts } from "./activity/Facts";
import type { Views } from "./AreaPage";
import { Devices } from "./devices/Devices";
import { Programs } from "./devices/Programs";

export const built: Record<string, Views> = {
  activity: { "": Connections, destinations: Destinations, dns: DNS, facts: Facts },
  devices: { "": Devices, programs: Programs },
};
