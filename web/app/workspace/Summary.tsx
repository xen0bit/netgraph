// The window in a line: devices, connections, lookups, bytes, and the anomaly
// checks' count. Each part draws when its answer arrives; the checks can take
// far longer than the rest.
import { bytes } from "../core/format";
import { go } from "../core/route";
import { useApi } from "../core/useApi";
import { Badge } from "../ui/Badge";

interface Sum {
  devices: number;
  flows: number;
  inbound?: number;
  peak_connections?: number;
  dns_queries: number;
  domains: number;
  bytes_in: number;
  bytes_out: number;
  precision?: string;
}
interface Report {
  anomalies?: Array<{ severity: string }>;
  learning?: boolean;
}

export function Summary() {
  const s = useApi<Sum>("summary", { window: true }).data;
  const rep = useApi<Report>("anomalies", { window: true }).data;
  const as = rep?.anomalies ?? [];
  const top = (["high", "medium", "low"] as const).find((sev) => as.some((a) => a.severity === sev));
  if (!s) return <div id="summary" class="summary" aria-live="polite" />;
  return (
    <div id="summary" class="summary" aria-live="polite">
      {as.length > 0 ? (
        <a
          href="#/findings/anomalies"
          onClick={(e) => {
            e.preventDefault();
            go(["findings", "anomalies"]);
          }}
        >
          <Badge tone={top === "high" ? "err" : top === "medium" ? "warn" : "info"} icon>
            {as.length} {as.length === 1 ? "anomaly" : "anomalies"}
          </Badge>
        </a>
      ) : rep?.learning ? (
        <span class="muted" title="Checks that compare with history start a day after the first sensor reported">
          learning the network
        </span>
      ) : null}
      <span>
        <b>{s.devices}</b> devices
      </span>
      <span title="Connections in the window; inbound ones were opened from outside to a device here">
        <b>{s.flows}</b> connections
        {s.inbound ? (
          <>
            {" "}
            (<b>{s.inbound}</b> inbound)
          </>
        ) : null}
        {s.precision !== "hour" && s.peak_connections !== undefined && (
          <>
            , peak <b>{s.peak_connections}</b> open
          </>
        )}
      </span>
      <span>
        <b>{s.dns_queries}</b> lookups of <b>{s.domains}</b> names
      </span>
      <span title="Bytes sent and received by the devices here">
        sent <b>{bytes(s.bytes_out)}</b> · received <b>{bytes(s.bytes_in)}</b>
      </span>
      {s.precision === "hour" && (
        <span class="muted" title="Older than raw retention: answered from hourly rollups">
          hourly precision
        </span>
      )}
    </div>
  );
}
