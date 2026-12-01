// What a simulated policy would do in the window.
export interface ImpactLine {
  device_name?: string;
  destination?: string;
  port?: string;
  reason?: string;
  rule?: string;
}
export interface ImpactResult {
  summary?: { connections?: number; blocked?: number; essential?: number; lookups?: number; unknown?: number; unchanged?: number };
  essential?: ImpactLine[];
  blocked?: ImpactLine[];
  unknown?: ImpactLine[];
  gaps?: string[];
}

function Lines({ list }: { list: ImpactLine[] }) {
  return (
    <ul class="tight">
      {list.map((x, i) => (
        <li key={i}>
          <b>{x.device_name || "unknown device"}</b> → {x.destination || "?"} <span class="mono">{x.port}</span>{" "}
          <span class="muted">
            {x.reason}
            {x.rule ? ` (${x.rule})` : ""}
          </span>
        </li>
      ))}
    </ul>
  );
}

export function Impact({ r }: { r: ImpactResult }) {
  const s = r.summary ?? {};
  return (
    <div class="impact">
      <p>
        <b>{s.blocked ?? 0}</b> blocked (<b>{s.essential ?? 0}</b> essential), <b>{s.lookups ?? 0}</b> lookups blocked, <b>{s.unknown ?? 0}</b> unknown, <b>{s.unchanged ?? 0}</b> unchanged.
      </p>
      {!!r.essential?.length && (
        <>
          <h4>Essential dependencies</h4>
          <Lines list={r.essential} />
        </>
      )}
      {!!r.blocked?.length && (
        <>
          <h4>Would be blocked</h4>
          <Lines list={r.blocked.slice(0, 100)} />
        </>
      )}
      {!!r.unknown?.length && (
        <>
          <h4>Unknown</h4>
          <Lines list={r.unknown.slice(0, 50)} />
        </>
      )}
      {(r.gaps ?? []).map((g) => (
        <p key={g} class="muted">
          gap: {g}
        </p>
      ))}
    </div>
  );
}
