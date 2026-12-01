// VPN users: people who may log in to listeners that take their users from
// here. Only a bcrypt verifier is kept, so a password is typed once and never
// shown; a change reaches every edge that refers to users as a new version.
import { useState } from "preact/hooks";
import { api } from "../../core/api";
import { can } from "../../core/auth";
import { stamp } from "../../core/format";
import { useApi } from "../../core/useApi";
import { Badge } from "../../ui/Badge";
import { Button } from "../../ui/Button";
import { Card, EmptyState } from "../../ui/Card";
import { confirm } from "../../ui/Dialog";
import { Said } from "../../ui/Said";
import { useAction } from "../../ui/action";

interface User {
  name: string;
  groups?: string[];
  disabled?: boolean;
  updated: string;
}

const resigned = (r: { resigned?: string[] } | null) => (r?.resigned?.length ? ` Re-signed for ${r.resigned.join(", ")}.` : "");

export function Users() {
  const us = useApi<User[]>("vpn/users");
  const admin = can("admin");
  const [f, setF] = useState({ name: "", password: "", groups: "" });
  const [state, run] = useAction(async (fn: () => Promise<string>) => {
    const said = await fn();
    us.reload();
    return said;
  });
  return (
    <div id="vpnusers-body" class="stack">
      <p class="muted">
        People who may log in to listeners that take their users from here (<code>"users_from": ["group:remote"]</code>), on AnyConnect, GlobalProtect, Fortinet, Ivanti and Cisco. An access rule may name <code>group:NAME</code>.
      </p>
      {(us.data ?? []).length ? (
        <table class="data vpn-users">
          <thead>
            <tr>
              <th>User</th>
              <th>Groups</th>
              <th>Changed</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {us.data!.map((u) => (
              <tr key={u.name}>
                <td>
                  <b>{u.name}</b> {u.disabled && <Badge tone="warn">Disabled</Badge>}
                </td>
                <td>
                  <div class="badges">
                    {(u.groups ?? []).map((g) => (
                      <Badge key={g}>{g}</Badge>
                    ))}
                  </div>
                </td>
                <td>{stamp(Date.parse(u.updated))}</td>
                <td class="row nowrap">
                  {admin && (
                    <>
                      <Button
                        size="sm"
                        data-vpnuser-toggle={u.name}
                        onClick={() =>
                          void run(async () => {
                            const r = await api.put<{ resigned?: string[] }>(`vpn/users/${encodeURIComponent(u.name)}`, { groups: u.groups ?? [], disabled: !u.disabled });
                            return `${u.disabled ? "Enabled" : "Disabled"} ${u.name}.${resigned(r)}`;
                          })
                        }
                      >
                        {u.disabled ? "Enable" : "Disable"}
                      </Button>
                      <Button
                        size="sm"
                        data-vpnuser-delete={u.name}
                        onClick={async () => {
                          if (!(await confirm(`Delete ${u.name}?`, { body: "They can't log in to any listener that takes its users from here.", ok: "Delete", danger: true }))) return;
                          void run(async () => `Deleted ${u.name}.${resigned(await api.del(`vpn/users/${encodeURIComponent(u.name)}`))}`);
                        }}
                      >
                        Delete
                      </Button>
                    </>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      ) : (
        us.data && <EmptyState title="No VPN users yet">Add one below, then name their group in a listener's “Users from the server”.</EmptyState>
      )}
      {admin && (
        <Card title="Add or change a user">
          <form
            class="row"
            data-vpnuser-form
            onSubmit={(e) => {
              e.preventDefault();
              void run(async () => {
                const body: Record<string, unknown> = { groups: f.groups.split(",").map((g) => g.trim()).filter(Boolean) };
                if (f.password) body.password = f.password;
                const r = await api.put<{ resigned?: string[] }>(`vpn/users/${encodeURIComponent(f.name.trim())}`, body);
                setF({ name: "", password: "", groups: "" });
                return `Saved ${f.name.trim()}.${resigned(r)}`;
              });
            }}
          >
            <input name="name" class="input" required pattern="[A-Za-z0-9][A-Za-z0-9._@+\-]{0,63}" autoComplete="off" aria-label="User" placeholder="carol" value={f.name} onInput={(e) => setF({ ...f, name: e.currentTarget.value })} />
            <input name="password" class="input" type="password" minLength={8} maxLength={72} autoComplete="new-password" aria-label="Password" placeholder="password (unchanged if empty)" value={f.password} onInput={(e) => setF({ ...f, password: e.currentTarget.value })} />
            <input name="groups" class="input grow" autoComplete="off" aria-label="Groups" placeholder="remote, engineering" value={f.groups} onInput={(e) => setF({ ...f, groups: e.currentTarget.value })} />
            <Button type="submit" variant="primary">
              Save user
            </Button>
          </form>
        </Card>
      )}
      <Said state={state} id="edge-said" />
    </div>
  );
}
