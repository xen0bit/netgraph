// The design system on one page (#/dev/ui): every component in each state, to
// review the look in light and dark and at a phone's width. Not in the nav.
import { useState } from "preact/hooks";
import { Badge } from "../../ui/Badge";
import { Button, IconButton } from "../../ui/Button";
import { Callout, Card, EmptyState, Stat } from "../../ui/Card";
import { CodeBlock } from "../../ui/Code";
import { confirm, prompt } from "../../ui/Dialog";
import { Field } from "../../ui/Field";
import { Page } from "../../ui/Page";
import { Said } from "../../ui/Said";
import { TabPanel, Tabs } from "../../ui/Tabs";
import { toast } from "../../ui/Toast";
import { useAction } from "../../ui/action";

export function Kitchen() {
  const [tab, setTab] = useState("one");
  const [answer, setAnswer] = useState("");
  const [state, run] = useAction(async (fail: boolean) => {
    await new Promise((r) => setTimeout(r, 400));
    if (fail) throw new Error("the server said no");
    return "Saved.";
  });
  return (
    <Page title="Design system" subtitle="Every component, in each state" actions={<Button variant="primary" icon="plus">Primary action</Button>} id="view-kitchen">
      <div class="grid-2">
        <Card title="Buttons">
          <div class="row">
            <Button variant="primary">Primary</Button>
            <Button>Secondary</Button>
            <Button variant="ghost">Ghost</Button>
            <Button variant="danger">Danger</Button>
            <Button disabled>Disabled</Button>
            <Button size="sm" icon="copy">
              Small
            </Button>
            <IconButton icon="settings" label="Settings" />
          </div>
        </Card>
        <Card title="Badges and status">
          <div class="row">
            <Badge>neutral</Badge>
            <Badge tone="ok" icon>
              running
            </Badge>
            <Badge tone="warn" icon>
              quiet
            </Badge>
            <Badge tone="err" icon>
              failing
            </Badge>
            <Badge tone="info">info</Badge>
            <Badge tone="accent">accent</Badge>
          </div>
          <div class="stats">
            <Stat label="Devices" value="42" />
            <Stat label="Findings" value="3" tone="warn" />
            <Stat label="Edges down" value="1" tone="err" />
            <Stat label="Clients" value="7" tone="ok" />
          </div>
        </Card>
        <Card title="Form">
          <form
            class="form"
            onSubmit={(e) => {
              e.preventDefault();
              void run(false);
            }}
          >
            <Field label="Name" hint="Letters, digits, '.', '_' and '-'">
              {(id, d) => <input id={id} class="input" aria-describedby={d} placeholder="laptop" />}
            </Field>
            <Field label="Protocol">
              {(id) => (
                <select id={id} class="input">
                  <option>AnyConnect</option>
                  <option>WireGuard</option>
                </select>
              )}
            </Field>
            <Field label="Endpoint" error="Not a host:port">
              {(id, d) => <input id={id} class="input" aria-describedby={d} aria-invalid="true" value="vpn.example" />}
            </Field>
            <label class="check">
              <input type="checkbox" checked /> Managed clients
            </label>
            <div class="row">
              <Button variant="primary" type="submit" disabled={state.pending}>
                Save
              </Button>
              <Button onClick={() => void run(true)}>Save and fail</Button>
              <Said state={state} />
            </div>
          </form>
        </Card>
        <Card title="Dialogs and toasts">
          <div class="row">
            <Button onClick={async () => setAnswer((await confirm("Forget laptop?", { body: "Its credential stops working at once.", ok: "Forget", danger: true })) ? "forgot" : "kept")}>Confirm</Button>
            <Button onClick={async () => setAnswer((await prompt("Rename", { label: "Name", value: "laptop" })) ?? "cancelled")}>Prompt</Button>
            <Button onClick={() => toast("Saved.", "ok")}>Toast</Button>
            <Button onClick={() => toast("The edge didn't confirm the new version.", "err")}>Error toast</Button>
            <span class="muted">{answer}</span>
          </div>
        </Card>
        <Card title="Callouts">
          <Callout tone="info" title="Heads up">
            The client hears of this in a few seconds.
          </Callout>
          <Callout tone="warn">No Wi-Fi keys are configured.</Callout>
          <Callout tone="err" title="Couldn't sign">
            The edge key file isn't readable.
          </Callout>
          <Callout tone="ok">The edge confirmed version 12.</Callout>
        </Card>
        <Card title="Code">
          <CodeBlock label="Linux and macOS" text="curl -fsSL https://netgraph.example/e/AbC123/install.sh | sh" />
        </Card>
        <Card title="Tabs">
          <Tabs
            idPrefix="k"
            label="Example"
            selected={tab}
            onSelect={setTab}
            items={[
              { id: "one", label: "Sessions", count: 3 },
              { id: "two", label: "Users" },
              { id: "three", label: "Listeners" },
            ]}
          />
          <TabPanel idPrefix="k" selected={tab}>
            <p>Panel: {tab}</p>
          </TabPanel>
        </Card>
        <Card title="Empty">
          <EmptyState title="No machines yet" action={<Button variant="primary" icon="plus">Add a machine</Button>}>
            A machine runs netgraph-client, and the roles you give it.
          </EmptyState>
        </Card>
      </div>
    </Page>
  );
}
