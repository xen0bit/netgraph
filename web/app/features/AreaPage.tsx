// AreaPage draws an area: its views as tabs, the one the route names, and a
// row's details when one is open. A view not built here yet is a Placeholder.
import type { ComponentType } from "preact";
import { carried, go, route } from "../core/route";
import type { Area, Sub } from "../shell/nav";
import { Page } from "../ui/Page";
import { Button } from "../ui/Button";
import { openWhatIf } from "./dialogs/dialogs";
import { TabPanel, Tabs } from "../ui/Tabs";
import { Panel } from "./entity/Entity";
import { openEdge } from "./map/state";
import { Placeholder } from "./Placeholder";

export type Views = Record<string, ComponentType>;

export function AreaPage({ area, sub, views }: { area: Area; sub: Sub; views: Views }) {
  const View = views[sub.id];
  if (!View) return <Placeholder area={area} sub={sub} />;
  const keep = carried(route.value.query);
  const tabs =
    area.subs.length > 1 ? (
      <Tabs idPrefix={`v-${area.id}`} label={`Views in ${area.label}`} items={area.subs.map((s) => ({ id: s.id || "_", label: s.label }))} selected={sub.id || "_"} onSelect={(id) => go(id === "_" ? [area.id] : [area.id, id], keep)} />
    ) : undefined;
  const open = route.value.query.get("open") || openEdge.value;
  return (
    <div class={`area-with-drawer${open ? " has-drawer" : ""}`}>
      <Page
        title={area.label}
        tabs={tabs}
        id={`view-${area.id}`}
        actions={
          area.id === "rules" ? (
            <Button id="whatif-open" title="Test a proposed policy against observed traffic" onClick={() => openWhatIf()}>
              What-if
            </Button>
          ) : undefined
        }
      >
        <TabPanel idPrefix={`v-${area.id}`} selected={sub.id || "_"}>
          <View />
        </TabPanel>
      </Page>
      {open && <Panel />}
    </div>
  );
}
