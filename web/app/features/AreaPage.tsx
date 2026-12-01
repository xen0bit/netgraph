// AreaPage draws an area: its views as tabs, the one the route names, and a
// row's details when one is open. A view not built here yet is a Placeholder.
import type { ComponentType } from "preact";
import { go, route, setQuery } from "../core/route";
import type { Area, Sub } from "../shell/nav";
import { Page } from "../ui/Page";
import { TabPanel, Tabs } from "../ui/Tabs";
import { Details } from "./Details";
import { Placeholder } from "./Placeholder";

export type Views = Record<string, ComponentType>;

export function AreaPage({ area, sub, views }: { area: Area; sub: Sub; views: Views }) {
  const View = views[sub.id];
  if (!View) return <Placeholder area={area} sub={sub} />;
  const keep = new URLSearchParams(route.value.query);
  keep.delete("open");
  keep.delete("sort");
  const tabs =
    area.subs.length > 1 ? (
      <Tabs idPrefix={`v-${area.id}`} label={`Views in ${area.label}`} items={area.subs.map((s) => ({ id: s.id || "_", label: s.label }))} selected={sub.id || "_"} onSelect={(id) => go(id === "_" ? [area.id] : [area.id, id], keep)} />
    ) : undefined;
  const open = route.value.query.get("open");
  return (
    <div class={`area-with-drawer${open ? " has-drawer" : ""}`}>
      <Page title={area.label} tabs={tabs} id={`view-${area.id}`}>
        <TabPanel idPrefix={`v-${area.id}`} selected={sub.id || "_"}>
          <View />
        </TabPanel>
      </Page>
      {open && <Details id={open} onClose={() => setQuery({ open: null })} />}
    </div>
  );
}
