import { go, route } from "../core/route";
import { Callout, EmptyState } from "../ui/Card";
import { Page } from "../ui/Page";
import { TabPanel, Tabs } from "../ui/Tabs";
import type { Area, Sub } from "../shell/nav";

// Placeholder stands in for a view not yet drawn in this UI: it says so, and
// links to the same view in the current one.
export function Placeholder({ area, sub, denied }: { area: Area; sub: Sub; denied?: boolean }) {
  const q = new URLSearchParams(route.value.query);
  if (sub.classic) q.set("tab", sub.classic);
  q.delete("kind");
  const tabs =
    area.subs.length > 1 ? (
      <Tabs idPrefix={`v-${area.id}`} label={`Views in ${area.label}`} items={area.subs.map((s) => ({ id: s.id || "_", label: s.label }))} selected={sub.id || "_"} onSelect={(id) => go(id === "_" ? [area.id] : [area.id, id])} />
    ) : undefined;
  return (
    <Page title={area.label} tabs={tabs} id={`view-${area.id}`}>
      <TabPanel idPrefix={`v-${area.id}`} selected={sub.id || "_"}>
        {denied ? (
          <Callout tone="warn" title="Not for this sign-in">
            Your role can't see this area.
          </Callout>
        ) : (
          <EmptyState title={`${sub.label} isn't in the new UI yet`} action={<a class="btn btn-primary btn-md" href={`../#${q}`}>Open it in the current UI</a>}>
            This part of netgraph is being rebuilt. Everything still works in the current UI.
          </EmptyState>
        )}
      </TabPanel>
    </Page>
  );
}
