import { go } from "../core/route";
import { Button } from "../ui/Button";
import { Callout, EmptyState } from "../ui/Card";
import { Page } from "../ui/Page";
import type { Area, Sub } from "../shell/nav";

// Placeholder is what a link to nothing, or to an area this sign-in can't
// see, draws: a way back rather than a blank page.
export function Placeholder({ area, sub, denied }: { area: Area; sub: Sub; denied?: boolean }) {
  return (
    <Page title={area.label} id={`view-${area.id}`}>
      {denied ? (
        <Callout tone="warn" title="Not for this sign-in">
          Your role can't see this area.
        </Callout>
      ) : (
        <EmptyState title={`Nothing here: ${sub.label}`} action={<Button onClick={() => go(["home"])}>Home</Button>} />
      )}
    </Page>
  );
}
