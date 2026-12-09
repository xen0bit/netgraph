# The web UI

netgraph's web UI lives in `web/app`. It's served by the server at `/`, from the
binary when built with `-tags embed_web`, or from `-web-dir web/dist`.

## Building

The UI is TypeScript and [Preact](https://preactjs.com) with
[signals](https://preactjs.com/guide/v10/signals/), bundled with [bun](https://bun.sh).
Its only runtime dependencies are `preact` and `@preact/signals`, pinned in
`web/bun.lock`.

```sh
make web.build    # web/dist, bundled by bun
make web.check    # tsc --strict and bun's unit tests (part of make lint)
make browser      # the browser journeys, both UIs
```

`web/build.ts` writes `index.html` naming the hashed bundle, a service worker
(`sw.js`) that lists exactly what was built, and `capsule.js`, the map and player
the server writes into every downloaded time capsule. Hashed files are served as
immutable, and the page with `no-cache`. Go builds without `embed_web` need no bun.

For a quick loop, run `netgraph serve -web-dir web/dist` and
`cd web && bun run build` after each change, then reload.

## Layout

```
web/app/
  main.tsx        mounts the shell
  capsule.ts      the time capsule's player, built on its own
  core/           no UI: api.ts (the one fetch), auth.ts (who is signed in),
                  route.ts (hash routes), workspace.ts (the window and filter),
                  live.ts (the server's live events), filters.ts, storage.ts,
                  prefs.ts, format.ts, privacy.js, palette.js
  map/            the map: a canvas that keeps its places (plain JavaScript)
  ui/             the design system's components
  shell/          the sidebar, the header, sign-in, keys, and nav.ts (the areas)
  workspace/      the window, timeline, filter and summary windowed areas share
  features/       one folder per area, and the panels and dialogs they share
  styles/         tokens.css, base.css, components.css, shell.css, workspace.css,
                  map.css, views.css
```

- **Routes** are `#/<area>/<view>/...?<query>`. Going somewhere is a history
  entry, so Back works. Changing the window or a filter replaces the entry instead.
  Links from the first UI (`#tab=..&from=..`) are rewritten to where the view
  lives now (`core/route.ts`, `legacyTabs`).
- **Areas** live in one table, `shell/nav.ts`. The sidebar, the phone's bottom
  bar, the palette and the first UI's links all read it. `features/areas.tsx`
  says which component draws each view, and which draws a page of one thing
  (`#/fleet/machines/<name>`, `#/fleet/edges/<name>`, `#/vpn/listeners/<edge>`).
- **What's open** beside a view is in the link too (`open=`): a device or a
  name (`device:…`, `domain:…`), a finding (`finding:N`), an incident
  (`incident:N`), a VPN session (`vpn:N`), a sensor or an agent.
- **Sites** (`core/sites.ts`). The window bar's switcher, shown once there are
  two sites, only edits the filter's `site:` term, so a link holds it and Back
  undoes it; there's no per-site map or route. A key outside the default site
  (`172.17.0.2@2`) is drawn with its site's name (`172.17.0.2 · branch`) by
  `showKey` and `hostPort`, while terms keep the key. Fleet → Sites adds and
  edits sites and places sensors, agents and machines at one.
- **Live.** `core/live.ts` holds one stream of the server's live events while
  anything listens: Live moves the window on `ingest`, the Pulse lists them,
  and Fleet and VPN pages ask again on `fleet` (a machine checked in, an edge
  confirmed, a session opened or ended).
- **Requests** go through `core/api.ts`. A read carries the window and filter on
  screen only when it asks (`window: true`). A 401 asks for a token once, and
  every request waiting on it shares the one prompt. A token that works is traded
  for a session cookie and not kept.
- **Roles.** Nothing a role decides is drawn until `/api/v1/me` has answered
  (`core/auth.ts`, `can()`). The server checks every request anyway.

## Windowed areas

Map, Activity, Devices, Wireless and Findings answer for a window of time. They
share one head (`web/app/workspace`):

- **The window.** Presets, the exact times, half a window back or on, zoom out,
  and Live or Refresh. A link with no `from`/`to` is Live, ending now.
- **The timeline.** The window's traffic: drag across it to zoom into a slice.
  Under it is everything the server holds: click or drag there to move the
  window.
- **The filter.** The server's grammar (`core/filters.ts`, held to
  `internal/model/testdata/filtertext.json`), with suggestions, chips and saved
  views.
- **The summary** of the window.

The window, the filter and a table's sort are all in the link: `from`, `to`,
`span`, `q` and `sort=<table>.<column>.<dir>`. Changing them replaces the
history entry, so Back leaves the view, not the last tweak. `core/useApi.ts`
asks again when any of them changes, and drops an answer that arrives after a
newer question.

Tables are `ui/DataTable`:
- sorting, on the server when the table is capped;
- "Load more";
- a column picker kept per table;
- CSV (formula-safe), JSON and "All CSV";
- a cell's term into or out of the filter;
- rows that open with a click or Enter;
- long tables drawn as they scroll near.

A row opens its details in a drawer (`open=` in the link); Escape closes it.

## Rules

`web/rules_test.go` checks these in every file under `web/app`:

- **Text only through JSX**, which escapes it. Hostnames, user agents and UPnP
  strings come from the LAN. There's no `innerHTML`, `dangerouslySetInnerHTML`,
  `insertAdjacentHTML`, `document.write` or `DOMParser`.
- **No code from strings**: no `eval`, no `new Function`, and no string given to
  `setTimeout`.
- **The app's own dialogs only.** Ask with `confirm()` and `prompt()` from
  `ui/Dialog`, never the browser's.
- **No inline styles.** The CSP (`style-src 'self'`) refuses them. Use a
  class, or set a ref's `.style`.
- **Storage only through `core/storage.ts`**, under the first UI's key names, so
  preferences carry over.

## Design

`styles/tokens.css` holds every colour, size and shadow. Colours are
`light-dark()` pairs, so one set serves both themes. The theme follows the system
unless a person picked one (`data-theme` on the root). Nothing outside
`tokens.css` names a colour.

- **Status** is never colour alone: a `Badge` pairs its tone with words, and with
  an icon when `icon` is set.
- **Icon-only buttons** are `IconButton`, whose `label` is required: it is the
  button's accessible name.
- **Forms** run their action through `useAction`, and say how it went with
  `Said`: working, done, or the server's error.
- **Phones.** Under 760 px the sidebar becomes a bottom bar, with the primary
  areas and More, and controls grow to touch size.

`#/dev/ui` shows every component in each state. It's not in the nav: open it
to review a change in light and dark, and at a phone's width.

## Hooks for tests

Browser tests select by stable IDs and `data-` attributes rather than by
classes:
- `#status` (starts "updated" once a request succeeded);
- `#token-dialog` and `#token-input`;
- `#input-dialog`, `#input-dialog-value` and `#input-dialog-ok`;
- `.sidebar a.nav-link[data-area]`;
- `[role=tab][data-tab]`;
- `[data-sign-out]`;
- `.who .badge` (the role);
- `#t-<table>` and `#tt-<table>` (a table and its tools);
- `tbody tr[data-i]`, `thead button.sort[data-col]`, `[data-csv]`, `[data-term]`;
- `#filter`, `#filter-suggest`, `#filter-chips`;
- `#live`, `#refresh`, `#back`, `.presets button[data-span]`;
- `#summary`;
- `#panel`, `#panel-body` (a row's details).

Keep these working, or change the tests with them.
