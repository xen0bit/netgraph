# The web UI

netgraph's web UI is being rebuilt in `web/app`, beside the first one in `web/src`.
Until it has everything, it is served at `/next/` and each area it doesn't draw yet
links to the same view in the first UI. When it has everything, it moves to `/`, and
`web/src` goes.

## Building

The UI is TypeScript and [Preact](https://preactjs.com) with
[signals](https://preactjs.com/guide/v10/signals/), bundled with [bun](https://bun.sh).
Its only runtime dependencies are `preact` and `@preact/signals`, pinned in
`web/bun.lock`.

```sh
make web.build    # web/dist: the first UI as it is, and web/dist/next bundled by bun
make web.check    # tsc --strict and bun's unit tests (part of make lint)
make browser      # the browser journeys, both UIs
```

`web/build.ts` writes `index.html` naming the hashed bundle, and a service worker
(`sw.js`) that lists exactly what was built. Hashed files are served as immutable,
and the page with `no-cache`. Go builds without `embed_web` need no bun.

For a quick loop, run `netgraph serve -web-dir web/dist` and
`cd web && bun run build` after each change, then reload `/next/`.

## Layout

```
web/app/
  main.tsx        mounts the shell
  core/           no UI: api.ts (the one fetch), auth.ts (who is signed in),
                  route.ts (hash routes), storage.ts, prefs.ts, format.ts
  ui/             the design system's components
  shell/          the sidebar, the header, sign-in, and nav.ts (the areas)
  features/       one folder per area
  styles/         tokens.css, base.css, components.css, shell.css
```

- **Routes** are `#/<area>/<view>/...?<query>`. Going somewhere is a history
  entry, so Back works. Changing the window or a filter replaces the entry instead.
  Links from the first UI (`#tab=..&from=..`) are rewritten to where the view
  lives now (`core/route.ts`, `legacyTabs`).
- **Areas** live in one table, `shell/nav.ts`. The sidebar, the phone's bottom
  bar, the routes and the first UI's links all read it.
- **Requests** go through `core/api.ts`. A read carries the window and filter on
  screen only when it asks (`window: true`). A 401 asks for a token once, and
  every request waiting on it shares the one prompt. A token that works is traded
  for a session cookie and not kept.
- **Roles.** Nothing a role decides is drawn until `/api/v1/me` has answered
  (`core/auth.ts`, `can()`). The server checks every request anyway.

## Rules

`web/rules_test.go` checks these in every file under `web/app`:

- **Text only through JSX**, which escapes it. Hostnames, user agents and UPnP
  strings come from the LAN. There's no `innerHTML`, `dangerouslySetInnerHTML`,
  `insertAdjacentHTML`, `document.write` or `DOMParser`.
- **No code from strings**: no `eval`, no `new Function`, and no string given to
  `setTimeout`.
- **The app's own dialogs only.** Ask with `confirm()` and `prompt()` from
  `ui/Dialog`, never the browser's.
- **No inline styles.** The CSP refuses them. Use a class, or set a ref's
  `.style`.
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
- `.who .badge` (the role).

Keep these working, or change the tests with them.
