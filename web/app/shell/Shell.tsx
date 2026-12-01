import { signal } from "@preact/signals";
import { useEffect, useState } from "preact/hooks";
import { api, busy, needsSignIn, signOut, updated } from "../core/api";
import { can, me } from "../core/auth";
import { clock } from "../core/format";
import { navMode, theme } from "../core/prefs";
import { carried, go, route } from "../core/route";
import { Kitchen } from "../features/dev/Kitchen";
import { AreaPage } from "../features/AreaPage";
import { built, pages } from "../features/areas";
import { Placeholder } from "../features/Placeholder";
import { Workspace } from "../workspace/Workspace";
import { newFindings, pollFindingCount } from "../features/findings/Findings";
import { AskDialog, openAsk } from "../features/command/Ask";
import { Palette, togglePalette } from "../features/command/Palette";
import { Search } from "../features/command/Search";
import { privacyOn } from "../features/settings/privacy";
import { useKeys } from "./keys";
import { Button, IconButton } from "../ui/Button";
import { AskHost } from "../ui/Dialog";
import { MenuHost } from "../ui/Menu";
import { Dialogs } from "../features/dialogs/dialogs";
import { AutopsyDialog } from "../features/entity/Autopsy";
import { Icon } from "../ui/icons";
import { ToastHost } from "../ui/Toast";
import { type Area, areaOf, areas } from "./nav";
import { SignIn } from "./SignIn";

const version = signal<string>("");

function href(path: string[]): string {
  const q = carried(route.value.query).toString();
  return `#/${path.map(encodeURIComponent).join("/")}${q ? `?${q}` : ""}`;
}

function NavLink({ a, current, onPick }: { a: Area; current: boolean; onPick?: () => void }) {
  return (
    <a
      href={href([a.id])}
      class={`nav-link${current ? " current" : ""}`}
      data-area={a.id}
      aria-current={current ? "page" : undefined}
      title={navMode.value === "rail" ? a.label : undefined}
      onClick={onPick}
    >
      <Icon name={a.icon} />
      <span class="nav-label">{a.label}</span>
      {a.id === "findings" && newFindings.value > 0 && (
        <span id="findings-count" class="nav-count" title={`${newFindings.value} new`}>
          {newFindings.value > 99 ? "99+" : newFindings.value}
        </span>
      )}
    </a>
  );
}

// Wireless shows once a sensor has heard Wi-Fi: most networks never will.
const hasWifi = signal(false);

function visible(a: Area): boolean {
  if (a.id === "wireless" && !hasWifi.value && route.value.path[0] !== "wireless") return false;
  return !a.role || can(a.role);
}

function Sidebar({ current }: { current: string }) {
  const groups = [...new Set(areas.map((a) => a.group))].filter((g) => g !== "end");
  return (
    <nav class="sidebar" aria-label="Areas">
      <div class="brand">
        <span class="brand-dot" aria-hidden="true" />
        <span class="nav-label">netgraph</span>
      </div>
      <div class="nav-groups">
        {groups.map((g) => (
          <div class="nav-group" key={g || "top"}>
            {g && <div class="nav-group-label nav-label">{g}</div>}
            {areas
              .filter((a) => a.group === g && visible(a))
              .map((a) => (
                <NavLink key={a.id} a={a} current={a.id === current} />
              ))}
          </div>
        ))}
      </div>
      <div class="nav-group nav-end">
        {areas
          .filter((a) => a.group === "end" && visible(a))
          .map((a) => (
            <NavLink key={a.id} a={a} current={a.id === current} />
          ))}
      </div>
      <div class="sidebar-foot">
        <IconButton
          icon={navMode.value === "rail" ? "chevronRight" : "chevronLeft"}
          label={navMode.value === "rail" ? "Expand the sidebar" : "Collapse the sidebar"}
          onClick={() => (navMode.value = navMode.value === "rail" ? "full" : "rail")}
        />
      </div>
    </nav>
  );
}

// BottomBar is the sidebar on a phone: the primary areas, and the rest under More.
function BottomBar({ current }: { current: string }) {
  const [more, setMore] = useState(false);
  const primary = areas.filter((a) => a.primary && visible(a));
  const rest = areas.filter((a) => !a.primary && visible(a));
  return (
    <nav class="bottombar" aria-label="Areas">
      {primary.map((a) => (
        <NavLink key={a.id} a={a} current={a.id === current} />
      ))}
      <button type="button" class={`nav-link${more ? " current" : ""}`} aria-expanded={more} aria-controls="more-sheet" onClick={() => setMore(!more)}>
        <Icon name="more" />
        <span class="nav-label">More</span>
      </button>
      <div id="more-sheet" class="more-sheet" hidden={!more}>
        {rest.map((a) => (
          <NavLink key={a.id} a={a} current={a.id === current} onPick={() => setMore(false)} />
        ))}
      </div>
    </nav>
  );
}

const themeNext = { "": "light", light: "dark", dark: "" } as const;
const themeIcon = { "": "contrast", light: "sun", dark: "moon" } as const;
const themeSays = { "": "Theme: match the system", light: "Theme: light", dark: "Theme: dark" } as const;

function Header() {
  const m = me.value;
  return (
    <header class="topbar">
      <div class="topbar-left">
        <span class="topbar-brand">
          <span class="brand-dot" aria-hidden="true" />
          netgraph
        </span>
        <Search />
      </div>
      <div class="topbar-right">
        {privacyOn.value && (
          <Button id="privacy-off" size="sm" class="privacy-chip" title="Names and addresses are stand-ins. Click to turn off." onClick={() => (privacyOn.value = false)}>
            Privacy mode
          </Button>
        )}
        <Button id="palette-open" size="sm" variant="ghost" title="Commands, places and times (Ctrl+K)" aria-label="Open the command palette" onClick={() => togglePalette(true)}>
          <kbd>Ctrl K</kbd>
        </Button>
        <Button id="ask-open" size="sm" variant="ghost" title="Ask netgraph (?)" onClick={() => (openAsk())}>
          Ask
        </Button>
        <IconButton id="theme" icon={themeIcon[theme.value]} label={themeSays[theme.value]} onClick={() => (theme.value = themeNext[theme.value])} />
        {m && (
          <span class="who" title={m.via === "open" ? "No sign-in: the server runs with -no-auth" : undefined}>
            <Icon name="user" size={16} />
            <span>{m.user || (m.via === "open" ? "open" : m.role)}</span>
            <span class="badge badge-neutral">{m.role}</span>
          </span>
        )}
        {m && m.via !== "open" && m.via !== "proxy" && (
          <Button
            size="sm"
            variant="ghost"
            data-sign-out
            onClick={async () => {
              await signOut();
              location.reload();
            }}
          >
            Sign out
          </Button>
        )}
      </div>
    </header>
  );
}

function StatusLine() {
  const u = updated.value;
  const text = needsSignIn.value ? "Sign in to see this" : busy.value > 0 ? "loading…" : u ? `updated ${clock(u)}` : "";
  return (
    <footer class="statusline">
      <span id="status" role="status" aria-live="polite" class={needsSignIn.value ? "said-err" : undefined}>
        {text}
      </span>
      {needsSignIn.value && (
        <Button id="connect" size="sm" variant="ghost" onClick={() => location.reload()}>
          Sign in
        </Button>
      )}
      <span id="version" class="muted">
        {version.value}
      </span>
    </footer>
  );
}

function View() {
  const r = route.value;
  if (r.path[0] === "dev" && r.path[1] === "ui") return <Kitchen />;
  const { area, sub } = areaOf(r.path);
  if (me.value === undefined) return <div class="page-loading" aria-busy="true" />;
  const One = r.path[2] ? pages[area.id]?.[r.path[1] ?? ""] : undefined;
  if (One && (!area.role || can(area.role))) return <One key={r.path[2]} name={r.path[2]!} />;
  if (area.role && !can(area.role)) return <Placeholder area={area} sub={sub} denied />;
  const page = <AreaPage area={area} sub={sub} views={built[area.id] ?? {}} />;
  return area.windowed && !sub.plain ? <Workspace>{page}</Workspace> : page;
}

export function Shell() {
  const { area } = areaOf(route.value.path);
  useKeys();
  useEffect(() => {
    api
      .get<unknown[]>("wifi", { query: { from: "-90d", limit: 1 } })
      .then((w) => (hasWifi.value = !!w?.length))
      .catch(() => undefined);
  }, [me.value?.role]);
  useEffect(() => {
    pollFindingCount(true);
    const t = setInterval(() => pollFindingCount(), 30_000);
    return () => clearInterval(t);
  }, []);
  useEffect(() => {
    api
      .get<{ version: string }>("version")
      .then((v) => (version.value = v.version))
      .catch(() => undefined);
  }, []);
  useEffect(() => {
    document.title = area.id === "home" ? "netgraph" : `${area.label} · netgraph`;
  }, [area]);
  return (
    <div class={`app nav-${navMode.value}`}>
      <a class="skip" href="#main">
        Skip to content
      </a>
      <Sidebar current={area.id} />
      <div class="main-col">
        <Header />
        <main id="main" tabIndex={-1}>
          <View />
        </main>
        <StatusLine />
      </div>
      <BottomBar current={area.id} />
      <SignIn />
      <AskHost />
      <Dialogs />
      <AskDialog />
      <Palette />
      <AutopsyDialog />
      <MenuHost />
      <ToastHost />
    </div>
  );
}

export { go };
