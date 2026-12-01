// A person's preferences for this browser.
import { effect } from "@preact/signals";
import { keys, persisted } from "./storage";

export type Theme = "" | "light" | "dark";
export const theme = persisted<Theme>(keys.theme, "", (v): v is Theme => v === "light" || v === "dark");

export type NavMode = "full" | "rail";
export const navMode = persisted<NavMode>(keys.nav, "full", (v): v is NavMode => v === "rail");

effect(() => {
  if (typeof document === "undefined") return;
  if (theme.value) document.documentElement.dataset.theme = theme.value;
  else delete document.documentElement.dataset.theme;
});
