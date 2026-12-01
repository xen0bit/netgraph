// Who this page talks as. Nothing that depends on a role is drawn until the
// server has said: a viewer never sees an admin's controls, even for a moment.
import { computed, signal } from "@preact/signals";
import { api, hooks } from "./api";

export type Role = "viewer" | "operator" | "admin";
export interface Me {
  user?: string;
  role: Role;
  via?: string; // "open" under -no-auth, "token", "session", "proxy"
}

const order: Record<Role, number> = { viewer: 1, operator: 2, admin: 3 };

// me is undefined until /me answered, and null when it couldn't.
export const me = signal<Me | null | undefined>(undefined);
export const known = computed(() => me.value !== undefined);

export function can(role: Role): boolean {
  const m = me.value;
  return !!m && order[m.role] >= order[role];
}

export async function loadMe(): Promise<void> {
  try {
    me.value = await api.get<Me>("me");
  } catch {
    me.value = null;
  }
}

// The token prompt: one for every request a 401 stopped, however many.
export const tokenPrompt = signal<{ resolve: (t: string) => void } | null>(null);
let pending: Promise<string> | null = null;

export function askToken(): Promise<string> {
  if (pending) return pending;
  pending = new Promise<string>((resolve) => {
    tokenPrompt.value = {
      resolve: (t) => {
        tokenPrompt.value = null;
        pending = null;
        resolve(t.trim());
      },
    };
  });
  return pending;
}

hooks.askToken = askToken;
hooks.signedIn = () => void loadMe();
