import type { ComponentChildren } from "preact";
import { Icon, type IconName } from "./icons";

export type Tone = "neutral" | "ok" | "warn" | "err" | "info" | "accent";

const toneIcon: Partial<Record<Tone, IconName>> = { ok: "ok", warn: "warning", err: "error", info: "info" };

// Badge pairs a status's colour with its words, and with an icon when asked:
// colour alone never carries the meaning.
export function Badge({ tone = "neutral", icon, children }: { tone?: Tone; icon?: boolean; children: ComponentChildren }) {
  const name = icon ? toneIcon[tone] : undefined;
  return (
    <span class={`badge badge-${tone}`}>
      {name && <Icon name={name} size={12} />}
      {children}
    </span>
  );
}
