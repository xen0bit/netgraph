// Toasts say what just happened, briefly; they are never the only place an
// error is shown for something a person must act on.
import { signal } from "@preact/signals";
import { IconButton } from "./Button";

interface ToastItem {
  id: number;
  text: string;
  tone: "ok" | "err" | "info";
}

const toasts = signal<ToastItem[]>([]);
let next = 1;

export function toast(text: string, tone: ToastItem["tone"] = "info", ms = 4000): void {
  const id = next++;
  toasts.value = [...toasts.value, { id, text, tone }].slice(-4);
  setTimeout(() => dismiss(id), ms);
}

function dismiss(id: number): void {
  toasts.value = toasts.value.filter((t) => t.id !== id);
}

export function ToastHost() {
  return (
    <div class="toasts" role="status" aria-live="polite">
      {toasts.value.map((t) => (
        <div key={t.id} class={`toast toast-${t.tone}`}>
          <span>{t.text}</span>
          <IconButton icon="close" label="Dismiss" onClick={() => dismiss(t.id)} />
        </div>
      ))}
    </div>
  );
}
