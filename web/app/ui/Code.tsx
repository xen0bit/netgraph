import { useState } from "preact/hooks";
import { Button } from "./Button";

async function copyText(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    return false;
  }
}

export function CopyButton({ text, label = "Copy" }: { text: string; label?: string }) {
  const [said, setSaid] = useState<string | null>(null);
  return (
    <Button
      size="sm"
      variant="ghost"
      icon={said === "Copied" ? "check" : "copy"}
      onClick={async () => {
        setSaid((await copyText(text)) ? "Copied" : "Select and copy it");
        setTimeout(() => setSaid(null), 2000);
      }}
    >
      {said ?? label}
    </Button>
  );
}

// CodeBlock shows text to paste somewhere else: a command, a key, a config.
export function CodeBlock({ text, label, wrap }: { text: string; label?: string; wrap?: boolean }) {
  return (
    <div class="code">
      <div class="code-head">
        <span class="muted">{label}</span>
        <CopyButton text={text} />
      </div>
      <pre class={wrap ? "wrap" : undefined}>
        <code>{text}</code>
      </pre>
    </div>
  );
}
