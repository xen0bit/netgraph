import { useRef } from "preact/hooks";
import { tokenPrompt } from "../core/auth";
import { Button } from "../ui/Button";
import { Dialog } from "../ui/Dialog";

// SignIn asks for a token when the server wants one. A token that works is
// traded for a session cookie at once, and not kept.
export function SignIn() {
  const p = tokenPrompt.value;
  const input = useRef<HTMLInputElement>(null);
  return (
    <Dialog
      id="token-dialog"
      open={!!p}
      title="Sign in"
      onClose={() => p?.resolve("")}
      footer={
        <>
          <Button value="cancel" onClick={() => p?.resolve("")}>
            Not now
          </Button>
          <Button variant="primary" type="submit" form="token-form" value="ok">
            Sign in
          </Button>
        </>
      }
    >
      <form
        id="token-form"
        onSubmit={(e) => {
          e.preventDefault();
          p?.resolve(input.current?.value ?? "");
        }}
      >
        <p class="muted">This server asks for a token: the read token, or an operator's or admin's. It's traded for a session in this browser and not stored.</p>
        <label class="field">
          <span>Token</span>
          <input ref={input} id="token-input" class="input" type="password" autoComplete="current-password" spellcheck={false} autoFocus />
        </label>
      </form>
    </Dialog>
  );
}
