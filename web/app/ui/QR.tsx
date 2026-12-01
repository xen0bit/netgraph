// QR draws a code for text: only squares from its bits, so the text can't add
// anything to the page. Text too long for a code draws nothing.
import { useLayoutEffect, useRef } from "preact/hooks";
import { qrSVG } from "./qr.js";

export function QR({ text, label, ...rest }: { text: string; label: string; [k: `data-${string}`]: string | boolean | undefined }) {
  const box = useRef<HTMLDivElement>(null);
  useLayoutEffect(() => {
    const svg = qrSVG(text, label);
    box.current?.replaceChildren(...(svg ? [svg] : []));
  }, [text, label]);
  return <div class="qr-box" ref={box} {...rest} />;
}
