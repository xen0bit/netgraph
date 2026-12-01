// Privacy mode: every name and address on the page is a stand-in, for
// screenshots and demos. It works where data comes in (the api's hooks), so
// every view gets the same stand-ins; what goes back is translated back.
import { effect, signal } from "@preact/signals";
import { hooks } from "../../core/api";
import { Privacy } from "../../core/privacy.js";
import { storage } from "../../core/storage";

const privacy = new Privacy(storage);
export const privacyOn = signal(privacy.on);

if (privacy.on) {
  hooks.walk = (v) => privacy.walk(v);
  hooks.restore = (s) => privacy.restore(s);
}

// Turning it on or off starts the page again, from Home: nothing real stays
// on screen, and nothing stand-in is asked for.
let first = true;
effect(() => {
  const on = privacyOn.value;
  if (first) {
    first = false;
    return;
  }
  privacy.set(on);
  location.hash = "#/";
  location.reload();
});
