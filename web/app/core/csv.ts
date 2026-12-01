// CSV of rows as the API returned them: every field, in the order the table
// shows the rows.

// Fields holding unix milliseconds, written as times.
const timeFields = new Set(["ts", "first_seen", "last_seen", "active_from", "active_to", "expires", "opened", "closed"]);

// csvCell quotes a value. Text from the network could be a spreadsheet formula
// ("=HYPERLINK(...)" as a hostname), so text starting like one gets a quote in
// front. Leading Unicode spaces (an NBSP, say) don't hide one.
export function csvCell(k: string, v: unknown): string {
  if (v === null || v === undefined) return "";
  let x: unknown = v;
  if (timeFields.has(k) && typeof v === "number" && v > 0) x = new Date(v).toISOString();
  else if (Array.isArray(v)) x = v.map((e) => (typeof e === "object" ? JSON.stringify(e) : e)).join("; ");
  else if (typeof v === "object") x = JSON.stringify(v);
  let s = String(x);
  const lead = s.replace(/^[\s\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000\ufeff]+/, "");
  if (typeof x !== "number" && typeof x !== "boolean" && /^[=+\-@\t\r]/.test(lead)) s = `'${s}`;
  return /[",\r\n]/.test(s) ? `"${s.replaceAll('"', '""')}"` : s;
}

export function toCSV(rows: ReadonlyArray<Record<string, unknown>>): string {
  const cols: string[] = [];
  for (const r of rows) for (const k of Object.keys(r)) if (!cols.includes(k)) cols.push(k);
  return `${[cols.join(","), ...rows.map((r) => cols.map((k) => csvCell(k, r[k])).join(","))].join("\r\n")}\r\n`;
}

// download saves text as a file, from the page.
export function download(name: string, text: string, type: string): void {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function fileStamp(at = Date.now()): string {
  return new Date(at).toISOString().replace(/[:.]/g, "-").slice(0, 19);
}
