// The map is plain JavaScript (map.js), kept as it was proven; these are the
// parts the rest of the UI uses.
export class LivingMap {
  constructor(el: HTMLElement, handlers?: Record<string, (...args: any[]) => void>);
  canvas: HTMLCanvasElement;
  nodes: Map<string, { pinned?: boolean; [k: string]: unknown }>;
  pins: Map<string, unknown>;
  selected: Set<string>;
  frame: unknown;
  graph: unknown;
  graphSource: unknown;
  setTheme(t: string): void;
  message(text: string, action?: { label: string; run: () => void }): void;
  loading(text?: string): void;
  done(): void;
  setPins(pins: unknown[]): void;
  show(graph: unknown, opts?: { keepView?: boolean; spanMS?: number }): void;
  applyMarks(apply: (g: any) => void): void;
  applyFrame(frame: unknown, lookbackMS?: number): void;
  setDiff(diff: unknown): void;
  rearrange(): void;
  fit(): void;
  hide(ids: string[]): void;
  showHidden(): void;
  hiddenCount(): number;
  toPNG(): string;
  wake(): void;
}
