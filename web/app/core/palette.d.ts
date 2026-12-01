export interface When {
  to: number;
  span: number;
  label: string;
  live?: boolean;
}
export function parseWhen(text: string, now?: number): When | null;
export function fuzzy(q: string, label: string): number;
