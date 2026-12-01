export class Privacy {
  constructor(storage: { get(k: string): string | null; set(k: string, v: string): void; remove(k: string): void });
  on: boolean;
  set(on: boolean): void;
  walk<T>(data: T): T;
  restore(s: string): string;
  restorePath(path: string): string;
}
