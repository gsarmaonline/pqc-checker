/** Buffered reader: keeps surplus bytes from each network chunk for later reads. */
export class BufReader {
  private buf = new Uint8Array(0);
  constructor(private r: ReadableStreamDefaultReader<Uint8Array>) {}
  async read(n: number, timeoutMs: number): Promise<Uint8Array> {
    const deadline = Date.now() + timeoutMs;
    while (this.buf.length < n) {
      const left = deadline - Date.now();
      if (left <= 0) throw new Error("timeout");
      let timer: ReturnType<typeof setTimeout> | undefined;
      const r = await Promise.race([
        this.r.read(),
        new Promise<never>((_, rej) => { timer = setTimeout(() => rej(new Error("timeout")), left); }),
      ]).finally(() => clearTimeout(timer));
      if (r.done || !r.value) throw new Error("closed");
      const next = new Uint8Array(this.buf.length + r.value.length);
      next.set(this.buf); next.set(r.value, this.buf.length);
      this.buf = next;
    }
    const out = this.buf.slice(0, n);
    this.buf = this.buf.slice(n);
    return out;
  }
}

export async function pool<T, R>(items: T[], size: number, fn: (x: T) => Promise<R>): Promise<R[]> {
  const out: R[] = new Array(items.length);
  let i = 0;
  await Promise.all(Array.from({ length: Math.min(size, items.length) }, async () => {
    while (i < items.length) { const k = i++; out[k] = await fn(items[k]); }
  }));
  return out;
}
