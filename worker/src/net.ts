export async function readExact(reader: ReadableStreamDefaultReader<Uint8Array>, n: number, timeoutMs: number): Promise<Uint8Array> {
  const out = new Uint8Array(n);
  let got = 0;
  const deadline = Date.now() + timeoutMs;
  while (got < n) {
    const left = deadline - Date.now();
    if (left <= 0) throw new Error("timeout");
    const r = await Promise.race([
      reader.read(),
      new Promise<never>((_, rej) => setTimeout(() => rej(new Error("timeout")), left)),
    ]);
    if (r.done || !r.value) throw new Error("closed");
    const take = Math.min(r.value.length, n - got);
    out.set(r.value.subarray(0, take), got);
    got += take;
  }
  return out;
}

export async function pool<T, R>(items: T[], size: number, fn: (x: T) => Promise<R>): Promise<R[]> {
  const out: R[] = new Array(items.length);
  let i = 0;
  await Promise.all(Array.from({ length: Math.min(size, items.length) }, async () => {
    while (i < items.length) { const k = i++; out[k] = await fn(items[k]); }
  }));
  return out;
}
