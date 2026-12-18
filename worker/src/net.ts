import { connect } from "cloudflare:sockets";

/** Buffered reader: keeps surplus bytes from each network chunk for later reads. */
export class BufReader {
  private buf = new Uint8Array(0);
  constructor(private r: ReadableStreamDefaultReader<Uint8Array>) {}

  private async fill(deadline: number): Promise<void> {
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

  async read(n: number, timeoutMs: number): Promise<Uint8Array> {
    const deadline = Date.now() + timeoutMs;
    while (this.buf.length < n) await this.fill(deadline);
    const out = this.buf.slice(0, n);
    this.buf = this.buf.slice(n);
    return out;
  }

  async readLine(timeoutMs: number): Promise<string> {
    const deadline = Date.now() + timeoutMs;
    for (;;) {
      const i = this.buf.indexOf(10);
      if (i >= 0) {
        const line = new TextDecoder().decode(this.buf.subarray(0, i)).replace(/\r$/, "");
        this.buf = this.buf.slice(i + 1);
        return line;
      }
      if (this.buf.length > 8192) throw new Error("line too long");
      await this.fill(deadline);
    }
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

export type StartTLS = "smtp" | "imap" | "pop3";

export interface Session {
  reader: BufReader;
  write(b: Uint8Array): Promise<void>;
  close(): Promise<void>;
}

async function untilLine(s: Session, t: number, ok: (l: string) => boolean, final: (l: string) => boolean): Promise<string> {
  for (let i = 0; i < 64; i++) {
    const l = await s.reader.readLine(t);
    if (final(l)) { if (!ok(l)) throw new Error(`unexpected reply: ${l.slice(0, 60)}`); return l; }
  }
  throw new Error("too many lines");
}

async function runStartTLS(s: Session, proto: StartTLS, t: number): Promise<void> {
  const enc = new TextEncoder();
  if (proto === "smtp") {
    await untilLine(s, t, (l) => l.startsWith("220"), (l) => /^\d{3} /.test(l));
    await s.write(enc.encode("EHLO pqc-checker.invalid\r\n"));
    await untilLine(s, t, (l) => l.startsWith("250"), (l) => /^\d{3} /.test(l));
    await s.write(enc.encode("STARTTLS\r\n"));
    await untilLine(s, t, (l) => l.startsWith("220"), (l) => /^\d{3} /.test(l));
  } else if (proto === "imap") {
    await untilLine(s, t, (l) => l.startsWith("* OK"), () => true);
    await s.write(enc.encode("a1 STARTTLS\r\n"));
    await untilLine(s, t, (l) => l.startsWith("a1 OK"), (l) => l.startsWith("a1 "));
  } else {
    await untilLine(s, t, (l) => l.startsWith("+OK"), () => true);
    await s.write(enc.encode("STLS\r\n"));
    await untilLine(s, t, (l) => l.startsWith("+OK"), () => true);
  }
}

export async function openSession(host: string, port: number, timeoutMs: number, starttls?: StartTLS): Promise<Session> {
  const socket = connect({ hostname: host, port }, { secureTransport: "off", allowHalfOpen: false });
  const writer = socket.writable.getWriter();
  const s: Session = {
    reader: new BufReader(socket.readable.getReader()),
    write: (b) => writer.write(b),
    close: async () => { try { await socket.close(); } catch {} },
  };
  try {
    if (starttls) await runStartTLS(s, starttls, timeoutMs);
  } catch (e) {
    await s.close();
    throw e;
  }
  return s;
}

export const cat = (...p: Uint8Array[]) => {
  const out = new Uint8Array(p.reduce((a, b) => a + b.length, 0));
  let o = 0;
  for (const x of p) { out.set(x, o); o += x.length; }
  return out;
};
