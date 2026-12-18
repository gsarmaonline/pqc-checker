import { connect } from "cloudflare:sockets";
import { SocketLike, TunnelEnv, tunnelDial } from "./tunnel";

let tunnelEnv: TunnelEnv | undefined;
/** Enable the container-tunnel fallback for hosts Workers cannot reach directly (Cloudflare-proxied). */
export function configureTunnel(env: TunnelEnv) { tunnelEnv = env; }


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
export type Progress = (msg: string, level?: "ok" | "warn" | "bad" | "info") => void;

export const CONNECT_TIMEOUT_MS = 3000;

/** Open a TCP connection, failing fast if it doesn't establish. Falls back to the container tunnel for Cloudflare-proxied targets. */
export async function dial(host: string, port: number, ms = CONNECT_TIMEOUT_MS): Promise<SocketLike> {
  const s = connect({ hostname: host, port }, { secureTransport: "off", allowHalfOpen: false });
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    await Promise.race([
      s.opened,
      new Promise((_, rej) => { timer = setTimeout(() => rej(new Error("connect timeout")), ms); }),
    ]);
  } catch (e) {
    // Don't await: close() on a still-connecting socket blocks until the OS gives up (~20s).
    s.close().catch(() => {});
    if (tunnelEnv?.TUNNEL && describeError(e).state === "blocked") return tunnelDial(tunnelEnv, host, port);
    throw e;
  } finally { clearTimeout(timer); }
  return s;
}

export function describeError(e: unknown): { state: "closed" | "filtered" | "blocked" | "error"; text: string } {
  const m = String((e as Error)?.message ?? e);
  if (/proxy request failed|cannot connect to the specified address/i.test(m))
    return { state: "blocked", text: "Workers cannot open raw connections to this address. It is most likely behind Cloudflare, which a Worker can't reach by socket (and the container relay failed or is not configured; use the CLI)" };
  if (/timeout|timed out/i.test(m)) return { state: "filtered", text: `no response within ${CONNECT_TIMEOUT_MS / 1000}s (filtered, firewalled, or blocked from Workers)` };
  if (/refused|reset|closed/i.test(m)) return { state: "closed", text: "connection refused (port closed)" };
  return { state: "error", text: m.replace(/^Error:\s*/, "").slice(0, 120) };
}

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
  const socket = await dial(host, port);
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
