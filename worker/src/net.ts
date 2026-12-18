import { connect } from "cloudflare:sockets";
import { SocketLike, TunnelEnv, tunnelDial } from "./tunnel";

let tunnelEnv: TunnelEnv | undefined;
const viaTunnel = new Set<string>();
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

  /** Read until the accumulated text contains `marker` (for line-less protocols such as XMPP). Consumes the buffer. */
  async readUntilText(marker: string, timeoutMs: number): Promise<string> {
    const deadline = Date.now() + timeoutMs;
    for (;;) {
      const text = new TextDecoder().decode(this.buf);
      if (text.includes(marker)) { this.buf = new Uint8Array(0); return text; }
      if (this.buf.length > 16384) throw new Error("response too long");
      await this.fill(deadline);
    }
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

export type StartTLS = "smtp" | "imap" | "pop3" | "postgres" | "ldap" | "xmpp";
export type Progress = (msg: string, level?: "ok" | "warn" | "bad" | "info") => void;

export const CONNECT_TIMEOUT_MS = 3000;

/** Open a TCP connection, failing fast if it doesn't establish. Falls back to the container tunnel for Cloudflare-proxied targets. */
export async function dial(host: string, port: number, ms = CONNECT_TIMEOUT_MS): Promise<SocketLike> {
  // A scan opens ~20 connections to one host; once a host is known to need the tunnel, skip the doomed direct attempt.
  if (tunnelEnv?.TUNNEL && viaTunnel.has(host)) return tunnelDial(tunnelEnv, host, port);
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
    if (tunnelEnv?.TUNNEL && describeError(e).state === "blocked") { viaTunnel.add(host); return tunnelDial(tunnelEnv, host, port); }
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

async function runStartTLS(s: Session, proto: StartTLS, t: number, host = ""): Promise<void> {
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
  } else if (proto === "postgres") {
    // SSLRequest: length 8, code 80877103. Server answers a single byte: 'S' = TLS follows, 'N' = no TLS.
    await s.write(Uint8Array.of(0, 0, 0, 8, 4, 0xd2, 0x16, 0x2f));
    const a = (await s.reader.read(1, t))[0];
    if (a !== 0x53) throw new Error(a === 0x4e ? "PostgreSQL server does not support TLS" : "unexpected reply to SSLRequest");
  } else if (proto === "ldap") {
    // StartTLS extended request (OID 1.3.6.1.4.1.1466.20037), message id 1.
    const oid = enc.encode("1.3.6.1.4.1.1466.20037");
    await s.write(cat(Uint8Array.of(0x30, 5 + oid.length + 2, 2, 1, 1, 0x77, oid.length + 2, 0x80, oid.length), oid));
    const head = await s.reader.read(2, t);
    if (head[0] !== 0x30) throw new Error("not an LDAP server");
    let len = head[1];
    if (len & 0x80) { const n = len & 0x7f; len = 0; for (const b of await s.reader.read(n, t)) len = len * 256 + b; }
    const body = await s.reader.read(Math.min(len, 4096), t);
    // LDAPResult: INTEGER msgid, [APPLICATION 24] { ENUMERATED resultCode ... }; resultCode 0 = success
    let ok = false;
    for (let i = 0; i + 2 < body.length; i++) if (body[i] === 0x0a && body[i + 1] === 1) { ok = body[i + 2] === 0; break; }
    if (!ok) throw new Error("LDAP server refused StartTLS");
  } else if (proto === "xmpp") {
    await s.write(enc.encode(`<?xml version='1.0'?><stream:stream to='${host}' xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>`));
    const feat = await s.reader.readUntilText("</stream:features>", t).catch(() => { throw new Error("no XMPP stream features"); });
    if (!feat.includes("urn:ietf:params:xml:ns:xmpp-tls")) throw new Error("XMPP server does not offer STARTTLS");
    await s.write(enc.encode("<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>"));
    const r = await s.reader.readUntilText(">", t);
    if (!r.includes("<proceed")) throw new Error("XMPP server refused STARTTLS");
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
    if (starttls) await runStartTLS(s, starttls, timeoutMs, host);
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
