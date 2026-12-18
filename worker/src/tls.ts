import { Progress, Session, StartTLS, cat, describeError, dial, openSession, pool } from "./net";
import { CertInfo, parseCert, sha256hex } from "./x509";

export const HRR_RANDOM = "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c";

export const GROUPS: Record<number, [string, string]> = {
  0x001d: ["x25519", "classical"],
  0x0017: ["secp256r1", "classical"],
  0x11ec: ["X25519MLKEM768", "hybrid"],
  0x11eb: ["SecP256r1MLKEM768", "hybrid"],
  0x11ed: ["SecP384r1MLKEM1024", "hybrid"],
  0x0201: ["MLKEM768", "pure-pq"],
  0x0202: ["MLKEM1024", "pure-pq"],
  0x6399: ["X25519Kyber768Draft00", "legacy-draft"],
};

const SUITES: Record<number, string> = {
  0xc02c: "ECDHE-ECDSA-AES256-GCM-SHA384", 0xc02b: "ECDHE-ECDSA-AES128-GCM-SHA256",
  0xc030: "ECDHE-RSA-AES256-GCM-SHA384", 0xc02f: "ECDHE-RSA-AES128-GCM-SHA256",
  0xcca9: "ECDHE-ECDSA-CHACHA20-POLY1305", 0xcca8: "ECDHE-RSA-CHACHA20-POLY1305",
  0xc014: "ECDHE-RSA-AES256-SHA", 0xc013: "ECDHE-RSA-AES128-SHA", 0xc00a: "ECDHE-ECDSA-AES256-SHA",
  0xc009: "ECDHE-ECDSA-AES128-SHA", 0x009d: "AES256-GCM-SHA384", 0x009c: "AES128-GCM-SHA256",
  0x0035: "AES256-SHA", 0x002f: "AES128-SHA", 0x000a: "DES-CBC3-SHA", 0x0005: "RC4-SHA",
};
const MODERN = [0xc02c, 0xc02b, 0xc030, 0xc02f, 0xcca9, 0xcca8, 0xc024, 0xc023, 0xc028, 0xc027, 0xc00a, 0xc009, 0xc014, 0xc013, 0x009d, 0x009c, 0x003d, 0x003c, 0x0035, 0x002f];
const WEAK_BLOCK = [0x000a, 0x0005, 0x0004];         // 3DES, RC4
const STATIC_RSA = [0x009d, 0x009c, 0x0035, 0x002f];  // no forward secrecy

const u16 = (n: number) => Uint8Array.of(n >> 8, n & 255);
const ext = (t: number, d: Uint8Array) => cat(u16(t), u16(d.length), d);
const rand = (n: number) => crypto.getRandomValues(new Uint8Array(n));
const isIP = (h: string) => /^\d+(\.\d+){3}$/.test(h);

function sniExt(host: string): Uint8Array {
  if (isIP(host)) return new Uint8Array(0);
  const sni = new TextEncoder().encode(host);
  return ext(0, cat(u16(sni.length + 3), Uint8Array.of(0), u16(sni.length), sni));
}
const SIGS = [0x0403, 0x0804, 0x0807, 0x0401, 0x0503, 0x0805, 0x0501, 0x0601];
const sigExt = () => ext(13, cat(u16(SIGS.length * 2), ...SIGS.map(u16)));

const wrap = (hello: Uint8Array) => {
  const hs = cat(Uint8Array.of(1, 0, hello.length >> 8, hello.length & 255), hello);
  return cat(Uint8Array.of(0x16, 3, 1), u16(hs.length), hs);
};

/** TLS 1.3 hello offering one group with an empty key_share -> forces HelloRetryRequest. */
export function buildClientHello(host: string, group: number): Uint8Array {
  const exts = cat(sniExt(host), ext(10, cat(u16(2), u16(group))), sigExt(), ext(43, Uint8Array.of(2, 3, 4)), ext(51, u16(0)));
  return wrap(cat(
    Uint8Array.of(3, 3), rand(32), Uint8Array.of(32), rand(32),
    u16(6), Uint8Array.of(0x13, 1, 0x13, 2, 0x13, 3), Uint8Array.of(1, 0), u16(exts.length), exts,
  ));
}

/** TLS <=1.2 hello: the server's Certificate message is sent in the clear. */
export function buildLegacyHello(host: string, version: number, suites: number[]): Uint8Array {
  const groups = ext(10, cat(u16(6), u16(0x001d), u16(0x0017), u16(0x0018)));
  const exts = cat(sniExt(host), ext(11, Uint8Array.of(1, 0)), groups, version >= 0x0303 ? sigExt() : new Uint8Array(0), ext(23, new Uint8Array(0)), ext(0xff01, Uint8Array.of(0)));
  return wrap(cat(
    u16(version), rand(32), Uint8Array.of(0),
    u16(suites.length * 2), ...suites.map(u16), Uint8Array.of(1, 0), u16(exts.length), exts,
  ));
}

const hex = (b: Uint8Array) => [...b].map((x) => x.toString(16).padStart(2, "0")).join("");

export type Parsed = { kind: "hrr"; group: number | null } | { kind: "server_hello" } | { kind: "alert"; code: number } | { kind: "unknown" };

export function parseResponse(d: Uint8Array): Parsed {
  if (d.length < 5) return { kind: "unknown" };
  if (d[0] === 0x15) return { kind: "alert", code: d[6] ?? 0 };
  if (d[0] !== 0x16 || d.length < 9 || d[5] !== 0x02) return { kind: "unknown" };
  let p = 9 + 2;
  const random = hex(d.slice(p, p + 32));
  p += 32;
  p += 1 + d[p];
  p += 3;
  const extLen = (d[p] << 8) | d[p + 1];
  p += 2;
  const end = Math.min(p + extLen, d.length);
  let selected: number | null = null;
  while (p + 4 <= end) {
    const t = (d[p] << 8) | d[p + 1], l = (d[p + 2] << 8) | d[p + 3];
    if (t === 51 && l === 2) selected = (d[p + 4] << 8) | d[p + 5];
    p += 4 + l;
  }
  return random === HRR_RANDOM ? { kind: "hrr", group: selected } : { kind: "server_hello" };
}

type Opened = Session | null;
async function open(host: string, port: number, t: number, st?: StartTLS): Promise<Opened> {
  try { return await openSession(host, port, t, st); } catch { return null; }
}

async function probeGroup(host: string, port: number, group: number, t: number, st?: StartTLS): Promise<"supported" | "unsupported" | "error"> {
  const s = await open(host, port, t, st);
  if (!s) return "error";
  try {
    await s.write(buildClientHello(host, group));
    const head = await s.reader.read(5, t);
    const len = (head[3] << 8) | head[4];
    const body = await s.reader.read(Math.min(len, 16384), t);
    const r = parseResponse(cat(head, body));
    return r.kind === "hrr" && r.group === group ? "supported" : "unsupported";
  } catch { return "error"; } finally { await s.close(); }
}

interface Flight { accepted: boolean; version?: number; cipher?: number; certs: Uint8Array[]; error?: boolean }

export function parseServerHelloLegacy(m: Uint8Array): { version: number; cipher: number } {
  const sid = m[34];
  const o = 35 + sid;
  return { version: (m[0] << 8) | m[1], cipher: (m[o] << 8) | m[o + 1] };
}

export function parseCertList(m: Uint8Array): Uint8Array[] {
  const out: Uint8Array[] = [];
  let p = 3;
  const end = Math.min(m.length, 3 + ((m[0] << 16) | (m[1] << 8) | m[2]));
  while (p + 3 <= end) {
    const l = (m[p] << 16) | (m[p + 1] << 8) | m[p + 2];
    p += 3;
    if (p + l > end) break;
    out.push(m.slice(p, p + l));
    p += l;
  }
  return out;
}

async function legacyFlight(host: string, port: number, version: number, suites: number[], wantCert: boolean, t: number, st?: StartTLS): Promise<Flight> {
  const s = await open(host, port, t, st);
  if (!s) return { accepted: false, certs: [], error: true };
  try {
    await s.write(buildLegacyHello(host, version, suites));
    let hs = new Uint8Array(0);
    let hello: { version: number; cipher: number } | null = null;
    for (let i = 0; i < 40; i++) {
      const head = await s.reader.read(5, t);
      const len = (head[3] << 8) | head[4];
      if (len > 18432) break;
      const body = await s.reader.read(len, t);
      if (head[0] !== 0x16) break; // alert or garbage -> not accepted
      hs = cat(hs, body);
      while (hs.length >= 4) {
        const mt = hs[0], ml = (hs[1] << 16) | (hs[2] << 8) | hs[3];
        if (hs.length < 4 + ml) break;
        const m = hs.subarray(4, 4 + ml);
        if (mt === 2) {
          hello = parseServerHelloLegacy(m);
          if (!wantCert) return { accepted: hello.version === version, ...hello, certs: [] };
        } else if (mt === 11 && hello) {
          return { accepted: hello.version === version, ...hello, certs: parseCertList(m) };
        } else if (mt === 14 && hello) {
          return { accepted: hello.version === version, ...hello, certs: [] };
        }
        hs = hs.slice(4 + ml);
      }
    }
    return { accepted: false, certs: [] };
  } catch { return { accepted: false, certs: [], error: true }; } finally { await s.close(); }
}

export interface TLSResult {
  protocol: string; starttls?: StartTLS; host: string; port: number; reachable: boolean; tls13: boolean;
  supported_groups: string[]; pq_groups: string[]; legacy_groups: string[];
  versions: Record<string, boolean>;
  weak: { legacy_ciphers: boolean; no_forward_secrecy: boolean };
  tls12_cipher?: string;
  certs: CertInfo[];
  connect_error?: string;
}

const VNAME: Record<number, string> = { 0x0301: "TLS 1.0", 0x0302: "TLS 1.1", 0x0303: "TLS 1.2" };

export async function checkTLS(host: string, port = 443, timeoutMs = 5000, starttls?: StartTLS, progress: Progress = () => {}): Promise<TLSResult> {
  const empty: TLSResult = {
    protocol: starttls ?? "tls", starttls, host, port, reachable: false, tls13: false, supported_groups: [], pq_groups: [],
    legacy_groups: [], versions: {}, weak: { legacy_ciphers: false, no_forward_secrecy: false }, certs: [],
  };
  // Fast pre-check: one quick connect so closed/filtered ports fail in seconds, not after ~13 timeouts.
  const t0 = Date.now();
  try { await (await dial(host, port)).close(); }
  catch (e) { const d = describeError(e); progress(`TCP connect to ${host}:${port} failed: ${d.text}`, "bad"); return { ...empty, connect_error: d.text }; }
  progress(`TCP connect OK (${Date.now() - t0} ms)${starttls ? `; will negotiate ${starttls.toUpperCase()} STARTTLS` : ""}`, "ok");

  const ids = Object.keys(GROUPS).map(Number);
  type Task = { label: string; run: () => Promise<unknown>; fmt: (r: any) => [string, "ok" | "warn" | "bad" | "info"] };
  const tasks: Task[] = [
    ...ids.map((g): Task => ({
      label: `Key exchange · ${GROUPS[g][0]}`,
      run: () => probeGroup(host, port, g, timeoutMs, starttls),
      fmt: (r) => r === "supported" ? [GROUPS[g][1] === "classical" ? "offered" : "offered ✓ post-quantum", GROUPS[g][1] === "classical" ? "info" : "ok"] : r === "error" ? ["probe error", "warn"] : ["not offered", "info"],
    })),
    ...[0x0301, 0x0302, 0x0303].map((v): Task => ({
      label: `Protocol · ${VNAME[v]}`,
      run: () => legacyFlight(host, port, v, MODERN, v === 0x0303, timeoutMs, starttls),
      fmt: (f: Flight) => f.accepted ? [v < 0x0303 ? "accepted ✗ deprecated" : "accepted", v < 0x0303 ? "bad" : "ok"] : ["rejected", "info"],
    })),
    { label: "Cipher · 3DES / RC4 suites", run: () => legacyFlight(host, port, 0x0303, WEAK_BLOCK, false, timeoutMs, starttls), fmt: (f: Flight) => f.accepted ? ["accepted ✗ weak", "bad"] : ["rejected", "ok"] },
    { label: "Cipher · static-RSA (no forward secrecy)", run: () => legacyFlight(host, port, 0x0303, STATIC_RSA, false, timeoutMs, starttls), fmt: (f: Flight) => f.accepted ? ["accepted ✗ no forward secrecy", "warn"] : ["rejected", "ok"] },
  ];
  // Workers allow ~6 simultaneous outbound connections per request.
  const res = await pool(tasks, 5, async (task) => {
    const r = await task.run();
    const [msg, lvl] = task.fmt(r);
    progress(`${task.label} → ${msg}`, lvl);
    return r;
  });
  const gres = res.slice(0, ids.length) as string[];
  const [v10, v11, v12, weak, rsa] = res.slice(ids.length) as Flight[];
  const supported = ids.filter((_, i) => gres[i] === "supported");
  const kind = (g: number) => GROUPS[g][1];
  const certs: CertInfo[] = [];
  for (const der of v12.certs.slice(0, 6)) {
    try { const c = parseCert(der); c.sha256 = await sha256hex(der); certs.push(c); } catch { break; }
  }
  if (certs.length) progress(`Certificate · ${certs.length} in chain; leaf ${certs[0].subject} (${certs[0].key_algorithm} ${certs[0].key_detail}, ${certs[0].signature_algorithm}), expires in ${certs[0].days_left} days`, certs[0].days_left < 30 ? "warn" : "info");
  else progress("Certificate · not readable (server may be TLS 1.3-only, where certificates are encrypted)", "info");
  const reachable = gres.some((r) => r !== "error") || [v10, v11, v12, weak, rsa].some((f) => !f.error);
  return {
    ...empty, reachable,
    tls13: supported.length > 0,
    supported_groups: supported.map((g) => GROUPS[g][0]),
    pq_groups: supported.filter((g) => ["hybrid", "pure-pq"].includes(kind(g))).map((g) => GROUPS[g][0]),
    legacy_groups: supported.filter((g) => kind(g) === "legacy-draft").map((g) => GROUPS[g][0]),
    versions: { "TLS1.0": v10.accepted, "TLS1.1": v11.accepted, "TLS1.2": v12.accepted, "TLS1.3": supported.length > 0 },
    weak: { legacy_ciphers: weak.accepted, no_forward_secrecy: rsa.accepted },
    tls12_cipher: v12.cipher !== undefined ? SUITES[v12.cipher] ?? `0x${v12.cipher.toString(16)}` : undefined,
    certs,
  };
}
