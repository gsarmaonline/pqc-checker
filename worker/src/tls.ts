import { connect } from "cloudflare:sockets";
import { BufReader, pool } from "./net";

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

const u16 = (n: number) => Uint8Array.of(n >> 8, n & 255);
const cat = (...p: Uint8Array[]) => {
  const out = new Uint8Array(p.reduce((a, b) => a + b.length, 0));
  let o = 0;
  for (const x of p) { out.set(x, o); o += x.length; }
  return out;
};
const ext = (t: number, d: Uint8Array) => cat(u16(t), u16(d.length), d);
const rand = (n: number) => crypto.getRandomValues(new Uint8Array(n));

export function buildClientHello(host: string, group: number): Uint8Array {
  const sni = new TextEncoder().encode(host);
  const serverName = ext(0, cat(u16(sni.length + 3), Uint8Array.of(0), u16(sni.length), sni));
  const groups = ext(10, cat(u16(2), u16(group)));
  const sigs = [0x0403, 0x0804, 0x0807, 0x0401, 0x0503, 0x0805];
  const sig = ext(13, cat(u16(sigs.length * 2), ...sigs.map(u16)));
  const versions = ext(43, Uint8Array.of(2, 3, 4));
  const keyShare = ext(51, u16(0)); // empty client_shares -> forces HelloRetryRequest
  const exts = cat(serverName, groups, sig, versions, keyShare);
  const body = cat(
    Uint8Array.of(3, 3), rand(32), Uint8Array.of(32), rand(32),
    u16(6), Uint8Array.of(0x13, 1, 0x13, 2, 0x13, 3), Uint8Array.of(1, 0),
    u16(exts.length), exts,
  );
  const hs = cat(Uint8Array.of(1, 0, body.length >> 8, body.length & 255), body);
  return cat(Uint8Array.of(0x16, 3, 1), u16(hs.length), hs);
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

export async function probeGroup(host: string, port: number, group: number, timeoutMs: number): Promise<"supported" | "unsupported" | "error"> {
  let socket: ReturnType<typeof connect> | undefined;
  try {
    socket = connect({ hostname: host, port }, { secureTransport: "off", allowHalfOpen: false });
    const w = socket.writable.getWriter();
    await w.write(buildClientHello(host, group));
    w.releaseLock();
    const reader = new BufReader(socket.readable.getReader());
    const head = await reader.read(5, timeoutMs);
    const len = (head[3] << 8) | head[4];
    const body = await reader.read(Math.min(len, 16384), timeoutMs);
    const r = parseResponse(cat(head, body));
    return r.kind === "hrr" && r.group === group ? "supported" : "unsupported";
  } catch {
    return "error";
  } finally {
    try { await socket?.close(); } catch {}
  }
}

export interface TLSResult {
  protocol: "tls"; host: string; port: number; reachable: boolean; tls13: boolean;
  supported_groups: string[]; pq_groups: string[]; legacy_groups: string[];
}

export async function checkTLS(host: string, port = 443, timeoutMs = 5000): Promise<TLSResult> {
  const ids = Object.keys(GROUPS).map(Number);
  // Workers allow ~6 simultaneous outbound connections per request.
  const res = await pool(ids, 5, (g) => probeGroup(host, port, g, timeoutMs));
  const supported = ids.filter((_, i) => res[i] === "supported");
  const names = supported.map((g) => GROUPS[g][0]);
  const kind = (g: number) => GROUPS[g][1];
  return {
    protocol: "tls", host, port,
    reachable: res.some((r) => r !== "error"),
    tls13: supported.length > 0,
    supported_groups: names,
    pq_groups: supported.filter((g) => ["hybrid", "pure-pq"].includes(kind(g))).map((g) => GROUPS[g][0]),
    legacy_groups: supported.filter((g) => kind(g) === "legacy-draft").map((g) => GROUPS[g][0]),
  };
}
