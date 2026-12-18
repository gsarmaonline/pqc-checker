import { BufReader, Progress, describeError, dial } from "./net";

export const PQ_KEX = [
  "mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com",
  "mlkem768nistp256-sha256", "mlkem1024nistp384-sha384",
];

export function parseKexLists(payload: Uint8Array): string[][] {
  if (payload[0] !== 20) throw new Error("not KEXINIT");
  const dv = new DataView(payload.buffer, payload.byteOffset, payload.byteLength);
  const lists: string[][] = [];
  let p = 17;
  for (let i = 0; i < 10 && p + 4 <= payload.length; i++) {
    const n = dv.getUint32(p);
    p += 4;
    lists.push(new TextDecoder().decode(payload.subarray(p, p + n)).split(",").filter(Boolean));
    p += n;
  }
  return lists;
}
export const parseKexinit = (payload: Uint8Array): string[] => parseKexLists(payload)[0];

export interface SshSoftware { name: string; version: string; major: number; minor: number; pq_default: "none" | "sntrup" | "mlkem-available" | "mlkem" }

/** Parse OpenSSH's version from the banner and map it to its post-quantum default (per OpenSSH release notes). */
export function parseSoftware(banner: string): SshSoftware | null {
  const m = banner.match(/OpenSSH_(\d+)\.(\d+)/);
  if (!m) return null;
  const major = Number(m[1]), minor = Number(m[2]);
  const v = major * 100 + minor;
  // 9.0: sntrup761x25519 becomes default. 9.9: mlkem768x25519-sha256 added. 10.0: ML-KEM hybrid becomes default.
  const pq_default = v >= 1000 ? "mlkem" : v >= 909 ? "mlkem-available" : v >= 900 ? "sntrup" : "none";
  return { name: "OpenSSH", version: `${major}.${minor}`, major, minor, pq_default };
}

export interface SSHResult {
  protocol: "ssh"; host: string; port: number; reachable: boolean;
  banner: string; software?: SshSoftware | null; strict_kex: boolean; kex: string[]; pq_kex: string[]; host_keys: string[]; pq_host_keys: string[];
  ciphers: string[]; macs: string[];
  weak: { kex: string[]; host_keys: string[]; ciphers: string[]; macs: string[] };
  error?: string;
}

const weakKex = (k: string) => /sha1|group1-|group-exchange-sha1/.test(k);
const weakHost = (k: string) => k === "ssh-rsa" || k === "ssh-dss";
const weakCipher = (c: string) => /cbc|3des|arcfour|blowfish|cast128/.test(c);
const weakMac = (m: string) => /md5|-96$|^hmac-sha1$/.test(m);

export async function checkSSH(host: string, port = 22, timeoutMs = 5000, progress: Progress = () => {}): Promise<SSHResult> {
  let socket: Awaited<ReturnType<typeof dial>> | undefined;
  const fail: SSHResult = {
    protocol: "ssh", host, port, reachable: false, banner: "", strict_kex: false, kex: [], pq_kex: [], host_keys: [], pq_host_keys: [],
    ciphers: [], macs: [], weak: { kex: [], host_keys: [], ciphers: [], macs: [] },
  };
  const t0 = Date.now();
  try {
    socket = await dial(host, port);
  } catch (e) {
    const d = describeError(e);
    progress(`TCP connect to ${host}:${port} failed: ${d.text}`, "bad");
    return { ...fail, error: d.text };
  }
  progress(`TCP connect OK (${Date.now() - t0} ms)`, "ok");
  try {
    const reader = new BufReader(socket.readable.getReader());
    let banner = "";
    for (let i = 0; i < 32 && !banner; i++) {
      const l = await reader.readLine(timeoutMs);
      if (l.startsWith("SSH-")) banner = l.trim();
    }
    if (!banner) { progress("No SSH banner received", "bad"); return { ...fail, error: "no SSH banner (not an SSH service?)" }; }
    progress(`Banner · ${banner}`, "info");
    const w = socket.writable.getWriter();
    await w.write(new TextEncoder().encode("SSH-2.0-pqc-checker\r\n"));
    w.releaseLock();
    const len = new DataView((await reader.read(4, timeoutMs)).buffer).getUint32(0);
    if (len > 65536) return fail;
    const pkt = await reader.read(len, timeoutMs);
    const L = parseKexLists(pkt.subarray(1, len - pkt[0]));
    const [kex, hk, c2s, s2c, m2s, s2m] = L;
    const ciphers = [...new Set([...(c2s ?? []), ...(s2c ?? [])])];
    const macs = [...new Set([...(m2s ?? []), ...(s2m ?? [])])];
    const pq = kex.filter((k) => PQ_KEX.includes(k));
    progress(`Key exchange · ${kex.length} algorithms offered; post-quantum: ${pq.length ? pq.join(", ") : "none"}`, pq.length ? "ok" : "bad");
    const sw = parseSoftware(banner);
    if (sw) progress(`Software · OpenSSH ${sw.version} (PQ default: ${{ none: "none", sntrup: "sntrup761x25519 (non-NIST)", "mlkem-available": "sntrup761; ML-KEM available but not default", mlkem: "ML-KEM hybrid" }[sw.pq_default]})`, sw.pq_default === "mlkem" ? "ok" : "info");
    if (kex.includes("kex-strict-s-v00@openssh.com")) progress("Strict KEX · supported (Terrapin mitigation)", "ok"); else progress("Strict KEX · not advertised (Terrapin mitigation missing)", "warn");
    progress(`Host keys · ${(hk ?? []).join(", ") || "none"}`, "info");
    progress(`Ciphers / MACs · ${ciphers.length} ciphers, ${macs.length} MACs`, "info");
    return {
      protocol: "ssh", host, port, reachable: true, banner, software: parseSoftware(banner), strict_kex: kex.includes("kex-strict-s-v00@openssh.com"), kex, pq_kex: kex.filter((k) => PQ_KEX.includes(k)),
      host_keys: hk ?? [], pq_host_keys: (hk ?? []).filter((k) => /ml-?dsa|slh-?dsa/i.test(k)),
      ciphers, macs,
      weak: { kex: kex.filter(weakKex), host_keys: (hk ?? []).filter(weakHost), ciphers: ciphers.filter(weakCipher), macs: macs.filter(weakMac) },
    };
  } catch (e) {
    return { ...fail, error: String(e) };
  } finally {
    try { await socket?.close(); } catch {}
  }
}
