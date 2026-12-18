/**
 * A minimal TLS 1.3 *client* handshake, used as a prober (not a general-purpose TLS stack).
 *
 * It completes a real handshake, optionally with an ML-KEM hybrid key share (X25519MLKEM768), decrypts
 * the server's EncryptedExtensions/Certificate/CertificateVerify/Finished flight, and verifies the server
 * Finished MAC. A verified Finished proves both sides derived the same keys, i.e. the post-quantum key
 * exchange worked end to end. It does NOT validate the certificate chain or the CertificateVerify
 * signature: we only observe what the server presents. It never sends application data.
 */
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { x25519 } from "@noble/curves/ed25519.js";
import { sha256, sha384 } from "@noble/hashes/sha2.js";
import { extract, expand } from "@noble/hashes/hkdf.js";
import { hmac } from "@noble/hashes/hmac.js";
import type { CHash } from "@noble/hashes/utils.js";
import { Session, cat } from "./net";

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Hash = CHash<any>;

export const G_X25519 = 0x001d;
export const G_X25519_MLKEM768 = 0x11ec;

const u16 = (n: number) => Uint8Array.of(n >> 8, n & 255);
const u24 = (n: number) => Uint8Array.of(n >> 16, (n >> 8) & 255, n & 255);
const ext = (t: number, d: Uint8Array) => cat(u16(t), u16(d.length), d);
const rand = (n: number) => crypto.getRandomValues(new Uint8Array(n));
const enc = new TextEncoder();
const isIP = (h: string) => /^\d+(\.\d+){3}$/.test(h);

export type HsStatus = "complete" | "alert" | "hrr" | "timeout" | "closed" | "bad-share" | "decrypt-fail" | "finished-mismatch" | "error";

export interface HandshakeResult {
  status: HsStatus;
  /** Group the server selected (numeric TLS code). */
  group?: number;
  cipher?: string;
  finished_verified: boolean;
  /** DER certificates from the server's TLS 1.3 Certificate message. */
  certs: Uint8Array[];
  /** CertificateVerify signature scheme code. */
  sig_scheme?: number;
  client_hello_bytes: number;
  server_flight_bytes: number;
  ms: number;
  alert?: number;
  detail?: string;
}

export interface HandshakeOpts {
  /** Order of the supported_groups extension. */
  groups: number[];
  /** Groups for which we send a key share (must be a subset of `groups`; order = key_share order). */
  shares: number[];
  timeoutMs?: number;
}

const SIGS = [0x0403, 0x0804, 0x0807, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201];
const CIPHERS: Record<number, { name: string; hash: Hash; keyLen: number; hashLen: number }> = {
  0x1301: { name: "TLS_AES_128_GCM_SHA256", hash: sha256, keyLen: 16, hashLen: 32 },
  0x1302: { name: "TLS_AES_256_GCM_SHA384", hash: sha384, keyLen: 32, hashLen: 48 },
};

interface KeyPair { group: number; share: Uint8Array; secret: (serverShare: Uint8Array) => Uint8Array }

function makeShare(group: number): KeyPair {
  if (group === G_X25519) {
    const k = x25519.keygen();
    return { group, share: k.publicKey, secret: (s) => x25519.getSharedSecret(k.secretKey, s) };
  }
  if (group === G_X25519_MLKEM768) {
    const kem = ml_kem768.keygen();
    const x = x25519.keygen();
    return {
      group,
      share: cat(kem.publicKey, x.publicKey),            // ML-KEM encapsulation key (1184) || X25519 (32)
      secret: (s) => {
        if (s.length !== 1088 + 32) throw new Error(`bad hybrid share length ${s.length}`);
        const ss = ml_kem768.decapsulate(s.subarray(0, 1088), kem.secretKey);
        return cat(ss, x25519.getSharedSecret(x.secretKey, s.subarray(1088))); // ML-KEM secret first, per the hybrid draft
      },
    };
  }
  throw new Error(`unsupported group ${group}`);
}

export function buildHello(host: string, groups: number[], shares: KeyPair[]): Uint8Array {
  const sni = isIP(host) ? new Uint8Array(0) : (() => {
    const n = enc.encode(host);
    return ext(0, cat(u16(n.length + 3), Uint8Array.of(0), u16(n.length), n));
  })();
  const ks = cat(...shares.map((k) => cat(u16(k.group), u16(k.share.length), k.share)));
  const exts = cat(
    sni,
    ext(10, cat(u16(groups.length * 2), ...groups.map(u16))),
    ext(13, cat(u16(SIGS.length * 2), ...SIGS.map(u16))),
    ext(43, Uint8Array.of(2, 3, 4)),
    ext(45, Uint8Array.of(1, 1)),                         // psk_key_exchange_modes: psk_dhe_ke (middlebox-friendly)
    ext(51, cat(u16(ks.length), ks)),
  );
  const body = cat(
    Uint8Array.of(3, 3), rand(32), Uint8Array.of(32), rand(32),
    u16(4), u16(0x1301), u16(0x1302), Uint8Array.of(1, 0), u16(exts.length), exts,
  );
  const hs = cat(Uint8Array.of(1), u24(body.length), body);
  return hs; // handshake message (no record header)
}

const record = (type: number, body: Uint8Array) => cat(Uint8Array.of(type, 3, 1), u16(body.length), body);

function hkdfLabel(len: number, label: string, ctx: Uint8Array): Uint8Array {
  const l = enc.encode("tls13 " + label);
  return cat(u16(len), Uint8Array.of(l.length), l, Uint8Array.of(ctx.length), ctx);
}
const expandLabel = (h: Hash, secret: Uint8Array, label: string, ctx: Uint8Array, len: number) =>
  expand(h, secret, hkdfLabel(len, label, ctx), len);

async function aesKey(raw: Uint8Array) { return crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["decrypt"]); }

function parseServerHello(m: Uint8Array): { random: Uint8Array; cipher: number; group?: number; keyShare?: Uint8Array; version?: number } {
  // m = body (after the 4-byte handshake header)
  let p = 2;
  const random = m.slice(p, p + 32); p += 32;
  p += 1 + m[p];
  const cipher = (m[p] << 8) | m[p + 1]; p += 3; // suite + compression
  const extLen = (m[p] << 8) | m[p + 1]; p += 2;
  const end = Math.min(p + extLen, m.length);
  let group: number | undefined, keyShare: Uint8Array | undefined, version: number | undefined;
  while (p + 4 <= end) {
    const t = (m[p] << 8) | m[p + 1], l = (m[p + 2] << 8) | m[p + 3];
    const d = m.subarray(p + 4, p + 4 + l);
    if (t === 51) { group = (d[0] << 8) | d[1]; if (l > 2) { const kl = (d[2] << 8) | d[3]; keyShare = d.slice(4, 4 + kl); } }
    if (t === 43) version = (d[0] << 8) | d[1];
    p += 4 + l;
  }
  return { random, cipher, group, keyShare, version };
}

export function parseCertificate13(m: Uint8Array): Uint8Array[] {
  const out: Uint8Array[] = [];
  let p = 1 + m[0];                                  // certificate_request_context
  const total = (m[p] << 16) | (m[p + 1] << 8) | m[p + 2]; p += 3;
  const end = Math.min(m.length, p + total);
  while (p + 3 <= end) {
    const l = (m[p] << 16) | (m[p + 1] << 8) | m[p + 2]; p += 3;
    if (p + l > end) break;
    out.push(m.slice(p, p + l)); p += l;
    const el = (m[p] << 8) | m[p + 1]; p += 2 + el;  // per-certificate extensions
  }
  return out;
}

const HRR_RANDOM = "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c";
const hex = (b: Uint8Array) => [...b].map((x) => x.toString(16).padStart(2, "0")).join("");

export async function tls13Handshake(s: Session, host: string, opts: HandshakeOpts): Promise<HandshakeResult> {
  const t = opts.timeoutMs ?? 5000;
  const t0 = Date.now();
  const res: HandshakeResult = { status: "error", finished_verified: false, certs: [], client_hello_bytes: 0, server_flight_bytes: 0, ms: 0 };
  const done = (r: Partial<HandshakeResult>): HandshakeResult => ({ ...res, ...r, ms: Date.now() - t0 });
  try {
    const keys = opts.shares.map(makeShare);
    const ch = buildHello(host, opts.groups, keys);
    const chRec = record(0x16, ch);
    res.client_hello_bytes = chRec.length;
    await s.write(chRec);

    const readRec = async () => {
      const head = await s.reader.read(5, t);
      const len = (head[3] << 8) | head[4];
      if (len > 16384 + 512) throw new Error("oversized record");
      const body = await s.reader.read(len, t);
      res.server_flight_bytes += 5 + len;
      return { head, type: head[0], body };
    };

    // --- ServerHello (plaintext), skipping any middlebox-compat ChangeCipherSpec
    let shMsg: Uint8Array | null = null;
    for (let i = 0; i < 4 && !shMsg; i++) {
      const r = await readRec();
      if (r.type === 0x15) return done({ status: "alert", alert: r.body[1] ?? 0 });
      if (r.type === 0x14) continue;
      if (r.type !== 0x16 || r.body[0] !== 2) return done({ status: "error", detail: "unexpected first record" });
      shMsg = r.body.subarray(0, 4 + ((r.body[1] << 16) | (r.body[2] << 8) | r.body[3]));
    }
    if (!shMsg) return done({ status: "error", detail: "no ServerHello" });
    const sh = parseServerHello(shMsg.subarray(4));
    if (hex(sh.random) === HRR_RANDOM) return done({ status: "hrr", group: sh.group });
    if (sh.version !== 0x0304) return done({ status: "error", detail: "server did not negotiate TLS 1.3" });
    const suite = CIPHERS[sh.cipher];
    if (!suite) return done({ status: "error", detail: `unexpected cipher 0x${sh.cipher.toString(16)}` });
    const mine = keys.find((k) => k.group === sh.group);
    if (!mine || !sh.keyShare) return done({ status: "bad-share", group: sh.group, detail: "server chose a group we sent no key share for" });

    // --- Key schedule
    let shared: Uint8Array;
    try { shared = mine.secret(sh.keyShare); }
    catch (e) { return done({ status: "bad-share", group: sh.group, cipher: suite.name, detail: String((e as Error).message ?? e) }); }
    const H = suite.hash, hl = suite.hashLen;
    const zeros = new Uint8Array(hl);
    const early = extract(H, zeros, zeros);
    const derived = expandLabel(H, early, "derived", H(new Uint8Array(0)), hl);
    const hsSecret = extract(H, shared, derived);
    let transcript: Uint8Array = cat(ch, shMsg);
    const sTraffic = expandLabel(H, hsSecret, "s hs traffic", H(transcript), hl);
    const key = await aesKey(expandLabel(H, sTraffic, "key", new Uint8Array(0), suite.keyLen));
    const iv = expandLabel(H, sTraffic, "iv", new Uint8Array(0), 12);
    const finKey = expandLabel(H, sTraffic, "finished", new Uint8Array(0), hl);

    // --- Encrypted server flight
    let seq = 0n;
    let hsBuf = new Uint8Array(0);
    for (let i = 0; i < 40; i++) {
      const r = await readRec();
      if (r.type === 0x14) continue;
      if (r.type === 0x15) return done({ status: "alert", group: sh.group, cipher: suite.name, alert: r.body[1] ?? 0 });
      if (r.type !== 0x17) return done({ status: "error", group: sh.group, cipher: suite.name, detail: `unexpected record type ${r.type}` });
      const nonce = iv.slice();
      for (let b = 0; b < 8; b++) nonce[11 - b] ^= Number((seq >> BigInt(8 * b)) & 0xffn);
      seq++;
      let pt: Uint8Array;
      try { pt = new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: nonce, additionalData: r.head, tagLength: 128 }, key, r.body)); }
      catch { return done({ status: "decrypt-fail", group: sh.group, cipher: suite.name, detail: "could not decrypt the server flight (key agreement mismatch)" }); }
      let end = pt.length;
      while (end > 0 && pt[end - 1] === 0) end--;
      const inner = pt[end - 1];
      if (inner === 0x15) return done({ status: "alert", group: sh.group, cipher: suite.name, alert: pt[end - 1 - 1] ?? 0 });
      if (inner !== 0x16) continue;
      hsBuf = cat(hsBuf, pt.subarray(0, end - 1));
      while (hsBuf.length >= 4) {
        const mt = hsBuf[0], ml = (hsBuf[1] << 16) | (hsBuf[2] << 8) | hsBuf[3];
        if (hsBuf.length < 4 + ml) break;
        const full = hsBuf.slice(0, 4 + ml), body = full.subarray(4);
        hsBuf = hsBuf.slice(4 + ml);
        if (mt === 20) { // Finished: HMAC over transcript up to CertificateVerify
          const expect = hmac(H, finKey, H(transcript));
          let diff = expect.length === body.length ? 0 : 1;
          for (let k = 0; k < expect.length && k < body.length; k++) diff |= expect[k] ^ body[k];
          return done({ status: diff === 0 ? "complete" : "finished-mismatch", group: sh.group, cipher: suite.name, finished_verified: diff === 0 });
        }
        if (mt === 11) res.certs = parseCertificate13(body);
        if (mt === 15) res.sig_scheme = (body[0] << 8) | body[1];
        transcript = cat(transcript, full);
      }
    }
    return done({ status: "error", group: sh.group, cipher: suite.name, detail: "server flight did not end with Finished" });
  } catch (e) {
    const m = String((e as Error)?.message ?? e);
    return done({ status: /timeout/.test(m) ? "timeout" : /closed|reset/i.test(m) ? "closed" : "error", detail: m.slice(0, 120) });
  }
}
