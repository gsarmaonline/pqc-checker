// Minimal DER X.509 reader: enough to report algorithms, key sizes, names and validity.
const OIDS: Record<string, string> = {
  "1.2.840.113549.1.1.1": "RSA", "1.2.840.113549.1.1.4": "md5WithRSA", "1.2.840.113549.1.1.5": "sha1WithRSA",
  "1.2.840.113549.1.1.10": "RSASSA-PSS", "1.2.840.113549.1.1.11": "sha256WithRSA",
  "1.2.840.113549.1.1.12": "sha384WithRSA", "1.2.840.113549.1.1.13": "sha512WithRSA",
  "1.2.840.10045.2.1": "ECDSA", "1.2.840.10045.4.1": "sha1WithECDSA", "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
  "1.2.840.10045.4.3.3": "ecdsa-with-SHA384", "1.2.840.10045.4.3.4": "ecdsa-with-SHA512",
  "1.3.101.112": "Ed25519", "1.3.101.113": "Ed448",
  "1.2.840.10045.3.1.7": "P-256", "1.3.132.0.34": "P-384", "1.3.132.0.35": "P-521",
  "2.16.840.1.101.3.4.3.17": "ML-DSA-44", "2.16.840.1.101.3.4.3.18": "ML-DSA-65", "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
};
for (let i = 20; i <= 31; i++) OIDS[`2.16.840.1.101.3.4.3.${i}`] = "SLH-DSA";

export interface CertInfo {
  subject: string; issuer: string; not_before: string; not_after: string; days_left: number;
  signature_algorithm: string; key_algorithm: string; key_detail: string; self_signed: boolean;
  pq_signature: boolean; pq_key: boolean; lifetime_days: number; sha256?: string;
}

interface TLV { tag: number; s: number; e: number }

function tlv(d: Uint8Array, p: number): TLV {
  if (p + 2 > d.length) throw new Error("der");
  const tag = d[p];
  let l = d[p + 1], s = p + 2;
  if (l & 0x80) {
    const n = l & 0x7f;
    if (n === 0 || n > 4) throw new Error("der");
    l = 0;
    for (let i = 0; i < n; i++) l = l * 256 + d[p + 2 + i];
    s = p + 2 + n;
  }
  if (s + l > d.length) throw new Error("der");
  return { tag, s, e: s + l };
}

function kids(d: Uint8Array, t: TLV): TLV[] {
  const out: TLV[] = [];
  for (let p = t.s; p < t.e;) { const c = tlv(d, p); out.push(c); p = c.e; }
  return out;
}

function oid(d: Uint8Array, t: TLV): string {
  const parts: number[] = [];
  let v = 0;
  for (let i = t.s; i < t.e; i++) {
    v = v * 128 + (d[i] & 0x7f);
    if (!(d[i] & 0x80)) { parts.push(v); v = 0; }
  }
  const first = parts.shift() ?? 0;
  const a = first < 80 ? Math.floor(first / 40) : 2;
  return [a, first - a * 40, ...parts].join(".");
}

const name = (o: string) => OIDS[o] ?? o;
const text = (d: Uint8Array, t: TLV) => new TextDecoder().decode(d.subarray(t.s, t.e));

function dn(d: Uint8Array, t: TLV): string {
  let cn = "", org = "";
  for (const rdn of kids(d, t)) for (const atv of kids(d, rdn)) {
    const [o, v] = kids(d, atv);
    const id = oid(d, o);
    if (id === "2.5.4.3") cn = text(d, v);
    if (id === "2.5.4.10") org = text(d, v);
  }
  return cn || org || "(none)";
}

function time(d: Uint8Array, t: TLV): string {
  const s = text(d, t);
  const g = t.tag === 0x17 ? (Number(s.slice(0, 2)) >= 50 ? "19" : "20") + s : s;
  return `${g.slice(0, 4)}-${g.slice(4, 6)}-${g.slice(6, 8)}T${g.slice(8, 10)}:${g.slice(10, 12)}:${g.slice(12, 14)}Z`;
}

export function parseCert(der: Uint8Array, now = Date.now()): CertInfo {
  const cert = tlv(der, 0);
  const tbs = kids(der, cert)[0];
  const f = kids(der, tbs);
  let i = 0;
  if (f[i].tag === 0xa0) i++;
  i++; // serial
  const sigAlg = name(oid(der, kids(der, f[i++])[0]));
  const issuer = f[i++], validity = f[i++], subject = f[i++], spki = f[i++];
  const [nb, na] = kids(der, validity);
  const notAfter = time(der, na);
  const [algSeq, bits] = kids(der, spki);
  const algKids = kids(der, algSeq);
  const keyAlg = name(oid(der, algKids[0]));
  let detail = "";
  if (keyAlg === "RSA") {
    const rsa = tlv(der, bits.s + 1);
    const mod = kids(der, rsa)[0];
    detail = `${(mod.e - mod.s - (der[mod.s] === 0 ? 1 : 0)) * 8}-bit`;
  } else if (keyAlg === "ECDSA" && algKids[1]) {
    detail = name(oid(der, algKids[1]));
  }
  const same = issuer.e - issuer.s === subject.e - subject.s &&
    der.subarray(issuer.s, issuer.e).every((b, k) => b === der[subject.s + k]);
  const pq = (n: string) => n.startsWith("ML-DSA") || n.startsWith("SLH-DSA");
  return {
    subject: dn(der, subject), issuer: dn(der, issuer),
    not_before: time(der, nb), not_after: notAfter,
    days_left: Math.floor((Date.parse(notAfter) - now) / 86400000),
    signature_algorithm: sigAlg, key_algorithm: keyAlg, key_detail: detail,
    self_signed: same, pq_signature: pq(sigAlg), pq_key: pq(keyAlg),
    lifetime_days: Math.round((Date.parse(notAfter) - Date.parse(time(der, nb))) / 86400000),
  };
}

export async function sha256hex(b: Uint8Array): Promise<string> {
  const h = new Uint8Array(await crypto.subtle.digest("SHA-256", b));
  return [...h].map((x) => x.toString(16).padStart(2, "0")).join("");
}
