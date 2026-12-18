/* eslint-disable @typescript-eslint/no-explicit-any */
// DNS-derived context: CDN/provider detection, HTTPS (SVCB) records, DANE/TLSA, and mail posture (MTA-STS).
import { DohCache, doh } from "./dns";

interface ProviderSig { name: string; kind: "cdn" | "cloud" | "paas" | "dns"; re: RegExp }

// Matched against the CNAME chain (hosting) and NS records (DNS operator). DNS evidence is far more reliable than HTTP headers.
const PROVIDERS: ProviderSig[] = [
  { name: "Amazon CloudFront", kind: "cdn", re: /\.cloudfront\.net\.?$/ },
  { name: "Fastly", kind: "cdn", re: /\.(fastly\.net|fastlylb\.net|global\.ssl\.fastly\.net)\.?$/ },
  { name: "Akamai", kind: "cdn", re: /\.(akamaiedge\.net|akamai\.net|edgekey\.net|edgesuite\.net|akadns\.net|akamaitechnologies\.com)\.?$/ },
  { name: "Cloudflare", kind: "cdn", re: /(\.cdn\.cloudflare\.net|\.ns\.cloudflare\.com|\.cloudflare\.net)\.?$/ },
  { name: "Azure Front Door / CDN", kind: "cdn", re: /\.(azureedge\.net|azurefd\.net|afd\.azureedge\.net|t-msedge\.net)\.?$/ },
  { name: "Azure Traffic Manager / App Service", kind: "cloud", re: /\.(trafficmanager\.net|azurewebsites\.net|cloudapp\.azure\.com)\.?$/ },
  { name: "Google Cloud / Google front end", kind: "cloud", re: /\.(googlehosted\.com|googleusercontent\.com|ghs\.google\.com|run\.app|appspot\.com|c\.storage\.googleapis\.com)\.?$/ },
  { name: "AWS load balancer / API Gateway", kind: "cloud", re: /\.(elb\.amazonaws\.com|execute-api\.[a-z0-9-]+\.amazonaws\.com|awsglobalaccelerator\.com|elasticbeanstalk\.com)\.?$/ },
  { name: "Imperva", kind: "cdn", re: /\.(incapdns\.net|impervadns\.net)\.?$/ },
  { name: "Edgio / EdgeCast", kind: "cdn", re: /\.(edgecastcdn\.net|edgio\.net|llnwd\.net)\.?$/ },
  { name: "Bunny CDN", kind: "cdn", re: /\.b-cdn\.net\.?$/ },
  { name: "CDN77", kind: "cdn", re: /\.cdn77\.org\.?$/ },
  { name: "Sucuri", kind: "cdn", re: /\.sucuri\.net\.?$/ },
  { name: "Vercel", kind: "paas", re: /\.(vercel-dns\.com|vercel\.app)\.?$/ },
  { name: "Netlify", kind: "paas", re: /\.(netlify\.app|netlify\.com|netlifyglobalcdn\.com)\.?$/ },
  { name: "Heroku", kind: "paas", re: /\.(herokuapp\.com|herokudns\.com)\.?$/ },
  { name: "GitHub Pages", kind: "paas", re: /\.github\.io\.?$/ },
  { name: "Shopify", kind: "paas", re: /\.(myshopify\.com|shops\.myshopify\.com)\.?$/ },
  { name: "Squarespace", kind: "paas", re: /\.squarespace\.com\.?$/ },
  { name: "WP Engine", kind: "paas", re: /\.wpengine\.com\.?$/ },
  { name: "AWS Route 53 (DNS only)", kind: "dns", re: /\.awsdns-\d+\.(com|net|org|co\.uk)\.?$/ },
  { name: "Google Cloud DNS (DNS only)", kind: "dns", re: /\.googledomains\.com\.?$/ },
  { name: "Azure DNS (DNS only)", kind: "dns", re: /\.azure-dns\.(com|net|org|info)\.?$/ },
  { name: "NS1 (DNS only)", kind: "dns", re: /\.nsone\.net\.?$/ },
];

export interface DnsContext {
  cname_chain: string[];
  ns: string[];
  provider: { name: string; kind: string; via: "cname" | "ns"; evidence: string } | null;
  dns_provider: string | null;
  https_rr: { present: boolean; alpn: string[]; http3: boolean; ech: boolean } | null;
  tlsa: { present: boolean; records: { usage: number; selector: number; matching: number }[]; validated: boolean } | null;
  mail?: MailPosture;
}

export interface MailPosture {
  domain: string;
  mx: string[];
  mta_sts: { dns_record: boolean; policy: { mode?: string; max_age?: number; mx: string[] } | null };
  tls_rpt: boolean;
  tlsa: { host: string; present: boolean }[];
  dane: boolean;
}

const strip = (d: string) => d.replace(/\.$/, "").toLowerCase();
const unq = (s: string) => s.replace(/^"|"$/g, "");

function hexToBytes(h: string): Uint8Array { return Uint8Array.from(h.match(/../g) ?? [], (x) => parseInt(x, 16)); }

/** Parse the presentation or generic (\# len hex) form of an HTTPS RR. */
export function parseHttpsRR(data: string): { alpn: string[]; ech: boolean } {
  if (data.startsWith("\\#")) {
    const b = hexToBytes(data.split(/\s+/).slice(2).join(""));
    let p = 2;                                         // priority
    while (p < b.length && b[p] !== 0) p += 1 + b[p];  // target name (wire labels)
    p++;
    let alpn: string[] = [], ech = false;
    while (p + 4 <= b.length) {
      const key = (b[p] << 8) | b[p + 1], len = (b[p + 2] << 8) | b[p + 3];
      const v = b.subarray(p + 4, p + 4 + len);
      if (key === 1) { for (let i = 0; i < v.length; i += 1 + v[i]) alpn.push(new TextDecoder().decode(v.subarray(i + 1, i + 1 + v[i]))); }
      if (key === 5) ech = true;
      p += 4 + len;
    }
    return { alpn, ech };
  }
  const m = data.match(/alpn="?([^\s"]+)"?/);
  return { alpn: m ? m[1].split(",") : [], ech: /\bech=/.test(data) };
}

export function parseTlsa(data: string): { usage: number; selector: number; matching: number } | null {
  if (data.startsWith("\\#")) {
    const b = hexToBytes(data.split(/\s+/).slice(2).join(""));
    return b.length >= 3 ? { usage: b[0], selector: b[1], matching: b[2] } : null;
  }
  const m = data.match(/^(\d+)\s+(\d+)\s+(\d+)\s/);
  return m ? { usage: +m[1], selector: +m[2], matching: +m[3] } : null;
}

export function matchProvider(names: string[]): { sig: ProviderSig; evidence: string } | null {
  for (const n of names) for (const sig of PROVIDERS) if (sig.kind !== "dns" && sig.re.test(n.toLowerCase())) return { sig, evidence: n };
  return null;
}

async function apexNs(host: string, cache: DohCache): Promise<{ zone: string; ns: string[] } | null> {
  const labels = host.split(".");
  for (let i = 0; i <= labels.length - 2; i++) {
    const zone = labels.slice(i).join(".");
    const r = await doh(zone, "NS", cache);
    const ns = (r?.Answer ?? []).filter((x) => x.type === 2).map((x) => strip(x.data));
    if (ns.length) return { zone, ns };
  }
  return null;
}

async function mtaSts(domain: string): Promise<{ mode?: string; max_age?: number; mx: string[] } | null> {
  try {
    const r = await fetch(`https://mta-sts.${domain}/.well-known/mta-sts.txt`, { redirect: "manual", signal: AbortSignal.timeout(4000), headers: { "user-agent": "pqc-checker" } });
    if (!r.ok) return null;
    const txt = (await r.text()).slice(0, 4096);
    const kv = (k: string) => [...txt.matchAll(new RegExp(`^${k}:\\s*(.+)$`, "gim"))].map((m) => m[1].trim());
    if (!/^version:\s*STSv1/im.test(txt)) return null;
    return { mode: kv("mode")[0], max_age: Number(kv("max_age")[0]) || undefined, mx: kv("mx") };
  } catch { return null; }
}

export async function mailPosture(domain: string, cache: DohCache): Promise<MailPosture | undefined> {
  const mxr = await doh(domain, "MX", cache);
  const mx = (mxr?.Answer ?? []).filter((x) => x.type === 15).map((x) => strip(x.data.split(/\s+/)[1] ?? "")).filter(Boolean).slice(0, 3);
  if (!mx.length) return undefined;
  const [stsTxt, rpt, tlsa, policy] = await Promise.all([
    doh(`_mta-sts.${domain}`, "TXT", cache),
    doh(`_smtp._tls.${domain}`, "TXT", cache),
    Promise.all(mx.map(async (h) => ({ host: h, present: ((await doh(`_25._tcp.${h}`, "TLSA", cache))?.Answer ?? []).some((a) => a.type === 52) }))),
    mtaSts(domain),
  ]);
  return {
    domain, mx,
    mta_sts: { dns_record: (stsTxt?.Answer ?? []).some((a) => /v=STSv1/.test(a.data)), policy },
    tls_rpt: (rpt?.Answer ?? []).some((a) => /v=TLSRPTv1/.test(a.data)),
    tlsa, dane: tlsa.some((t) => t.present),
  };
}

export async function dnsContext(host: string, port: number, protocol: string, cache: DohCache): Promise<DnsContext | null> {
  if (/^\d+(\.\d+){3}$/.test(host)) return null;
  const isTlsWeb = protocol === "tls";
  const [a, nsInfo, https, tlsa] = await Promise.all([
    doh(host, "A", cache),
    apexNs(host, cache),
    isTlsWeb && port === 443 ? doh(host, "HTTPS", cache) : Promise.resolve(null),
    doh(`_${port}._tcp.${host}`, "TLSA", cache),
  ]);
  if (!a && !nsInfo) return null;
  const chain = (a?.Answer ?? []).filter((x) => x.type === 5).map((x) => strip(x.data));
  const ns = nsInfo?.ns ?? [];
  const hit = matchProvider(chain);
  let provider: DnsContext["provider"] = hit ? { name: hit.sig.name, kind: hit.sig.kind, via: "cname", evidence: hit.evidence } : null;
  if (!provider) {
    const nh = ns.map((n) => ({ n, sig: PROVIDERS.find((p) => p.re.test(n)) })).find((x) => x.sig && x.sig.name === "Cloudflare");
    if (nh) provider = { name: "Cloudflare", kind: "cdn", via: "ns", evidence: nh.n };
  }
  const dnsHit = ns.map((n) => PROVIDERS.find((p) => p.kind === "dns" && p.re.test(n))).find(Boolean);
  const hrr = (https?.Answer ?? []).filter((x) => x.type === 65).map((x) => parseHttpsRR(x.data));
  const alpn = [...new Set(hrr.flatMap((h) => h.alpn))];
  const tl = (tlsa?.Answer ?? []).filter((x) => x.type === 52).map((x) => parseTlsa(x.data)).filter(Boolean) as any[];
  const ctx: DnsContext = {
    cname_chain: chain, ns, provider, dns_provider: dnsHit ? dnsHit.name : null,
    https_rr: https ? { present: hrr.length > 0, alpn, http3: alpn.some((x) => /^h3/.test(x)), ech: hrr.some((h) => h.ech) } : null,
    tlsa: { present: tl.length > 0, records: tl, validated: !!tlsa?.AD },
  };
  if (["smtp", "imap", "pop3"].includes(protocol) || port === 465 || port === 587) {
    ctx.mail = await mailPosture(nsInfo?.zone ?? host, cache);
  }
  return ctx;
}

import { fixesFor } from "./remediate";
import type { Finding } from "./score";

export function dnsFindings(c: DnsContext | null): Finding[] {
  if (!c) return [];
  const f: Finding[] = [];
  const add = (id: string, severity: Finding["severity"], message: string) => { const fix = fixesFor(id); f.push(fix ? { id, severity, message, fix } : { id, severity, message }); };
  if (c.provider && c.provider.kind !== "dns") {
    add("DNS-CDN-001", "info", `DNS shows this name is served via ${c.provider.name} (${c.provider.via === "cname" ? "CNAME" : "nameserver"} ${c.provider.evidence}). This result describes ${c.provider.name}'s edge, not your origin: check the origin separately, and the edge's own post-quantum settings.`);
  }
  if (c.https_rr?.present) {
    add("DNS-HTTPS-001", "info", `HTTPS DNS record advertises ${c.https_rr.alpn.join(", ") || "no ALPN"}${c.https_rr.http3 ? " (HTTP/3 over QUIC, which we can't probe over UDP)" : ""}${c.https_rr.ech ? " and Encrypted Client Hello (ECH)" : ""}.`);
  }
  if (c.tlsa?.present) add("DNS-DANE-001", "info", `DANE: ${c.tlsa.records.length} TLSA record(s) published${c.tlsa.validated ? " and DNSSEC-validated" : " (not DNSSEC-validated, so clients cannot rely on them)"}.`);
  if (c.mail) {
    const m = c.mail;
    if (!m.mta_sts.policy) add("MAIL-001", "low", `No valid MTA-STS policy for ${m.domain}${m.mta_sts.dns_record ? " (a DNS record exists but the policy file could not be fetched)" : ""}. Without it, SMTP TLS can be silently downgraded.`);
    else add("MAIL-003", m.mta_sts.policy.mode === "enforce" ? "info" : "low", `MTA-STS policy present (mode: ${m.mta_sts.policy.mode ?? "unknown"}).${m.mta_sts.policy.mode !== "enforce" ? " Switch to mode: enforce once reports look clean." : ""}`);
    if (!m.dane) add("MAIL-002", "info", `No DANE (TLSA) records for MX hosts (${m.mx.join(", ")}). DANE needs DNSSEC and is the strongest downgrade protection for SMTP.`);
    else add("MAIL-004", "info", "DANE TLSA records found for the MX hosts.");
    if (!m.tls_rpt) add("MAIL-005", "info", "No SMTP TLS reporting (TLS-RPT) record, so you won't see delivery failures caused by TLS problems.");
  }
  return f;
}
