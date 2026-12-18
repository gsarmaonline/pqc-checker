/* eslint-disable @typescript-eslint/no-explicit-any */
import { checkTLS } from "./tls";
import { checkSSH } from "./ssh";
import { checkDnssec, DohCache } from "./dns";
import { dnsContext, dnsFindings } from "./dnsinfo";
import { compliance } from "./compliance";
import { assessSSH, assessTLS } from "./score";
import type { Progress, StartTLS } from "./net";

export type Proto = "tls" | "ssh" | "smtp" | "imap" | "pop3" | "postgres" | "ldap" | "xmpp";
export const PROTOS: Proto[] = ["tls", "ssh", "smtp", "imap", "pop3", "postgres", "ldap", "xmpp"];
export const DEFAULT_PORT: Record<Proto, number> = { tls: 443, ssh: 22, smtp: 587, imap: 143, pop3: 110, postgres: 5432, ldap: 389, xmpp: 5222 };
const STARTTLS_PROTOS: Proto[] = ["smtp", "imap", "pop3", "postgres", "ldap", "xmpp"];

export interface Env {
  DB: D1Database;
  CACHE: KVNamespace;
  LIMITER: { limit(o: { key: string }): Promise<{ success: boolean }> };
  ASSETS: Fetcher;
  SCAN_QUEUE: Queue<ScanMsg>;
  ADMIN_TOKEN?: string;
  ALERT_WEBHOOK_URL?: string;
  TUNNEL?: DurableObjectNamespace<import("./tunnel-container").Tunnel>;
}
export interface ScanMsg { protocol: Proto; host: string; port: number; job?: string }

const CACHE_TTL = 600;

async function notify(env: Env, text: string, extra: object) {
  const u = env.ALERT_WEBHOOK_URL;
  if (!u || !u.startsWith("https://")) return;
  try { await fetch(u, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ text, ...extra }) }); } catch {}
}

async function persist(env: Env, r: any, job?: string) {
  const prev = await env.DB.prepare("SELECT verdict, score FROM scans WHERE host=? AND port=? AND protocol=? AND verdict != 'UNREACHABLE' ORDER BY id DESC LIMIT 1")
    .bind(r.host, r.port, r.protocol).first<{ verdict: string; score: number | null }>();
  await env.DB.prepare("INSERT INTO scans (host, port, protocol, verdict, detail, score, grade, job_id) VALUES (?,?,?,?,?,?,?,?)")
    .bind(r.host, r.port, r.protocol, r.verdict, JSON.stringify(r), r.score ?? null, r.grade ?? null, job ?? null).run();
  if (r.verdict !== "UNREACHABLE" && (!prev || prev.verdict !== r.verdict)) {
    await env.DB.prepare("INSERT INTO events (host, port, protocol, from_verdict, to_verdict, from_score, to_score) VALUES (?,?,?,?,?,?,?)")
      .bind(r.host, r.port, r.protocol, prev?.verdict ?? null, r.verdict, prev?.score ?? null, r.score ?? null).run();
    if (prev) {
      const better = r.verdict === "READY" || (r.verdict === "PARTIAL" && prev.verdict === "VULNERABLE");
      await notify(env, `${better ? "✅" : "⚠️"} ${r.host}:${r.port} (${r.protocol}) ${prev.verdict} → ${r.verdict} (score ${r.score})`, { host: r.host, port: r.port, from: prev.verdict, to: r.verdict });
    }
  }
}

export async function runScan(env: Env, protocol: Proto, host: string, port: number, opts: { fresh?: boolean; job?: string; progress?: Progress } = {}): Promise<any> {
  const key = `scan:v3:${protocol}:${host}:${port}`;
  const progress: Progress = opts.progress ?? (() => {});
  if (!opts.fresh) {
    const hit = await env.CACHE.get(key, "json");
    if (hit) { progress("Served from the 10-minute cache", "info"); return { ...(hit as object), cached: true }; }
  }
  const isSSH = protocol === "ssh";
  const starttls = STARTTLS_PROTOS.includes(protocol) ? (protocol as StartTLS) : undefined;
  const dcache: DohCache = new Map();
  const [raw, dnssec, dnsctx] = await Promise.all([
    isSSH ? checkSSH(host, port, 5000, progress) : checkTLS(host, port, 5000, starttls, progress),
    checkDnssec(host, dcache).then((d) => {
      if (d) progress(`DNSSEC · ${d.signed ? (d.validated ? "signed and validated" : "signed") : "not signed"}${d.algorithms.length ? " (" + d.algorithms.map((a) => a.name).join(", ") + ")" : ""}`, "info");
      return d;
    }),
    dnsContext(host, port, protocol, dcache).catch(() => null).then((c) => {
      if (c?.provider) progress(`DNS · served via ${c.provider.name} (${c.provider.via} ${c.provider.evidence})`, "info");
      if (c?.https_rr?.present) progress(`DNS · HTTPS record: ${c.https_rr.alpn.join(",") || "present"}${c.https_rr.ech ? " + ECH" : ""}`, "info");
      if (c?.mail) progress(`DNS · mail: MTA-STS ${c.mail.mta_sts.policy ? "present" : "absent"}, DANE ${c.mail.dane ? "present" : "absent"}`, "info");
      return c;
    }),
  ]);
  if (!raw.reachable) {
    const dead = { protocol, host, port, reachable: false, verdict: "UNREACHABLE", reason: `Could not connect: ${(raw as any).connect_error ?? (raw as any).error ?? "no response"}`, hint: /Cloudflare/.test(String((raw as any).connect_error ?? "")) ? "Cloudflare-proxied host and the container relay failed. Run the open-source CLI from your own machine." : "Check the port is open and not firewalled to Cloudflare\u2019s network.", dnssec, error: (raw as any).connect_error ?? (raw as any).error, dns: dnsctx, findings: [], scanned_at: new Date().toISOString() };
    if (opts.job) await persist(env, dead, opts.job);
    return dead;
  }
  const a = isSSH ? assessSSH(raw) : assessTLS(raw);
  const result: any = { ...raw, ...a, dnssec, dns: dnsctx, scanned_at: new Date().toISOString() };
  result.findings = [...a.findings, ...dnsFindings(dnsctx)];
  result.compliance = compliance(result);
  await env.CACHE.put(key, JSON.stringify(result), { expirationTtl: CACHE_TTL });
  await persist(env, result, opts.job);
  return result;
}
