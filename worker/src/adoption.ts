/* eslint-disable @typescript-eslint/no-explicit-any */
// Adoption report: scan a public top-sites list through the queue, publish only aggregate numbers.
import type { Env, ScanMsg } from "./scan";
import { validateTarget } from "./guard";

const json = (data: unknown, status = 200) =>
  new Response(JSON.stringify(data, null, 2), { status, headers: { "content-type": "application/json", "access-control-allow-origin": "*" } });

export const MAX_ADOPTION = 5000;

async function trancoList(limit: number): Promise<{ id: string; domains: string[] }> {
  const meta = (await (await fetch("https://tranco-list.eu/api/lists/date/latest", { signal: AbortSignal.timeout(10000) })).json()) as any;
  const id = String(meta.list_id);
  const csv = await (await fetch(`https://tranco-list.eu/download/${id}/${limit}`, { signal: AbortSignal.timeout(20000) })).text();
  const domains = csv.split("\n").map((l) => l.split(",")[1]?.trim().toLowerCase()).filter(Boolean) as string[];
  return { id, domains: domains.slice(0, limit) };
}

/** Admin: enqueue scans of the Tranco top-N (or a supplied list) as one job. */
export async function startAdoption(req: Request, env: Env): Promise<Response> {
  const body = (await req.json().catch(() => ({}))) as any;
  const limit = Math.min(Math.max(Number(body.limit) || 1000, 10), MAX_ADOPTION);
  let source: string, domains: string[];
  if (Array.isArray(body.domains) && body.domains.length) { domains = body.domains.map((d: string) => String(d).toLowerCase()).slice(0, limit); source = `custom list (${domains.length} sites)`; }
  else { const t = await trancoList(limit); domains = t.domains; source = `Tranco list ${t.id}, top ${domains.length}`; }
  const msgs: ScanMsg[] = domains.filter((d) => !validateTarget(d, 443)).map((host) => ({ protocol: "tls", host, port: 443 }));
  if (!msgs.length) return json({ error: "no valid domains" }, 400);
  const job = crypto.randomUUID();
  await env.DB.prepare("INSERT INTO jobs (id, label, total) VALUES (?,?,?)").bind(job, `adoption: ${source}`, msgs.length).run();
  for (let i = 0; i < msgs.length; i += 100) await env.SCAN_QUEUE.sendBatch(msgs.slice(i, i + 100).map((m) => ({ body: { ...m, job } })));
  return json({ job, source, total: msgs.length, next: "When done, POST /api/adoption/publish?job=<id> to publish the aggregate." });
}

const AGG = `
SELECT COUNT(*) AS scanned,
  SUM(verdict='UNREACHABLE') AS unreachable,
  SUM(verdict='UNREACHABLE' AND json_extract(detail,'$.hint') LIKE '%Cloudflare%') AS unreachable_cloudflare,
  SUM(verdict='READY') AS ready, SUM(verdict='PARTIAL') AS partial, SUM(verdict='VULNERABLE') AS vulnerable,
  SUM(json_extract(detail,'$.versions."TLS1.3"')=1) AS tls13,
  SUM(json_extract(detail,'$.versions."TLS1.0"')=1 OR json_extract(detail,'$.versions."TLS1.1"')=1) AS legacy_tls,
  SUM(json_extract(detail,'$.handshake.pq.finished_verified')=1) AS handshake_verified,
  SUM(json_extract(detail,'$.handshake.preference.outcome')='pq') AS pref_pq,
  SUM(json_extract(detail,'$.handshake.preference.outcome')='client-order') AS pref_client,
  SUM(json_extract(detail,'$.handshake.preference.outcome')='classical') AS pref_classical,
  SUM(json_extract(detail,'$.handshake.large_hello_blocked')=1) AS large_hello_blocked,
  SUM(json_extract(detail,'$.dns.provider.name') IS NOT NULL) AS via_cdn,
  SUM(json_extract(detail,'$.dns.https_rr.ech')=1) AS ech,
  SUM(json_extract(detail,'$.dns.https_rr.http3')=1) AS http3,
  SUM(json_extract(detail,'$.certs[0].lifetime_days') <= 100) AS short_lived
FROM scans WHERE job_id = ?`;

export async function publishAdoption(env: Env, url: URL): Promise<Response> {
  const id = url.searchParams.get("job") ?? "";
  const job = await env.DB.prepare("SELECT id, label, total, created_at FROM jobs WHERE id=?").bind(id).first<any>();
  if (!job || !String(job.label).startsWith("adoption:")) return json({ error: "no such adoption job" }, 404);
  const a = (await env.DB.prepare(AGG).bind(id).first<any>()) ?? {};
  const n = (k: string) => Number(a[k] ?? 0);
  const reachable = n("scanned") - n("unreachable");
  const report = {
    source: String(job.label).replace(/^adoption:\s*/, ""), scanned_at: job.created_at, requested: job.total, completed: n("scanned"),
    reachable, unreachable: { total: n("unreachable"), behind_cloudflare: n("unreachable_cloudflare"), other: n("unreachable") - n("unreachable_cloudflare") },
    verdicts: { ready: n("ready"), partial: n("partial"), vulnerable: n("vulnerable") },
    tls13: n("tls13"), legacy_tls: n("legacy_tls"),
    pq_handshake_verified: n("handshake_verified"),
    group_preference: { pq: n("pref_pq"), client_order: n("pref_client"), classical: n("pref_classical") },
    large_hello_blocked: n("large_hello_blocked"),
    via_cdn: n("via_cdn"), http3_advertised: n("http3"), ech_advertised: n("ech"), short_lived_certs: n("short_lived"),
    pct_ready_of_reachable: reachable ? Math.round((1000 * n("ready")) / reachable) / 10 : null,
    pct_ready_of_requested: job.total ? Math.round((1000 * n("ready")) / job.total) / 10 : null,
  };
  if (report.completed < 0.9 * report.requested && url.searchParams.get("force") !== "1") {
    return json({ error: `only ${report.completed}/${report.requested} scans finished; wait or pass force=1`, preview: report }, 409);
  }
  await env.DB.prepare("INSERT INTO adoption_reports (job_id, source, report) VALUES (?,?,?)").bind(id, report.source, JSON.stringify(report)).run();
  return json({ published: true, report });
}

/** Public: latest published aggregate (no per-site data). */
export async function latestAdoption(env: Env): Promise<Response> {
  const row = await env.DB.prepare("SELECT report, published_at FROM adoption_reports ORDER BY id DESC LIMIT 1").first<any>();
  if (!row) return json({ report: null });
  return new Response(JSON.stringify({ report: JSON.parse(row.report), published_at: row.published_at }), {
    headers: { "content-type": "application/json", "access-control-allow-origin": "*", "cache-control": "public, max-age=600" },
  });
}
