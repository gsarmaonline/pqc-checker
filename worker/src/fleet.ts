/* eslint-disable @typescript-eslint/no-explicit-any */
import { DEFAULT_PORT, Env, PROTOS, Proto, ScanMsg, runScan } from "./scan";
import { expandCidr, parseTarget, validateTarget } from "./guard";
import { exportResponse } from "./exports";

const json = (data: unknown, status = 200) =>
  new Response(JSON.stringify(data, null, 2), { status, headers: { "content-type": "application/json" } });

function safeEq(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}

/** Returns an error Response if the caller isn't authorised for fleet/admin endpoints. */
export function adminAuth(req: Request, env: Env): Response | null {
  if (!env.ADMIN_TOKEN) return json({ error: "admin endpoints disabled (ADMIN_TOKEN not set)" }, 503);
  const h = req.headers.get("authorization") ?? "";
  const tok = h.startsWith("Bearer ") ? h.slice(7) : "";
  return tok && safeEq(tok, env.ADMIN_TOKEN) ? null : json({ error: "unauthorized" }, 401);
}

const proto = (v: unknown): Proto => (PROTOS.includes(v as Proto) ? (v as Proto) : "tls");

export async function handleWatch(req: Request, env: Env, url: URL): Promise<Response> {
  if (url.pathname === "/api/watch/export") {
    const { results } = await env.DB.prepare(
      "SELECT s.detail FROM scans s JOIN watchlist w ON w.host=s.host AND w.port=s.port AND w.protocol=s.protocol WHERE s.id IN (SELECT MAX(id) FROM scans WHERE verdict != 'UNREACHABLE' GROUP BY host, port, protocol)",
    ).all<{ detail: string }>();
    const rows = results.map((r) => JSON.parse(r.detail));
    return exportResponse(rows, url.searchParams.get("format") ?? "csv") ?? json({ error: "format must be csv|sarif|cbom" }, 400);
  }
  if (req.method === "GET") {
    const { results } = await env.DB.prepare(
      `SELECT w.id, w.host, w.port, w.protocol, w.created_at,
        (SELECT verdict FROM scans s WHERE s.host=w.host AND s.port=w.port AND s.protocol=w.protocol AND s.verdict != 'UNREACHABLE' ORDER BY s.id DESC LIMIT 1) AS verdict,
        (SELECT score FROM scans s WHERE s.host=w.host AND s.port=w.port AND s.protocol=w.protocol AND s.verdict != 'UNREACHABLE' ORDER BY s.id DESC LIMIT 1) AS score,
        (SELECT grade FROM scans s WHERE s.host=w.host AND s.port=w.port AND s.protocol=w.protocol AND s.verdict != 'UNREACHABLE' ORDER BY s.id DESC LIMIT 1) AS grade,
        (SELECT scanned_at FROM scans s WHERE s.host=w.host AND s.port=w.port AND s.protocol=w.protocol ORDER BY s.id DESC LIMIT 1) AS last_scan
       FROM watchlist w ORDER BY w.host, w.port`,
    ).all();
    return json({ watchlist: results });
  }
  if (req.method === "POST") {
    const body = (await req.json().catch(() => ({}))) as any;
    const p = proto(body.protocol);
    const { host, port } = parseTarget(String(body.target ?? ""), DEFAULT_PORT[p]);
    const err = validateTarget(host, port);
    if (err) return json({ error: err }, 400);
    await env.DB.prepare("INSERT OR IGNORE INTO watchlist (host, port, protocol) VALUES (?,?,?)").bind(host, port, p).run();
    await env.SCAN_QUEUE.send({ protocol: p, host, port });
    return json({ ok: true, host, port, protocol: p });
  }
  if (req.method === "DELETE") {
    await env.DB.prepare("DELETE FROM watchlist WHERE id=?").bind(Number(url.searchParams.get("id"))).run();
    return json({ ok: true });
  }
  return json({ error: "method not allowed" }, 405);
}

const MAX_BULK = 500;

export async function handleBulk(req: Request, env: Env): Promise<Response> {
  const body = (await req.json().catch(() => ({}))) as any;
  const p = proto(body.protocol);
  const ports: number[] = Array.isArray(body.ports) && body.ports.length ? body.ports.map(Number) : [DEFAULT_PORT[p]];
  let hosts: string[] = [];
  if (Array.isArray(body.targets)) hosts.push(...body.targets.map((t: string) => parseTarget(String(t), 0).host));
  if (body.cidr) {
    const ips = expandCidr(String(body.cidr));
    if (!ips) return json({ error: "cidr must be IPv4 between /24 and /32" }, 400);
    hosts.push(...ips);
  }
  hosts = [...new Set(hosts)];
  const msgs: ScanMsg[] = [];
  let skipped = 0;
  for (const host of hosts) for (const port of ports) {
    if (validateTarget(host, port)) skipped++; else msgs.push({ protocol: p, host, port });
  }
  if (!msgs.length) return json({ error: "no valid targets", skipped }, 400);
  if (msgs.length > MAX_BULK) return json({ error: `too many targets (${msgs.length} > ${MAX_BULK})` }, 400);
  const job = crypto.randomUUID();
  await env.DB.prepare("INSERT INTO jobs (id, label, total) VALUES (?,?,?)").bind(job, String(body.label ?? "").slice(0, 80), msgs.length).run();
  for (let i = 0; i < msgs.length; i += 100) {
    await env.SCAN_QUEUE.sendBatch(msgs.slice(i, i + 100).map((m) => ({ body: { ...m, job } })));
  }
  return json({ job, total: msgs.length, skipped });
}

export async function handleJob(env: Env, url: URL): Promise<Response> {
  const id = url.searchParams.get("id") ?? "";
  const job = await env.DB.prepare("SELECT id, label, total, created_at FROM jobs WHERE id=?").bind(id).first<any>();
  if (!job) return json({ error: "no such job" }, 404);
  const { results } = await env.DB.prepare("SELECT detail FROM scans WHERE job_id=? ORDER BY id").bind(id).all<{ detail: string }>();
  const rows = results.map((r) => JSON.parse(r.detail));
  const fmt = url.searchParams.get("format");
  if (fmt) return exportResponse(rows.filter((r) => r.verdict !== "UNREACHABLE"), fmt) ?? json({ error: "format must be csv|sarif|cbom" }, 400);
  const by: Record<string, number> = {};
  for (const r of rows) by[r.verdict] = (by[r.verdict] ?? 0) + 1;
  return json({
    ...job, done: rows.length, by_verdict: by,
    results: rows.map((r) => ({ host: r.host, port: r.port, protocol: r.protocol, verdict: r.verdict, score: r.score ?? null, grade: r.grade ?? null })),
  });
}

export async function handleEvents(env: Env): Promise<Response> {
  const { results } = await env.DB.prepare("SELECT * FROM events ORDER BY id DESC LIMIT 100").all();
  return json({ events: results });
}

export async function consume(batch: MessageBatch<ScanMsg>, env: Env): Promise<void> {
  for (const m of batch.messages) {
    try { await runScan(env, m.body.protocol, m.body.host, m.body.port, { fresh: true, job: m.body.job }); m.ack(); }
    catch { m.retry({ delaySeconds: 30 }); }
  }
}

export async function cron(env: Env): Promise<void> {
  const { results } = await env.DB.prepare("SELECT host, port, protocol FROM watchlist").all<ScanMsg>();
  for (let i = 0; i < results.length; i += 100) {
    await env.SCAN_QUEUE.sendBatch(results.slice(i, i + 100).map((r) => ({ body: { protocol: r.protocol, host: r.host, port: r.port } })));
  }
}
