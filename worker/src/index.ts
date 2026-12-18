/* eslint-disable @typescript-eslint/no-explicit-any */
import { DEFAULT_PORT, Env, PROTOS, Proto, ScanMsg, runScan } from "./scan";
import { parseTarget, validateHost, validateTarget } from "./guard";
import { SERVICE_PORTS, discover } from "./discover";
import { exportResponse } from "./exports";
import { latestAdoption, publishAdoption, startAdoption } from "./adoption";
import { configureTunnel } from "./net";
export { Tunnel } from "./tunnel-container";
import { adminAuth, consume, cron, handleBulk, handleEvents, handleJob, handleWatch } from "./fleet";

const json = (data: unknown, status = 200) =>
  new Response(JSON.stringify(data, null, 2), { status, headers: { "content-type": "application/json", "access-control-allow-origin": "*" } });

/** Stream newline-delimited JSON events while `work` runs. */
function ndjson(ctx: ExecutionContext, work: (emit: (o: object) => void) => Promise<void>): Response {
  const { readable, writable } = new TransformStream();
  const w = writable.getWriter();
  const enc = new TextEncoder();
  const emit = (o: object) => { w.write(enc.encode(JSON.stringify(o) + "\n")).catch(() => {}); };
  ctx.waitUntil((async () => {
    try { await work(emit); } catch (e) { emit({ type: "error", msg: String((e as Error).message ?? e) }); }
    finally { await w.close().catch(() => {}); }
  })());
  return new Response(readable, { headers: { "content-type": "application/x-ndjson", "cache-control": "no-store", "access-control-allow-origin": "*" } });
}

async function limited(req: Request, env: Env): Promise<boolean> {
  const ip = req.headers.get("cf-connecting-ip") ?? "anon";
  return !(await env.LIMITER.limit({ key: ip })).success;
}

export default {
  async fetch(req: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    configureTunnel(env);
    const url = new URL(req.url);
    if (!url.pathname.startsWith("/api/")) return env.ASSETS.fetch(req);

    // Public endpoints
    if (url.pathname === "/api/scan" || url.pathname === "/api/discover") {
      if (await limited(req, env)) return json({ error: "rate limited" }, 429);
      const target = url.searchParams.get("target");
      if (!target) return json({ error: "missing ?target=host[:port]" }, 400);

      if (url.pathname === "/api/discover") {
        const { host } = parseTarget(target, 443);
        const err = validateHost(host);
        if (err) return json({ error: err }, 400);
        if (url.searchParams.get("stream")) {
          return ndjson(ctx, async (emit) => {
            emit({ type: "plan", ports: SERVICE_PORTS.map(({ port, protocol, label }) => ({ port, protocol, label })) });
            await discover(host, (r) => emit({ type: "port", ...r }));
            emit({ type: "done" });
          });
        }
        const ports = await discover(host);
        return json({ host, ports, services: ports.filter((p) => p.state === "open") });
      }

      const p = (PROTOS.includes(url.searchParams.get("protocol") as Proto) ? url.searchParams.get("protocol") : "tls") as Proto;
      const { host, port } = parseTarget(target, DEFAULT_PORT[p]);
      const err = validateTarget(host, port);
      if (err) return json({ error: err }, 400);
      if (url.searchParams.get("stream")) {
        return ndjson(ctx, async (emit) => {
          const data = await runScan(env, p, host, port, { progress: (msg, level) => emit({ type: "progress", msg, level: level ?? "info" }) });
          emit({ type: "result", data });
        });
      }
      const result = await runScan(env, p, host, port);
      const fmt = url.searchParams.get("format");
      if (fmt && result.reachable !== false) return exportResponse([result], fmt) ?? json({ error: "format must be csv|sarif|cbom" }, 400);
      return json(result);
    }

    if (url.pathname === "/api/history") {
      const target = url.searchParams.get("target");
      if (!target) return json({ error: "missing ?target=" }, 400);
      const { host, port } = parseTarget(target, 443);
      const { results } = await env.DB.prepare(
        "SELECT protocol, verdict, score, grade, scanned_at FROM scans WHERE host = ? AND port = ? AND verdict != 'UNREACHABLE' ORDER BY id DESC LIMIT 50",
      ).bind(host, port).all();
      return json({ host, port, history: results });
    }

    if (url.pathname === "/api/adoption" && req.method === "GET") return latestAdoption(env);

    // Fleet / admin endpoints (bearer token)
    if (/^\/api\/(watch|bulk|job|events|adoption)/.test(url.pathname)) {
      const denied = adminAuth(req, env);
      if (denied) return denied;
      if (url.pathname === "/api/adoption/start" && req.method === "POST") return startAdoption(req, env);
      if (url.pathname === "/api/adoption/publish" && req.method === "POST") return publishAdoption(env, url);
      if (url.pathname.startsWith("/api/watch")) return handleWatch(req, env, url);
      if (url.pathname === "/api/bulk" && req.method === "POST") return handleBulk(req, env);
      if (url.pathname === "/api/job") return handleJob(env, url);
      if (url.pathname === "/api/events") return handleEvents(env);
    }
    return json({ error: "not found" }, 404);
  },

  queue: (batch: MessageBatch<ScanMsg>, env: Env) => { configureTunnel(env); return consume(batch, env); },
  scheduled: (_c: ScheduledController, env: Env, ctx: ExecutionContext) => { configureTunnel(env); ctx.waitUntil(cron(env)); },
} satisfies ExportedHandler<Env, ScanMsg>;
