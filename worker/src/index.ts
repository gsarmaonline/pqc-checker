import { checkTLS } from "./tls";
import { checkSSH } from "./ssh";
import { parseTarget, validateTarget } from "./guard";
import { verdictTLS, verdictSSH } from "./verdict";

interface Env {
  DB: D1Database;
  CACHE: KVNamespace;
  LIMITER: { limit(o: { key: string }): Promise<{ success: boolean }> };
  ASSETS: Fetcher;
}

const CACHE_TTL = 600;
const json = (data: unknown, status = 200) =>
  new Response(JSON.stringify(data, null, 2), { status, headers: { "content-type": "application/json", "access-control-allow-origin": "*" } });

async function scan(env: Env, protocol: "tls" | "ssh", host: string, port: number) {
  const key = `scan:${protocol}:${host}:${port}`;
  const hit = await env.CACHE.get(key, "json");
  if (hit) return { ...(hit as object), cached: true };
  const r = protocol === "tls" ? await checkTLS(host, port) : await checkSSH(host, port);
  if (!r.reachable) return { protocol, host, port, reachable: false, verdict: "UNREACHABLE", reason: "no response (or blocked by the platform)", error: (r as { error?: string }).error };
  const v = protocol === "tls" ? verdictTLS(r as any) : verdictSSH(r as any);
  const result = { ...r, ...v, scanned_at: new Date().toISOString() };
  await env.CACHE.put(key, JSON.stringify(result), { expirationTtl: CACHE_TTL });
  await env.DB.prepare("INSERT INTO scans (host, port, protocol, verdict, detail) VALUES (?, ?, ?, ?, ?)")
    .bind(host, port, protocol, v.verdict, JSON.stringify(result)).run();
  return result;
}

export default {
  async fetch(req: Request, env: Env): Promise<Response> {
    const url = new URL(req.url);
    if (!url.pathname.startsWith("/api/")) return env.ASSETS.fetch(req);

    if (url.pathname === "/api/scan") {
      const ip = req.headers.get("cf-connecting-ip") ?? "anon";
      if (!(await env.LIMITER.limit({ key: ip })).success) return json({ error: "rate limited" }, 429);
      const target = url.searchParams.get("target");
      const protocol = url.searchParams.get("protocol") === "ssh" ? "ssh" : "tls";
      if (!target) return json({ error: "missing ?target=host[:port]" }, 400);
      const { host, port } = parseTarget(target, protocol === "ssh" ? 22 : 443);
      const err = validateTarget(host, port);
      if (err) return json({ error: err }, 400);
      return json(await scan(env, protocol, host, port));
    }

    if (url.pathname === "/api/history") {
      const target = url.searchParams.get("target");
      if (!target) return json({ error: "missing ?target=" }, 400);
      const { host, port } = parseTarget(target, 443);
      const { results } = await env.DB.prepare(
        "SELECT protocol, verdict, scanned_at FROM scans WHERE host = ? AND port = ? ORDER BY scanned_at DESC LIMIT 50",
      ).bind(host, port).all();
      return json({ host, port, history: results });
    }

    return json({ error: "not found" }, 404);
  },
};
