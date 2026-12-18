// TCP-over-WebSocket tunnel. Runs in a Cloudflare Container, which (unlike a Worker)
// may open raw TCP connections to Cloudflare-proxied hosts. Only the Worker can reach it.
import net from "node:net";
import dns from "node:dns/promises";
import http from "node:http";
import { WebSocketServer } from "ws";

const ALLOWED_PORTS = new Set([22, 110, 143, 443, 465, 587, 636, 853, 993, 995, 2222, 5671, 8443, 9443]);
const MAX_SESSION_MS = 30_000;

export function privateIP(ip) {
  if (net.isIPv6(ip)) {
    const l = ip.toLowerCase();
    if (l.startsWith("::ffff:")) return privateIP(l.slice(7));
    return l === "::" || l === "::1" || /^f[cd]/.test(l) || /^fe[89ab]/.test(l);
  }
  const [a, b] = ip.split(".").map(Number);
  return a === 0 || a === 10 || a === 127 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127) || a >= 224;
}

const server = http.createServer((_q, s) => { s.writeHead(200).end("ok"); });
const wss = new WebSocketServer({ noServer: true });

server.on("upgrade", (req, sock, head) => {
  const u = new URL(req.url, "http://x");
  const host = (u.searchParams.get("host") ?? "").toLowerCase();
  const port = Number(u.searchParams.get("port"));
  wss.handleUpgrade(req, sock, head, (ws) => tunnel(ws, host, port));
});

async function tunnel(ws, host, port) {
  const fail = (m) => { try { ws.send("err:" + m); ws.close(); } catch {} };
  if (!/^[a-z0-9.-]+$/.test(host) || !ALLOWED_PORTS.has(port)) return fail("target not allowed");
  let ip;
  try {
    if (net.isIPv4(host)) ip = host;
    else {
      const r = await dns.lookup(host, { family: 4, all: true });
      ip = r.find((x) => !privateIP(x.address))?.address;
      if (r.some((x) => privateIP(x.address))) return fail("resolves to a private address");
    }
  } catch { return fail("dns lookup failed"); }
  if (!ip || privateIP(ip)) return fail("private address");

  const s = net.connect({ host: ip, port });
  const kill = setTimeout(() => { s.destroy(); ws.close(); }, MAX_SESSION_MS);
  s.setNoDelay(true);
  s.once("connect", () => ws.send("ok"));
  s.on("data", (d) => ws.send(d));
  s.on("error", (e) => fail(e.code === "ECONNREFUSED" ? "connection refused" : e.code ?? e.message));
  s.on("close", () => { clearTimeout(kill); try { ws.close(); } catch {} });
  ws.on("message", (d, isBinary) => { if (isBinary) s.write(d); });
  ws.on("close", () => s.destroy());
  ws.on("error", () => s.destroy());
}

server.listen(8080, () => console.log("tunnel listening on :8080"));
