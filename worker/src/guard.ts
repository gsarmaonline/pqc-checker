// Outbound-target validation (SSRF / abuse guard).
export const ALLOWED_PORTS = new Set([22, 443, 465, 636, 853, 993, 995, 2222, 5671, 8443, 9443]);

export function parseTarget(raw: string, defaultPort: number): { host: string; port: number } {
  let t = raw.trim().replace(/^https?:\/\//, "").split("/")[0];
  let port = defaultPort;
  const m = t.match(/^(.+):(\d{1,5})$/);
  if (m && !t.includes("]")) { t = m[1]; port = Number(m[2]); }
  const host = t.toLowerCase().replace(/\.$/, "");
  return { host, port };
}

function privateIPv4(h: string): boolean {
  const m = h.match(/^(\d+)\.(\d+)\.(\d+)\.(\d+)$/);
  if (!m) return false;
  const [a, b] = [Number(m[1]), Number(m[2])];
  return a === 0 || a === 10 || a === 127 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127) || a >= 224;
}

export function validateTarget(host: string, port: number): string | null {
  if (!host || host.length > 253) return "invalid host";
  if (host.includes(":") || host.startsWith("[")) return "IPv6 literals are not supported";
  if (!/^[a-z0-9.-]+$/.test(host)) return "invalid host";
  if (host === "localhost" || host.endsWith(".local") || host.endsWith(".internal") || host.endsWith(".localhost")) return "private hostname";
  if (/^\d+\.\d+\.\d+\.\d+$/.test(host) ? privateIPv4(host) : false) return "private address";
  if (!/\./.test(host)) return "host must be a fully-qualified name or public IPv4";
  if (!ALLOWED_PORTS.has(port)) return `port ${port} not allowed (allowed: ${[...ALLOWED_PORTS].join(", ")})`;
  return null;
}
