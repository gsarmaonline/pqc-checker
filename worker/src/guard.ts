// Outbound-target validation (SSRF / abuse guard).
export const ALLOWED_PORTS = new Set([22, 110, 143, 389, 443, 465, 587, 636, 853, 993, 995, 2222, 5222, 5223, 5432, 5671, 8443, 8883, 9443]);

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

export function validateHost(host: string): string | null {
  if (!host || host.length > 253) return "invalid host";
  if (host.includes(":") || host.startsWith("[")) return "IPv6 literals are not supported";
  if (!/^[a-z0-9.-]+$/.test(host)) return "invalid host";
  if (host === "localhost" || host.endsWith(".local") || host.endsWith(".internal") || host.endsWith(".localhost")) return "private hostname";
  if (/^\d+\.\d+\.\d+\.\d+$/.test(host) && privateIPv4(host)) return "private address";
  if (!/\./.test(host)) return "host must be a fully-qualified name or public IPv4";
  return null;
}

export function validateTarget(host: string, port: number): string | null {
  const e = validateHost(host);
  if (e) return e;
  if (!ALLOWED_PORTS.has(port)) return `port ${port} not allowed (allowed: ${[...ALLOWED_PORTS].join(", ")})`;
  return null;
}

/** Expand an IPv4 CIDR (/24../32) into addresses. */
export function expandCidr(cidr: string): string[] | null {
  const m = cidr.match(/^(\d+)\.(\d+)\.(\d+)\.(\d+)\/(\d+)$/);
  if (!m) return null;
  const parts = m.slice(1, 5).map(Number);
  const bits = Number(m[5]);
  if (parts.some((p) => p > 255) || bits < 24 || bits > 32) return null;
  const base = ((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0;
  const size = 2 ** (32 - bits);
  const start = (base & (~(size - 1) >>> 0)) >>> 0;
  return Array.from({ length: size }, (_, i) => {
    const n = (start + i) >>> 0;
    return [n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join(".");
  });
}
