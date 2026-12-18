export interface DnssecInfo { signed: boolean; validated: boolean; zone?: string; algorithms: { id: number; name: string }[]; note: string }

const ALG: Record<number, string> = {
  5: "RSASHA1", 7: "RSASHA1-NSEC3-SHA1", 8: "RSASHA256", 10: "RSASHA512", 13: "ECDSAP256SHA256",
  14: "ECDSAP384SHA384", 15: "ED25519", 16: "ED448",
};

async function doh(name: string, type: string): Promise<{ AD?: boolean; Answer?: { type: number; data: string }[] } | null> {
  try {
    const r = await fetch(`https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${type}&do=1`, {
      headers: { accept: "application/dns-json" }, signal: AbortSignal.timeout(4000),
    });
    return r.ok ? await r.json() : null;
  } catch { return null; }
}

export async function checkDnssec(host: string): Promise<DnssecInfo | null> {
  if (/^\d+(\.\d+){3}$/.test(host)) return null;
  const a = await doh(host, "A");
  if (!a) return null;
  const labels = host.split(".");
  for (let i = 0; i <= labels.length - 2; i++) {
    const zone = labels.slice(i).join(".");
    const k = await doh(zone, "DNSKEY");
    const keys = (k?.Answer ?? []).filter((x) => x.type === 48);
    if (keys.length) {
      const ids = [...new Set(keys.map((x) => Number(x.data.split(" ")[2])).filter((n) => !isNaN(n)))];
      return {
        signed: true, validated: !!a.AD, zone,
        algorithms: ids.map((id) => ({ id, name: ALG[id] ?? `alg-${id}` })),
        note: "DNSSEC signatures are classical today; this is informational, not scored.",
      };
    }
  }
  return { signed: false, validated: false, algorithms: [], note: "No DNSKEY found for the host's zone." };
}
