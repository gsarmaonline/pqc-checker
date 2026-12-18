import type { TLSResult } from "./tls";
import type { SSHResult } from "./ssh";

export type Verdict = "READY" | "PARTIAL" | "VULNERABLE";

export function verdictTLS(r: TLSResult): { verdict: Verdict; reason: string } {
  if (r.pq_groups.length) return { verdict: "READY", reason: "hybrid/PQ key exchange negotiable" };
  if (r.legacy_groups.length) return { verdict: "PARTIAL", reason: "only deprecated draft Kyber group; needs ML-KEM" };
  if (r.tls13) return { verdict: "VULNERABLE", reason: "TLS 1.3 but classical key exchange only" };
  return { verdict: "VULNERABLE", reason: "no TLS 1.3; classical key exchange only" };
}

export function verdictSSH(r: SSHResult): { verdict: Verdict; reason: string } {
  return r.pq_kex.length
    ? { verdict: "READY", reason: "PQ hybrid kex offered" }
    : { verdict: "VULNERABLE", reason: "classical kex only" };
}
