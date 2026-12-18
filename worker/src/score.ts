export type Severity = "high" | "medium" | "low" | "info";
export interface Finding { id: string; severity: Severity; message: string }
export interface Assessment { verdict: "READY" | "PARTIAL" | "VULNERABLE"; reason: string; score: number; grade: string; findings: Finding[] }

export const grade = (s: number) => (s >= 85 ? "A" : s >= 70 ? "B" : s >= 50 ? "C" : s >= 30 ? "D" : "F");

const weakSig = (a: string) => /sha1|md5/i.test(a);

// eslint-disable-next-line @typescript-eslint/no-explicit-any
export function assessTLS(r: any): Assessment {
  const f: Finding[] = [];
  let score = 0;
  let verdict: Assessment["verdict"], reason: string;
  if (r.pq_groups.length) { verdict = "READY"; reason = "hybrid/PQ key exchange negotiable"; score += 60; }
  else if (r.legacy_groups.length) {
    verdict = "PARTIAL"; reason = "only deprecated draft Kyber group; needs ML-KEM"; score += 25;
    f.push({ id: "PQC-KEX-002", severity: "medium", message: "Only the pre-standard Kyber draft group is offered. Enable X25519MLKEM768 (ML-KEM, FIPS 203)." });
  } else {
    verdict = "VULNERABLE"; reason = r.tls13 ? "TLS 1.3 but classical key exchange only" : "no TLS 1.3; classical key exchange only";
    f.push({ id: "PQC-KEX-001", severity: "high", message: "No post-quantum key exchange offered. Recorded traffic is exposed to harvest-now-decrypt-later." });
  }
  const v = r.versions ?? {};
  if (v["TLS1.3"]) score += 10; else f.push({ id: "TLS-VER-002", severity: "medium", message: "TLS 1.3 not supported; post-quantum key exchange requires TLS 1.3." });
  if (!v["TLS1.0"] && !v["TLS1.1"]) score += 7;
  else f.push({ id: "TLS-VER-001", severity: "high", message: `Deprecated protocol versions enabled: ${["TLS1.0", "TLS1.1"].filter((x) => v[x]).join(", ")}.` });
  if (!r.weak?.legacy_ciphers) score += 4; else f.push({ id: "TLS-CIPHER-001", severity: "high", message: "3DES or RC4 cipher suites are accepted." });
  if (!r.weak?.no_forward_secrecy) score += 4; else f.push({ id: "TLS-CIPHER-002", severity: "medium", message: "Static-RSA key exchange accepted (no forward secrecy), so one key leak decrypts all past traffic." });

  const certs = r.certs ?? [];
  if (!certs.length) {
    score += 5;
    f.push({ id: "CERT-000", severity: "info", message: "Certificate chain not inspected (the server may be TLS 1.3-only, where certificates are encrypted). Scored as classical." });
  } else {
    const leaf = certs[0];
    let strong = true;
    if (leaf.days_left < 0) { strong = false; f.push({ id: "CERT-003", severity: "high", message: `Leaf certificate expired ${-leaf.days_left} days ago.` }); }
    else if (leaf.days_left < 30) f.push({ id: "CERT-003", severity: "medium", message: `Leaf certificate expires in ${leaf.days_left} days.` });
    if (certs.some((c: any) => !c.self_signed && weakSig(c.signature_algorithm))) { strong = false; f.push({ id: "CERT-002", severity: "high", message: "Certificate chain uses a SHA-1/MD5 signature." }); }
    if (certs.some((c: any) => c.key_algorithm === "RSA" && parseInt(c.key_detail) < 2048)) { strong = false; f.push({ id: "CERT-002", severity: "high", message: "RSA key shorter than 2048 bits." }); }
    if (leaf.pq_signature || leaf.pq_key) score += 15;
    else {
      if (strong) score += 5;
      f.push({ id: "CERT-001", severity: "info", message: `Certificate authentication is classical (${leaf.key_algorithm}${leaf.key_detail ? " " + leaf.key_detail : ""}, ${leaf.signature_algorithm}). PQ certificates (ML-DSA) are not yet widely issued, so this is expected today but quantum-vulnerable long term.` });
    }
  }
  return { verdict, reason, score, grade: grade(score), findings: f };
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
export function assessSSH(r: any): Assessment {
  const f: Finding[] = [];
  let score = 0;
  const ready = r.pq_kex.length > 0;
  if (ready) score += 60; else f.push({ id: "SSH-KEX-001", severity: "high", message: "No post-quantum SSH key exchange (e.g. mlkem768x25519-sha256). Sessions are exposed to harvest-now-decrypt-later." });
  const hk: string[] = r.host_keys ?? [];
  if (r.pq_host_keys?.length) score += 20;
  else {
    score += hk.some((k) => /ed25519|ecdsa/.test(k)) ? 6 : hk.length ? 3 : 0;
    f.push({ id: "SSH-HOSTKEY-001", severity: "info", message: "Host keys are classical (Ed25519/ECDSA/RSA). No standardized PQ SSH host key exists yet." });
  }
  const w = r.weak ?? { kex: [], host_keys: [], ciphers: [], macs: [] };
  if (!w.kex.length) score += 7; else f.push({ id: "SSH-WEAK-001", severity: "medium", message: `Weak key exchange offered: ${w.kex.join(", ")}.` });
  if (!w.ciphers.length) score += 7; else f.push({ id: "SSH-WEAK-002", severity: "medium", message: `Weak ciphers offered: ${w.ciphers.join(", ")}.` });
  if (!w.macs.length && !w.host_keys.length) score += 6;
  else f.push({ id: "SSH-WEAK-003", severity: "low", message: `Weak MACs/host keys offered: ${[...w.macs, ...w.host_keys].join(", ")}.` });
  return {
    verdict: ready ? "READY" : "VULNERABLE", reason: ready ? "PQ hybrid kex offered" : "classical kex only",
    score, grade: grade(score), findings: f,
  };
}
