export type Severity = "high" | "medium" | "low" | "info";
import { fixesFor, Fix } from "./remediate";
export interface Finding { id: string; severity: Severity; message: string; fix?: Fix[] }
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

  const h = r.handshake;
  if (h?.pq) {
    if (h.pq.status === "complete" && h.pq.finished_verified) {
      f.push({ id: "PQC-HS-000", severity: "info", message: `A real X25519MLKEM768 handshake completed end to end (${h.pq.client_hello_bytes}-byte ClientHello, server Finished verified). The post-quantum key exchange works, not just advertised.` });
    } else if (h.classical?.status === "complete") {
      score = Math.max(0, score - 30);
      if (verdict === "READY") { verdict = "PARTIAL"; reason = "hybrid group advertised but a real handshake did not complete"; }
      if (h.large_hello_blocked) f.push({ id: "PQC-HS-002", severity: "high", message: "The server advertises X25519MLKEM768, and a normal small handshake works, but the ~1.4 KB hybrid ClientHello is dropped or reset. A middlebox (firewall, WAF, load balancer) is probably breaking post-quantum clients, which fall back or fail." });
      else f.push({ id: "PQC-HS-001", severity: "high", message: `The server advertises X25519MLKEM768 but a full handshake using it ended with "${h.pq.status}"${h.pq.detail ? " (" + h.pq.detail + ")" : ""}${h.pq.alert !== undefined ? ` (alert ${h.pq.alert})` : ""}. Advertising a group is not the same as working.` });
    } else f.push({ id: "PQC-HS-003", severity: "info", message: "End-to-end handshake could not be verified (our baseline handshake also failed), so the advertised hybrid group is scored on the advertisement alone." });
  } else if (h && r.pq_groups?.length && !r.pq_groups.includes("X25519MLKEM768")) {
    f.push({ id: "PQC-HS-003", severity: "info", message: "Only post-quantum groups other than X25519MLKEM768 are offered, so an end-to-end handshake was not attempted (we implement the hybrid used by browsers)." });
  }
  const pref = h?.preference;
  if (pref?.outcome === "classical") {
    score = Math.max(0, score - 25);
    if (verdict === "READY") { verdict = "PARTIAL"; reason = "PQ supported but classical group preferred"; }
    f.push({ id: "PQC-PREF-001", severity: "high", message: `Server group preference: ${pref.detail}` });
  } else if (pref?.outcome === "client-order") f.push({ id: "PQC-PREF-002", severity: "info", message: `Server group preference: ${pref.detail}` });
  else if (pref?.outcome === "pq") f.push({ id: "PQC-PREF-003", severity: "info", message: `Server group preference: ${pref.detail}` });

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
    const life = leaf.lifetime_days as number | undefined;
    if (life !== undefined && !leaf.self_signed) {
      if (life <= 100) f.push({ id: "CERT-LIFE-001", severity: "info", message: `Short-lived leaf certificate (${life}-day lifetime). Frequent automated reissue is the crypto-agility you need to swap in PQ certificates quickly.` });
      else if (life <= 398) f.push({ id: "CERT-LIFE-002", severity: "info", message: `Leaf certificate lifetime is ${life} days. Public CAs are capped at 200 days now, 100 days from 2027-03-15 and 47 days from 2029-03-15, so renewal must be automated anyway.` });
      else f.push({ id: "CERT-LIFE-003", severity: "low", message: `Leaf certificate lifetime is ${life} days, longer than publicly trusted CAs may issue (private CAs excepted). Long-lived certificates make a future move to PQ certificates slower.` });
    }
    if (leaf.pq_signature || leaf.pq_key) score += 15;
    else {
      if (strong) score += 5;
      f.push({ id: "CERT-001", severity: "info", message: `Certificate authentication is classical (${leaf.key_algorithm}${leaf.key_detail ? " " + leaf.key_detail : ""}, ${leaf.signature_algorithm}). PQ certificates (ML-DSA) are not yet widely issued, so this is expected today but quantum-vulnerable long term.` });
    }
  }
  return { verdict, reason, score, grade: grade(score), findings: withFixes(f) };
}

const withFixes = (f: Finding[]) => f.map((x) => { const fx = fixesFor(x.id); return fx ? { ...x, fix: fx } : x; });

// eslint-disable-next-line @typescript-eslint/no-explicit-any
export function assessSSH(r: any): Assessment {
  const f: Finding[] = [];
  let score = 0;
  const sw = r.software;
  if (sw) {
    const label = `OpenSSH ${sw.version}`;
    if (sw.pq_default === "mlkem") f.push({ id: "SSH-VER-000", severity: "info", message: `${label}: ML-KEM hybrid (mlkem768x25519-sha256) is the default since OpenSSH 10.0.` });
    else if (sw.pq_default === "mlkem-available") f.push({ id: "SSH-VER-001", severity: "low", message: `${label} supports mlkem768x25519-sha256 but does not default to it (default arrives in 10.0). Upgrade, or set KexAlgorithms explicitly. Distributions backport patches, so confirm against the offered algorithms below.` });
    else if (sw.pq_default === "sntrup") f.push({ id: "SSH-VER-001", severity: "medium", message: `${label} defaults to sntrup761x25519-sha512, a hybrid that is not a NIST standard. Upgrade to 9.9+ (ML-KEM available) or 10.0+ (default).` });
    else f.push({ id: "SSH-VER-001", severity: "high", message: `${label} predates OpenSSH 9.0 and has no post-quantum key exchange by default. Upgrade to 10.0 or newer.` });
  }
  if (r.strict_kex === false && r.reachable !== false && r.kex?.length) f.push({ id: "SSH-STRICT-001", severity: "low", message: "Strict key exchange (kex-strict-s-v00@openssh.com) is not advertised, so the server lacks the Terrapin (CVE-2023-48795) mitigation. Fixed in OpenSSH 9.6." });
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
    score, grade: grade(score), findings: withFixes(f),
  };
}
