/* eslint-disable @typescript-eslint/no-explicit-any */
// Maps observed posture onto public migration frameworks. Dates come from the cited primary documents
// (NSA CNSA 2.0 FAQ, NIST IR 8547, EU coordinated roadmap, UK NCSC); re-verify before relying on them.
export interface ComplianceRow {
  id: string; framework: string; requirement: string; status: "pass" | "partial" | "fail" | "info";
  detail: string; timeline: string; source: string;
}

const SRC = {
  nsa: "https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF",
  nist: "https://csrc.nist.gov/projects/post-quantum-cryptography",
  eu: "https://digital-strategy.ec.europa.eu/en/policies/post-quantum-cryptography",
  uk: "https://www.ncsc.gov.uk/guidance/pqc-migration-timelines",
};

const ML1024 = (n: string) => /MLKEM1024|mlkem1024/i.test(n);
const MLKEM = (n: string) => /MLKEM|mlkem/i.test(n);

export function compliance(r: any): ComplianceRow[] {
  const isSSH = r.protocol === "ssh";
  const pq: string[] = (isSSH ? r.pq_kex : r.pq_groups) ?? [];
  const mlkem = pq.filter(MLKEM);
  const has1024 = pq.some(ML1024);
  const rows: ComplianceRow[] = [];

  rows.push({
    id: "CNSA-KEM", framework: "NSA CNSA 2.0 (style)", requirement: "Key establishment uses ML-KEM-1024",
    status: has1024 ? "pass" : mlkem.length ? "partial" : "fail",
    detail: has1024 ? `Offers ${pq.filter(ML1024).join(", ")}.` : mlkem.length
      ? `Only ML-KEM-768 hybrids (${mlkem.join(", ")}). CNSA 2.0 does not approve ML-KEM-768 for National Security Systems.`
      : "No ML-KEM key establishment offered.",
    timeline: "Web servers, browsers and cloud services: support and prefer by 2025, exclusive use by 2033",
    source: SRC.nsa,
  });
  const ciphers: string[] = isSSH ? r.ciphers ?? [] : [];
  const aes256 = isSSH ? ciphers.some((c) => /aes256/.test(c)) : /AES_256|AES256/.test(r.handshake?.classical?.cipher ?? r.handshake?.pq?.cipher ?? r.tls12_cipher ?? "");
  rows.push({
    id: "CNSA-SYM", framework: "NSA CNSA 2.0 (style)", requirement: "AES-256 for bulk encryption",
    status: aes256 ? "pass" : isSSH || r.handshake || r.tls12_cipher ? "partial" : "info",
    detail: aes256 ? "AES-256 is offered or negotiated." : "AES-256 not observed as the negotiated/offered cipher. (We observe only what the server picks for a generic client.)",
    timeline: "Same schedule as above", source: SRC.nsa,
  });
  const certs = r.certs ?? [];
  const pqAuth = isSSH ? (r.pq_host_keys ?? []).length > 0 : certs.length > 0 && certs[0].pq_signature;
  rows.push({
    id: "CNSA-SIG", framework: "NSA CNSA 2.0 (style)", requirement: "Authentication uses ML-DSA-87 / LMS",
    status: pqAuth ? "pass" : "fail",
    detail: pqAuth ? "Post-quantum authentication in use." : "Classical certificates/host keys. Expected today: public PQ certificates do not exist yet, so this row cannot pass for most sites.",
    timeline: "Software/firmware signing: prefer now, exclusive by 2030; other signatures by 2033", source: SRC.nsa,
  });
  const nistOK = mlkem.length > 0;
  rows.push({
    id: "NIST-KEM", framework: "NIST (FIPS 203 / IR 8547)", requirement: "Key establishment uses standardized ML-KEM (FIPS 203)",
    status: nistOK ? "pass" : pq.length ? "partial" : "fail",
    detail: nistOK ? "ML-KEM hybrid offered." : pq.length ? `Only non-NIST post-quantum algorithms (${pq.join(", ")}).` : "Classical key establishment only (RSA/ECDH/X25519).",
    timeline: "Quantum-vulnerable public-key algorithms deprecated after 2030 and disallowed after 2035", source: SRC.nist,
  });
  const eu = nistOK ? "pass" : pq.length ? "partial" : "fail";
  rows.push({
    id: "EU-ROADMAP", framework: "EU coordinated PQC roadmap", requirement: "Hybrid PQ key establishment deployed for confidentiality",
    status: eu, detail: nistOK ? "Ahead of the first milestone for this service." : "Not yet migrated. Start inventory and pilots now.",
    timeline: "Start by end of 2026 · high-risk use cases migrated by 2030 · as much as feasible by 2035", source: SRC.eu,
  });
  rows.push({
    id: "UK-NCSC", framework: "UK NCSC migration timelines", requirement: "Service migrated to PQC",
    status: nistOK ? "pass" : "fail", detail: nistOK ? "Key exchange is already migrated; authentication remains to do." : "Not yet migrated.",
    timeline: "2028 goals and discovery · 2031 highest-priority migration · 2035 complete", source: SRC.uk,
  });
  return rows;
}
