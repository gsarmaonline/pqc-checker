/* eslint-disable @typescript-eslint/no-explicit-any */
const q = (v: unknown) => `"${String(v ?? "").replace(/"/g, '""')}"`;

export function toCSV(results: any[]): string {
  const head = ["host", "port", "protocol", "verdict", "score", "grade", "pq_algorithms", "reason", "scanned_at"];
  const rows = results.map((r) => [
    r.host, r.port, r.protocol, r.verdict, r.score ?? "", r.grade ?? "",
    (r.pq_groups ?? r.pq_kex ?? []).join(" "), r.reason, r.scanned_at ?? "",
  ].map(q).join(","));
  return [head.join(","), ...rows].join("\n") + "\n";
}

const LEVEL: Record<string, string> = { high: "error", medium: "warning", low: "note", info: "note" };

export function toSARIF(results: any[]) {
  const rules = new Map<string, any>();
  const out: any[] = [];
  for (const r of results) for (const f of r.findings ?? []) {
    if (!rules.has(f.id)) rules.set(f.id, { id: f.id, shortDescription: { text: f.message.split(".")[0] } });
    out.push({
      ruleId: f.id, level: LEVEL[f.severity] ?? "note", message: { text: f.message },
      locations: [{ physicalLocation: { artifactLocation: { uri: `${r.protocol}://${r.host}:${r.port}` } } }],
    });
  }
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json", version: "2.1.0",
    runs: [{ tool: { driver: { name: "pqc-checker", informationUri: "https://github.com/gsarmaonline/pqc-checker", rules: [...rules.values()] } }, results: out }],
  };
}

const QSEC: Record<string, number> = {
  MLKEM768: 3, MLKEM1024: 5, X25519MLKEM768: 3, SecP256r1MLKEM768: 3, SecP384r1MLKEM1024: 5, X25519Kyber768Draft00: 3,
  "mlkem768x25519-sha256": 3, "sntrup761x25519-sha512": 2, "sntrup761x25519-sha512@openssh.com": 2,
  "mlkem768nistp256-sha256": 3, "mlkem1024nistp384-sha384": 5,
};

// CycloneDX 1.6-shaped cryptographic bill of materials.
export function toCBOM(results: any[]) {
  const comps: any[] = [];
  const seen = new Set<string>();
  const add = (c: any) => { if (!seen.has(c["bom-ref"])) { seen.add(c["bom-ref"]); comps.push(c); } };
  const alg = (name: string, primitive: string) => {
    add({
      type: "cryptographic-asset", name, "bom-ref": `alg:${name}`,
      cryptoProperties: { assetType: "algorithm", algorithmProperties: { primitive, nistQuantumSecurityLevel: QSEC[name] ?? 0 } },
    });
    return `alg:${name}`;
  };
  for (const r of results) {
    const isSSH = r.protocol === "ssh";
    const refs: string[] = [];
    if (isSSH) for (const k of r.kex ?? []) refs.push(alg(k, "key-agree"));
    else {
      for (const g of r.supported_groups ?? []) refs.push(alg(g, /MLKEM|Kyber/.test(g) ? "kem" : "key-agree"));
      (r.certs ?? []).forEach((c: any, i: number) => {
        const sig = alg(c.signature_algorithm, "signature");
        add({
          type: "cryptographic-asset", name: c.subject, "bom-ref": `cert:${c.sha256 ?? `${r.host}:${r.port}:${i}`}`,
          cryptoProperties: {
            assetType: "certificate",
            certificateProperties: { subjectName: c.subject, issuerName: c.issuer, notValidBefore: c.not_before, notValidAfter: c.not_after, signatureAlgorithmRef: sig },
          },
        });
      });
    }
    const versions = Object.entries(r.versions ?? {}).filter(([, v]) => v).map(([k]) => k.replace("TLS", ""));
    add({
      type: "cryptographic-asset", name: `${r.protocol} ${r.host}:${r.port}`, "bom-ref": `proto:${r.protocol}:${r.host}:${r.port}`,
      cryptoProperties: { assetType: "protocol", protocolProperties: { type: isSSH ? "ssh" : "tls", version: isSSH ? r.banner : versions.join(","), cryptoRefArray: refs } },
    });
  }
  return {
    bomFormat: "CycloneDX", specVersion: "1.6", serialNumber: `urn:uuid:${crypto.randomUUID()}`, version: 1,
    metadata: { timestamp: new Date().toISOString(), tools: { components: [{ type: "application", name: "pqc-checker" }] } },
    components: comps,
  };
}

export function exportResponse(results: any[], format: string): Response | null {
  if (format === "csv") return new Response(toCSV(results), { headers: { "content-type": "text/csv", "content-disposition": 'attachment; filename="pqc-report.csv"' } });
  if (format === "sarif") return new Response(JSON.stringify(toSARIF(results), null, 2), { headers: { "content-type": "application/sarif+json", "content-disposition": 'attachment; filename="pqc-report.sarif"' } });
  if (format === "cbom") return new Response(JSON.stringify(toCBOM(results), null, 2), { headers: { "content-type": "application/vnd.cyclonedx+json", "content-disposition": 'attachment; filename="pqc-cbom.json"' } });
  return null;
}
