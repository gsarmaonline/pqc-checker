import { describe, it, expect, vi } from "vitest";
vi.mock("cloudflare:sockets", () => ({ connect: () => { throw new Error("no sockets"); } }));
import { parseHttpsRR, parseTlsa, matchProvider, dnsFindings } from "../src/dnsinfo";
import { parseSoftware } from "../src/ssh";
import { assessSSH, assessTLS } from "../src/score";
import { compliance } from "../src/compliance";
import { fixesFor } from "../src/remediate";

describe("dns context", () => {
  it("parses HTTPS RR text", () => expect(parseHttpsRR('1 . alpn="h3,h2" ipv4hint=1.2.3.4 ech=AEX')).toEqual({ alpn: ["h3", "h2"], ech: true }));
  it("parses HTTPS RR wire form", () => {
    // priority 1, root target, alpn=h2 (key 1, len 3: 02 'h2')
    expect(parseHttpsRR("\\# 12 0001 00 0001 0003 02 6832")).toEqual({ alpn: ["h2"], ech: false });
  });
  it("parses TLSA both forms", () => {
    expect(parseTlsa("3 1 1 ABCDEF")).toEqual({ usage: 3, selector: 1, matching: 1 });
    expect(parseTlsa("\\# 6 030101abcd")).toEqual({ usage: 3, selector: 1, matching: 1 });
  });
  it("detects CDNs from CNAMEs", () => {
    expect(matchProvider(["d111.cloudfront.net"])?.sig.name).toBe("Amazon CloudFront");
    expect(matchProvider(["www.example.com.edgekey.net"])?.sig.name).toBe("Akamai");
    expect(matchProvider(["origin.example.com"])).toBeNull();
  });
  it("emits mail findings", () => {
    const f = dnsFindings({ cname_chain: [], ns: [], provider: null, dns_provider: null, https_rr: null, tlsa: null,
      mail: { domain: "example.com", mx: ["mx.example.com"], mta_sts: { dns_record: false, policy: null }, tls_rpt: false, tlsa: [], dane: false } });
    expect(f.map((x) => x.id)).toEqual(expect.arrayContaining(["MAIL-001", "MAIL-002", "MAIL-005"]));
    expect(f.find((x) => x.id === "MAIL-001")?.fix?.length).toBeGreaterThan(0);
  });
});

describe("ssh software", () => {
  it("maps OpenSSH versions to PQ defaults", () => {
    expect(parseSoftware("SSH-2.0-OpenSSH_8.9p1 Ubuntu")?.pq_default).toBe("none");
    expect(parseSoftware("SSH-2.0-OpenSSH_9.3")?.pq_default).toBe("sntrup");
    expect(parseSoftware("SSH-2.0-OpenSSH_9.9")?.pq_default).toBe("mlkem-available");
    expect(parseSoftware("SSH-2.0-OpenSSH_10.0")?.pq_default).toBe("mlkem");
    expect(parseSoftware("SSH-2.0-dropbear_2022.83")).toBeNull();
  });
  it("flags old OpenSSH and missing strict kex", () => {
    const r = { pq_kex: [], reachable: true, kex: ["curve25519-sha256"], strict_kex: false, host_keys: ["ssh-ed25519"], pq_host_keys: [], weak: { kex: [], host_keys: [], ciphers: [], macs: [] }, software: parseSoftware("SSH-2.0-OpenSSH_8.0") };
    const ids = assessSSH(r).findings.map((f) => f.id);
    expect(ids).toEqual(expect.arrayContaining(["SSH-VER-001", "SSH-STRICT-001", "SSH-KEX-001"]));
  });
});

describe("handshake scoring", () => {
  const base = { pq_groups: ["X25519MLKEM768"], legacy_groups: [], tls13: true, versions: { "TLS1.3": true, "TLS1.2": true }, weak: {}, certs: [] };
  const ok = { status: "complete", finished_verified: true, client_hello_bytes: 1400, ms: 10 };
  it("advertised but dropped large hello", () => {
    const a = assessTLS({ ...base, handshake: { classical: ok, pq: { ...ok, status: "timeout", finished_verified: false }, preference: null, large_hello_blocked: true } });
    expect(a.verdict).toBe("PARTIAL"); expect(a.findings.some((f) => f.id === "PQC-HS-002")).toBe(true);
  });
  it("verified handshake keeps READY", () => {
    expect(assessTLS({ ...base, handshake: { classical: ok, pq: ok, preference: { outcome: "pq", detail: "" }, large_hello_blocked: false } }).verdict).toBe("READY");
  });
  it("inconclusive when baseline also fails", () => {
    const a = assessTLS({ ...base, handshake: { classical: { ...ok, status: "error" }, pq: { ...ok, status: "error" }, preference: null, large_hello_blocked: false } });
    expect(a.verdict).toBe("READY"); expect(a.findings.some((f) => f.id === "PQC-HS-003")).toBe(true);
  });
  it("cert lifetime signals", () => {
    const leaf = { days_left: 60, signature_algorithm: "ecdsa-with-SHA256", key_algorithm: "ECDSA", key_detail: "P-256", self_signed: false, pq_signature: false, pq_key: false, lifetime_days: 90 };
    expect(assessTLS({ ...base, certs: [leaf] }).findings.some((f) => f.id === "CERT-LIFE-001")).toBe(true);
    expect(assessTLS({ ...base, certs: [{ ...leaf, lifetime_days: 800 }] }).findings.some((f) => f.id === "CERT-LIFE-003")).toBe(true);
  });
});

describe("compliance and fixes", () => {
  it("CNSA requires ML-KEM-1024", () => {
    const row = (r: object) => compliance({ protocol: "tls", certs: [], ...r }).find((x) => x.id === "CNSA-KEM")!.status;
    expect(row({ pq_groups: ["X25519MLKEM768"] })).toBe("partial");
    expect(row({ pq_groups: ["SecP384r1MLKEM1024"] })).toBe("pass");
    expect(row({ pq_groups: [] })).toBe("fail");
  });
  it("sntrup is not NIST", () => {
    expect(compliance({ protocol: "ssh", pq_kex: ["sntrup761x25519-sha512"], pq_host_keys: [] }).find((x) => x.id === "NIST-KEM")!.status).toBe("partial");
  });
  it("has snippets for key findings", () => {
    for (const id of ["PQC-KEX-001", "SSH-KEX-001", "TLS-VER-001", "PQC-PREF-001", "PQC-HS-002"]) expect(fixesFor(id)?.length).toBeGreaterThan(0);
    expect(fixesFor("PQC-KEX-001")!.map((f) => f.platform)).toEqual(expect.arrayContaining(["nginx", "Apache httpd", "HAProxy", "Caddy"]));
  });
});
