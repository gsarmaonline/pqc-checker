import { describe, it, expect, vi } from "vitest";
vi.mock("cloudflare:sockets", () => ({ connect: () => { throw new Error("no sockets in unit tests"); } }));
import { assessTLS, assessSSH, grade } from "../src/score";
import { toCSV, toSARIF, toCBOM } from "../src/exports";
import { expandCidr, validateTarget } from "../src/guard";
import { parseCert } from "../src/x509";
import { parseCertList, parseServerHelloLegacy, buildLegacyHello } from "../src/tls";
import { parseKexLists } from "../src/ssh";

const base = { pq_groups: [], legacy_groups: [], tls13: true, versions: { "TLS1.0": false, "TLS1.1": false, "TLS1.2": true, "TLS1.3": true }, weak: { legacy_ciphers: false, no_forward_secrecy: false }, certs: [] };

describe("score", () => {
  it("grades", () => { expect(grade(90)).toBe("A"); expect(grade(30)).toBe("D"); expect(grade(5)).toBe("F"); });
  it("PQ host scores high", () => {
    const a = assessTLS({ ...base, pq_groups: ["X25519MLKEM768"] });
    expect(a.verdict).toBe("READY"); expect(a.score).toBe(60 + 25 + 5);
  });
  it("classical host is vulnerable with finding", () => {
    const a = assessTLS(base);
    expect(a.verdict).toBe("VULNERABLE"); expect(a.findings.some((f) => f.id === "PQC-KEX-001")).toBe(true); expect(a.score).toBe(30);
  });
  it("legacy TLS is penalised", () => {
    const a = assessTLS({ ...base, versions: { ...base.versions, "TLS1.0": true } });
    expect(a.findings.some((f) => f.id === "TLS-VER-001")).toBe(true);
  });
  it("ssh", () => {
    const r = { pq_kex: ["mlkem768x25519-sha256"], host_keys: ["ssh-ed25519"], pq_host_keys: [], weak: { kex: [], host_keys: [], ciphers: [], macs: [] } };
    expect(assessSSH(r).score).toBe(60 + 6 + 20);
    expect(assessSSH({ ...r, pq_kex: [] }).verdict).toBe("VULNERABLE");
  });
});

describe("exports", () => {
  const res = [{ ...assessTLS(base), host: "a.example", port: 443, protocol: "tls", supported_groups: ["x25519"], certs: [], versions: base.versions, scanned_at: "t" }];
  it("csv", () => expect(toCSV(res).split("\n")[1]).toContain("a.example"));
  it("sarif", () => { const s = toSARIF(res); expect(s.version).toBe("2.1.0"); expect(s.runs[0].results.length).toBeGreaterThan(0); });
  it("cbom", () => { const c = toCBOM(res); expect(c.bomFormat).toBe("CycloneDX"); expect(c.components.length).toBeGreaterThan(0); });
});

describe("guard", () => {
  it("cidr", () => { expect(expandCidr("203.0.113.0/30")).toEqual(["203.0.113.0", "203.0.113.1", "203.0.113.2", "203.0.113.3"]); expect(expandCidr("10.0.0.0/8")).toBeNull(); });
  it("mail ports allowed, others not", () => { expect(validateTarget("mail.example.com", 587)).toBeNull(); expect(validateTarget("mail.example.com", 25)).not.toBeNull(); });
});

describe("x509", () => {
  // Self-signed ECDSA P-256 test certificate generated with openssl (no secrets; public cert only).
  const PEM = "MIIBWzCCAQCgAwIBAgIUWBgsqGf2+ejMzxMDPDdXbyRmhqQwCgYIKoZIzj0EAwIwEzERMA8GA1UEAwwIcHFjLnRlc3QwHhcNMjYxMjE4MDkxNDQ4WhcNMzYxMjE1MDkxNDQ4WjATMREwDwYDVQQDDAhwcWMudGVzdDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABPrweJqYUZYAr2JT36xtRYlb4/gKBYSi0uQ1zB7hjn+7LSwsC3aa+jK7vpSBRc9H9Qiy/lTOJV1KGictY1UQu0WjMjAwMB0GA1UdDgQWBBTEidXOGETFUMqlSkeLEYDBsdvZSTAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMCA0kAMEYCIQCXdPJkXx0lxt9fGyRXuMxmygOUYdV2nqMrVZ7vo1tjnwIhALBmG8g5ZEu22SN3hubbTPecYbNd//iSJutIjGW4Q+PY";
  it("parses", () => {
    const der = Uint8Array.from(atob(PEM), (c) => c.charCodeAt(0));
    const c = parseCert(der, Date.parse("2026-01-01"));
    expect(c.subject).toBe("pqc.test"); expect(c.key_algorithm).toBe("ECDSA"); expect(c.key_detail).toBe("P-256");
    expect(c.signature_algorithm).toBe("ecdsa-with-SHA256"); expect(c.self_signed).toBe(true); expect(c.pq_signature).toBe(false);
  });
});

describe("misc parsers", () => {
  it("cert list", () => {
    const m = Uint8Array.of(0, 0, 9, 0, 0, 2, 1, 2, 0, 0, 1, 9);
    expect(parseCertList(m).map((x) => [...x])).toEqual([[1, 2], [9]]);
  });
  it("server hello", () => {
    const m = new Uint8Array(2 + 32 + 1 + 2); m[0] = 3; m[1] = 3; m[35] = 0xc0; m[36] = 0x2f;
    expect(parseServerHelloLegacy(m)).toEqual({ version: 0x0303, cipher: 0xc02f });
  });
  it("legacy hello is well-formed", () => { const h = buildLegacyHello("example.com", 0x0303, [0xc02f]); expect((h[3] << 8 | h[4])).toBe(h.length - 5); });
  it("kex lists", () => {
    const enc = (s: string) => { const b = new TextEncoder().encode(s); return [0, 0, 0, b.length, ...b]; };
    const p = Uint8Array.from([20, ...new Array(16).fill(0), ...enc("a,b"), ...enc("ssh-ed25519"), ...enc("aes128-ctr")]);
    const l = parseKexLists(p); expect(l[0]).toEqual(["a", "b"]); expect(l[1]).toEqual(["ssh-ed25519"]);
  });
});
