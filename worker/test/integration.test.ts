import { describe, it, expect, vi } from "vitest";
import { spawn, spawnSync } from "node:child_process";
import net from "node:net";
import { Readable, Writable } from "node:stream";
import { existsSync } from "node:fs";

vi.mock("cloudflare:sockets", () => ({
  connect: ({ hostname, port }: { hostname: string; port: number }) => {
    const sock = net.connect(port, hostname);
    const opened = new Promise<void>((res, rej) => { sock.once("connect", () => res()); sock.once("error", rej); });
    opened.catch(() => {});
    return {
      opened, readable: Readable.toWeb(sock), writable: Writable.toWeb(sock),
      close: async () => { sock.destroy(); },
    };
  },
}));

import { checkTLS } from "../src/tls";
import { assessTLS } from "../src/score";
import { compliance } from "../src/compliance";

const PKI = process.env.PQC_TEST_PKI ?? "";
const have = existsSync(`${PKI}/c.pem`) && spawnSync("openssl", ["list", "-kem-algorithms"]).stdout?.toString().includes("X25519MLKEM768");

async function server(port: number, groups: string, extra: string[] = []) {
  const p = spawn("openssl", ["s_server", "-accept", String(port), "-cert", `${PKI}/c.pem`, "-key", `${PKI}/k.pem`, "-tls1_3", "-groups", groups, "-no_ticket", "-quiet", ...extra], { stdio: "ignore" });
  await new Promise((r) => setTimeout(r, 700));
  return p;
}

describe.skipIf(!have)("checkTLS end to end against OpenSSL", () => {
  it("PQ-preferring server: verified handshake, preference=pq, certs read on a TLS 1.3-only server", async () => {
    const srv = await server(14441, "X25519MLKEM768:X25519", ["-serverpref"]);
    try {
      const r = await checkTLS("127.0.0.1", 14441, 3000);
      expect(r.pq_groups).toContain("X25519MLKEM768");
      expect(r.handshake?.pq?.status).toBe("complete");
      expect(r.handshake?.pq?.finished_verified).toBe(true);
      expect(r.handshake?.preference?.outcome).toBe("pq");
      expect(r.cert_source).toBe("tls1.3");
      expect(r.certs[0].subject).toBe("pqc.test");
      const a = assessTLS(r);
      expect(a.verdict).toBe("READY");
      expect(a.findings.some((f) => f.id === "PQC-HS-000")).toBe(true);
      expect(compliance({ ...r, ...a }).find((x) => x.id === "NIST-KEM")?.status).toBe("pass");
    } finally { srv.kill(); }
  }, 30000);

  it("classical-preferring server is downgraded to PARTIAL with a finding and a fix", async () => {
    const srv = await server(14442, "X25519:X25519MLKEM768", ["-serverpref"]);
    try {
      const r = await checkTLS("127.0.0.1", 14442, 3000);
      expect(r.handshake?.preference?.outcome).toBe("classical");
      const a = assessTLS(r);
      expect(a.verdict).toBe("PARTIAL");
      const f = a.findings.find((x) => x.id === "PQC-PREF-001");
      expect(f?.fix?.length).toBeGreaterThan(0);
    } finally { srv.kill(); }
  }, 30000);

  it("follows client order when server has no preference", async () => {
    const srv = await server(14443, "X25519:X25519MLKEM768");
    try {
      const r = await checkTLS("127.0.0.1", 14443, 3000);
      expect(r.handshake?.preference?.outcome).toBe("client-order");
      expect(assessTLS(r).verdict).toBe("READY");
    } finally { srv.kill(); }
  }, 30000);
});
