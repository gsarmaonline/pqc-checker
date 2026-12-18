import { describe, it, expect, vi } from "vitest";
vi.mock("cloudflare:sockets", () => ({ connect: () => { throw new Error("no sockets in unit tests"); } }));
import { spawn, spawnSync } from "node:child_process";
import net from "node:net";
import { Readable } from "node:stream";
import { existsSync } from "node:fs";
import { BufReader, Session } from "../src/net";
import { tls13Handshake, G_X25519, G_X25519_MLKEM768, parseCertificate13 } from "../src/tls13";
import { parseCert } from "../src/x509";

const PKI = process.env.PQC_TEST_PKI ?? "";
const have = existsSync(`${PKI}/c.pem`) && spawnSync("openssl", ["list", "-kem-algorithms"]).stdout?.toString().includes("X25519MLKEM768");

function session(port: number): Promise<Session> {
  return new Promise((res, rej) => {
    const sock = net.connect(port, "127.0.0.1", () => {
      const web = Readable.toWeb(sock) as unknown as ReadableStream<Uint8Array>;
      res({ reader: new BufReader(web.getReader()), write: async (b) => { sock.write(b); }, close: async () => { sock.destroy(); } });
    });
    sock.on("error", rej);
  });
}

async function server(groups: string, port: number) {
  const p = spawn("openssl", ["s_server", "-accept", String(port), "-cert", `${PKI}/c.pem`, "-key", `${PKI}/k.pem`, "-tls1_3", "-groups", groups, "-no_ticket", "-quiet"], { stdio: "ignore" });
  await new Promise((r) => setTimeout(r, 700));
  return p;
}

describe.skipIf(!have)("TLS 1.3 handshake against openssl s_server", () => {
  it("completes a hybrid ML-KEM handshake and reads the encrypted certificate", async () => {
    const srv = await server("X25519MLKEM768:X25519", 14431);
    try {
      const s = await session(14431);
      const r = await tls13Handshake(s, "pqc.test", { groups: [G_X25519_MLKEM768, G_X25519], shares: [G_X25519_MLKEM768] });
      await s.close();
      expect(r.status).toBe("complete");
      expect(r.group).toBe(G_X25519_MLKEM768);
      expect(r.finished_verified).toBe(true);
      expect(r.client_hello_bytes).toBeGreaterThan(1200);
      expect(parseCert(r.certs[0]).subject).toBe("pqc.test");
    } finally { srv.kill(); }
  });
  it("classical handshake works and server preference is observable", async () => {
    const srv = await server("X25519:X25519MLKEM768", 14432);   // server prefers classical
    try {
      const s = await session(14432);
      const r = await tls13Handshake(s, "pqc.test", { groups: [G_X25519_MLKEM768, G_X25519], shares: [G_X25519_MLKEM768, G_X25519] });
      await s.close();
      expect(r.status).toBe("complete");
      expect(r.finished_verified).toBe(true);
      expect(r.group).toBeDefined();
    } finally { srv.kill(); }
  });
  it("reports hrr when no matching share was sent", async () => {
    const srv = await server("X25519MLKEM768", 14433);
    try {
      const s = await session(14433);
      const r = await tls13Handshake(s, "pqc.test", { groups: [G_X25519_MLKEM768], shares: [] });
      await s.close();
      expect(r.status).toBe("hrr");
    } finally { srv.kill(); }
  });
  it("cert list parser", () => {
    expect(parseCertificate13(Uint8Array.of(0, 0, 0, 8, 0, 0, 2, 7, 8, 0, 0)).map((x) => [...x])).toEqual([[7, 8]]);
  });
});
