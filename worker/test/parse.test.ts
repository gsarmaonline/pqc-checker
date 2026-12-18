import { describe, it, expect, vi } from "vitest";
vi.mock("cloudflare:sockets", () => ({ connect: () => { throw new Error("no sockets in unit tests"); } }));
import { buildClientHello, parseResponse, HRR_RANDOM } from "../src/tls";
import { parseKexinit } from "../src/ssh";
import { validateTarget, parseTarget } from "../src/guard";

const fromHex = (h: string) => Uint8Array.from(h.match(/../g)!.map((x) => parseInt(x, 16)));

function serverHello(randomHex: string, group?: number) {
  const exts = [0, 0x2b, 0, 2, 3, 4, ...(group ? [0, 0x33, 0, 2, group >> 8, group & 255] : [])];
  const body = [3, 3, ...fromHex(randomHex), 0, 0x13, 1, 0, exts.length >> 8, exts.length & 255, ...exts];
  const hs = [2, 0, body.length >> 8, body.length & 255, ...body];
  return Uint8Array.from([0x16, 3, 3, hs.length >> 8, hs.length & 255, ...hs]);
}

describe("tls", () => {
  it("parses HRR", () => expect(parseResponse(serverHello(HRR_RANDOM, 0x11ec))).toEqual({ kind: "hrr", group: 0x11ec }));
  it("parses alert", () => expect(parseResponse(Uint8Array.of(0x15, 3, 3, 0, 2, 2, 40)).kind).toBe("alert"));
  it("client hello length", () => {
    const ch = buildClientHello("example.com", 0x11ec);
    expect((ch[3] << 8) | ch[4]).toBe(ch.length - 5);
  });
});
describe("ssh", () => {
  it("parses kexinit", () => {
    const names = new TextEncoder().encode("mlkem768x25519-sha256,curve25519-sha256");
    const p = new Uint8Array(21 + names.length);
    p[0] = 20; new DataView(p.buffer).setUint32(17, names.length); p.set(names, 21);
    expect(parseKexinit(p)).toContain("mlkem768x25519-sha256");
  });
});
describe("guard", () => {
  it("blocks private/odd targets", () => {
    for (const h of ["localhost", "10.0.0.1", "127.0.0.1", "169.254.169.254", "foo.internal", "intranet"]) expect(validateTarget(h, 443)).not.toBeNull();
    expect(validateTarget("example.com", 6379)).not.toBeNull();
  });
  it("allows public", () => { expect(validateTarget("example.com", 443)).toBeNull(); expect(parseTarget("https://Example.com:8443/x", 443)).toEqual({ host: "example.com", port: 8443 }); });
});
