import { connect } from "cloudflare:sockets";
import { BufReader } from "./net";

export const PQ_KEX = [
  "mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com",
  "mlkem768nistp256-sha256", "mlkem1024nistp384-sha384",
];

export function parseKexinit(payload: Uint8Array): string[] {
  if (payload[0] !== 20) throw new Error("not KEXINIT");
  const n = new DataView(payload.buffer, payload.byteOffset).getUint32(17);
  return new TextDecoder().decode(payload.subarray(21, 21 + n)).split(",");
}

export interface SSHResult {
  protocol: "ssh"; host: string; port: number; reachable: boolean;
  banner: string; kex: string[]; pq_kex: string[]; error?: string;
}

export async function checkSSH(host: string, port = 22, timeoutMs = 5000): Promise<SSHResult> {
  let socket: ReturnType<typeof connect> | undefined;
  const fail: SSHResult = { protocol: "ssh", host, port, reachable: false, banner: "", kex: [], pq_kex: [] };
  try {
    socket = connect({ hostname: host, port }, { secureTransport: "off", allowHalfOpen: false });
    const reader = new BufReader(socket.readable.getReader());
    // Read byte-by-byte until the SSH- banner line (skipping any pre-banner text).
    let line = "", banner = "";
    for (let i = 0; i < 4096 && !banner; i++) {
      const b = (await reader.read(1, timeoutMs))[0];
      if (b === 10) { if (line.startsWith("SSH-")) banner = line.trim(); line = ""; } else line += String.fromCharCode(b);
    }
    if (!banner) return fail;
    const w = socket.writable.getWriter();
    await w.write(new TextEncoder().encode("SSH-2.0-pqc-checker\r\n"));
    w.releaseLock();
    const len = new DataView((await reader.read(4, timeoutMs)).buffer).getUint32(0);
    if (len > 65536) return fail;
    const pkt = await reader.read(len, timeoutMs);
    const kex = parseKexinit(pkt.subarray(1, len - pkt[0]));
    return { protocol: "ssh", host, port, reachable: true, banner, kex, pq_kex: kex.filter((k) => PQ_KEX.includes(k)) };
  } catch (e) {
    return { ...fail, error: String(e) };
  } finally {
    try { await socket?.close(); } catch {}
  }
}
