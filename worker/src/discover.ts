import { connect } from "cloudflare:sockets";
import { pool } from "./net";

export const SERVICE_PORTS: { port: number; protocol: "tls" | "ssh" | "smtp" | "imap" | "pop3"; label: string }[] = [
  { port: 443, protocol: "tls", label: "HTTPS" },
  { port: 8443, protocol: "tls", label: "HTTPS (alt)" },
  { port: 465, protocol: "tls", label: "SMTPS" },
  { port: 993, protocol: "tls", label: "IMAPS" },
  { port: 995, protocol: "tls", label: "POP3S" },
  { port: 22, protocol: "ssh", label: "SSH" },
  { port: 2222, protocol: "ssh", label: "SSH (alt)" },
  { port: 587, protocol: "smtp", label: "SMTP submission (STARTTLS)" },
  { port: 143, protocol: "imap", label: "IMAP (STARTTLS)" },
  { port: 110, protocol: "pop3", label: "POP3 (STARTTLS)" },
];

async function isOpen(host: string, port: number, timeoutMs: number): Promise<boolean> {
  let s: ReturnType<typeof connect> | undefined;
  try {
    s = connect({ hostname: host, port }, { secureTransport: "off", allowHalfOpen: false });
    let timer: ReturnType<typeof setTimeout> | undefined;
    await Promise.race([
      s.opened,
      new Promise((_, rej) => { timer = setTimeout(() => rej(new Error("timeout")), timeoutMs); }),
    ]).finally(() => clearTimeout(timer));
    return true;
  } catch { return false; } finally { try { await s?.close(); } catch {} }
}

export async function discover(host: string, timeoutMs = 3000) {
  const open = await pool(SERVICE_PORTS, 5, (sp) => isOpen(host, sp.port, timeoutMs));
  return SERVICE_PORTS.filter((_, i) => open[i]);
}
