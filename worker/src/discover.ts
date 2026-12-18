import { describeError, dial, pool } from "./net";

export const SERVICE_PORTS: { port: number; protocol: "tls" | "ssh" | "smtp" | "imap" | "pop3" | "postgres" | "ldap" | "xmpp"; label: string }[] = [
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
  { port: 636, protocol: "tls", label: "LDAPS" },
  { port: 389, protocol: "ldap", label: "LDAP (STARTTLS)" },
  { port: 5432, protocol: "postgres", label: "PostgreSQL (SSLRequest)" },
  { port: 8883, protocol: "tls", label: "MQTT over TLS" },
  { port: 5671, protocol: "tls", label: "AMQP over TLS" },
  { port: 5222, protocol: "xmpp", label: "XMPP (STARTTLS)" },
];

export interface PortResult { port: number; protocol: string; label: string; state: "open" | "closed" | "filtered" | "blocked" | "error"; ms: number }

const DISCOVER_TIMEOUT_MS = 2000;

export async function discover(host: string, onResult?: (r: PortResult) => void): Promise<PortResult[]> {
  // Workers allow ~6 simultaneous outbound connections.
  return pool(SERVICE_PORTS, 6, async (sp) => {
    const t0 = Date.now();
    let state: PortResult["state"] = "open";
    try { await (await dial(host, sp.port, DISCOVER_TIMEOUT_MS)).close(); }
    catch (e) { state = describeError(e).state; if (state === "error") state = "closed"; }
    const r: PortResult = { port: sp.port, protocol: sp.protocol, label: sp.label, state, ms: Date.now() - t0 };
    onResult?.(r);
    return r;
  });
}
