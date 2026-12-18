import type { Tunnel } from "./tunnel-container";

export interface TunnelEnv { TUNNEL?: DurableObjectNamespace<Tunnel> }

export interface SocketLike {
  readable: ReadableStream<Uint8Array>;
  writable: WritableStream<Uint8Array>;
  close(): Promise<void>;
}

/** Open a TCP connection to host:port through the container. First call may wait for a cold start. */
export async function tunnelDial(env: TunnelEnv, host: string, port: number, ms = 20000): Promise<SocketLike> {
  if (!env.TUNNEL) throw new Error("container tunnel not configured");
  const { getContainer } = await import("@cloudflare/containers");
  // A cold container isn't ready for the first few seconds, so the upgrade can fail; retry briefly.
  const deadline = Date.now() + ms;
  let ws: WebSocket | null = null;
  for (let i = 0; !ws; i++) {
    try {
      const res = await getContainer(env.TUNNEL, "main").fetch(
        new Request(`http://tunnel/?host=${encodeURIComponent(host)}&port=${port}`, { headers: { Upgrade: "websocket" } }),
      );
      ws = res.webSocket;
    } catch { /* not ready yet */ }
    if (!ws) {
      if (Date.now() + 2000 > deadline) throw new Error("tunnel upgrade failed");
      await new Promise((r) => setTimeout(r, 2000));
    }
  }
  ws.accept();

  let ctrl!: ReadableStreamDefaultController<Uint8Array>;
  const readable = new ReadableStream<Uint8Array>({ start(c) { ctrl = c; } });
  let settle!: { ok: () => void; err: (e: Error) => void };
  const opened = new Promise<void>((ok, err) => { settle = { ok, err }; });
  ws.addEventListener("message", (ev: MessageEvent) => {
    if (typeof ev.data === "string") {
      if (ev.data === "ok") settle.ok();
      else settle.err(new Error(ev.data.replace(/^err:/, "")));
    } else ctrl.enqueue(new Uint8Array(ev.data as ArrayBuffer));
  });
  ws.addEventListener("close", () => { settle.err(new Error("closed")); try { ctrl.close(); } catch {} });
  ws.addEventListener("error", () => { settle.err(new Error("closed")); try { ctrl.error(new Error("closed")); } catch {} });

  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    await Promise.race([opened, new Promise((_, rej) => { timer = setTimeout(() => rej(new Error("connect timeout")), ms); })]);
  } catch (e) { try { ws.close(); } catch {} throw e; }
  finally { clearTimeout(timer); }

  return {
    readable,
    writable: new WritableStream<Uint8Array>({ write(b) { ws.send(b); }, close() { ws.close(); } }),
    close: async () => { try { ws.close(); } catch {} },
  };
}
