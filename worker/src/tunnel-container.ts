import { Container } from "@cloudflare/containers";

/** Cloudflare Container that bridges WebSocket <-> raw TCP (see ../container/server.mjs). */
export class Tunnel extends Container {
  defaultPort = 8080;
  sleepAfter = "5m";
}
