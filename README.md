# pqc-checker

A **black-box** post-quantum cryptography (PQC) readiness checker for apps and machines. A [Write Ahead Labs](https://writeaheadlabs.com) project.

Point it at a hostname. It probes the network services from the outside — no agent, no credentials, no access to the target — and tells you whether they can negotiate quantum-resistant key exchange, or whether the traffic is exposed to **harvest-now-decrypt-later** attacks.

Zero dependencies. Pure Python 3.9+ standard library.

## What it checks

| Protocol | Method | PQ algorithms detected |
|----------|--------|------------------------|
| **TLS 1.3** | Sends a crafted ClientHello offering a single key-exchange group with an empty `key_share`. A server that supports the group replies with a HelloRetryRequest naming it; otherwise it alerts. No PQ key material is generated. | `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `MLKEM768`, `MLKEM1024`, legacy `X25519Kyber768Draft00` |
| **SSH** | Reads the server's unencrypted `KEXINIT` and inspects the advertised kex algorithms. | `mlkem768x25519-sha256`, `sntrup761x25519-sha512[@openssh.com]`, `mlkem768nistp256-sha256`, `mlkem1024nistp384-sha384` |

### Verdicts

- `READY` — a hybrid or pure post-quantum key exchange can be negotiated.
- `PARTIAL` — only the deprecated pre-standard Kyber draft group is supported.
- `VULNERABLE` — classical key exchange only (X25519 / ECDH / DH).

## Install

```sh
pip install git+https://github.com/gsarmaonline/pqc-checker.git
# or run from a checkout
PYTHONPATH=src python3 -m pqc_checker --help
```

## Usage

```sh
pqc-checker cloudflare.com                 # TLS on 443
pqc-checker example.com:8443 10.0.0.5:443  # explicit ports
pqc-checker --ssh github.com               # SSH on 22
pqc-checker --scan myserver.internal       # machine mode: common TLS + SSH ports
pqc-checker --json cloudflare.com          # machine-readable output
```

Example:

```
[READY     ] tls cloudflare.com:443  hybrid/PQ key exchange negotiable  (PQ: X25519MLKEM768)
[VULNERABLE] tls github.com:443  TLS 1.3 but classical key exchange only  (PQ: -)
[READY     ] ssh github.com:22  PQ hybrid kex offered  (PQ: mlkem768x25519-sha256, sntrup761x25519-sha512, ...)
```

### Exit codes

| Code | Meaning |
|------|---------|
| 0 | every reachable service is `READY` |
| 1 | at least one service is `PARTIAL` or `VULNERABLE` |
| 3 | nothing reachable / no services found |

This makes it usable as a CI gate or cron check.

`--scan` probes TLS on 443, 8443, 465, 993, 995 and SSH on 22. Pass an explicit port to scan only that one.

## Hosted app (Cloudflare Workers)

`worker/` is a full web app and JSON API built on the Cloudflare stack. Live at https://pqc.writeaheadlabs.com (also https://pqc.gsarma.com).

| Piece | Cloudflare product |
|-------|--------------------|
| Raw TCP probes (TLS ClientHello / SSH KEXINIT / STARTTLS) | Workers + `cloudflare:sockets` |
| Raw TCP to Cloudflare-proxied hosts (Workers can't dial them) | Containers: a WebSocket-to-TCP relay (`worker/container/`), used automatically as a fallback |
| Web UI + explainer content | Workers Static Assets |
| Scan history, watchlist, change events, jobs | D1 |
| 10-minute result cache | Workers KV |
| Abuse control (30 scans/min/IP) | Rate Limiting binding |
| Scheduled re-scans (every 6h) | Cron Triggers |
| Bulk / CIDR / watchlist scan fan-out | Queues |

### What is PQC, and what do we test?

A large quantum computer running Shor's algorithm would break RSA, Diffie-Hellman and elliptic-curve cryptography. Attackers can record encrypted traffic today and decrypt it later ("harvest now, decrypt later"), so **key exchange** is the urgent migration. NIST standardized **ML-KEM** (FIPS 203), **ML-DSA** (FIPS 204) and **SLH-DSA** (FIPS 205) in 2024; deployments use *hybrid* groups such as `X25519MLKEM768`.

| Check | How (black box) |
|-------|-----------------|
| TLS key-exchange groups | One-group-at-a-time TLS 1.3 ClientHellos with an empty key share; a HelloRetryRequest naming the group means supported |
| TLS versions, weak ciphers, forward secrecy | Handshakes at TLS 1.0-1.3; offer only 3DES/RC4, then only static-RSA suites |
| **End-to-end hybrid handshake** | A real TLS 1.3 handshake with an X25519MLKEM768 key share (ML-KEM via bundled `@noble/post-quantum`); the server's Finished MAC is verified, proving the PQ key exchange works rather than just being advertised. Also catches middleboxes that drop the ~1.4 KB ClientHello (small handshake works, large one doesn't). |
| **Server group preference** | Offer classical and hybrid groups in both orders and see which the server picks: `pq`, `client-order`, or `classical` (PQ supported but most clients not protected). |
| Certificate chain | Read from the TLS 1.3 handshake (works on TLS 1.3-only servers), falling back to TLS 1.2: signature algorithm, key type/size, validity, lifetime (short-lived = crypto-agility signal) |
| SSH | Parse KEXINIT: PQ kex, host keys, weak ciphers/MACs; OpenSSH version from the banner mapped to its PQ default (9.0 sntrup, 9.9 ML-KEM available, 10.0 ML-KEM default); strict-kex (Terrapin) |
| Mail and other STARTTLS | SMTP 587, IMAP 143, POP3 110, LDAP 389, PostgreSQL 5432 (SSLRequest), XMPP 5222; implicit TLS on 465/993/995/636/8883 (MQTT)/5671 (AMQP) |
| DNS context | CDN/platform detection from the CNAME/NS chain, HTTPS records (HTTP/3, ECH), DANE TLSA, MTA-STS / TLS-RPT for mail, DNSSEC |
| Remediation | Findings carry config snippets (nginx, Apache, HAProxy, Caddy, Go, OpenSSH, DNS) |
| Compliance rows | CNSA 2.0-style (ML-KEM-1024), NIST, EU roadmap, UK NCSC, with timelines. Verify dates against the cited sources before publishing them. |

**Run everything at once:** the UI's "All services" mode calls `/api/discover` to find open services among 16 common ports, then scans each in parallel and shows the weakest as the overall result.

**Scoring (0-100):** TLS = key exchange 60 + versions/ciphers 25 + certificate 15. SSH = key exchange 60 + host key 20 + hygiene 20. Grades A>=85, B>=70, C>=50, D>=30, else F. Verdicts: `READY` / `PARTIAL` / `VULNERABLE`.

### API

Public (rate limited):

```
GET /api/discover?target=example.com
GET /api/scan?target=example.com[:port]&protocol=tls|ssh|smtp|imap|pop3|ldap|postgres|xmpp[&format=csv|sarif|cbom]
GET /api/adoption                   # latest published aggregate adoption report
GET /api/history?target=example.com
```

Fleet (requires `Authorization: Bearer $ADMIN_TOKEN`):

```
GET|POST|DELETE /api/watch          # watchlist (re-scanned every 6h; POST {"target","protocol"})
GET  /api/watch/export?format=csv|sarif|cbom
POST /api/bulk                      # {"targets":[...] , "cidr":"203.0.113.0/28", "protocol", "ports":[..]}  max 500
GET  /api/job?id=...[&format=...]   # progress / results / export
GET  /api/events                    # verdict changes
POST /api/adoption/start            # {"limit":1000} scan the Tranco top-N (or {"domains":[...]}) as a job
POST /api/adoption/publish?job=ID   # publish aggregate counts only (per-site results stay private)
```

Exports: **CSV**, **SARIF 2.1.0** (code-scanning tools), and **CBOM** (CycloneDX 1.6-shaped cryptographic bill of materials).

### Deploy

```sh
cd worker && npm install
cp wrangler.jsonc wrangler.deploy.jsonc        # git-ignored; real IDs go here, never in wrangler.jsonc
npx wrangler d1 create pqc-checker              # put database_id in wrangler.deploy.jsonc
npx wrangler kv namespace create CACHE          # put id in wrangler.deploy.jsonc
npx wrangler queues create pqc-scans
npm run db:migrate                              # includes 0003_adoption.sql
openssl rand -hex 32 > .admin-token             # git-ignored
npx wrangler secret put ADMIN_TOKEN -c wrangler.deploy.jsonc < .admin-token
# optional: Slack-compatible alerts when a host's verdict changes
npx wrangler secret put ALERT_WEBHOOK_URL -c wrangler.deploy.jsonc
npm run deploy
```

Secrets live only in Worker secrets and git-ignored local files (`.admin-token`, `.dev.vars`, `wrangler.deploy.jsonc`).

Platform notes: Workers cannot open TCP connections to Cloudflare-proxied hosts, so those are relayed through a Container (results then describe Cloudflare's edge, not the origin; the CLI is the fallback if the relay fails), port 25 is blocked, and only a fixed port allowlist is permitted. Private/internal addresses are rejected. CDN detection uses DNS (CNAME/NS), not HTTP headers, because a Worker's outbound `fetch()` doesn't return trustworthy origin headers. The Python CLI covers key exchange only; the extra checks above are Worker-only for now.

## Scope and limitations

- The Python CLI covers **key exchange only**; the hosted app also checks certificates, versions, ciphers, SSH host keys and STARTTLS.
- Probes the server's *offered* behaviour as seen by this client; a CDN or load balancer may answer differently by SNI, region, or path.
- QUIC/HTTP3 and IPsec/IKE are not probed (they need UDP).
- Only scan systems you own or are authorized to test.

## Roadmap

- Port the certificate, STARTTLS and SSH host-key checks to the Python CLI
- QUIC / HTTP/3 and IKEv2 probes (need UDP, CLI-only)
- Full handshakes for SecP256r1MLKEM768 / SecP384r1MLKEM1024 (currently probed via HelloRetryRequest only)

## Development

```sh
PYTHONPATH=src python3 -m unittest discover -s tests
```

## License

MIT

Worker tests: `cd worker && npm test`. The TLS 1.3 / integration tests spawn `openssl s_server` and need OpenSSL 3.5+ (X25519MLKEM768); they are skipped otherwise. Set `PQC_TEST_PKI` to a directory with a throwaway `c.pem`/`k.pem` to enable them. Note the ML-KEM handshake adds a few ms of CPU per scan, so run the Worker on the Paid plan.
