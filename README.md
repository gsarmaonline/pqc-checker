# pqc-checker

A **black-box** post-quantum cryptography (PQC) readiness checker for apps and machines.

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

`worker/` is the same checker as a web app and JSON API, built on the Cloudflare stack:

| Piece | Cloudflare product |
|-------|--------------------|
| Raw TCP probes (TLS ClientHello / SSH KEXINIT) | Workers + `cloudflare:sockets` |
| Web UI | Workers Static Assets |
| Scan history | D1 |
| 10-minute result cache | Workers KV |
| Abuse control | Workers Rate Limiting binding (10 scans/min/IP) |

API: `GET /api/scan?target=example.com[:port]&protocol=tls|ssh` and `GET /api/history?target=example.com`.

Deploy:

```sh
cd worker && npm install
cp wrangler.jsonc wrangler.deploy.jsonc        # git-ignored; real IDs go here, never in wrangler.jsonc
npx wrangler d1 create pqc-checker              # put database_id in wrangler.deploy.jsonc
npx wrangler kv namespace create CACHE          # put id in wrangler.deploy.jsonc
npm run db:migrate
npm run deploy
```

Platform notes: Workers cannot open TCP connections to Cloudflare-proxied hosts (so `cloudflare.com` itself reports unreachable from the hosted app; use the CLI for those), and only a fixed port allowlist is permitted. Private/internal addresses are rejected.

## Scope and limitations

- **Key exchange only.** This covers confidentiality against harvest-now-decrypt-later. It does **not** yet assess authentication: certificate signature algorithms (RSA/ECDSA vs ML-DSA) and SSH host key types are out of scope for v0.1.
- Probes the server's *offered* behaviour as seen by this client; a CDN or load balancer may answer differently by SNI, region, or path.
- Only direct-TLS and SSH endpoints. STARTTLS (SMTP/IMAP/etc.), QUIC/HTTP3, and IPsec/IKE are not probed yet.
- Only scan systems you own or are authorized to test.

## Roadmap

- Certificate chain signature algorithm analysis (ML-DSA / SLH-DSA vs RSA/ECDSA)
- STARTTLS, QUIC, IKEv2
- CIDR range scanning and CSV/SARIF output

## Development

```sh
PYTHONPATH=src python3 -m unittest discover -s tests
```

## License

MIT
