// Concrete configuration snippets per finding. Keep these conservative: only syntax we are confident is valid.
export interface Fix { platform: string; note?: string; code: string }

const PQ_NOTE = "Post-quantum TLS needs a TLS library that implements X25519MLKEM768: OpenSSL 3.5+, BoringSSL, Go 1.24+, or a recent rustls/NSS.";

const TLS_PQ: Fix[] = [
  { platform: "nginx", note: `${PQ_NOTE} nginx must be built against OpenSSL 3.5+.`, code: "ssl_protocols TLSv1.2 TLSv1.3;\nssl_ecdh_curve X25519MLKEM768:X25519:prime256v1:secp384r1;" },
  { platform: "Apache httpd", note: "Needs mod_ssl built against OpenSSL 3.5+.", code: "SSLProtocol -all +TLSv1.2 +TLSv1.3\nSSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:prime256v1:secp384r1" },
  { platform: "HAProxy", note: "Needs HAProxy built against OpenSSL 3.5+.", code: "global\n    ssl-default-bind-curves X25519MLKEM768:X25519:P-256:P-384\n    ssl-default-bind-options ssl-min-ver TLSv1.2" },
  { platform: "Caddy", note: "Caddy 2.10+ (built with Go 1.24+) negotiates X25519MLKEM768 by default; upgrading is usually enough. To pin it:", code: "tls {\n    curves x25519mlkem768 x25519 secp256r1\n}" },
  { platform: "Go", note: "Go 1.24+ enables X25519MLKEM768 by default in crypto/tls. Rebuild with a current toolchain.", code: "go version   # needs go1.24 or newer" },
  { platform: "Managed load balancers / CDNs", note: "Cloudflare enables hybrid PQ key exchange by default. For AWS (ALB/NLB/CloudFront), Azure and Google Cloud, pick the newest TLS 1.3 security policy and check the provider's docs for the policy that lists a post-quantum hybrid group.", code: "" },
];

const PREF: Fix[] = [
  { platform: "nginx / OpenSSL", note: "List the hybrid group first and let the server's order win:", code: "ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;\nssl_prefer_server_ciphers on;" },
  { platform: "Apache httpd", code: "SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:prime256v1\nSSLHonorCipherOrder on" },
  { platform: "HAProxy", code: "ssl-default-bind-curves X25519MLKEM768:X25519:P-256" },
];

const LEGACY_TLS: Fix[] = [
  { platform: "nginx", code: "ssl_protocols TLSv1.2 TLSv1.3;" },
  { platform: "Apache httpd", code: "SSLProtocol -all +TLSv1.2 +TLSv1.3" },
  { platform: "HAProxy", code: "ssl-default-bind-options ssl-min-ver TLSv1.2" },
  { platform: "Caddy", note: "Caddy already defaults to TLS 1.2+. To require 1.3:", code: "tls {\n    protocols tls1.3\n}" },
];

const CIPHERS: Fix[] = [
  { platform: "nginx", code: "ssl_ciphers ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305;" },
  { platform: "Apache httpd", code: "SSLCipherSuite ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305" },
  { platform: "HAProxy", code: "ssl-default-bind-ciphers ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305" },
];

const SSH_KEX: Fix[] = [
  { platform: "OpenSSH 10.0+", note: "ML-KEM hybrid is the default from 10.0; just upgrade. To set it explicitly in /etc/ssh/sshd_config (and ssh_config for clients):", code: "KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256" },
  { platform: "Verify", code: "sshd -T | grep -i kexalgorithms\nssh -vv host 2>&1 | grep -i 'kex: algorithm'" },
];

const CERT_AUTOMATE: Fix[] = [
  { platform: "Any ACME client", note: "Short lifetimes only work with automated renewal. Public CAs cap certificates at 200 days now, 100 days from 2027-03-15 and 47 days from 2029-03-15.", code: "certbot renew --deploy-hook 'systemctl reload nginx'" },
  { platform: "Caddy", note: "Caddy obtains and renews certificates automatically.", code: "example.com {\n    respond \"ok\"\n}" },
  { platform: "Kubernetes", code: "# cert-manager Certificate\nspec:\n  duration: 2160h     # 90 days\n  renewBefore: 720h" },
];

const BY_ID: Record<string, Fix[]> = {
  "PQC-KEX-001": TLS_PQ, "PQC-KEX-002": TLS_PQ, "TLS-VER-002": TLS_PQ, "PQC-PREF-001": PREF,
  "PQC-HS-002": [{ platform: "Firewall / WAF / load balancer", note: "Something between the client and the server is dropping or resetting ClientHellos larger than ~1 KB (the hybrid key share makes them ~1.4 KB and sometimes spans two TCP segments). Check, in this order:", code: "1. TLS-inspection / DPI appliances: upgrade firmware or exempt this service\n2. Cloud WAF / DDoS filters: look for 'max ClientHello size' or TCP-reassembly settings\n3. Path MTU / MSS clamping: confirm packets > 1 KB are not dropped\n4. As a last resort, remove the hybrid group from the server to restore connectivity (you lose PQ protection)" }],
  "PQC-HS-001": TLS_PQ,
  "TLS-VER-001": LEGACY_TLS, "TLS-CIPHER-001": CIPHERS, "TLS-CIPHER-002": CIPHERS,
  "SSH-KEX-001": SSH_KEX, "SSH-VER-001": SSH_KEX,
  "SSH-STRICT-001": [{ platform: "OpenSSH", note: "Strict KEX (Terrapin fix) shipped in OpenSSH 9.6 and was backported by most distributions.", code: "apt update && apt install --only-upgrade openssh-server   # or your distro's equivalent" }],
  "SSH-WEAK-001": [{ platform: "OpenSSH", code: "KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256,diffie-hellman-group16-sha512" }],
  "SSH-WEAK-002": [{ platform: "OpenSSH", code: "Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr" }],
  "SSH-WEAK-003": [{ platform: "OpenSSH", code: "MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com\nHostKeyAlgorithms ssh-ed25519,rsa-sha2-512,rsa-sha2-256" }],
  "CERT-LIFE-002": CERT_AUTOMATE, "CERT-LIFE-003": CERT_AUTOMATE, "CERT-003": CERT_AUTOMATE,
  "MAIL-001": [
    { platform: "DNS", note: "Publish an MTA-STS TXT record, and serve the policy over HTTPS at https://mta-sts.<domain>/.well-known/mta-sts.txt:", code: "_mta-sts.example.com.  TXT  \"v=STSv1; id=20260101000000\"\n\n# policy file\nversion: STSv1\nmode: enforce\nmx: mail.example.com\nmax_age: 604800" },
    { platform: "DNS", note: "Add TLS reporting so failures are visible:", code: "_smtp._tls.example.com.  TXT  \"v=TLSRPTv1; rua=mailto:tls-reports@example.com\"" },
  ],
  "MAIL-002": [{ platform: "DNS (needs DNSSEC)", note: "DANE pins the MX server's key. Publish a TLSA record per MX host (3 1 1 = DANE-EE, SPKI, SHA-256):", code: "_25._tcp.mail.example.com. TLSA 3 1 1 <sha256-of-server-public-key>\n\n# compute the digest\nopenssl x509 -in cert.pem -noout -pubkey | openssl pkey -pubin -outform DER | openssl dgst -sha256 -binary | xxd -p -c 64" }],
};

export function fixesFor(id: string): Fix[] | undefined { return BY_ID[id]; }
