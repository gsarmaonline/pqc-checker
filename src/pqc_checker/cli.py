import argparse
import json
import sys
from concurrent.futures import ThreadPoolExecutor

from . import __version__
from .ssh import check_ssh
from .tls import check_tls

TLS_PORTS = [443, 8443, 465, 993, 995]
SSH_PORTS = [22]


def parse_target(t, default_port):
    if t.startswith("["):  # [v6]:port
        host, _, rest = t[1:].partition("]")
        return host, int(rest[1:]) if rest.startswith(":") else default_port
    if t.count(":") == 1:
        host, port = t.split(":")
        return host, int(port)
    return t, default_port


def verdict_tls(r):
    if r.hybrid:
        return "READY", "hybrid/PQ key exchange negotiable"
    if r.legacy:
        return "PARTIAL", "only deprecated draft Kyber group; needs ML-KEM"
    if r.tls13:
        return "VULNERABLE", "TLS 1.3 but classical key exchange only"
    return "VULNERABLE", "no TLS 1.3; classical key exchange only"


def verdict_ssh(r):
    if r.pq_kex:
        return "READY", "PQ hybrid kex offered"
    return "VULNERABLE", "classical kex only"


def run_target(kind, host, port, timeout):
    if kind == "tls":
        r = check_tls(host, port, timeout)
        if not r.reachable:
            return None
        v, why = verdict_tls(r)
        return {"protocol": "tls", "host": host, "port": port, "verdict": v, "reason": why,
                "tls13": r.tls13, "supported_groups": r.supported, "pq_groups": r.hybrid}
    r = check_ssh(host, port, timeout)
    if not r.reachable:
        return None
    v, why = verdict_ssh(r)
    return {"protocol": "ssh", "host": host, "port": port, "verdict": v, "reason": why,
            "banner": r.banner, "pq_kex": r.pq_kex, "kex": r.kex}


def main(argv=None):
    ap = argparse.ArgumentParser(prog="pqc-checker",
        description="Black-box post-quantum readiness checker for TLS and SSH endpoints.")
    ap.add_argument("targets", nargs="+", help="host, host:port, or URL-less hostnames")
    ap.add_argument("--ssh", action="store_true", help="treat targets as SSH (default port 22)")
    ap.add_argument("--scan", action="store_true",
                    help="machine mode: probe common TLS and SSH ports on each host")
    ap.add_argument("--timeout", type=float, default=5.0)
    ap.add_argument("--json", action="store_true", help="JSON output")
    ap.add_argument("--version", action="version", version=__version__)
    a = ap.parse_args(argv)

    jobs = []
    for t in a.targets:
        t = t.removeprefix("https://").split("/")[0]
        if a.scan:
            host, p = parse_target(t, None)
            if p:
                jobs.append(("ssh" if a.ssh else "tls", host, p))
            else:
                jobs += [("tls", host, x) for x in TLS_PORTS] + [("ssh", host, x) for x in SSH_PORTS]
        elif a.ssh:
            jobs.append(("ssh", *parse_target(t, 22)))
        else:
            jobs.append(("tls", *parse_target(t, 443)))

    with ThreadPoolExecutor(max_workers=8) as ex:
        results = list(ex.map(lambda j: (j, run_target(*j, a.timeout)), jobs))
    found = [r for _, r in results if r]
    unreachable = [f"{h}:{p}" for (k, h, p), r in results if not r and not a.scan]

    if a.json:
        print(json.dumps({"results": found, "unreachable": unreachable}, indent=2))
    else:
        for r in found:
            detail = (", ".join(r["pq_groups"]) if r["protocol"] == "tls" else ", ".join(r["pq_kex"])) or "-"
            print(f"[{r['verdict']:<10}] {r['protocol']:<3} {r['host']}:{r['port']}  "
                  f"{r['reason']}  (PQ: {detail})")
        for u in unreachable:
            print(f"[UNREACHABLE] {u}")
        if not found and not unreachable:
            print("No TLS/SSH services found.")
    if not found:
        return 3
    return 1 if any(r["verdict"] != "READY" for r in found) else 0


if __name__ == "__main__":
    sys.exit(main())
