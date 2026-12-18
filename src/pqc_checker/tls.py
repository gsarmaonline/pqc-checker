"""Black-box TLS 1.3 key-exchange group probing.

For each group we send a ClientHello that lists *only* that group in
supported_groups and carries an empty key_share. A TLS 1.3 server that supports
the group answers with a HelloRetryRequest naming it; one that doesn't sends an
alert. No post-quantum key material is generated, so no crypto library is needed.
"""
import os
import socket
import struct
from dataclasses import dataclass

HRR_RANDOM = bytes.fromhex(
    "CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C"
)

# group id -> (name, kind)
GROUPS = {
    0x001D: ("x25519", "classical"),
    0x0017: ("secp256r1", "classical"),
    0x11EC: ("X25519MLKEM768", "hybrid"),
    0x11EB: ("SecP256r1MLKEM768", "hybrid"),
    0x11ED: ("SecP384r1MLKEM1024", "hybrid"),
    0x0201: ("MLKEM768", "pure-pq"),
    0x0202: ("MLKEM1024", "pure-pq"),
    0x6399: ("X25519Kyber768Draft00", "legacy-draft"),
}


def _u16(n):
    return struct.pack("!H", n)


def _ext(typ, data):
    return _u16(typ) + _u16(len(data)) + data


def build_client_hello(host, group):
    sni = host.encode()
    server_name = _ext(0, _u16(len(sni) + 3) + b"\x00" + _u16(len(sni)) + sni)
    groups = _ext(10, _u16(2) + _u16(group))
    sigalgs = [0x0403, 0x0804, 0x0807, 0x0401, 0x0503, 0x0805]
    sig = _ext(13, _u16(2 * len(sigalgs)) + b"".join(_u16(s) for s in sigalgs))
    versions = _ext(43, b"\x02\x03\x04")
    key_share = _ext(51, _u16(0))  # empty client_shares -> forces HRR
    exts = server_name + groups + sig + versions + key_share
    body = (
        b"\x03\x03" + os.urandom(32)
        + b"\x20" + os.urandom(32)
        + _u16(6) + b"\x13\x01\x13\x02\x13\x03"
        + b"\x01\x00"
        + _u16(len(exts)) + exts
    )
    hs = b"\x01" + struct.pack("!I", len(body))[1:] + body
    return b"\x16\x03\x01" + _u16(len(hs)) + hs


def _recv_exact(s, n):
    buf = b""
    while len(buf) < n:
        chunk = s.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("connection closed")
        buf += chunk
    return buf


def parse_response(data):
    """Return ('hrr', group) | ('server_hello', None) | ('alert', code) | ('unknown', None)."""
    if len(data) < 5:
        return ("unknown", None)
    if data[0] == 0x15:
        return ("alert", data[6] if len(data) > 6 else None)
    if data[0] != 0x16 or len(data) < 9 or data[5] != 0x02:
        return ("unknown", None)
    p = 9  # record(5) + hs type(1) + len(3)
    p += 2
    random = data[p:p + 32]
    p += 32
    p += 1 + data[p]  # session id
    p += 3  # cipher + compression
    ext_len = struct.unpack("!H", data[p:p + 2])[0]
    p += 2
    end = p + ext_len
    selected = None
    while p + 4 <= end and p + 4 <= len(data):
        typ, ln = struct.unpack("!HH", data[p:p + 4])
        if typ == 51 and ln == 2:
            selected = struct.unpack("!H", data[p + 4:p + 6])[0]
        p += 4 + ln
    if random == HRR_RANDOM:
        return ("hrr", selected)
    return ("server_hello", None)


def probe_group(host, port, group, timeout=5.0):
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.settimeout(timeout)
            s.sendall(build_client_hello(host, group))
            head = _recv_exact(s, 5)
            rlen = struct.unpack("!H", head[3:5])[0]
            data = head + _recv_exact(s, min(rlen, 16384))
    except (OSError, ConnectionError, struct.error):
        return "error"
    kind, val = parse_response(data)
    if kind == "hrr" and val == group:
        return "supported"
    return "unsupported"


@dataclass
class TLSResult:
    host: str
    port: int
    reachable: bool
    tls13: bool
    supported: list  # group names
    kinds: dict      # name -> kind

    @property
    def hybrid(self):
        return [g for g in self.supported if self.kinds[g] in ("hybrid", "pure-pq")]

    @property
    def legacy(self):
        return [g for g in self.supported if self.kinds[g] == "legacy-draft"]


def check_tls(host, port=443, timeout=5.0):
    from concurrent.futures import ThreadPoolExecutor

    ids = list(GROUPS)
    with ThreadPoolExecutor(max_workers=len(ids)) as ex:
        results = dict(zip(ids, ex.map(lambda g: probe_group(host, port, g, timeout), ids)))
    classical = [g for g in ids if GROUPS[g][1] == "classical"]
    reachable = any(results[g] != "error" for g in ids)
    tls13 = any(results[g] == "supported" for g in classical) or any(
        results[g] == "supported" for g in ids
    )
    supported = [GROUPS[g][0] for g in ids if results[g] == "supported"]
    return TLSResult(host, port, reachable, tls13, supported, {n: k for n, k in GROUPS.values()})
