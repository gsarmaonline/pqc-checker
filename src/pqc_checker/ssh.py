"""Black-box SSH key-exchange probing: read the server's unencrypted KEXINIT."""
import socket
import struct
from dataclasses import dataclass

PQ_KEX = {
    "mlkem768x25519-sha256": "hybrid",
    "sntrup761x25519-sha512": "hybrid",
    "sntrup761x25519-sha512@openssh.com": "hybrid",
    "mlkem768nistp256-sha256": "hybrid",
    "mlkem1024nistp384-sha384": "hybrid",
}


@dataclass
class SSHResult:
    host: str
    port: int
    reachable: bool
    banner: str
    kex: list
    pq_kex: list


def _recv_exact(s, n):
    buf = b""
    while len(buf) < n:
        chunk = s.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("closed")
        buf += chunk
    return buf


def parse_kexinit(payload):
    # msg(1)=20, cookie(16), then name-lists; first is kex_algorithms
    if not payload or payload[0] != 20:
        raise ValueError("not KEXINIT")
    n = struct.unpack("!I", payload[17:21])[0]
    return payload[21:21 + n].decode("ascii", "replace").split(",")


def check_ssh(host, port=22, timeout=5.0):
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.settimeout(timeout)
            buf = b""
            while b"\n" not in buf or not buf.startswith(b"SSH-"):
                buf += s.recv(1)
                if len(buf) > 4096:
                    break
                if buf.endswith(b"\n") and not buf.startswith(b"SSH-"):
                    buf = b""  # pre-banner text line
            banner = buf.decode("ascii", "replace").strip()
            s.sendall(b"SSH-2.0-pqc-checker\r\n")
            plen = struct.unpack("!I", _recv_exact(s, 4))[0]
            if plen > 65536:
                raise ValueError("oversized packet")
            pkt = _recv_exact(s, plen)
            payload = pkt[1:plen - pkt[0]]
            kex = parse_kexinit(payload)
    except (OSError, ConnectionError, ValueError, struct.error):
        return SSHResult(host, port, False, "", [], [])
    return SSHResult(host, port, True, banner, kex, [k for k in kex if k in PQ_KEX])
