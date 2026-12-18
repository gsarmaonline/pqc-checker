import struct
import unittest

from pqc_checker.ssh import parse_kexinit
from pqc_checker.tls import HRR_RANDOM, build_client_hello, parse_response


def server_hello(random, group=None):
    exts = b"\x00\x2b\x00\x02\x03\x04"
    if group is not None:
        exts += b"\x00\x33\x00\x02" + struct.pack("!H", group)
    body = b"\x03\x03" + random + b"\x00" + b"\x13\x01\x00" + struct.pack("!H", len(exts)) + exts
    hs = b"\x02" + struct.pack("!I", len(body))[1:] + body
    return b"\x16\x03\x03" + struct.pack("!H", len(hs)) + hs


class T(unittest.TestCase):
    def test_hrr(self):
        self.assertEqual(parse_response(server_hello(HRR_RANDOM, 0x11EC)), ("hrr", 0x11EC))

    def test_alert(self):
        self.assertEqual(parse_response(b"\x15\x03\x03\x00\x02\x02\x28")[0], "alert")

    def test_client_hello_shape(self):
        ch = build_client_hello("example.com", 0x11EC)
        self.assertEqual(ch[0], 0x16)
        self.assertEqual(struct.unpack("!H", ch[3:5])[0], len(ch) - 5)

    def test_kexinit(self):
        names = b"mlkem768x25519-sha256,curve25519-sha256"
        payload = bytes([20]) + b"\x00" * 16 + struct.pack("!I", len(names)) + names
        self.assertIn("mlkem768x25519-sha256", parse_kexinit(payload))


if __name__ == "__main__":
    unittest.main()
