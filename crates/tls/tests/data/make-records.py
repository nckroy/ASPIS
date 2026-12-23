#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Nicole Roy
# SPDX-License-Identifier: MPL-2.0

"""Writes records.txt: TLS 1.3 records with ChaCha20-Poly1305, made by a
second implementation.

RFC 8448 has examples with AES alone, so these are made here, from the RFCs:
RFC 8439 for the cipher and RFC 9846, section 5 for the record. It checks
itself against RFC 8439's example first (section 2.8.2).

    python3 -I crates/tls/tests/data/make-records.py > crates/tls/tests/data/records.txt
"""

import struct


def block(key: bytes, counter: int, nonce: bytes) -> bytes:
    """RFC 8439, section 2.3."""
    start = list(struct.unpack("<16I", b"expand 32-byte k" + key + struct.pack("<I", counter) + nonce))
    x = start[:]

    def quarter(a: int, b: int, c: int, d: int) -> None:
        for p, q, r, n in ((a, b, d, 16), (c, d, b, 12), (a, b, d, 8), (c, d, b, 7)):
            x[p] = (x[p] + x[q]) & 0xFFFFFFFF
            v = x[r] ^ x[p]
            x[r] = ((v << n) | (v >> (32 - n))) & 0xFFFFFFFF

    for _ in range(10):
        for i in range(4):
            quarter(i, i + 4, i + 8, i + 12)
        for i in range(4):
            quarter(i, 4 + (i + 1) % 4, 8 + (i + 2) % 4, 12 + (i + 3) % 4)
    return struct.pack("<16I", *((a + b) & 0xFFFFFFFF for a, b in zip(x, start)))


def poly1305(key: bytes, text: bytes) -> bytes:
    """RFC 8439, section 2.5."""
    r = int.from_bytes(key[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    a = 0
    for i in range(0, len(text), 16):
        a = (a + int.from_bytes(text[i : i + 16] + b"\x01", "little")) * r % ((1 << 130) - 5)
    return ((a + int.from_bytes(key[16:], "little")) & ((1 << 128) - 1)).to_bytes(16, "little")


def seal(key: bytes, nonce: bytes, aad: bytes, plain: bytes) -> bytes:
    """RFC 8439, section 2.8."""
    stream = b"".join(block(key, 1 + i, nonce) for i in range((len(plain) + 63) // 64))
    text = bytes(a ^ b for a, b in zip(plain, stream))
    pad = lambda s: s + bytes(-len(s) % 16)
    mac = pad(aad) + pad(text) + struct.pack("<QQ", len(aad), len(text))
    return text + poly1305(block(key, 0, nonce)[:32], mac)


def check() -> None:
    plain = (
        b"Ladies and Gentlemen of the class of '99: If I could offer you "
        b"only one tip for the future, sunscreen would be it."
    )
    out = seal(
        bytes(range(0x80, 0xA0)),
        bytes.fromhex("070000004041424344454647"),
        bytes.fromhex("50515253c0c1c2c3c4c5c6c7"),
        plain,
    )
    assert out[-16:].hex() == "1ae10b594f09e26a7e902ecbd0600691"
    assert out[:16].hex() == "d31a8d34648e60db7b86afbc53ef7ec2"


def record(key: bytes, iv: bytes, number: int, kind: int, plain: bytes, padding: int) -> bytes:
    inner = plain + bytes([kind]) + bytes(padding)
    header = b"\x17\x03\x03" + struct.pack(">H", len(inner) + 16)
    nonce = bytes(a ^ b for a, b in zip(iv, bytes(4) + struct.pack(">Q", number)))
    return header + seal(key, nonce, header, inner)


def main() -> None:
    check()
    key = bytes(range(0x20, 0x40))
    iv = bytes.fromhex("f0e1d2c3b4a5968778695a4b")
    print("# SPDX-FileCopyrightText: 2026 Nicole Roy")
    print("# SPDX-License-Identifier: MPL-2.0")
    print("#")
    print("# Written by make-records.py. Each line is one record: the key, the IV, the")
    print("# record's number, the inner content type, the padding's length, the plain")
    print('# octets ("-" for none) and the whole record.')
    many = bytes(i * 7 & 0xFF for i in range(300))
    for number, kind, plain, padding in (
        (0, 23, b"The time, please.", 0),
        (1, 23, b"The time, please.", 0),
        (1, 22, b"The time, please.", 0),
        (0, 23, b"", 0),
        (2, 21, b"\x01\x00", 0),
        (255, 23, b"padded", 1),
        (256, 23, b"padded\x00\x00", 40),
        (0x0102030405060708, 23, many, 0),
        ((1 << 64) - 1, 23, many[:63], 0),
    ):
        whole = record(key, iv, number, kind, plain, padding)
        print(key.hex(), iv.hex(), number, kind, padding, plain.hex() or "-", whole.hex())


if __name__ == "__main__":
    main()
