#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Nicole Roy
# SPDX-License-Identifier: MPL-2.0

"""Writes golden.txt: NTP questions and answers with the fields of Network
Time Security, made by a second implementation.

It is written from the RFCs alone: RFC 5905 and 7822 for the packets, RFC
8915, section 5 for the fields, and RFC 5297 for AES-SIV with RFC 4493's
CMAC. Only the AES block comes from elsewhere: from the `openssl` program. It
checks itself against RFC 5297's two examples first.

    python3 -I crates/nts/tests/data/make-golden.py > crates/nts/tests/data/golden.txt
"""

import datetime
import struct
import subprocess


def aes(key: bytes, blocks: bytes) -> bytes:
    """AES in ECB mode over whole blocks."""
    done = subprocess.run(
        ["openssl", "enc", f"-aes-{len(key) * 8}-ecb", "-nopad", "-K", key.hex()],
        input=blocks,
        stdout=subprocess.PIPE,
        check=True,
    )
    assert len(done.stdout) == len(blocks)
    return done.stdout


def xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b, strict=True))


def dbl(block: bytes) -> bytes:
    n = int.from_bytes(block, "big") << 1
    if n >> 128:
        n = (n & ((1 << 128) - 1)) ^ 0x87
    return n.to_bytes(16, "big")


def cmac(key: bytes, text: bytes) -> bytes:
    k1 = dbl(aes(key, bytes(16)))
    whole = len(text) > 0 and len(text) % 16 == 0
    if whole:
        last, mask = text[-16:], k1
        text = text[:-16]
    else:
        cut = len(text) - len(text) % 16
        last, mask = text[cut:] + b"\x80", dbl(k1)
        last += bytes(16 - len(last))
        text = text[:cut]
    state = bytes(16)
    for i in range(0, len(text), 16):
        state = aes(key, xor(state, text[i : i + 16]))
    return aes(key, xor(xor(state, last), mask))


def s2v(key: bytes, strings: list[bytes]) -> bytes:
    d = cmac(key, bytes(16))
    for s in strings[:-1]:
        d = xor(dbl(d), cmac(key, s))
    last = strings[-1]
    if len(last) >= 16:
        t = last[:-16] + xor(last[-16:], d)
    else:
        padded = last + b"\x80" + bytes(15 - len(last))
        t = xor(dbl(d), padded)
    return cmac(key, t)


def siv(key: bytes, ads: list[bytes], text: bytes) -> bytes:
    """The tag and the ciphertext."""
    half = len(key) // 2
    v = s2v(key[:half], [*ads, text])
    q = bytearray(v)
    q[8] &= 0x7F
    q[12] &= 0x7F
    first = int.from_bytes(q, "big")
    count = (len(text) + 15) // 16
    counters = b"".join(
        ((first + i) % (1 << 128)).to_bytes(16, "big") for i in range(count)
    )
    stream = aes(key[half:], counters)[: len(text)] if text else b""
    return v + xor(text, stream)


def check() -> None:
    """RFC 5297, sections A.1 and A.2."""
    h = bytes.fromhex
    key = h("fffefdfcfbfaf9f8f7f6f5f4f3f2f1f0f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff")
    ad = h("101112131415161718191a1b1c1d1e1f2021222324252627")
    got = siv(key, [ad], h("112233445566778899aabbccddee"))
    assert got == h("85632d07c6e8f37f950acd320a2ecc9340c02b9690c4dc04daef7f6afe5c")
    key = h("7f7e7d7c7b7a79787776757473727170404142434445464748494a4b4c4d4e4f")
    ad1 = h(
        "00112233445566778899aabbccddeeffdeaddadadeaddadaffeeddccbbaa9988"
        "7766554433221100"
    )
    ad2 = h("102030405060708090a0")
    nonce = h("09f911029d74e35bd84156c5635688c0")
    text = b"this is some plaintext to encrypt using SIV-AES"
    want = h(
        "7bdb6e3b432667eb06f4d14bff2fbd0fcb900f2fddbe404326601965c889bf17"
        "dba77ceb094fa663b7a3f748ba8af829ea64ad544a272e9c485b62a3fd5c0d"
    )
    assert siv(key, [ad1, ad2, nonce], text) == want


def octets(n: int, seed: int) -> bytes:
    """Octets that look random, and are the same each time."""
    out, state = bytearray(), seed * 2654435761 % (1 << 32) or 1
    for _ in range(n):
        state ^= state << 13 & 0xFFFFFFFF
        state ^= state >> 17
        state ^= state << 5 & 0xFFFFFFFF
        out.append(state >> 24)
    return bytes(out)


def pad(b: bytes) -> bytes:
    return b + bytes(-len(b) % 4)


def field(kind: int, body: bytes) -> bytes:
    body = pad(body)
    return struct.pack(">HH", kind, len(body) + 4) + body


def tag(key: bytes, nonce: bytes, over: bytes, text: bytes) -> bytes:
    sealed = siv(key, [over, nonce], text)
    lengths = struct.pack(">HH", len(nonce), len(sealed))
    return field(0x0404, lengths + pad(nonce) + pad(sealed))


def ntp_time(when: datetime.datetime) -> int:
    since = when - datetime.datetime(1900, 1, 1, tzinfo=datetime.timezone.utc)
    seconds = since.days * 86400 + since.seconds
    return (seconds % (1 << 32) << 32) | (since.microseconds << 32) // 1_000_000


def main() -> None:
    check()
    print("# SPDX-FileCopyrightText: 2026 Nicole Roy")
    print("# SPDX-License-Identifier: MPL-2.0")
    print("#")
    print("# NTP questions and answers with the fields of Network Time Security.")
    print("# Written by make-golden.py. Don't edit it.")
    utc = datetime.timezone.utc
    cases = [
        # The cipher, the cookie, the answer's nonce and secret text, and
        # its time.
        (15, 100, 16, 0, datetime.datetime(2026, 12, 22, 12, 0, 0, 0, utc)),
        (15, 104, 16, 108, datetime.datetime(2027, 6, 30, 23, 59, 59, 999999, utc)),
        (17, 164, 16, 336, datetime.datetime(2028, 2, 29, 1, 2, 3, 250000, utc)),
        (17, 1, 12, 7, datetime.datetime(2036, 2, 7, 6, 28, 15, 500000, utc)),
        (15, 511, 9, 16, datetime.datetime(2036, 2, 7, 6, 28, 16, 500000, utc)),
        (17, 512, 33, 31, datetime.datetime(2100, 1, 1, 0, 0, 0, 1, utc)),
    ]
    for n, (aead, cookie, nonce, secret, when) in enumerate(cases):
        size = {15: 32, 17: 64}[aead]
        out, back = octets(size, 7 * n + 1), octets(size, 7 * n + 2)
        cookie = octets(cookie, 7 * n + 3)
        unique, transmit = octets(32, 7 * n + 4), octets(8, 7 * n + 5)
        fresh_nonce = octets(16, 7 * n + 6)
        question = bytes([0x23]) + bytes(39) + transmit
        question += field(0x0104, unique)
        question += field(0x0204, cookie.ljust(12, b"\0"))
        question += tag(out, fresh_nonce, question, b"")
        delay, dispersion = 37 * n, 1000 + n
        now = ntp_time(when)
        header = struct.pack(
            ">BBbbII4sQ8sQQ",
            0x24,
            n + 1,
            6,
            -20,
            delay,
            dispersion,
            b"GPS\0",
            (now - (9 << 32)) % (1 << 64),
            transmit,
            (now - (1 << 20)) % (1 << 64),
            now,
        )
        answer = header + field(0x0104, unique)
        answer += tag(back, octets(nonce, 7 * n + 7), answer, octets(secret, n + 99))
        epoch = datetime.datetime(1970, 1, 1, tzinfo=utc)
        micros = (when - epoch) // datetime.timedelta(microseconds=1)
        # Half of the delay and the dispersion, in 2^-17 seconds.
        distance = delay + 2 * dispersion
        print()
        for name, value in [
            ("aead", aead),
            ("out", out.hex()),
            ("back", back.hex()),
            ("cookie", cookie.hex()),
            ("unique", unique.hex()),
            ("transmit", transmit.hex()),
            ("nonce", fresh_nonce.hex()),
            ("question", question.hex()),
            ("answer", answer.hex()),
            ("micros", micros),
            ("distance", distance),
        ]:
            print(f"{name} = {value}")


main()
