#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Nicole Roy
# SPDX-License-Identifier: MPL-2.0
"""Works out the golden octets of the sealed slot and its page apart from
aspis-seal, from the tables in the crate's documentation (src/lib.rs and
src/slot.rs). SHA3-256 is written out here from FIPS 202 (August 2015), and
ChaCha20-Poly1305 from RFC 8439. Argon2id is OpenSSL's command.

    python3 -I slot.py /opt/homebrew/opt/openssl@4 > slot.txt

The argument is the folder of an OpenSSL 3.2 or later, which has bin/openssl.
The script checks its own SHA-3 against NIST's two examples for SHA3-256 and
against hashlib, and its own cipher against RFC 8439's vectors, before it
prints anything. The committed file was made with OpenSSL 4.1.0 (23 October
2026) and Python 3.15.2 on 2026-12-24."""

import hashlib
import struct
import subprocess
import sys

OPENSSL = sys.argv[1]
MASK64 = (1 << 64) - 1
MASK32 = (1 << 32) - 1


# ---- FIPS 202 ---------------------------------------------------------------


def rotl64(x, n):
    n %= 64
    return ((x << n) | (x >> (64 - n))) & MASK64


def round_constants():
    """Algorithm 5 (rc) and the constants of iota, section 3.2.5."""

    def rc(t):
        r = [1, 0, 0, 0, 0, 0, 0, 0]
        for _ in range(t % 255):
            r = [0] + r
            for i in (0, 4, 5, 6):
                r[i] ^= r[8]
            r = r[:8]
        return r[0]

    return [
        sum(rc(j + 7 * i) << ((1 << j) - 1) for j in range(7)) for i in range(24)
    ]


def rotations():
    """The offsets of rho, section 3.2.2."""
    offsets = {(0, 0): 0}
    x, y = 1, 0
    for t in range(24):
        offsets[(x, y)] = (t + 1) * (t + 2) // 2
        x, y = y, (2 * x + 3 * y) % 5
    return offsets


RC, RHO = round_constants(), rotations()


def keccak(a):
    """KECCAK-p[1600, 24], on lanes a[x, y]."""
    pairs = [(x, y) for x in range(5) for y in range(5)]
    for constant in RC:
        c = [a[x, 0] ^ a[x, 1] ^ a[x, 2] ^ a[x, 3] ^ a[x, 4] for x in range(5)]
        d = [c[(x - 1) % 5] ^ rotl64(c[(x + 1) % 5], 1) for x in range(5)]
        a = {(x, y): a[x, y] ^ d[x] for x, y in pairs}
        a = {(x, y): rotl64(a[x, y], RHO[x, y]) for x, y in pairs}
        a = {(x, y): a[(x + 3 * y) % 5, x] for x, y in pairs}
        a = {
            (x, y): a[x, y] ^ (~a[(x + 1) % 5, y] & MASK64 & a[(x + 2) % 5, y])
            for x, y in pairs
        }
        a[0, 0] ^= constant
    return a


def sha3_256(message):
    """Section 6.1, with the padding of B.2: a rate of 136 octets."""
    rate = 136
    padded = bytearray(message + b"\x06" + bytes(-(len(message) + 1) % rate))
    padded[-1] |= 0x80
    a = {(x, y): 0 for x in range(5) for y in range(5)}
    for at in range(0, len(padded), rate):
        for i, lane in enumerate(struct.unpack("<17Q", padded[at : at + rate])):
            a[i % 5, i // 5] ^= lane
        a = keccak(a)
    return struct.pack("<4Q", *(a[x, 0] for x in range(4)))


def check_sha3():
    # NIST's "SHA3-256" example files: no bits, and 1,600 bits of 0xA3.
    empty = "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"
    long = "79f38adec5c20307a98ef76e8324afbfd46cfd81b22e3973c65fa1bd9de31787"
    assert sha3_256(b"").hex() == empty
    assert sha3_256(b"\xa3" * 200).hex() == long
    text = bytes(i % 251 for i in range(300))
    for n in range(300):
        assert sha3_256(text[:n]) == hashlib.sha3_256(text[:n]).digest()


# ---- RFC 8439 ---------------------------------------------------------------


def rotl32(x, n):
    return ((x << n) | (x >> (32 - n))) & MASK32


def quarter(s, a, b, c, d):
    """Section 2.1."""
    s[a] = (s[a] + s[b]) & MASK32
    s[d] = rotl32(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & MASK32
    s[b] = rotl32(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b]) & MASK32
    s[d] = rotl32(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & MASK32
    s[b] = rotl32(s[b] ^ s[c], 7)


def block(key, counter, nonce):
    """Section 2.3."""
    start = list(struct.unpack("<4I", b"expand 32-byte k"))
    start += struct.unpack("<8I", key)
    start += [counter, *struct.unpack("<3I", nonce)]
    s = list(start)
    for _ in range(10):
        for i in range(4):
            quarter(s, i, 4 + i, 8 + i, 12 + i)
        for i in range(4):
            quarter(s, i, 4 + (i + 1) % 4, 8 + (i + 2) % 4, 12 + (i + 3) % 4)
    return struct.pack("<16I", *((x + y) & MASK32 for x, y in zip(s, start)))


def chacha20(key, counter, nonce, text):
    """Section 2.4."""
    out = bytearray()
    for i in range(0, len(text), 64):
        stream = block(key, counter + i // 64, nonce)
        out += bytes(x ^ y for x, y in zip(text[i : i + 64], stream))
    return bytes(out)


def poly1305(key, message):
    """Section 2.5."""
    r = int.from_bytes(key[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(key[16:], "little")
    total = 0
    for i in range(0, len(message), 16):
        part = int.from_bytes(message[i : i + 16] + b"\x01", "little")
        total = (total + part) * r % ((1 << 130) - 5)
    return ((total + s) & ((1 << 128) - 1)).to_bytes(16, "little")


def seal(key, nonce, bound, text):
    """Section 2.8: the ciphertext, then the tag."""
    assert len(key) == 32 and len(nonce) == 12

    def pad(octets):
        return octets + bytes(-len(octets) % 16)

    out = chacha20(key, 1, nonce, text)
    lengths = struct.pack("<QQ", len(bound), len(out))
    once = block(key, 0, nonce)[:32]
    return out + poly1305(once, pad(bound) + pad(out) + lengths)


def check_cipher():
    # Section 2.5.2.
    tag = poly1305(
        bytes.fromhex(
            "85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b"
        ),
        b"Cryptographic Forum Research Group",
    )
    assert tag.hex() == "a8061dc1305136c6c22b8baf0c0127a9"
    # Section 2.8.2, all of its ciphertext and its tag.
    out = seal(
        bytes(range(0x80, 0xA0)),
        bytes.fromhex("070000004041424344454647"),
        bytes.fromhex("50515253c0c1c2c3c4c5c6c7"),
        b"Ladies and Gentlemen of the class of '99: If I could offer you "
        b"only one tip for the future, sunscreen would be it.",
    )
    assert out.hex() == (
        "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6"
        "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"
        "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"
        "3ff4def08e4b7a9de576d26586cec64b6116"
        "1ae10b594f09e26a7e902ecbd0600691"
    )


# ---- The slot ---------------------------------------------------------------


def argon2id(passphrase, salt, kib, passes):
    out = subprocess.run(
        [OPENSSL + "/bin/openssl", "kdf", "-keylen", "32"]
        + ["-kdfopt", "hexpass:" + passphrase.hex(), "-kdfopt", "hexsalt:" + salt.hex()]
        + ["-kdfopt", f"memcost:{kib}", "-kdfopt", f"iter:{passes}", "-kdfopt", "lanes:1"]
        + ["ARGON2ID"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    return bytes.fromhex(out.strip().replace(":", ""))


def label(name):
    return b"aspis-seal/1 " + name + b"\0"


def slot_key(unlock, step):
    assert len(unlock) == 32 and len(step) == 16
    return sha3_256(label(b"slot key") + unlock + step)


def seal_slot(key, open_part, contents):
    """`iv`, the body key and `body`."""
    hashed = sha3_256(open_part)
    iv = sha3_256(label(b"slot iv") + key + hashed + contents)
    body_key = sha3_256(label(b"slot body key") + key + iv)
    return iv, body_key, seal(body_key, bytes(12), label(b"slot") + hashed, contents)


def open_part(emergency):
    """A stand-in for the encoded record with `iv` as zeros and an empty
    `body`, whose encoding only the key service knows: format 1, sealing 1,
    the emergency key behind its length, `iv`, and the length of `body`."""
    return struct.pack(">HBH", 1, 1, len(emergency)) + emergency + bytes(32) + bytes(4)


def page(flags, present, following):
    return b"ASPISKEY" + struct.pack("<HB5x", 1, flags) + present + following


check_sha3()
check_cipher()

# As in golden.py, so that this slot lies beside that lock.
PASSPHRASE = b"golden words that seal nothing"
KIB, PASSES = 256 << 10, 3
SALT = bytes(range(0x10, 0x20))
STEP = bytes(range(0x70, 0x80))
NEXT_STEP = bytes(range(0xC0, 0xD0))
EMERGENCY = bytes((7 * i + 3) % 256 for i in range(1216))
FEW = b"what the slot holds, in a real one the genesis record"
MOST = bytes(i % 251 for i in range(6600 - 16))

unlock = argon2id(PASSPHRASE, SALT, KIB, PASSES)
key, next_key = slot_key(unlock, STEP), slot_key(unlock, NEXT_STEP)

lines = [
    ("passphrase", PASSPHRASE),
    ("memory_kib", struct.pack(">I", KIB)),
    ("passes", struct.pack(">I", PASSES)),
    ("salt", SALT),
    ("step", STEP),
    ("next_step", NEXT_STEP),
    ("slot_key", key),
    ("next_slot_key", next_key),
    ("open_with", open_part(EMERGENCY)),
    ("open_without", open_part(b"")),
]
for name, emergency, contents in [
    ("none", EMERGENCY, b""),
    ("few", EMERGENCY, FEW),
    ("most", EMERGENCY, MOST),
    # The same contents beside another open part.
    ("other", b"", FEW),
]:
    iv, body_key, body = seal_slot(key, open_part(emergency), contents)
    if contents:
        lines.append(("contents_" + name, contents))
    lines += [
        ("iv_" + name, iv),
        ("body_key_" + name, body_key),
        ("body_" + name, body),
    ]
lines += [
    ("page_neither", page(0, bytes(32), bytes(32))),
    ("page_present", page(1, key, bytes(32))),
    ("page_both", page(3, key, next_key)),
]

print("# SPDX-FileCopyrightText: 2026 Nicole Roy")
print("# SPDX-License-Identifier: MPL-2.0")
print("# Made by slot.py, which says how.")
for name, octets in lines:
    print(name, octets.hex())
