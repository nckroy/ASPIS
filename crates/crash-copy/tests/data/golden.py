#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Nicole Roy
# SPDX-License-Identifier: MPL-2.0
"""A second encoder of crash copies, written from the documentation of
aspis-crash-copy, aspis.crash.record's IDL file and
draft-connolly-cfrg-xwing-kem-11. SHA-3 is Python's, and ML-KEM-768, X25519 and
ChaCha20-Poly1305 are OpenSSL's libcrypto.

    CRASH_COPY_CORE=/some/file cargo test -p aspis-crash-copy --test golden
    python3 -I golden.py /opt/homebrew/opt/openssl@4 /some/file > golden.txt

The first command writes the core file of the case with three pieces, which is
too large to keep here. Its hash is in the output. The other cases take a golden
file of aspis-core-dump. The first argument is the folder of an OpenSSL 3.5 or
later. The committed file was made with OpenSSL 4.1.0 (23 October 2026) and
Python 3.15.2 on 2026-12-22, and its two heads of a partition on 2026-12-31."""

import ctypes
import glob
import hashlib
import json
import pathlib
import struct
import sys

LIB = ctypes.CDLL(sorted(glob.glob(sys.argv[1] + "/lib/libcrypto.*"))[0])
for name in ["EVP_CIPHER_CTX_new", "EVP_chacha20_poly1305", "EVP_PKEY_CTX_new"]:
    getattr(LIB, name).restype = ctypes.c_void_p
LIB.EVP_PKEY_CTX_new_from_name.restype = ctypes.c_void_p
CRATES = pathlib.Path(__file__).resolve().parents[3]


class Param(ctypes.Structure):
    """OSSL_PARAM."""

    _fields_ = [
        ("key", ctypes.c_char_p),
        ("type", ctypes.c_uint),
        ("data", ctypes.c_char_p),
        ("size", ctypes.c_size_t),
        ("returned", ctypes.c_size_t),
    ]


def params(field, octets):
    """One octet string, and the end."""
    return (Param * 2)(Param(field, 5, octets, len(octets), 0), Param())


def key(name, field, octets, selection):
    ctx = ctypes.c_void_p(LIB.EVP_PKEY_CTX_new_from_name(None, name, None))
    out = ctypes.c_void_p()
    assert LIB.EVP_PKEY_fromdata_init(ctx) == 1
    assert LIB.EVP_PKEY_fromdata(ctx, ctypes.byref(out), selection, params(field, octets)) == 1
    LIB.EVP_PKEY_CTX_free(ctx)
    return out


def private(name, field, octets):
    return key(name, field, octets, 0x87)


def public(name, octets):
    return key(name, b"pub", octets, 0x86)


def public_octets(pkey, length):
    out = ctypes.create_string_buffer(length)
    n = ctypes.c_size_t(length)
    assert LIB.EVP_PKEY_get_raw_public_key(pkey, out, ctypes.byref(n)) == 1
    assert n.value == length
    return out.raw


def ml_kem_encapsulate(pk, m):
    pkey = public(b"ML-KEM-768", pk)
    ctx = ctypes.c_void_p(LIB.EVP_PKEY_CTX_new(pkey, None))
    # OSSL_KEM_PARAM_IKME: the random octets, for derandomized use.
    assert LIB.EVP_PKEY_encapsulate_init(ctx, params(b"ikme", m)) == 1
    ct, ss = ctypes.create_string_buffer(1088), ctypes.create_string_buffer(32)
    n, k = ctypes.c_size_t(1088), ctypes.c_size_t(32)
    assert LIB.EVP_PKEY_encapsulate(ctx, ct, ctypes.byref(n), ss, ctypes.byref(k)) == 1
    assert (n.value, k.value) == (1088, 32)
    return ct.raw, ss.raw


def x25519(secret, other):
    ctx = ctypes.c_void_p(LIB.EVP_PKEY_CTX_new(private(b"X25519", b"priv", secret), None))
    assert LIB.EVP_PKEY_derive_init(ctx) == 1
    assert LIB.EVP_PKEY_derive_set_peer(ctx, public(b"X25519", other)) == 1
    out = ctypes.create_string_buffer(32)
    n = ctypes.c_size_t(32)
    assert LIB.EVP_PKEY_derive(ctx, out, ctypes.byref(n)) == 1
    return out.raw


def sha3(octets):
    return hashlib.sha3_256(octets).digest()


def xwing_public(secret):
    expanded = hashlib.shake_256(secret).digest(96)
    ml_kem = private(b"ML-KEM-768", b"seed", expanded[:64])
    return public_octets(ml_kem, 1184) + public_octets(private(b"X25519", b"priv", expanded[64:]), 32)


def xwing_encapsulate(pk, eseed):
    ct_m, ss_m = ml_kem_encapsulate(pk[:1184], eseed[:32])
    ct_x = public_octets(private(b"X25519", b"priv", eseed[32:]), 32)
    ss_x = x25519(eseed[32:], pk[1184:])
    return ct_m + ct_x, sha3(ss_m + ss_x + ct_x + pk[1184:] + bytes.fromhex("5c2e2f2f5e5c"))


def seal(key, nonce, bound, text):
    """RFC 8439: the ciphertext, then the tag."""
    ctx = ctypes.c_void_p(LIB.EVP_CIPHER_CTX_new())
    cipher = ctypes.c_void_p(LIB.EVP_chacha20_poly1305())
    n = ctypes.c_int()
    out, tag = ctypes.create_string_buffer(len(text) + 16), ctypes.create_string_buffer(16)
    assert len(key) == 32 and len(nonce) == 12
    assert LIB.EVP_EncryptInit_ex(ctx, cipher, None, key, nonce) == 1
    if bound:
        assert LIB.EVP_EncryptUpdate(ctx, None, ctypes.byref(n), bound, len(bound)) == 1
    assert LIB.EVP_EncryptUpdate(ctx, out, ctypes.byref(n), text, len(text)) == 1
    done = n.value
    assert LIB.EVP_EncryptFinal_ex(ctx, None, ctypes.byref(n)) == 1
    assert LIB.EVP_CIPHER_CTX_ctrl(ctx, 0x10, 16, tag) == 1
    LIB.EVP_CIPHER_CTX_free(ctx)
    assert done == len(text)
    return out.raw[:done] + tag.raw


def known_answers():
    """The draft's vectors and RFC 8439's, section 2.8.2, so that a wrong use
    of libcrypto can't make golden octets."""
    path = CRATES / "crypto/tests/data/xwing-11.json"
    tests = json.loads(path.read_text())["tests"]
    assert len(tests) == 3
    for t in tests:
        assert xwing_public(bytes.fromhex(t["sk"])).hex() == t["pk"]
        ct, ss = xwing_encapsulate(bytes.fromhex(t["pk"]), bytes.fromhex(t["eseed"]))
        assert (ct.hex(), ss.hex()) == (t["ct"], t["ss"])
    text = (
        b"Ladies and Gentlemen of the class of '99: If I could offer you "
        b"only one tip for the future, sunscreen would be it."
    )
    out = seal(
        bytes(range(0x80, 0xA0)),
        bytes.fromhex("070000004041424344454647"),
        bytes.fromhex("50515253c0c1c2c3c4c5c6c7"),
        text,
    )
    assert out[-16:].hex() == "1ae10b594f09e26a7e902ecbd0600691"


known_answers()


def eschatology(days, number, seen):
    """A page of the head of the partition for copies. `seen` has for a place
    the hash of its copy's page and a date."""
    out = b"eschatology" + bytes([1]) + struct.pack(">IQ", days, number)
    for place in range(64):
        digest, first = seen.get(place, (bytes(32), 0))
        out += digest[:16] + struct.pack(">q", first)
    out = out.ljust(4064, b"\0")
    return out + sha3(out)


# The fixed inputs, which tests/golden.rs repeats.
RANDOM = bytes(range(0x40, 0x60))
SECRET = {1: bytes(range(0x01, 0x21)), 2: bytes(range(0x81, 0xA1))}
PUBLIC = {kind: xwing_public(secret) for kind, secret in SECRET.items()}
IMAGE, PROGRAM = bytes([0x11] * 32), bytes([0x22] * 32)
SALT = bytes(range(0x10, 0x20))
KIB, PASSES = 256 << 10, 3
PIECE = 65536


def copy(core, kinds, name, run, sequence, clock, ended, time, left_out, holes, threads):
    """The secrets, A, the page and the body."""
    secrets = hashlib.shake_256(
        b"aspis-crash1-drw"
        + RANDOM
        + bytes([len(name)])
        + name.ljust(32, b"\0")
        + struct.pack(">IQQ", run, sequence, clock)
    ).digest(160)
    copy_key = secrets[:32]
    draws = {1: secrets[32:96], 2: secrets[96:]}

    texts = [core[at : at + PIECE] for at in range(0, len(core), PIECE)]
    body = b"".join(
        seal(copy_key, struct.pack(">Q3xB", i, i + 1 == len(texts)), b"", text)
        for i, text in enumerate(texts)
    )

    made = {kind: xwing_encapsulate(PUBLIC[kind], draws[kind]) for kind in kinds}

    def head(wrapped):
        out = struct.pack(">HBQ", 1, 1, sequence)
        out += struct.pack(">I", len(name)) + name
        out += struct.pack(">IB", run, ended)
        out += b"\0" if time is None else b"\1" + struct.pack(">qI", *time)
        out += struct.pack(">IIH", len(core), len(body), len(texts))
        out += struct.pack(">QQI", left_out, holes, threads)
        out += IMAGE + PROGRAM + SALT + struct.pack(">II", KIB, PASSES)
        out += struct.pack(">I", len(kinds))
        for kind in kinds:
            out += bytes([kind]) + made[kind][0]
            out += struct.pack(">I", len(wrapped[kind])) + wrapped[kind]
        return out + sha3(body)

    bare = head({kind: b"" for kind in kinds})
    wrapped = {
        kind: seal(sha3(b"aspis-crash1-wrp" + bytes([kind]) + made[kind][1]), bytes(12), bare, copy_key)
        for kind in kinds
    }
    full = head(wrapped)
    page = (struct.pack(">I", len(full)) + full).ljust(4064, b"\0")
    return secrets, bare, wrapped, page + sha3(page), body


print("# SPDX-FileCopyrightText: 2026 Nicole Roy")
print("# SPDX-License-Identifier: MPL-2.0")
print("# Made by golden.py, which says how.")
SMALL = (CRATES / "core-dump/tests/data/two-threads.core").read_bytes()
LARGE = pathlib.Path(sys.argv[2]).read_bytes()
for case, core, about in [
    ("administrator", SMALL, ([1], b"storage-server", 3, 7, 0x0123456789, 1, None, 0, 0, 0)),
    ("emergency", SMALL, ([2], b"e", 0, (1 << 63) - 1, 0, 2, (-1, 999999999), 0, 0, 5)),
    (
        "both",
        LARGE,
        ([1, 2], b"a-name-of-thirty-two-octets-long", 0xFFFFFFFF, 1, 2**64 - 1, 4, (1800000000, 5), 0, 1, 1),
    ),
]:
    secrets, bare, wrapped, page, body = copy(core, *about)
    print(case, "core_sha3", sha3(core).hex())
    print(case, "secrets", secrets.hex())
    print(case, "associated_data", bare.hex())
    for kind, octets in wrapped.items():
        print(case, f"wrapped_{kind}", octets.hex())
    print(case, "page", page.hex())
    print(case, "body_sha3", sha3(body).hex())
    print(case, "body_end", body[-64:].hex())
    LAST = page[-32:]
# The hash of a page without a number in the disk's order, as here, is its own.
for case, head in [
    ("partition", eschatology(365, 0x0102030405060708, {0: (LAST, 1800000000), 63: (sha3(b"63"), -2)})),
    ("partition-least", eschatology(0, 2**64 - 1, {1: (LAST, 0)})),
]:
    print(case, "page", head.hex())
