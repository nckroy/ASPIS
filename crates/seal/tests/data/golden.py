#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Nicole Roy
# SPDX-License-Identifier: MPL-2.0
"""Works out aspis-seal's golden octets apart from it, from the format in the
crate's documentation: HKDF and HMAC with Python's standard library, Argon2id
with OpenSSL's command, and ChaCha20-Poly1305 with OpenSSL's libcrypto.

    python3 -I golden.py /opt/homebrew/opt/openssl@4 > golden.txt

The argument is the folder of an OpenSSL 3.2 or later, which has bin/openssl
and lib/libcrypto. The committed file was made with OpenSSL 4.1.0 (23 October
2026) and Python 3.15.2 on 2026-12-22."""

import ctypes
import glob
import hashlib
import hmac
import struct
import subprocess
import sys

OPENSSL = sys.argv[1]
LIB = ctypes.CDLL(sorted(glob.glob(OPENSSL + "/lib/libcrypto.*"))[0])
LIB.EVP_CIPHER_CTX_new.restype = ctypes.c_void_p
LIB.EVP_chacha20_poly1305.restype = ctypes.c_void_p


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


def hkdf(key, info):
    """RFC 5869 with SHA-256, no salt, and one block of output."""
    prk = hmac.digest(bytes(32), key, hashlib.sha256)
    return hmac.digest(prk, info + b"\x01", hashlib.sha256)


def seal(key, nonce, bound, text):
    """RFC 8439: the ciphertext, then the tag."""
    ctx = ctypes.c_void_p(LIB.EVP_CIPHER_CTX_new())
    cipher = ctypes.c_void_p(LIB.EVP_chacha20_poly1305())
    n = ctypes.c_int()
    out = ctypes.create_string_buffer(len(text) + 16)
    tag = ctypes.create_string_buffer(16)
    assert len(key) == 32 and len(nonce) == 12
    assert LIB.EVP_EncryptInit_ex(ctx, cipher, None, key, nonce) == 1
    assert LIB.EVP_EncryptUpdate(ctx, None, ctypes.byref(n), bound, len(bound)) == 1
    assert LIB.EVP_EncryptUpdate(ctx, out, ctypes.byref(n), text, len(text)) == 1
    done = n.value
    assert LIB.EVP_EncryptFinal_ex(ctx, None, ctypes.byref(n)) == 1
    # EVP_CTRL_AEAD_GET_TAG.
    assert LIB.EVP_CIPHER_CTX_ctrl(ctx, 0x10, 16, tag) == 1
    LIB.EVP_CIPHER_CTX_free(ctx)
    assert done == len(text)
    return out.raw[:done] + tag.raw


def rfc8439():
    """The AEAD test vector of RFC 8439, section 2.8.2, so that a wrong use
    of libcrypto can't make golden octets."""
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


rfc8439()

PASSPHRASE = b"golden words that seal nothing"
KIB, PASSES = 256 << 10, 3
SALT = bytes(range(0x10, 0x20))
STEP = bytes(range(0x20, 0x30))
KEY_NONCE = bytes(range(0x30, 0x3C))
NONCE = bytes(range(0x40, 0x4C))
DATA_KEY = bytes(range(0x50, 0x70))
INSIDE = b"what the slot holds, in a real one the genesis record"
# Stand-ins for the encoded record, which only the key service knows.
RECORD_EMPTY = b"the record with an empty body and no mark"
RECORD_STORED = b"the record with its body and no mark"

unlock = argon2id(PASSPHRASE, SALT, KIB, PASSES)
wrapping = hkdf(unlock, b"aspis-seal/1 wrapping key\0" + STEP)
bound = b"aspis-seal/1 wrapped key\0" + struct.pack(">HBII", 1, 1, KIB, PASSES) + SALT + STEP
wrapped = seal(wrapping, KEY_NONCE, bound, DATA_KEY)
body = seal(hkdf(DATA_KEY, b"aspis-seal/1 body key\0"), NONCE, b"aspis-seal/1 body\0" + RECORD_EMPTY, INSIDE)
mark = hmac.digest(hkdf(DATA_KEY, b"aspis-seal/1 mark key\0"), RECORD_STORED, hashlib.sha256)


def page(flags, data_key, following):
    return b"ASPISKEY" + struct.pack("<HB5x", 1, flags) + data_key + following


following = SALT + struct.pack("<II", KIB, PASSES) + STEP + wrapping
print("# SPDX-FileCopyrightText: 2026 Nicole Roy")
print("# SPDX-License-Identifier: MPL-2.0")
print("# Made by golden.py, which says how.")
for name, octets in [
    ("passphrase", PASSPHRASE),
    ("memory_kib", struct.pack(">I", KIB)),
    ("passes", struct.pack(">I", PASSES)),
    ("salt", SALT),
    ("step", STEP),
    ("key_nonce", KEY_NONCE),
    ("data_key", DATA_KEY),
    ("wrapping_key", wrapping),
    ("wrapped_key", wrapped),
    ("nonce", NONCE),
    ("inside", INSIDE),
    ("record_empty", RECORD_EMPTY),
    ("body", body),
    ("record_stored", RECORD_STORED),
    ("mark", mark),
    ("page_neither", page(0, bytes(32), bytes(72))),
    ("page_present", page(1, DATA_KEY, bytes(72))),
    ("page_next", page(2, bytes(32), following)),
    ("page_both", page(3, DATA_KEY, following)),
]:
    print(name, octets.hex())
