#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Nicole Roy
# SPDX-License-Identifier: MPL-2.0
"""Works out the administrator's key pair for crash copies apart from
aspis-seal, from the text in src/crash.rs and from
draft-connolly-cfrg-xwing-kem-11: SHA3-256 and SHAKE256 with Python's standard
library, Argon2id with OpenSSL's command, and ML-KEM-768 and X25519 with
OpenSSL's libcrypto.

    python3 -I crash.py /opt/homebrew/opt/openssl@4 > crash.txt

The argument is the folder of an OpenSSL 3.5 or later, which has bin/openssl
and lib/libcrypto. The committed file was made with OpenSSL 4.1.0 (23 October
2026) and Python 3.15.2 on 2026-12-22."""

import ctypes
import glob
import hashlib
import subprocess
import sys

OPENSSL = sys.argv[1]
LIB = ctypes.CDLL(sorted(glob.glob(OPENSSL + "/lib/libcrypto.*"))[0])
LIB.EVP_PKEY_CTX_new_from_name.restype = ctypes.c_void_p


class Param(ctypes.Structure):
    """OSSL_PARAM."""

    _fields_ = [
        ("key", ctypes.c_char_p),
        ("type", ctypes.c_uint),
        ("data", ctypes.c_char_p),
        ("size", ctypes.c_size_t),
        ("returned", ctypes.c_size_t),
    ]


def public(name, field, secret, length):
    """The public key that belongs to `secret`, which is the parameter `field`
    of a private key of the kind `name`."""
    ctx = ctypes.c_void_p(LIB.EVP_PKEY_CTX_new_from_name(None, name, None))
    key = ctypes.c_void_p()
    # OSSL_PARAM_OCTET_STRING is 5, and a parameter without a name is the end.
    params = (Param * 2)(Param(field, 5, secret, len(secret), 0), Param())
    # EVP_PKEY_KEYPAIR.
    assert LIB.EVP_PKEY_fromdata_init(ctx) == 1
    assert LIB.EVP_PKEY_fromdata(ctx, ctypes.byref(key), 0x87, params) == 1
    out = ctypes.create_string_buffer(length)
    n = ctypes.c_size_t(length)
    assert LIB.EVP_PKEY_get_raw_public_key(key, out, ctypes.byref(n)) == 1
    assert n.value == length
    LIB.EVP_PKEY_free(key)
    LIB.EVP_PKEY_CTX_free(ctx)
    return out.raw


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


def xwing_public(secret):
    """Sections 5.2 and 5.2.1 of the draft."""
    expanded = hashlib.shake_256(secret).digest(96)
    return public(b"ML-KEM-768", b"seed", expanded[:64], 1184) + public(
        b"X25519", b"priv", expanded[64:], 32
    )


def draft():
    """The start and the end of the first public key in the draft's Appendix C,
    so that a wrong use of libcrypto can't make golden octets."""
    seed = "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26"
    out = xwing_public(bytes.fromhex(seed)).hex()
    assert len(out) == 2432
    assert out.startswith("e2236b35a8c24b39b10aa1323a96a919a2ced88400633a7b07131713fc14b2b5") and out.endswith("859edb06eff389b27dce59844570216223593d4ba32d9abac8cd049040ef6534")


draft()

PASSPHRASE = b"golden words that open a copy"
SALT = bytes(range(0x10, 0x20))
# aspis-seal's weak cost of tests: this is about what follows the derivation.
unlock = argon2id(PASSPHRASE, SALT, 256, 1)
secret = hashlib.sha3_256(b"aspis-crash1-adm" + unlock).digest()

print("# SPDX-FileCopyrightText: 2026 Nicole Roy")
print("# SPDX-License-Identifier: MPL-2.0")
print("# Made by crash.py, which says how.")
for name, octets in [
    ("passphrase", PASSPHRASE),
    ("salt", SALT),
    ("secret_key", secret),
    ("public_key", xwing_public(secret)),
]:
    print(name, octets.hex())
