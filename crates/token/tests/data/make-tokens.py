# SPDX-FileCopyrightText: 2026 Nicole Roy
# SPDX-License-Identifier: MPL-2.0

"""Tokens that aspis-token didn't write, good and bad ones (C37a).

    python3 -I crates/token/tests/data/make-tokens.py make
    python3 -I crates/token/tests/data/make-tokens.py verify

`make` writes others.json beside itself. `verify` checks ours.json, which
the library wrote, and others.json, each token by itself. README.md says
when to run which.

Nothing here comes from ASPIS's code. The text is Python's json and base64
modules', the hashes are hashlib's, and OpenSSL 4.1.0 makes and checks both
halves of each signature. How the halves make a composite is written out
below, from RFC 10073, and tried first on that RFC's own signature. The keys
are aspis-x509's test keys, which are public and protect nothing.
"""

import base64
import hashlib
import hmac
import json
import pathlib
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
CRATES = HERE.parents[2]
# 2026-12-22T12:00:00Z
NOW = 1797940800
ALG = "urn:oid:1.3.6.1.5.5.7.6.41"
work = pathlib.Path(tempfile.mkdtemp(prefix="token-"))


def openssl(*args):
    return subprocess.run(
        ["openssl", *args], capture_output=True, timeout=600, check=False, cwd=work
    )


def must(done):
    if done.returncode != 0:
        sys.exit(f"{done.args}: {done.stderr.decode()}")


# ---- DER, for the keys that OpenSSL reads ----------------------------------


def tlv(tag, *parts):
    body = b"".join(parts)
    n = len(body)
    if n < 0x80:
        return bytes([tag, n]) + body
    size = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(size)]) + size + body


def seq(*parts):
    return tlv(0x30, *parts)


def integer(n):
    return tlv(2, n.to_bytes(n.bit_length() // 8 + 1, "big"))


# id-ml-dsa-65, 2.16.840.1.101.3.4.3.18, and rsaEncryption with its NULL.
ML_DSA_65 = seq(bytes.fromhex("0609608648016503040312"))
RSA = seq(bytes.fromhex("06092a864886f70d0101010500"))


def rsa_private(p, q):
    n, d = p * q, pow(65537, -1, (p - 1) * (q - 1))
    rest = (d, p, q, d % (p - 1), d % (q - 1), pow(q, -1, p))
    return seq(integer(0), *map(integer, (n, 65537, *rest)))


# ---- The composite, RFC 10073 ----------------------------------------------

PREFIX = b"CompositeAlgorithmSignatures2025"
LABEL = b"COMPSIG-MLDSA65-RSA3072-PSS-SHA512"
PSS = ["-sigopt", "rsa_padding_mode:pss", "-sigopt", "rsa_pss_saltlen:32"]
PSS += ["-sigopt", "rsa_mgf1_md:sha256"]
CONTEXT = ["-pkeyopt", f"hexcontext-string:{LABEL.hex()}"]


def representative(message, context=b""):
    """Section 2.2: what both halves sign."""
    return PREFIX + LABEL + bytes([len(context)]) + context + hashlib.sha512(message).digest()


class Key:
    """A key's two halves, as files for OpenSSL."""

    def __init__(self, name, public, private=None):
        self.name = name
        self.public = public
        # Section 4.1: ML-DSA-65's 1,952 octets, then RSA's RSAPublicKey.
        spki = {
            "pq": seq(ML_DSA_65, tlv(3, b"\0", public[:1952])),
            "rsa": seq(RSA, tlv(3, b"\0", public[1952:])),
        }
        for half, der in spki.items():
            (work / f"{name}-{half}.pub").write_bytes(der)
        if private is None:
            return
        # aspis-x509's file has ML-DSA's seed and RSA's two primes.
        p, q = (int.from_bytes(private[a : a + 192], "big") for a in (32, 224))
        seed = tlv(4, tlv(0x80, private[:32]))
        pkcs8 = {
            "pq": seq(integer(0), ML_DSA_65, seed),
            "rsa": seq(integer(0), RSA, tlv(4, rsa_private(p, q))),
        }
        for half, der in pkcs8.items():
            (work / f"{name}-{half}.key").write_bytes(der)

    def file(self, half, kind):
        return str(work / f"{self.name}-{half}.{kind}")

    def halves(self, over, label=True):
        """ML-DSA's signature over these octets, and RSA's."""
        (work / "over").write_bytes(over)
        key = ["-inkey", self.file("pq", "key"), "-keyform", "DER"]
        context = CONTEXT if label else []
        must(openssl("pkeyutl", "-sign", "-rawin", "-in", "over", "-out", "pq", *key, *context))
        key = ["-sign", self.file("rsa", "key"), "-keyform", "DER"]
        must(openssl("dgst", "-sha256", *key, *PSS, "-out", "rsa", "over"))
        return (work / "pq").read_bytes(), (work / "rsa").read_bytes()

    def sign(self, message, context=b""):
        return b"".join(self.halves(representative(message, context)))

    def verifies(self, message, signature, context=b""):
        """Section 3.3: both halves must hold."""
        if len(signature) != 3309 + 384:
            return False
        (work / "over").write_bytes(representative(message, context))
        (work / "pq").write_bytes(signature[:3309])
        (work / "rsa").write_bytes(signature[3309:])
        key = ["-pubin", "-inkey", self.file("pq", "pub"), "-keyform", "DER"]
        first = openssl(
            "pkeyutl", "-verify", "-rawin", "-in", "over", "-sigfile", "pq", *key, *CONTEXT
        )
        key = ["-verify", self.file("rsa", "pub"), "-keyform", "DER"]
        second = openssl("dgst", "-sha256", *key, *PSS, "-signature", "rsa", "over")
        return first.returncode == 0 and second.returncode == 0


def try_the_rfc():
    """Appendix E's signature holds, and with one bit changed it doesn't."""
    text = (CRATES / "crypto/tests/data/rfc10073.json").read_text()
    example = json.loads(text)["appendixE"]
    message = base64.b64decode(example["m"])
    (test,) = (t for t in example["tests"] if t["tcId"].endswith("MLDSA65-RSA3072-PSS-SHA512"))
    key = Key("rfc", base64.b64decode(test["pk"]))
    signature = base64.b64decode(test["s"])
    context = base64.b64decode(example["ctx"])
    with_context = base64.b64decode(test["sWithContext"])
    assert key.verifies(message, signature)
    assert key.verifies(message, with_context, context)
    assert not key.verifies(message, with_context)
    for at in (0, 3308, 3309, 3692):
        wrong = bytearray(signature)
        wrong[at] ^= 1
        assert not key.verifies(message, bytes(wrong))


def keys():
    made = {}
    for key in json.loads((CRATES / "x509/tests/data/keys.json").read_text())["keys"]:
        if key["name"] in ("spare", "next-root", "partner-root", "workload", "server"):
            octets = (bytes.fromhex(key[part]) for part in ("public", "private"))
            made[key["name"]] = Key(key["name"], *octets)
    return made


# ---- Tokens ----------------------------------------------------------------


def b64(octets):
    return base64.urlsafe_b64encode(octets).rstrip(b"=").decode()


def unb64(text):
    """Strict: no padding, and the one text that these octets have."""
    octets = base64.b64decode(text + "=" * (-len(text) % 4), altchars=b"-_", validate=True)
    if b64(octets) != text:
        raise ValueError("another text of the same octets")
    return octets


def compact(value):
    """The one text: members in the order of their names, no whitespace."""
    return json.dumps(value, separators=(",", ":"), sort_keys=True, ensure_ascii=True)


def jwk(key):
    return {"alg": ALG, "kty": "AKP", "pub": b64(key.public)}


def thumbprint(key):
    """RFC 7638, with the members that RFC 9964, section 6 names."""
    return b64(hashlib.sha256(compact(jwk(key)).encode()).digest())


def hashed(token):
    return b64(hashlib.sha256(token.encode()).digest())


def object_id(kind, number):
    return f"5a5a5a5a-5a5a-8a5a-9a5a-5a5a5a5a5a5a-{0x10000 + number:016x}-01-{kind:04x}-0102030405"


# ADR 0070's numbers of the classes.
DIRECTORY, GROUP, FACE, PRINCIPAL = 8, 13, 6, 3
PERSON, PROGRAM = object_id(PRINCIPAL, 1), object_id(PRINCIPAL, 2)
OBJECT, INTERFACE = object_id(DIRECTORY, 3), object_id(FACE, 0x1001)
BIND = f"{OBJECT}/{INTERFACE}/1.0"


def header(typ, key=None):
    return {"alg": ALG, "typ": typ} | ({"kid": thumbprint(key)} if key else {})


def access_claims(program_key, **changes):
    return {
        "acr": "passphrase",
        "aud": "spiffe://realm.test",
        "auth_time": NOW - 100,
        "client_id": PROGRAM,
        "cnf": {"jkt": thumbprint(program_key)},
        "exp": NOW + 600,
        "iat": NOW,
        "iss": "https://realm.test",
        "jti": b64(bytes(range(16))),
        "nbf": NOW,
        "scope": "aspis.directory/1/* aspis.pdp/1/@ask",
        "sub": PERSON,
    } | changes


def workload_claims(program_key, **changes):
    return {
        "cnf": {"jwk": jwk(program_key)},
        "exp": NOW + 3600,
        "iat": NOW,
        "iss": "https://realm.test",
        "jti": b64(bytes(range(16, 32))),
        "nbf": NOW,
        "sub": f"spiffe://realm.test/{PROGRAM}",
    } | changes


def proof_claims(workload, access, **changes):
    return {
        "aud": BIND,
        "exp": NOW + 60,
        "jti": b64(bytes(range(32, 48))),
        "wth": hashed(workload),
    } | ({"oth": {"access_token": hashed(access)}} if access else {}) | changes


def token(head, claims, key, context=b""):
    """Signs these two, each a value or the very text."""
    head, claims = (v if isinstance(v, str) else compact(v) for v in (head, claims))
    signed = f"{b64(head.encode())}.{b64(claims.encode())}"
    return f"{signed}.{b64(key.sign(signed.encode(), context))}"


def without(claims, name):
    return {k: v for k, v in claims.items() if k != name}


def make():
    k = keys()
    realm, following, partner = k["spare"], k["next-root"], k["partner-root"]
    program, other = k["workload"], k["server"]
    cases = []

    def case(good, kind, name, text):
        cases.append({"name": name, "kind": kind, "good": good, "token": text})
        return text

    # -- Good ones.
    at, wit = header("at+jwt", realm), header("wit+jwt", realm)
    wpt = header("wpt+jwt")
    claims = access_claims(program)
    access = case(True, "access", "access", token(at, claims, realm))
    workload = case(True, "workload", "workload", token(wit, workload_claims(program), realm))
    case(True, "proof", "proof", token(wpt, proof_claims(workload, access), program))
    alone = token(wpt, proof_claims(workload, None), program)
    case(True, "alone", "proof of the program alone", alone)
    next_head = header("at+jwt", following)
    case(True, "access", "signed by the next key", token(next_head, claims, following))
    short = access_claims(program, exp=NOW + 1, auth_time=0, iat=NOW - 9, scope="a.b/65535/c")
    case(True, "access", "one second", token(at, short, realm))

    def bad(name, head=at, body=claims, key=realm, context=b"", kind="access"):
        return case(False, kind, name, token(head, body, key, context))

    # -- The header.
    bad("typ of a WIT", at | {"typ": "wit+jwt"})
    bad("typ JWT", at | {"typ": "JWT"})
    bad("typ with application/", at | {"typ": "application/at+jwt"})
    bad("no typ", without(at, "typ"))
    bad("alg of ML-DSA-65 alone", at | {"alg": "ML-DSA-65"})
    bad("alg of the ECDSA composite", at | {"alg": ALG[:-2] + "45"})
    bad("no kid", without(at, "kid"))
    bad("crit", at | {"crit": ["exp"]})
    bad("a key in the header", at | {"jwk": jwk(program)}, key=program)
    bad("a key's address", at | {"jku": "https://realm.test/keys"})
    disorder = {name: at[name] for name in ("typ", "alg", "kid")}
    bad("header in another order", json.dumps(disorder, separators=(",", ":")))
    bad("alg twice", compact(at).replace("{", '{"alg":"none",', 1))
    # Nothing signed, and a secret that everybody has.
    body = b64(compact(claims).encode())
    for name, mac in (("none", False), ("HS256", True)):
        signed = f"{b64(compact(at | {'alg': name}).encode())}.{body}"
        code = hmac.digest(realm.public, signed.encode(), "sha256") if mac else b""
        case(False, "access", f"alg {name}", f"{signed}.{b64(code)}")

    # -- The claims.
    plain = compact(claims)
    bad("sub twice", body=plain.replace('"sub":', f'"sub":"{OBJECT}","sub":'))
    bad("exp twice", body=plain.replace('"exp":', '"exp":1,"exp":'))
    reverse = dict(sorted(claims.items(), reverse=True))
    bad("claims in another order", body=json.dumps(reverse, separators=(",", ":")))
    bad("whitespace", body=json.dumps(claims, sort_keys=True))
    bad("whitespace behind", body=plain + "\n")
    bad("a byte order mark", body="\ufeff" + plain)
    bad("an escape", body=plain.replace("passphrase", "\\u0070assphrase"))
    bad("an unknown claim", body=claims | {"admin": True})
    bad("another acr", body=claims | {"acr": "https://refeds.org/profile/mfa"})
    bad("no scope", body=without(claims, "scope"))
    bad("no exp", body=without(claims, "exp"))
    bad("no cnf", body=without(claims, "cnf"))
    bad("an audience list", body=claims | {"aud": ["spiffe://realm.test"]})
    bad("another audience", body=claims | {"aud": "spiffe://partner.test"})
    bad("another issuer", body=claims | {"iss": "https://partner.test"})
    bad("another realm", header("at+jwt", partner), key=partner)
    # A 32-bit reader would take this one for a good one.
    late = {"exp": NOW + 600 + 2**32, "iat": NOW + 2**32, "nbf": NOW + 2**32}
    bad("dates past 2^32", body=claims | late)
    bad("exp past 2^32", body=claims | {"exp": NOW + 600 + 2**32})
    bad("exp at 2^63", body=claims | {"exp": 2**63})
    bad("exp past 2^64", body=claims | {"exp": NOW + 600 + 2**64})
    bad("exp with a fraction", body=claims | {"exp": NOW + 600.5})
    bad("exp with an exponent", body=plain.replace(str(NOW + 600), "1797941.4e3"))
    bad("exp as text", body=claims | {"exp": str(NOW + 600)})
    bad("exp with a leading zero", body=plain.replace('"exp":', '"exp":0'))
    bad("exp below zero", body=claims | {"exp": -1})
    past = {"exp": NOW - 5, "iat": NOW - 605, "nbf": NOW - 605, "auth_time": NOW - 605}
    bad("ended", body=claims | past)
    bad("a life too long", body=claims | {"exp": NOW + 601})

    # -- The text.
    first, second, third = access.split(".")
    signature = unb64(third)
    for name, text in (
        ("a line end behind", access + "\n"),
        ("no signature", f"{first}.{second}"),
        ("five parts", f"{access}.{first}.{second}"),
        ("JSON serialization", compact({"payload": second, "protected": first, "signature": third})),
        ("a signature octet too few", f"{first}.{second}.{b64(signature[:-1])}"),
        ("a signature octet too many", f"{first}.{second}.{b64(signature + bytes(1))}"),
    ):
        case(False, "access", name, text)

    def signed_text(name, head, body):
        """Two parts that are signed just as they are written here."""
        text = f"{head}.{body}"
        case(False, "access", name, f"{text}.{b64(realm.sign(text.encode()))}")

    # Claims whose length leaves unused bits: padded, and with one bit set.
    (uneven,) = (
        text
        for method in ("c", "cc", "ccc")
        if len(text := compact(claims | {"scope": f"a.b/1/{method}"})) % 3 == 1
    )
    uneven = b64(uneven.encode())
    letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    case(True, "access", "claims of an uneven length", token(at, unb64(uneven).decode(), realm))
    signed_text("padding", first, uneven + "==")
    signed_text("unused bits", first, uneven[:-1] + letters[letters.index(uneven[-1]) + 1])
    # A signature that needs both letters which the usual alphabet lacks.
    assert "-" in third and "_" in third
    usual = third.replace("-", "+").replace("_", "/")
    case(False, "access", "the usual alphabet", f"{first}.{second}.{usual}")

    # -- The signature.
    signed = f"{first}.{second}".encode()

    def with_signature(name, octets):
        case(False, "access", name, f"{first}.{second}.{b64(octets)}")

    bad("another context", context=b"aspis.tree.root/1")
    bad("another key", key=program)
    bad("the next key, under the first one's name", key=following)
    pq, rsa = realm.halves(representative(signed))
    wrong_pq, wrong_rsa = program.halves(representative(signed))
    with_signature("only the ML-DSA half", pq + wrong_rsa)
    with_signature("only the RSA half", wrong_pq + rsa)
    with_signature("halves the wrong way around", rsa + pq)
    with_signature("halves over the text itself", b"".join(realm.halves(signed)))
    unlabeled = realm.halves(representative(signed), label=False)
    with_signature("ML-DSA without its context", b"".join(unlabeled))
    with_signature("all zeros", bytes(3693))

    # -- WITs.
    def bad_wit(name, body, head=wit, key=realm):
        bad(name, head, body, key, kind="workload")

    symmetric = {"cnf": {"jwk": {"k": b64(b"secret"), "kty": "oct"}}}
    bad_wit("a WIT with a secret key", workload_claims(program) | symmetric)
    private = {"cnf": {"jwk": jwk(program) | {"priv": b64(bytes(32))}}}
    bad_wit("a WIT with a private key", workload_claims(program) | private)
    bad_wit("a WIT with the realm's own key", workload_claims(realm))
    foreign = f"spiffe://partner.test/{PROGRAM}"
    bad_wit("a WIT of another realm's program", workload_claims(program, sub=foreign))
    bad_wit("a WIT of a group", workload_claims(program, sub=f"spiffe://realm.test/{object_id(GROUP, 2)}"))
    bad_wit("a WIT that its own key signed", workload_claims(program), key=program)

    # -- Proofs, each beside the good WIT and access token.
    def bad_proof(name, key=program, head=wpt, **changes):
        bad(name, head, proof_claims(workload, access, **changes), key, kind="proof")

    bad_proof("a proof by another key", key=other)
    bad_proof("a proof with a kid", head=header("wpt+jwt", program))
    bad_proof("a proof typed as DPoP", head=wpt | {"typ": "dpop+jwt"})
    bad_proof("a proof for another object", aud=f"{object_id(DIRECTORY, 4)}/{INTERFACE}/1.0")
    bad_proof("a proof for another minor", aud=f"{OBJECT}/{INTERFACE}/1.1")
    bad_proof("a proof with the IDs swapped", aud=f"{INTERFACE}/{OBJECT}/1.0")
    bad_proof("a proof for a URI", aud="https://realm.test/bind")
    bad_proof("a proof beside another WIT", wth=hashed(access))
    bad_proof("a proof beside another access token", oth={"access_token": hashed(workload)})
    bad_proof("a proof with ath too", ath=hashed(access))
    bad_proof("a proof that holds too long", exp=NOW + 66)
    bad_proof("a proof that ended", exp=NOW - 5)
    case(False, "proof", "a proof without oth", alone)
    bad(
        "a proof with an oth too much",
        wpt,
        proof_claims(workload, access),
        program,
        kind="alone",
    )

    assert len({c["name"] for c in cases}) == len(cases)
    text = json.dumps({"now": NOW, "bind": BIND, "tokens": cases}, indent=1)
    (HERE / "others.json").write_text(text + "\n")
    print(f"others.json: {len(cases)} tokens, {len(text)} octets")


# ---- Checking, a second time -----------------------------------------------


def once(pairs):
    names = [name for name, _ in pairs]
    if len(set(names)) != len(names):
        raise ValueError("a name twice")
    return dict(pairs)


def opened(text, typ, signers):
    """The claims of a token that holds, by any of these keys."""
    first, second, third = text.split(".")
    head, body = (unb64(part).decode("ascii") for part in (first, second))
    head_read, claims = (json.loads(part, object_pairs_hook=once) for part in (head, body))
    if compact(head_read) != head or compact(claims) != body:
        raise ValueError("not the one text")
    expected = [header(typ, key) if typ != "wpt+jwt" else header(typ) for key in signers]
    if head_read not in expected:
        raise ValueError("another header")
    signer = signers[expected.index(head_read)]
    if not signer.verifies(f"{first}.{second}".encode(), unb64(third)):
        raise ValueError("the signature")
    return claims


def verify():
    k = keys()
    realm = [k["spare"], k["next-root"]]
    program = k["workload"]

    # The library's own, claim by claim.
    ours = json.loads((HERE / "ours.json").read_text())
    access, workload = ours["access"], ours["workload"]
    ids = {name: b64(bytes([octet]) * 16) for name, octet in (("a", 1), ("w", 0x41), ("p", 0x81))}
    expected = access_claims(program, jti=ids["a"])
    assert opened(access, "at+jwt", realm) == expected
    assert opened(workload, "wit+jwt", realm) == workload_claims(program, jti=ids["w"])
    for name, shown in (("proof", access), ("alone", None)):
        claims = opened(ours[name], "wpt+jwt", [program])
        assert claims == proof_claims(workload, shown, jti=ids["p"])
    print("ours.json: all 4 hold, and say what they should")

    # Those that `make` wrote: the good ones hold here too.
    others = json.loads((HERE / "others.json").read_text())
    good = {c["name"]: c for c in others["tokens"] if c["good"]}
    for case in good.values():
        typ = {"access": "at+jwt", "workload": "wit+jwt"}.get(case["kind"], "wpt+jwt")
        opened(case["token"], typ, [program] if typ == "wpt+jwt" else realm)
    print(f"others.json: all {len(good)} good ones hold")


if __name__ == "__main__":
    version = subprocess.run(["openssl", "version"], capture_output=True, check=True).stdout
    print(version.decode().strip())
    try_the_rfc()
    print("RFC 10073's own signature holds")
    try:
        {"make": make, "verify": verify}[sys.argv[1]]()
    finally:
        for file in work.iterdir():
            file.unlink()
        work.rmdir()
