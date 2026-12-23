# SPDX-FileCopyrightText: 2026 Nicole Roy
# SPDX-License-Identifier: MPL-2.0

"""Makes the test chains of aspis-public-cert, once, with OpenSSL (C34c).

    python3 -I crates/public-cert/tests/data/make-chains.py

It writes chains/*.certs beside itself: the certificates of one chain, in
DER, one after the other, the server's first. It also writes roots/*.cer,
openssl.txt, which has OpenSSL's own verdict on each chain, and server.key,
the one private key that is kept. The other keys are thrown away, so each
run writes other octets. README.md says when to run it.

This script writes the certificates itself, since most of the bad ones are
such that `openssl x509` wouldn't make them. OpenSSL makes the keys, signs,
and judges. It is asked for a server's certificate for time.example.test,
as of 2026-12-22, with no trust in anything but the chain's own root.
"""

import datetime
import pathlib
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
NAME = b"time.example.test"
# 2026-12-22T12:00:00Z
NOW = 1797940800
work = pathlib.Path(tempfile.mkdtemp(prefix="public-cert-"))


def openssl(*args, data=None, check=True):
    done = subprocess.run(
        ["openssl", *args], input=data, capture_output=True, timeout=600, check=False
    )
    if check and done.returncode != 0:
        sys.exit(f"openssl {args[0]}: {done.stderr.decode()}")
    return done


# ---- DER -------------------------------------------------------------------


def tlv(tag, *parts):
    body = b"".join(parts)
    n = len(body)
    if n < 0x80:
        return bytes([tag, n]) + body
    size = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(size)]) + size + body


def seq(*parts):
    return tlv(0x30, *parts)


def oid(text):
    arcs = [int(a) for a in text.split(".")]
    out = bytearray()
    for arc in [40 * arcs[0] + arcs[1], *arcs[2:]]:
        groups = [arc & 0x7F]
        while arc := arc >> 7:
            groups.append(arc & 0x7F | 0x80)
        out += bytes(reversed(groups))
    return tlv(6, bytes(out))


def integer(n):
    return tlv(2, n.to_bytes(n.bit_length() // 8 + 1, "big"))


def bits(body, unused=0):
    return tlv(3, bytes([unused]), body)


NULL = tlv(5)
SHA256_RSA = seq(oid("1.2.840.113549.1.1.11"), NULL)
SHA384_RSA = seq(oid("1.2.840.113549.1.1.12"), NULL)
SHA1_RSA = seq(oid("1.2.840.113549.1.1.5"), NULL)
SHA256_BARE = seq(oid("1.2.840.113549.1.1.11"))
SHA256_OID = seq(oid("2.16.840.1.101.3.4.2.1"), NULL)
PSS = seq(
    oid("1.2.840.113549.1.1.10"),
    seq(
        tlv(0xA0, SHA256_OID),
        tlv(0xA1, seq(oid("1.2.840.113549.1.1.8"), SHA256_OID)),
        tlv(0xA2, integer(32)),
    ),
)
RSA = seq(oid("1.2.840.113549.1.1.1"), NULL)


def name(text):
    organization = seq(oid("2.5.4.10"), tlv(12, b"ASPIS test chains"))
    common = seq(oid("2.5.4.3"), tlv(12, text))
    return seq(tlv(0x31, organization), tlv(0x31, common))


def date(year, month=1, day=1):
    when = datetime.datetime(year, month, day, tzinfo=datetime.timezone.utc)
    return tlv(0x17, when.strftime("%y%m%d%H%M%SZ").encode())


def ext(number, value, critical=False):
    flag = tlv(1, b"\xff") if critical else b""
    return seq(oid(number), flag, tlv(4, value))


def usage(*names):
    order = ["digitalSignature", "", "keyEncipherment", "", "", "keyCertSign", "cRLSign"]
    set_bits = [order.index(n) for n in names]
    last = max(set_bits)
    value = sum(0x80 >> b for b in set_bits)
    return ext("2.5.29.15", bits(bytes([value]), 7 - last), True)


def purposes(*last):
    return ext("2.5.29.37", seq(*(oid(f"1.3.6.1.5.5.7.3.{n}") for n in last)))


def constraints(ca, most=None):
    inside = (tlv(1, b"\xff") if ca else b"") + (integer(most) if most is not None else b"")
    return ext("2.5.29.19", seq(inside), True)


def names(*general):
    return ext("2.5.29.17", seq(*(tlv(tag, text) for tag, text in general)))


def dns(*texts):
    return names(*((0x82, t) for t in texts))


# ---- Keys ------------------------------------------------------------------

made = {}


def key(label, size=2048):
    """The key `label`: its file and its RSAPublicKey in DER."""
    if label not in made:
        path = work / f"{label}.key"
        openssl("genrsa", "-out", str(path), str(size))
        public = openssl("rsa", "-in", str(path), "-RSAPublicKey_out", "-outform", "DER")
        made[label] = (path, public.stdout)
    return made[label]


# ---- Certificates ----------------------------------------------------------

SERVER_EXTS = [usage("digitalSignature", "keyEncipherment"), purposes(1), constraints(False)]
SERVER = [*SERVER_EXTS, dns(NAME)]
CA_USAGE = usage("keyCertSign", "cRLSign")
CA = [CA_USAGE, constraints(True)]
CA_0 = [CA_USAGE, purposes(1, 2), constraints(True, 0)]


class Cert:
    """A certificate and what signs with its key."""

    def __init__(self, subject, label, issuer=None, exts=(), size=2048, **other):
        self.subject = name(subject) if subject else seq()
        self.key = key(label, size)
        issuer = issuer or self
        algorithm = other.get("algorithm", SHA256_RSA)
        signer = other.get("signer", issuer.key)
        spki = other.get("spki", seq(RSA, bits(self.key[1])))
        start, end = other.get("dates", (date(2026), date(2049)))
        self.tbs = seq(
            b"" if other.get("v1") else tlv(0xA0, integer(2)),
            integer(other.get("serial", 4096 + len(made))),
            other.get("inside", algorithm),
            other.get("issuer", issuer.subject),
            seq(start, end),
            self.subject,
            spki,
            b"" if other.get("v1") else tlv(0xA3, seq(*exts)),
        )
        signature = self.sign(signer[0], algorithm)
        if other.get("break_signature"):
            signature = signature[:-1] + bytes([signature[-1] ^ 1])
        tbs = self.tbs
        if other.get("break_content"):
            # Another name of the same length.
            tbs = tbs.replace(b"\x06server", b"\x06served", 1)
            assert tbs != self.tbs
        self.der = seq(tbs, algorithm, bits(signature))

    def sign(self, path, algorithm):
        digest = {SHA384_RSA: "-sha384", SHA1_RSA: "-sha1"}.get(algorithm, "-sha256")
        pss = ["-sigopt", "rsa_padding_mode:pss", "-sigopt", "rsa_pss_saltlen:32"]
        extra = pss if algorithm == PSS else []
        done = openssl("dgst", digest, "-sign", str(path), *extra, data=self.tbs)
        return done.stdout


def pem(ders):
    parts = [openssl("x509", "-inform", "DER", data=d, check=False).stdout for d in ders]
    return b"".join(parts)


def verdict(chain, root):
    """What OpenSSL says of the chain."""
    server = work / "server.pem"
    server.write_bytes(pem(chain[:1]))
    (work / "above.pem").write_bytes(pem(chain[1:]))
    (work / "root.pem").write_bytes(pem([root]))
    if not server.read_bytes():
        return "can't be read"
    above = ["-untrusted", str(work / "above.pem")] if chain[1:] else []
    done = openssl(
        "verify", "-no-CApath", "-no-CAstore", "-CAfile", str(work / "root.pem"),
        *above, "-purpose", "sslserver",
        "-verify_hostname", NAME.decode(), "-attime", str(NOW), str(server),
        check=False,
    )  # fmt: skip
    if done.returncode == 0:
        return "OK"
    lines = [l for l in done.stderr.decode().splitlines() if l.startswith("error ")]
    # "error 20 at 0 depth lookup: unable to get local issuer certificate"
    if lines:
        return lines[0].split(": ", 1)[1]
    # "C0C8...:error:1100...:x509 certificate routines:...:the reason:file:line:"
    return "error: " + done.stderr.decode().splitlines()[-1].split(":")[5]


# ---- The chains ------------------------------------------------------------

root = Cert(b"Root A", "root-a", exts=CA, size=4096, dates=(date(2015), date(2045)))
# DigiCert's root and its intermediate have 2,048 bits, HARICA's 4,096.
root_2048 = Cert(b"Root B", "root-b", exts=CA, dates=(date(2015), date(2045)))
upper = Cert(b"Upper CA", "upper", root, CA, size=4096)
ca = Cert(b"Lower CA", "lower", upper, CA_0)
ca_b = Cert(b"Lower CA B", "lower-b", root_2048, CA_0)
good = Cert(b"server", "server", ca, SERVER)

chains = {}


def chain(label, *certs, under=root):
    chains[label] = ([c if isinstance(c, bytes) else c.der for c in certs], under)


def server(label, exts=SERVER, **other):
    """A chain whose server's certificate is changed."""
    chain(label, Cert(b"server", "server", ca, exts, **other), ca, upper)


def lower(label, exts=CA_0, **other):
    """A chain whose lower CA is changed."""
    chain(label, good, Cert(b"Lower CA", "lower", upper, exts, **other), upper)


# The shapes of the three servers whose chains weren't saved.
chain("shape-ptb", Cert(b"server", "server-3072", ca, SERVER, size=3072), ca, upper)
chain("shape-mbix", good, ca, upper)
chain("shape-cambridge", Cert(b"server", "server-4096", ca_b, SERVER, size=4096), ca_b,
      under=root_2048)  # fmt: skip

# Good ones of other shapes.
chain("root-alone", Cert(b"server", "server", root, SERVER))
chain("root-sent", good, ca, upper, root)
old_root = Cert(b"Old root", "old-root", exts=CA)
chain("root-crossed", good, ca, upper, Cert(b"Root A", "root-a", old_root, CA), old_root)
chain("rubbish-above", good, ca, upper, b"\x30\x03\x02\x01\x00")
cas = [root]
for i in range(1, 5):
    cas.append(Cert(b"CA %d" % i, f"ca-{i}", cas[-1], [CA_USAGE, constraints(True, 4 - i)]))
chain("five-certificates", Cert(b"server", "server", cas[4], SERVER), *reversed(cas[1:]))
server("two-names", [*SERVER_EXTS, dns(b"other.example.test", NAME)])

# The path.
chain("no-intermediate", good)
chain("no-upper-ca", good, ca)
chain("wrong-order", good, upper, ca)
chain("self-signed", Cert(b"server", "server", None, SERVER))
chain("another-root", good, ca, upper, under=root_2048)
chain("signature-changed", Cert(b"server", "server", ca, SERVER, break_signature=True), ca, upper)
chain("content-changed", Cert(b"server", "server", ca, SERVER, break_content=True), ca, upper)
lower("ca-signature-changed", break_signature=True)
server("another-key", signer=key("another"))
chain("root-of-that-name", Cert(b"server", "server", Cert(b"Root A", "false-root", exts=CA), SERVER))
chain("six-certificates", good, ca, upper, root, root, root)

# Roles.
server("server-is-ca", [usage("digitalSignature", "keyCertSign"), purposes(1), constraints(True),
                        dns(NAME)])  # fmt: skip
chain("server-as-ca", Cert(b"victim", "victim", good, SERVER), good, ca, upper)
server("no-key-usage", [purposes(1), dns(NAME)])
server("key-encipherment-alone", [usage("keyEncipherment"), purposes(1), dns(NAME)])
server("no-purpose", [usage("digitalSignature"), dns(NAME)])
server("client-alone", [usage("digitalSignature"), purposes(2), dns(NAME)])
server("any-purpose", [usage("digitalSignature"), ext("2.5.29.37", seq(oid("2.5.29.37.0"))),
                       dns(NAME)])  # fmt: skip
lower("ca-no-constraints", [CA_USAGE])
lower("ca-is-no-ca", [CA_USAGE, constraints(False)])
lower("ca-no-key-usage", [constraints(True)])
lower("ca-key-usage", [usage("digitalSignature", "cRLSign"), constraints(True)])
lower("ca-client-alone", [CA_USAGE, purposes(2), constraints(True)])
tight = Cert(b"Upper CA", "upper", root, [CA_USAGE, constraints(True, 0)], size=4096)
chain("path-length", good, ca, tight)

# Names.
server("other-name", [*SERVER_EXTS, dns(b"other.example.test")])
server("wildcard", [*SERVER_EXTS, dns(b"*.example.test")])
server("upper-case", [*SERVER_EXTS, dns(b"TIME.example.test")])
server("name-and-zero", [*SERVER_EXTS, dns(NAME + b"\0.evil.test")])
server("name-as-email", [*SERVER_EXTS, names((0x81, NAME))])
server("name-as-uri", [*SERVER_EXTS, names((0x86, b"https://" + NAME))])
chain("common-name-alone", Cert(NAME, "server", ca, SERVER_EXTS), ca, upper)

# Extensions.
server("unknown-critical", [*SERVER, ext("1.3.6.1.4.1.32473.1", NULL, True)])
lower("policy-constraints", [*CA_0, ext("2.5.29.36", seq(tlv(0x80, b"\0")), True)])
inside = tlv(0xA0, seq(tlv(0x82, b"example.test")))
lower("name-constraints", [*CA_0, ext("2.5.29.30", seq(inside), True)])
lower("name-constraints-not-critical", [*CA_0, ext("2.5.29.30", seq(inside))])
server("extension-twice", [*SERVER, dns(b"other.example.test")])
server("version-1", v1=True)

# Algorithms and keys.
server("sha384", algorithm=SHA384_RSA)
server("sha1", algorithm=SHA1_RSA)
server("pss", algorithm=PSS)
server("no-parameters", algorithm=SHA256_BARE)
server("two-algorithms", inside=SHA384_RSA)
chain("rsa-1024", Cert(b"server", "server-1024", ca, SERVER, size=1024), ca, upper)
weak = Cert(b"Weak CA", "weak-ca", upper, CA_0, size=1024)
chain("ca-rsa-1024", Cert(b"server", "server", weak, SERVER), weak, upper)
modulus = int.from_bytes(good.key[1][9:-5], "big")
server("exponent-3", spki=seq(RSA, bits(seq(integer(modulus), integer(3)))))
server("rsa-16384", spki=seq(RSA, bits(seq(integer(2**16383 + 1), integer(65537)))))
curve = openssl("ecparam", "-name", "prime256v1", "-genkey", "-noout").stdout
curve = openssl("pkey", "-pubout", "-outform", "DER", data=curve).stdout
server("elliptic-curve-key", spki=curve)

# Dates.
server("never-together", dates=(date(2026), date(2026, 6)))
early = Cert(b"Lower CA", "lower", upper, CA_0, dates=(date(2027), date(2049)))
chains["never-together"][0][1] = early.der
server("expired", dates=(date(2026), date(2026, 6)))
server("dates-reversed", dates=(date(2027), date(2026)))

for folder in ("chains", "roots"):
    (HERE / folder).mkdir(exist_ok=True)
for path in (HERE / "chains").glob("*.certs"):
    path.unlink()
(HERE / "roots" / "root-a.cer").write_bytes(root.der)
(HERE / "roots" / "root-b.cer").write_bytes(root_2048.der)
lines = []
for label, (ders, under) in chains.items():
    (HERE / "chains" / f"{label}.certs").write_bytes(b"".join(ders))
    letter = "A" if under is root else "B"
    lines.append(f"{label}\t{letter}\t{verdict(ders, under.der)}\n")
(HERE / "openssl.txt").write_text("".join(lines))
(HERE / "server.key").write_bytes(good.key[0].read_bytes())
version = openssl("version").stdout.decode().strip()
print(f"{len(lines)} chains, judged by {version}")
