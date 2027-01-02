# SPDX-FileCopyrightText: 2026 Nicole Roy
# SPDX-License-Identifier: MPL-2.0

"""Computes the golden values of a realm's first tree (C35), apart from the
library. They are in the_other_records_are_what_another_program_computes in
crates/ceremony/tests/genesis.rs.

It shares no code with aspis-ceremony, aspis-tree or aspis-x509. It hashes and
makes paths with tools/ci/check-tree-golden.py, which is written from ADR
0084's text. It encodes the records from their declarations in
interfaces/aspis/tree/record/v1.idl, and reads the certificates with a DER
reader of its own. The realm's IDs, the genesis key and the certificates are
its inputs, one "name hex" on a line, and all of that is public.

The records of the schema fragments are left out: each new interface adds one,
and a test of its own compares them with their files.

    MATERIAL=FILE cargo test -p aspis-ceremony --test genesis -- \\
        --ignored write_the_material
    python3 -I crates/ceremony/tests/data/genesis-golden.py FILE

With --tree it reads a whole run's first tree instead, every record of it, and
checks the top that the realm's signed root has:

    TREE=FILE cargo test -p aspis-ceremony --test founding -- \\
        --ignored write_a_whole_tree
    python3 -I crates/ceremony/tests/data/genesis-golden.py --tree FILE

FILE is an absolute path, best under build/.
"""

import datetime
import hashlib
import importlib.util
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[4]
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("tree", ROOT / "tools/ci/check-tree-golden.py")
tree = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tree)
uint, tail = tree.uint, tree.tail

DOMAIN = b"realm.test"
ADMINISTRATORS = b"administrators"
ADMINISTRATOR = b"test-administrator"
PERSON, SERVICE, NODE = 1, 2, 3
ACTIVE = 2
STALENESS_S, KEEP_LOG_DAYS = 600, 365
POLICIES = (
    "token-ceiling",
    "external-principals",
    "administrators-ask",
    "administrators-change",
    "nodes-certify",
    "administrators-operate",
    "people-look",
    "administrators-directories",
    "administrators-people",
    "people-me",
    "administrators-settings",
    "people-settings",
)


def sha3(octets: bytes) -> bytes:
    return hashlib.sha3_256(octets).digest()


# ---- DER ------------------------------------------------------------------


def value(der: bytes, at: int) -> tuple[int, int]:
    """Where the value that begins at an element's tag starts and ends."""
    length, start = der[at + 1], at + 2
    if length & 0x80:
        count = length & 0x7F
        length = int.from_bytes(der[start : start + count], "big")
        start += count
    return start, start + length


def fields(der: bytes) -> list[tuple[bytes, bytes]]:
    """Each element of a sequence, whole and as its value."""
    at, end = value(der, 0)
    out = []
    while at < end:
        start, after = value(der, at)
        out.append((der[at:after], der[start:after]))
        at = after
    return out


def seconds(time: tuple[bytes, bytes]) -> int:
    whole, digits = time
    text = ("20" if whole[0] == 0x17 else "") + digits.decode()
    date = datetime.datetime.strptime(text, "%Y%m%d%H%M%SZ")
    return int(date.replace(tzinfo=datetime.timezone.utc).timestamp())


# ---- The records ----------------------------------------------------------


def text(octets: bytes) -> bytes:
    return uint(len(octets), 4) + octets


def seq(items: list[bytes]) -> bytes:
    return uint(len(items), 4) + b"".join(items)


def entry(arm: int, body: bytes) -> bytes:
    return uint(arm, 2) + uint(len(body), 4) + body


def principal(who: bytes, kind: int, groups: list[bytes], more: list) -> bytes:
    return entry(4, who + uint(kind, 1) + uint(ACTIVE, 1) + seq(groups) + tail(more))


def certificate(der: bytes, issuer: bytes, who: bytes, profile: int) -> tuple[bytes, bytes]:
    """A certificate's path and its record."""
    signed = fields(der)[0][0]
    _, serial, _, _, validity, _, key, *_ = fields(signed)
    serial = serial[1].rjust(16, b"\0")[-16:]
    start, end = map(seconds, fields(validity[0]))
    # The bit string's first octet counts the bits that aren't used: none.
    public = fields(key[0])[1][1][1:]
    path = tree.path_of("certificate", [issuer.hex(), str(end), serial.hex()])
    body = issuer + serial + who + sha3(public) + sha3(signed)
    body += tree.date_of(f"{start}.0") + tree.date_of(f"{end}.0") + uint(profile, 1) + tail([])
    return path, entry(10, body)


def records(m: dict[str, bytes]) -> dict[bytes, bytes]:
    out: dict[bytes, bytes] = {}

    def put(path: bytes, record: bytes) -> None:
        assert path not in out, "two records at one path"
        out[path] = record

    def at(what: str, octets: bytes) -> bytes:
        return tree.path_of(what, [octets.hex()])

    realm, node, group = m["realm"], m["node"], m["administrators"]
    settings = uint(STALENESS_S, 4) + uint(KEEP_LOG_DAYS, 4)
    more = [(5, text(m["emergency_key"])), (6, node)]
    put(tree.path_of("realm", []), entry(1, realm + text(DOMAIN) + settings + tail(more)))
    of_node = [(6, text(m["genesis_key"])), (7, sha3(m["node.cer"]))]
    put(at("principal", node), principal(node, NODE, [], of_node))
    person = m["administrator"]
    put(at("principal", person), principal(person, PERSON, [group], [(8, text(ADMINISTRATOR))]))
    put(tree.path_of("token-key", ["1"]), entry(11, uint(1, 1) + text(m["token_key"]) + tail([])))
    for service in (m["service"], m["registry"], m["dm"]):
        put(at("principal", service), principal(service, SERVICE, [], []))
    put(at("principal", group), entry(5, group + text(ADMINISTRATORS) + seq([]) + tail([])))
    for name in POLICIES:
        policy = (ROOT / f"crates/ceremony/policies/{name}.cedar").read_bytes()
        policy = policy.replace(b"{{administrators}}", m["administrators.text"])
        policy = policy.replace(b"{{root_directory}}", m["root_directory.text"])
        assert b"{{" not in policy, "a placeholder that nobody fills in"
        put(at("policy", name.encode()), entry(7, text(name.encode()) + text(policy) + tail([])))
    for issuer in (realm, node, m["rpc_ca"]):
        put(at("issuer", issuer), entry(9, issuer + tail([])))
    put(*certificate(m["rpc_ca.cer"], realm, m["rpc_ca"], 2))
    put(*certificate(m["https_ca.cer"], realm, m["https_ca"], 3))
    put(*certificate(m["tree.cer"], realm, realm, 4))
    put(*certificate(m["node.cer"], node, node, 5))
    return out


def whole_tree(file: str) -> int:
    """Compares the top of every record of a run with its signed root's."""
    lines = [line.split() for line in pathlib.Path(file).read_text("utf-8").splitlines()]
    (_, top), *leaves = lines
    contents: dict = {}
    for path, record in leaves:
        tree.add_item(contents, "leaf", bytes.fromhex(path), bytes.fromhex(record), 0)
    found = tree.root_of(contents).hex()
    print(f"{len(leaves)} records, top {found}")
    if found != top:
        print(f"but the signed root has {top}")
        return 1
    return 0


def main() -> int:
    if len(sys.argv) == 3 and sys.argv[1] == "--tree":
        return whole_tree(sys.argv[2])
    if len(sys.argv) != 2:
        print("usage: genesis-golden.py MATERIAL | --tree FILE")
        return 2
    lines = pathlib.Path(sys.argv[1]).read_text("utf-8").splitlines()
    material = {name: bytes.fromhex(octets) for name, octets in map(str.split, lines)}
    found = records(material)
    contents: dict = {}
    for path, record in found.items():
        tree.add_item(contents, "leaf", path, record, 0)
    octets = b"".join(found[path] for path in sorted(found))
    print(f"{len(found)} records, {len(octets)} octets")
    print(f"records {sha3(octets).hex()}")
    print(f"top     {tree.root_of(contents).hex()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
