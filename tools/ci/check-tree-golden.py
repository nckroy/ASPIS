# SPDX-FileCopyrightText: 2026 Nicole Roy
# SPDX-License-Identifier: MPL-2.0

"""Checks the authorization tree's golden vectors (ADR 0084, rule 13).

It recomputes every result in crates/tree/tests/data/golden.txt, and the
fixed values that the record itself lists. It is written from the record's
text alone, and its stored records from their declarations in
interfaces/aspis/tree/record/v1.idl and the wire encoding of ADR 0064. It
shares no code with aspis-tree, so the two check each other. A tree's root
comes from rule 3's recursive definition over the whole contents, which is
slow and plain on purpose.

Each line of the file is a kind, its inputs, "=" and its result. An "item"
line only adds an item to a tree, so it has no result. Octets are in hex;
"-" is none, "text:abc" is text, and "mod251:N" is the N octets 0, 1, ...
250, 0, ... A line that starts with "#" is a comment.

  record OCTETS                       the hash of a record
  leaf PATH RECORD-HASH               the hash of a leaf
  branch BIT PREFIX LEFT RIGHT        the hash of a branch
  marker PREFIX EPOCH                 the hash of a marker
  derived TREE KIND OCTETS            a derived key
  key-id PUBLIC-KEY                   a key's ID
  audit-part PART SALT OCTETS         the hash of a part of a log's entry
  audit-link KIND NUMBER PREVIOUS WHAT WHO
                                      a link of the audit log
  path WHAT INPUTS                    a path (rule 4)
  item TREE leaf PATH OCTETS          a leaf, with its record's octets
  item TREE marker PREFIX EPOCH       a marker
  root TREE                           the tree's root
  proof TREE PATH                     the one proof (rule 8)
  answer TREE PATH                    what that proof says
  body REALM GENERATION KEY-ID EPOCH PREVIOUS ROOT AUDIT DATE
                                      a root's body (rule 11); DATE is "-",
                                      or seconds and nanoseconds as S.N
  body-hash OCTETS                    the hash of a root's body
  entry head OBJECT TYPE GENERATION HIGHEST
  entry grant OBJECT GRANTEE TEMPLATE ISSUER EPOCH PASSES CHILD DATE
  entry node ID STATE GROUPS KEY PROOF
                                      a stored record (rule 9); GROUPS is
                                      "-", or IDs with commas between them
  entry named KIND ID STATE KEY NAME  a node (3) or a person (1) with a friendly
                                      name; KEY is "-" if absent, NAME is text
  entry approved ID KEY NAME DATE     a node that an administrator approved and
                                      that hasn't enrolled; NAME is text
  entry realm ID DOMAIN STALENESS KEEP EMERGENCY-KEY NODE
                                      the realm's own record; DOMAIN is text,
                                      and the last two are "-" if absent
  entry token-key SLOT KEY            a key that signs the realm's tokens
  entry realm-settings LOGIN LOCK DAYS COPIES
                                      what is set for the whole realm; each is
                                      "-" if absent
  entry node-settings NODE WINDOWS SHELLS
                                      what is set for a node, likewise
  entry locked ID NAME LOCK           an active person with a name, and a time
                                      until the lock of their own, in seconds
  signed-root PUBLIC-KEY REALM GENERATION EPOCH PREVIOUS ROOT AUDIT DATE
              SIGNATURE               a whole signed root (rule 11), on one
                                      line. This script has no signature
                                      algorithm: aspis-tree's tests verify
                                      the signature, and make it again

Usage: check-tree-golden.py [--write]

--write puts the computed results in the file. Without it, any difference
fails. A change to a committed result is a change of format.
"""

import hashlib
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
GOLDEN = ROOT / "crates/tree/tests/data/golden.txt"
RECORD = ROOT / "docs/decisions/0084-the-authorization-trees-format.md"

# Rule 11: id-MLDSA65-RSA3072-PSS-SHA512 in DER.
ALGORITHM = bytes.fromhex("06082b06010505070629")
WEEK = 604_800
PATH_BITS = 264


class Bad(Exception):
    """An input that ADR 0084 doesn't allow, or a malformed line."""


def need(condition: bool, why: str) -> None:
    if not condition:
        raise Bad(why)


def uint(value: int, octets: int) -> bytes:
    need(0 <= value < 1 << (8 * octets), f"{value} doesn't fit {octets} octets")
    return value.to_bytes(octets, "big")


# ---- Rule 3: hashing ------------------------------------------------------


def h(kind: int, *parts: bytes) -> bytes:
    return hashlib.sha3_256(b"aspis.tree/1" + bytes([kind]) + b"".join(parts)).digest()


def bits_of(octets: bytes) -> str:
    """Bit 0 first: the most significant bit of the first octet."""
    return "".join(f"{o:08b}" for o in octets)


def octets_of(bits: str) -> bytes:
    """A prefix as 33 octets, every bit after its end 0."""
    padded = bits.ljust(PATH_BITS, "0")
    return bytes(int(padded[i : i + 8], 2) for i in range(0, PATH_BITS, 8))


def check_path(path: bytes) -> bytes:
    need(len(path) == 33, "a path is 33 octets")
    need(path[0] <= 15, "a tree's number is 0 to 15")
    return path


def record_hash(record: bytes) -> bytes:
    need(len(record) <= 65_536, "a record is at most 65,536 octets")
    return h(0x04, record)


def leaf_hash(path: bytes, record: bytes) -> bytes:
    need(len(record) == 32, "a record hash is 32 octets")
    return h(0x00, check_path(path), record)


def branch_hash(prefix: str, left: bytes, right: bytes) -> bytes:
    need(4 <= len(prefix) <= 263, "a branch's bit number is 4 to 263")
    need(len(left) == len(right) == 32, "a hash is 32 octets")
    return h(0x01, uint(len(prefix), 2), check_path(octets_of(prefix)), left, right)


def marker_hash(prefix: bytes, epoch: int) -> bytes:
    need(2 <= len(prefix) <= 33, "a marker's prefix is 2 to 33 octets")
    need(epoch != 0, "a marker's epoch is never 0")
    return h(0x02, uint(len(prefix), 1), check_path(prefix.ljust(33, b"\0")), uint(epoch, 8))


def derived(tree: int, kind: int, octets: bytes) -> bytes:
    return h(0x07, uint(tree, 1), uint(kind, 1), octets)


def audit_part(part: int, salt: bytes, octets: bytes) -> bytes:
    need(part in (1, 2), "a part is 1 or 2")
    need(len(salt) == 16, "a salt is 16 octets")
    return h(0x09, uint(part, 1), salt, octets)


def audit_link(kind: int, number: int, previous: bytes, what: bytes, who: bytes) -> bytes:
    need(kind != 0 and number != 0, "a kind or a number of 0")
    need(len(previous) == len(what) == len(who) == 32, "a hash is 32 octets")
    need(number != 1 or previous == bytes(32), "nothing is before the first link")
    return h(0x08, uint(kind, 1), uint(number, 8), previous, what, who)


# A tree's contents: the bits of each item's path or prefix, and the item.
Contents = dict[str, tuple[str, bytes, int]]


def add_item(contents: Contents, what: str, place: bytes, record: bytes, epoch: int) -> None:
    check_path(place.ljust(33, b"\0"))
    bits = bits_of(place)
    for other in contents:
        need(not (other.startswith(bits) or bits.startswith(other)), "nothing lies under a marker")
    contents[bits] = (what, record, epoch)


def item_hash(bits: str, item: tuple[str, bytes, int]) -> bytes:
    what, record, epoch = item
    place = octets_of(bits)[: len(bits) // 8]
    return leaf_hash(place, record_hash(record)) if what == "leaf" else marker_hash(place, epoch)


def shared(places: list[str]) -> str:
    """The first bits that all the places share."""
    n = 0
    while all(len(p) > n and p[n] == places[0][n] for p in places):
        n += 1
    return places[0][:n]


def split(contents: Contents) -> tuple[str, Contents, Contents]:
    prefix = shared(list(contents))
    left = {b: i for b, i in contents.items() if b[len(prefix)] == "0"}
    right = {b: i for b, i in contents.items() if b[len(prefix)] == "1"}
    return prefix, left, right


def root_of(contents: Contents) -> bytes:
    if not contents:
        return h(0x03)
    if len(contents) == 1:
        return item_hash(*next(iter(contents.items())))
    prefix, left, right = split(contents)
    return branch_hash(prefix, root_of(left), root_of(right))


# ---- Rule 4: keys ---------------------------------------------------------


def path_of(what: str, args: list[str]) -> bytes:
    zeros = bytes
    if what == "realm":
        need(not args, "no inputs")
        return b"\x00" + b"\x01" + zeros(31)
    if what == "token-key":
        need(1 <= int(args[0]) <= 4, "a slot is 1 to 4")
        return b"\x00" + b"\x02" + uint(int(args[0]), 1) + zeros(30)
    if what == "realm-settings":
        need(not args, "no inputs")
        return b"\x00" + b"\x03" + zeros(31)
    if what == "node-settings":
        need(len(octets(args[0])) == 16, "an authority is 16 octets")
        return b"\x00" + b"\x04" + octets(args[0]) + zeros(15)
    first = octets(args[0])
    if what in ("head", "grant", "principal", "schema", "issuer", "certificate"):
        need(len(first) == 32, "an object ID is 32 octets")
    if what == "head":
        return b"\x01" + first[:24] + zeros(8)
    if what == "grant":
        generation, one, two, three = map(int, args[1:])
        need(1 <= generation <= 255, "a generation is 1 to 255")
        need(one != 0 and (two != 0 or three == 0), "after a level that is 0 the next is 0 too")
        return b"\x01" + first[:24] + uint(generation, 1) + uint(one, 3) + uint(two, 2) + uint(three, 2)
    if what == "principal":
        return b"\x02" + first
    if what == "template":
        return b"\x03\x01" + record_hash(first)[:31]
    if what == "policy":
        return b"\x03\x02" + derived(3, 2, first)[:31]
    if what == "schema":
        return b"\x03\x03" + derived(3, 3, first + uint(int(args[1]), 2))[:31]
    issuer = derived(4, 0, first)[:12]
    if what == "issuer":
        return b"\x04" + issuer + zeros(20)
    if what == "certificate":
        week, serial = int(args[1]) // WEEK, octets(args[2])
        need(week != 0, "an expiry week is never 0")
        need(len(serial) == 16, "a serial number is 16 octets")
        return b"\x04" + issuer + uint(week, 4) + serial
    raise Bad(f"no key of kind {what}")


# ---- Rule 8: proofs -------------------------------------------------------


def prove(contents: Contents, path: bytes) -> tuple[bytes, str]:
    """The proof for a path, and its answer."""
    want = bits_of(check_path(path))
    steps: list[bytes] = []

    def proof(end: bytes, answer: str) -> tuple[bytes, str]:
        return b"\x01" + uint(len(steps), 2) + b"".join(steps) + end, answer

    if not contents:
        return proof(b"\x00", "absent")
    while len(contents) > 1:
        prefix, left, right = split(contents)
        if not want.startswith(prefix):
            sides = root_of(left) + root_of(right)
            return proof(b"\x05" + uint(len(prefix), 2) + octets_of(prefix) + sides, "absent")
        contents, sibling = (left, right) if want[len(prefix)] == "0" else (right, left)
        steps.append(uint(len(prefix), 2) + root_of(sibling))
    ((bits, (what, record, epoch)),) = contents.items()
    covers = want.startswith(bits)
    if what == "leaf":
        digest = record_hash(record)
        if covers:
            return proof(b"\x01" + digest, f"present {digest.hex()}")
        return proof(b"\x03" + octets_of(bits) + digest, "absent")
    length = uint(len(bits) // 8, 1)
    if covers:
        return proof(b"\x02" + length + uint(epoch, 8), f"revoked {epoch}")
    return proof(b"\x04" + length + octets_of(bits) + uint(epoch, 8), "absent")


def verify(root: bytes, path: bytes, proof: bytes) -> str:
    """Rule 8's checks, read from the octets alone."""
    path_bits, at = bits_of(path), 0

    def take(n: int) -> bytes:
        nonlocal at
        need(at + n <= len(proof), "a proof cut short")
        at += n
        return proof[at - n : at]

    def number(n: int) -> int:
        return int.from_bytes(take(n), "big")

    def prefix(bits: int) -> str:
        whole = bits_of(check_path(take(33)))
        need("1" not in whole[bits:], "a bit set after a prefix's end")
        return whole[:bits]

    need(number(1) == 1, "an unknown format")
    steps = [(number(2), take(32)) for _ in range(number(2))]
    numbers = [n for n, _ in steps]
    need(all(4 <= n <= 263 for n in numbers), "a bit number is 4 to 263")
    need(all(a < b for a, b in zip(numbers, numbers[1:])), "steps out of order")
    last = numbers[-1] if numbers else -1
    end = number(1)
    other = None
    if end == 0:
        need(not steps, "an empty tree has no steps")
        found, digest = "absent", h(0x03)
    elif end == 1:
        record = take(32)
        found, digest = f"present {record.hex()}", leaf_hash(path, record)
    elif end == 2:
        length, epoch = number(1), number(8)
        need(2 <= length <= 33 and 8 * length > last, "a marker above the last step")
        found, digest = f"revoked {epoch}", marker_hash(path[:length], epoch)
    elif end == 3:
        found, other = "absent", prefix(264)
        digest = leaf_hash(octets_of(other), take(32))
    elif end == 4:
        length = number(1)
        need(2 <= length <= 33, "a marker's prefix is 2 to 33 octets")
        found, other = "absent", prefix(8 * length)
        digest = marker_hash(octets_of(other)[:length], number(8))
    elif end == 5:
        length = number(2)
        need(4 <= length <= 263, "a bit number is 4 to 263")
        found, other = "absent", prefix(length)
        digest = branch_hash(other, take(32), take(32))
    else:
        raise Bad("an unknown end")
    need(at == len(proof), "octets left over")
    if other is not None:
        common = len(shared([path_bits, other]))
        need(last < common < len(other), "the other thing doesn't leave the path there")
    for n, sibling in reversed(steps):
        pair = (digest, sibling) if path_bits[n] == "0" else (sibling, digest)
        digest = branch_hash(path_bits[:n], *pair)
    need(digest == root, "another root")
    return found


# ---- Rule 11: the signed root's body --------------------------------------


def date_of(text: str) -> bytes:
    seconds, nanos = text.split(".")
    need(int(nanos) < 10**9, "nanoseconds are below 10^9")
    return int(seconds).to_bytes(8, "big", signed=True) + uint(int(nanos), 4)


def root_body(args: list[str]) -> bytes:
    realm, key_id, previous, tree, audit = (octets(args[i]) for i in (0, 2, 4, 5, 6))
    generation, epoch = int(args[1]), int(args[3])
    need(all(len(x) == 32 for x in (realm, key_id, previous, tree, audit)), "a field of 32 octets")
    need(generation != 0 and epoch != 0, "a generation or an epoch of 0")
    need(epoch != 1 or previous == bytes(32), "the first epoch has no previous root")
    date = b"\x00"
    if args[7] != "-":
        date = b"\x01" + date_of(args[7])
    body = b"ASPISTRT" + uint(1, 2) + ALGORITHM + realm + uint(generation, 4) + key_id
    body += uint(epoch, 8) + previous + tree + audit + date
    need(len(body) == (193 if len(date) == 1 else 205), "a body's length")
    return body


def key_id(key: bytes) -> bytes:
    need(len(key) == 2350, "a public key is 2,350 octets")
    return h(0x06, ALGORITHM, key)


def signed_root(args: list[str]) -> bytes:
    signature = octets(args[8])
    need(len(signature) == 3693, "a signature is 3,693 octets")
    # The body names the key by its ID.
    named = [args[1], args[2], key_id(octets(args[0])).hex(), *args[3:8]]
    return root_body(named) + signature


# ---- Rule 9: stored records -----------------------------------------------


def tail(fields: list[tuple[int, bytes | None]]) -> bytes:
    """A struct's optional fields: their number, then the tag, the length and
    the value of each that is there. A tag is the field's place, from 1."""
    there = [(tag, value) for tag, value in fields if value is not None]
    out = uint(len(there), 4)
    for tag, value in there:
        out += uint(tag, 2) + uint(len(value), 4) + value
    return out


def object_id(text: str) -> bytes:
    need(len(octets(text)) == 32, "an object ID or a hash is 32 octets")
    return octets(text)


def long(text: str) -> bytes:
    """Octets or text after their length."""
    value = octets(text)
    return uint(len(value), 4) + value


def optional(text: str) -> bytes | None:
    """A number of 32 bits that may be absent."""
    return None if text == "-" else uint(int(text), 4)


def entry(what: str, args: list[str]) -> bytes:
    if what == "head":
        arm = 2
        body = object_id(args[0]) + object_id(args[1])
        body += uint(int(args[2]), 1) + uint(int(args[3]), 4) + tail([])
    elif what == "grant":
        arm = 3
        body = b"".join(object_id(a) for a in args[:4])
        body += uint(int(args[4]), 8) + uint(int(args[5]), 1) + uint(int(args[6]), 2)
        body += tail([(8, None if args[7] == "-" else date_of(args[7]))])
    elif what == "named":
        arm = 4
        body = uint(int(args[0]), 1) + uint(int(args[2]), 1) + uint(0, 4)
        key = None if args[3] == "-" else long(args[3])
        body = object_id(args[1]) + body + tail([(6, key), (8, long(args[4]))])
    elif what == "approved":
        arm, kind, admitted = 4, 3, 1
        body = object_id(args[0]) + uint(kind, 1) + uint(admitted, 1) + uint(0, 4)
        body += tail([(6, long(args[1])), (8, long(args[2])), (9, date_of(args[3]))])
    elif what == "realm":
        arm = 1
        body = object_id(args[0]) + long(args[1])
        body += uint(int(args[2]), 4) + uint(int(args[3]), 4)
        key = None if args[4] == "-" else long(args[4])
        node = None if args[5] == "-" else object_id(args[5])
        body += tail([(5, key), (6, node)])
    elif what == "token-key":
        arm = 11
        need(len(octets(args[1])) == 2350, "a public key is 2,350 octets")
        body = uint(int(args[0]), 1) + long(args[1]) + tail([])
    elif what == "realm-settings":
        arm = 12
        body = tail([(tag, optional(a)) for tag, a in enumerate(args, 1)])
    elif what == "node-settings":
        arm = 13
        body = object_id(args[0])
        body += tail([(2, optional(args[1])), (3, optional(args[2]))])
    elif what == "locked":
        arm, kind, active = 4, 1, 2
        body = object_id(args[0]) + uint(kind, 1) + uint(active, 1) + uint(0, 4)
        body += tail([(8, long(args[1])), (10, uint(int(args[2]), 4))])
    else:
        need(what == "node", "no such record")
        arm, kind = 4, 3
        groups = [] if args[2] == "-" else [object_id(g) for g in args[2].split(",")]
        body = object_id(args[0]) + uint(kind, 1) + uint(int(args[1]), 1)
        body += uint(len(groups), 4) + b"".join(groups)
        key = octets(args[3])
        body += tail([(5, None), (6, uint(len(key), 4) + key), (7, object_id(args[4]))])
    return uint(arm, 2) + uint(len(body), 4) + body


# ---- The file -------------------------------------------------------------


def octets(text: str) -> bytes:
    if text == "-":
        return b""
    if text.startswith("text:"):
        return text[5:].encode("utf-8")
    if text.startswith("mod251:"):
        return bytes(i % 251 for i in range(int(text[7:])))
    need(re.fullmatch(r"(?:[0-9a-f]{2})+", text) is not None, f"{text!r} isn't octets")
    return bytes.fromhex(text)


def result(line: str, trees: dict[str, Contents]) -> str | None:
    """The result of a line's inputs, or None for an item."""
    kind, *args = line.split(" ")
    # How many inputs each kind takes; "path" takes what its key does.
    count = {
        "record": 1, "leaf": 2, "branch": 4, "marker": 2, "derived": 3, "key-id": 1,
        "audit-part": 3, "audit-link": 5,
        "item": 4, "root": 1, "proof": 2, "answer": 2, "body": 8, "body-hash": 1,
        "signed-root": 9,
    }  # fmt: skip
    keys = {
        "realm": 1, "token-key": 2, "head": 2, "grant": 6, "principal": 2, "template": 2,
        "policy": 2, "schema": 3, "issuer": 2, "certificate": 4,
        "realm-settings": 1, "node-settings": 2,
    }  # fmt: skip
    entries = {
        "head": 5, "grant": 9, "node": 6, "named": 6, "approved": 5, "realm": 7,
        "token-key": 3, "realm-settings": 5, "node-settings": 4, "locked": 4,
    }  # fmt: skip
    table = {"path": keys, "entry": entries}.get(kind)
    expect = table.get(args[0] if args else "") if table else count.get(kind)
    need(expect == len(args), "an unknown kind, or the wrong number of inputs")
    match kind:
        case "record":
            return record_hash(octets(args[0])).hex()
        case "leaf":
            return leaf_hash(octets(args[0]), octets(args[1])).hex()
        case "branch":
            prefix = check_path(octets(args[1]))
            bits = bits_of(prefix)[: int(args[0])]
            need(octets_of(bits) == prefix, "a bit set after a prefix's end")
            return branch_hash(bits, octets(args[2]), octets(args[3])).hex()
        case "marker":
            return marker_hash(octets(args[0]), int(args[1])).hex()
        case "derived":
            return derived(int(args[0]), int(args[1]), octets(args[2])).hex()
        case "key-id":
            return key_id(octets(args[0])).hex()
        case "audit-part":
            return audit_part(int(args[0]), octets(args[1]), octets(args[2])).hex()
        case "audit-link":
            hashes = [octets(a) for a in args[2:]]
            return audit_link(int(args[0]), int(args[1]), *hashes).hex()
        case "path":
            return check_path(path_of(args[0], args[1:])).hex()
        case "item":
            place, contents = octets(args[2]), trees.setdefault(args[0], {})
            if args[1] == "leaf":
                need(len(place) == 33, "a path is 33 octets")
                add_item(contents, "leaf", place, octets(args[3]), 0)
            else:
                need(args[1] == "marker" and 2 <= len(place) <= 33 and int(args[3]) != 0, "a marker")
                add_item(contents, "marker", place, b"", int(args[3]))
            return None
        case "root":
            return root_of(trees.get(args[0], {})).hex()
        case "proof" | "answer":
            contents, path = trees.get(args[0], {}), octets(args[1])
            proof, answer = prove(contents, path)
            need(verify(root_of(contents), path, proof) == answer, "a proof that doesn't verify")
            return proof.hex() if kind == "proof" else answer
        case "body":
            return root_body(args).hex()
        case "entry":
            return entry(args[0], args[1:]).hex()
        case "signed-root":
            return signed_root(args).hex()
        case _:
            return h(0x05, octets(args[0])).hex()


def fixed_values() -> list[str]:
    """The five values ADR 0084 lists after its rules, in its order."""
    leaf = b"\x01" + bytes(range(32))
    three: Contents = {}
    add_item(three, "leaf", leaf, b"abc", 0)
    one = root_of(three)
    add_item(three, "leaf", b"\x02" + b"\xaa" * 32, b"", 0)
    add_item(three, "marker", b"\x01\x80", b"", 7)
    values = [root_of({}), record_hash(b"abc"), one, root_of(three), derived(3, 2, b"no-guests")]
    return [v.hex() for v in values]


def main() -> int:
    write = sys.argv[1:] == ["--write"]
    if sys.argv[1:] and not write:
        print("usage: check-tree-golden.py [--write]")
        return 2
    trees: dict[str, Contents] = {}
    out, bad, results = [], 0, 0
    for n, line in enumerate(GOLDEN.read_text("utf-8").splitlines(), 1):
        if not line or line.startswith("#"):
            out.append(line)
            continue
        inputs, _, was = line.partition(" = ")
        try:
            now = result(inputs, trees)
            need(now is not None or not was, "an item has no result")
        except (Bad, ValueError, IndexError) as e:
            print(f"FAIL {GOLDEN.relative_to(ROOT)}:{n}: {e}")
            return 1
        if now is None:
            out.append(inputs)
            continue
        results += 1
        out.append(f"{inputs} = {now}")
        if was != now and not write:
            print(f"FAIL {GOLDEN.relative_to(ROOT)}:{n}: {inputs[:60]}: got {now[:80]}")
            bad += 1
    if write:
        GOLDEN.write_text("\n".join(out) + "\n", "utf-8")
    table = RECORD.read_text("utf-8").partition("These values are fixed.")[2].partition("\n## ")[0]
    listed = re.findall(r"\| `([0-9a-f]{64})` \|", table)
    if listed != fixed_values():
        print(f"FAIL {RECORD.relative_to(ROOT)}: its fixed values aren't {fixed_values()}")
        bad += 1
    if not results:
        print(f"FAIL {GOLDEN.relative_to(ROOT)}: no results")
        return 1
    print(f"{'FAIL' if bad else 'ok  '} {GOLDEN.relative_to(ROOT)}: {results} results, {bad} wrong")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
