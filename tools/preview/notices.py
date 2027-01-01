# SPDX-FileCopyrightText: 2027 Nicole Roy
# SPDX-License-Identifier: MPL-2.0

"""Writes THIRD-PARTY-NOTICES.txt, which goes with ASPIS's compiled images.

It names everything in the images that others wrote, with the version, the
license, the copyright lines and the whole license texts, each text once:

- the crates from crates.io, found with `cargo metadata` from the boot stub,
  the kernel, the kernel interface library, every user program and the policy
  decision point, for the targets that they are built for;
- the macros and generators among them, whose output is in the images;
- the vendored quinn-proto, Rust's own libraries, the fonts, the public root
  certificates, and GRUB.

It takes every feature of ASPIS's crates, and the test programs too. So it may
name a crate that one image doesn't have, and it doesn't leave one out.
Dev-dependencies aren't in it. Nor is the third workspace, fuzz/, none of whose
crates is in an image: its lock file is read only to check that.

What it reads of a crate comes from the archive in Cargo's registry, whose
SHA-256 must be the lock file's. It opens no connection. It ends with an
error, and writes nothing, if a crate has no license text, or has none that
fits its license expression. The crates whose archives lack one are in LACKING,
with the texts from their own projects, at the commit that the archive names.

Usage: python3 -I tools/preview/notices.py --grub-source grub-2.14.tar.xz
           --out THIRD-PARTY-NOTICES.txt [--tag v0.01a]

The GRUB archive is the one that tools/grub/Dockerfile names, and is held to
the hash there. Python 3.11 or newer, and no other package.
"""

import argparse
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import tarfile
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
REPOSITORY = "https://github.com/nckroy/ASPIS"

# The mtools that made the disk image's FAT file system, and the SHA-256 of its
# archive, whose signature was checked. pack.py holds the disk to the version.
MTOOLS = ("4.0.50", "7f078accae7551c6b3a316ccd8296357329f7bbbc09583dcd1a2bbaeb081a7a4")

# The workspaces that programs in the images are built from, the targets, and
# the folders of those programs.
WORKSPACES = [
    ("", "aarch64-unknown-none", r"kernel|kernel-interface|programs/[^/]+"),
    ("", "aarch64-unknown-uefi", r"boot/stub"),
    ("std-programs", "aarch64-unknown-none", r"std-programs/pdp"),
]

# Crates whose archives have no license text: the project, the commit that the
# archive names, and the texts from that commit, in tools/preview/texts/.
CEDAR = (
    "https://github.com/cedar-policy/cedar",
    "0fec026978317f36d5f996bbfac0cc80defe5f0b",
    ["cedar-LICENSE.txt", "cedar-NOTICE.txt"],
)
LACKING = {
    "cedar-policy": CEDAR,
    "cedar-policy-core": CEDAR,
    "cedar-policy-formatter": CEDAR,
    "rlsf": (
        "https://github.com/yvt/rlsf",
        "1eda84da633972157e65cb7956bd3f3e43a32528",
        ["rlsf-LICENSE-MIT.txt", "rlsf-LICENSE-APACHE.txt"],
    ),
}

# What a license's text has in it, in lower case and with single spaces.
MARKS = {
    "0BSD": "permission to use, copy, modify, and/or distribute this software for any purpose with or without fee is hereby granted. the",
    "Apache-2.0": "apache license version 2.0, january 2004",
    "BSD-3-Clause": "redistributions in binary form must reproduce the above copyright notice",
    "GPL-3.0-or-later": "gnu general public license version 3, 29 june 2007",
    "ISC": "provided that the above copyright notice and this permission notice appear in all copies",
    "LLVM-exception": "llvm exceptions to the apache 2.0 license",
    "MIT": "permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files",
    "MPL-2.0": "mozilla public license version 2.0",
    "OFL-1.1": "sil open font license version 1.1",
    "Unicode-3.0": "unicode license v3",
    "Unlicense": "this is free and unencumbered software released into the public domain",
    "Zlib": "this software is provided 'as-is', without any express or implied warranty",
}

# A file with a license or a notice, by its name. Code isn't one.
NOTICE = re.compile(r"LICEN[CS]E|COPYING|COPYRIGHT|NOTICE|^AUTHORS|^CREDITS", re.I)
CODE = (".rs", ".py", ".sh", ".toml", ".json", ".c", ".h")
# Folders of a crate that no image is built from.
ELSEWHERE = {"tests", "benches", "examples", "fuzz", "ci", ".github"}
# A copyright line, and what a license's own text says about such lines.
COPYRIGHT = re.compile(
    r"(?:(?:portions |parts )?copyright\b(?=.*(?:\d{4}|\(c\)|©|contributors|authors|developers))|\(c\) ?\d{4}|© ?\d{4}).*",
    re.I,
)
NO_HOLDER = re.compile(
    r"\[yyyy\]|\{yyyy\}|\[year\]|<year>|copyright (?:notice|owner|holder|license|law|statement|interest|and|or|in)\b|see the copyright$",
    re.I,
)

# What a permission of its own says, in a comment of a source file.
GRANT = re.compile(r"permission to use, copy|permission is hereby granted|freely granted|redistribution and use", re.I)
# Crates with tables made from Unicode's data files, which have only their own
# code's license with them.
UNICODE = {"unicode-script", "unicode-security", "unicode-segmentation", "unicode-width"}


def fail(why):
    sys.exit(f"notices: {why}")


def plain(text):
    return " ".join(text.split())


def decode(octets, where):
    try:
        text = octets.decode("utf-8-sig")
    except UnicodeDecodeError:
        text = octets.decode("latin-1")
    if "\0" in text:
        fail(f"{where} isn't text")
    return text.replace("\r\n", "\n").replace("\f", "\n")


def licenses_in(texts):
    """The licenses whose texts are among `texts`."""
    low = [plain(re.sub(r"[“”]", '"', t)).lower().replace("’", "'") for t in texts]
    return {name for name, mark in MARKS.items() if any(mark in t for t in low)}


def satisfied(expression, have):
    """Whether the texts of `have` are enough for an SPDX expression. Cargo's
    old form "MIT/Apache-2.0" means OR."""
    words = re.findall(r"[()]|[^\s()/]+|/", expression)
    words = ["OR" if w == "/" else w for w in words]

    def either():
        ok = both()
        while words and words[0] == "OR":
            words.pop(0)
            ok = both() or ok
        return ok

    def both():
        ok = one()
        while words and words[0] == "AND":
            words.pop(0)
            ok = one() and ok
        return ok

    def one():
        word = words.pop(0)
        if word == "(":
            ok = either()
            if words.pop(0) != ")":
                fail(f"can't read the license {expression}")
            return ok
        if word not in MARKS:
            return False
        ok = word in have
        if words and words[0] == "WITH":
            words.pop(0)
            ok = words.pop(0) in have and ok
        return ok

    try:
        ok = either()
    except IndexError:
        fail(f"can't read the license {expression}")
    if words:
        fail(f"can't read the license {expression}")
    return ok


def copyrights(text, comments=False):
    """The copyright lines of a license file or, with `comments`, of source."""
    found = []
    for line in text.splitlines():
        if comments:
            if not (m := re.match(r"\s*(?://[/!]?|/?\*+!?|#|;)\s?(.*)", line)):
                continue
            line = m.group(1)
        line = plain(line).strip("*#/ ")
        m = COPYRIGHT.match(line)
        if m and not NO_HOLDER.search(line) and len(line) < 200 and line not in found:
            found.append(line)
    return found


def grants(source):
    """The comments of a source file that give a permission of their own, such
    as those of code that came from another project."""
    blocks, block = [], []
    for line in [*source.splitlines(), ""]:
        if re.match(r"\s*(//|/?\*)", line):
            # Without the comment's marks, but with its line breaks.
            block.append(re.sub(r"^\s*(?://[/!]?|/?\*+[!/]?) ?|\s*\*/\s*$", "", line).rstrip())
        elif block:
            text = "\n".join(block).strip("\n")
            # Between two rules, as Sun's are, the rest being about the code.
            for part in re.findall(r"^={20,}\n(.*?)\n={20,}$", text, re.M | re.S):
                if GRANT.search(plain(part)) and copyrights(part):
                    text = part
                    break
            if GRANT.search(plain(text)) and copyrights(text):
                blocks.append(text)
            block = []
    return blocks


class Texts:
    """Every text once, under a number. Two that differ only in how their
    lines are broken are one text."""

    def __init__(self):
        self.numbers, self.texts = {}, []

    def number(self, text):
        key = plain(text)
        if key not in self.numbers:
            self.texts.append(text.strip("\n").rstrip())
            self.numbers[key] = len(self.texts)
        return self.numbers[key]


class Entry:
    """One thing that others wrote."""

    def __init__(self, name, version, license, source, files, lines, notes=(), more=()):
        """`files` has pairs of a name and a text, which fit the license. `more`
        has others like them, which are only added."""
        self.name, self.version, self.license = name, version, license
        self.source, self.files, self.lines = source, [*files, *more], list(dict.fromkeys(lines))
        self.notes = list(notes)
        have = licenses_in([t for _, t in files])
        if not satisfied(license, have):
            fail(f"{name} {version} is under {license}, and its texts are {sorted(have)}")

    def write(self, out, texts):
        out.append(f"{self.name} {self.version}".rstrip())
        out.append(f"    License: {self.license}")
        out.append(f"    Source: {self.source}")
        out.extend(f"    {line}" for line in self.lines)
        out.extend(f"    Note: {note}" for note in self.notes)
        numbers = []
        for _, text in self.files:
            if (n := texts.number(text)) not in numbers:
                numbers.append(n)
        out.append("    Texts: " + ", ".join(str(n) for n in numbers))
        out.append("")


def metadata(workspace, target):
    cmd = ["cargo", "metadata", "--offline", "--locked", "--all-features"]
    cmd += ["--format-version", "1", "--filter-platform", target]
    cmd += ["--manifest-path", str(ROOT / workspace / "Cargo.toml")]
    done = subprocess.run(cmd, cwd=ROOT, stdout=subprocess.PIPE, check=False)
    if done.returncode:
        fail(f"cargo metadata failed for {workspace or 'the product workspace'}")
    return json.loads(done.stdout)


def checksums(workspace):
    """The SHA-256 of each crate's archive, from a workspace's lock file."""
    lock = tomllib.loads((ROOT / workspace / "Cargo.lock").read_text())
    return {(p["name"], p["version"]): p.get("checksum") for p in lock["package"]}


def folder(package):
    return os.path.relpath(os.path.realpath(Path(package["manifest_path"]).parent), ROOT)


def walk(meta, programs):
    """The packages that programs in the folders `programs` are made of, those
    that are macros or only macros use, and those that only build scripts do."""
    packages = {p["id"]: p for p in meta["packages"]}
    nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
    roots = [i for i, p in packages.items() if not p["source"] and re.fullmatch(programs, folder(p))]
    if not roots:
        fail(f"no program in {programs}")

    def macro(i):
        return any("proc-macro" in t["kind"] for t in packages[i]["targets"])

    def reach(todo, through_macros):
        seen = set()
        while todo:
            i = todo.pop()
            if i in seen or (macro(i) and not through_macros):
                continue
            seen.add(i)
            for dep in nodes[i]["deps"]:
                if any(k["kind"] is None for k in dep["dep_kinds"]):
                    todo.append(dep["pkg"])
        return seen

    linked = reach(list(roots), False)
    every = reach(list(roots), True)
    scripts = set()
    for i in every:
        for dep in nodes[i]["deps"]:
            if any(k["kind"] == "build" for k in dep["dep_kinds"]):
                scripts.add(dep["pkg"])
    tools = (every | scripts) - linked
    return [packages[i] for i in linked], [packages[i] for i in tools]


def archive(package, sums):
    """The files of a crate's archive that matter here, as (path, octets)."""
    name, version = package["name"], package["version"]
    if not package["source"].startswith("registry+https://github.com/rust-lang/crates.io-index"):
        fail(f"{name} {version} isn't from crates.io")
    home = Path(os.environ.get("CARGO_HOME") or Path.home() / ".cargo")
    places = sorted((home / "registry/cache").glob(f"*/{name}-{version}.crate"))
    if not places:
        fail(f"{name} {version}: no archive in Cargo's registry; run cargo fetch")
    octets = places[0].read_bytes()
    if hashlib.sha256(octets).hexdigest() != sums.get((name, version)):
        fail(f"{name} {version}: the archive isn't the lock file's")
    files = []
    with tarfile.open(fileobj=io.BytesIO(octets)) as tar:
        for member in tar.getmembers():
            path = member.name.split("/")[1:]
            if member.isfile() and path and not ELSEWHERE & set(path[:-1]):
                files.append(("/".join(path), tar.extractfile(member).read()))
    return sorted(files)


def sift(files):
    """The notices among a folder's files, the permissions in its source, and
    the copyright lines of both."""
    notices, headers, lines = [], [], []
    for path, octets in files:
        name = path.split("/")[-1]
        if NOTICE.search(name) and not name.endswith(CODE):
            notices.append((path, decode(octets, path)))
    for _, text in notices:
        lines += [c for c in copyrights(text) if c not in lines]
    for path, octets in files:
        if path.endswith((".rs", ".S", ".s", ".c", ".h")):
            source = octets.decode("utf-8", "replace")
            headers += [(path, g) for g in grants(source)]
            lines += [c for c in copyrights(source, comments=True) if c not in lines]
    return notices, headers, lines


def from_comments(headers):
    count = len({path for path, _ in headers})
    return f"texts from the comments of {count} of its source files are among these."


def crate(package, sums):
    name, version = package["name"], package["version"]
    files = archive(package, sums)
    notices, headers, lines = sift(files)
    notes = []
    if name in LACKING:
        project, commit, texts = LACKING[name]
        if notices:
            fail(f"{name} {version} has texts now ({notices[0][0]}): take it off LACKING")
        said = json.loads(dict(files).get(".cargo_vcs_info.json", b"{}"))
        if said.get("git", {}).get("sha1") != commit:
            fail(f"{name} {version} isn't from commit {commit}: look at LACKING")
        for text in texts:
            text = (ROOT / "tools/preview/texts" / text).read_text()
            notices.append((name, text))
            lines += [c for c in copyrights(text) if c not in lines]
        notes.append(f"its archive has no license text. These are from {project}, commit {commit}.")
    if not notices:
        fail(f"{name} {version} has no license text, and isn't in LACKING")
    if not package["license"]:
        fail(f"{name} {version} names no license")
    if not lines:
        authors = ", ".join(package["authors"]) or "none named"
        lines = [f"No copyright line. Its authors, as it names them: {authors}"]
    if "MPL-2.0" in package["license"]:
        notes.append(
            "used unchanged. Its source code is at "
            f"https://static.crates.io/crates/{name}/{name}-{version}.crate"
        )
    if headers:
        notes.append(from_comments(headers))
    if name in UNICODE:
        headers.append(unicode_text())
        notes.append("it has tables made from Unicode's data files.")
    source = f"https://crates.io/crates/{name}/{version}"
    return Entry(name, version, package["license"], source, notices, lines, notes, headers)


def crates():
    linked, tools, sums = {}, {}, {}
    for workspace, target, programs in WORKSPACES:
        sums.update(checksums(workspace))
        a, b = walk(metadata(workspace, target), programs)
        for into, packages in ((linked, a), (tools, b)):
            for p in packages:
                if p["source"]:
                    into[p["name"], p["version"]] = p
                elif folder(p).startswith("fuzz/"):
                    fail(f"{p['name']} is the fuzz workspace's, and is in an image")
                elif p["license"] != "MPL-2.0" and p["name"] not in VENDORED:
                    fail(f"{p['name']} isn't ASPIS's own, and this script doesn't know it")
    for key in linked:
        tools.pop(key, None)
    # The fuzz workspace holds some of the same crates: they have to be the same.
    for key, value in checksums("fuzz").items():
        if key in linked and value != sums[key]:
            fail(f"{key[0]} {key[1]} differs in fuzz/Cargo.lock")
    return [[crate(group[k], sums) for k in sorted(group)] for group in (linked, tools)]


# ---- What isn't from crates.io

VENDORED = {"quinn-proto"}


def toolchain():
    """The folder of the pinned toolchain, whose version is checked."""
    pin = dict(re.findall(r"^([\w-]+): (.+)$", (ROOT / "third_party/rust-std/PIN").read_text(), re.M))
    say = subprocess.run(["rustc", "-vV"], cwd=ROOT, capture_output=True, text=True, check=True)
    if f"commit-hash: {pin['commit-hash']}" not in say.stdout:
        fail(f"rustc isn't {pin['release']}, which third_party/rust-std/PIN names")
    root = subprocess.run(["rustc", "--print", "sysroot"], cwd=ROOT, capture_output=True, text=True, check=True)
    return Path(root.stdout.strip()), pin["release"]


def unicode_text():
    """Unicode's license, as the toolchain has it."""
    path = toolchain()[0] / "share/doc/rust/licenses/Unicode-3.0.txt"
    if not path.is_file():
        fail("the toolchain has no text of Unicode's license")
    return path.name, decode(path.read_bytes(), path.name)


def files_under(top, skip=ELSEWHERE):
    files = []
    for path in sorted(top.rglob("*")):
        inner = path.relative_to(top)
        if path.is_file() and not skip & set(inner.parts[:-1]) and " " not in path.name:
            files.append((inner.as_posix(), path.read_bytes()))
    return files


def quinn(tag):
    top = ROOT / "third_party/quinn-proto"
    manifest = tomllib.loads((top / "Cargo.toml").read_text())["package"]
    notices, headers, lines = sift(files_under(top))
    note = f"changed by ASPIS: third_party/quinn-proto/PATCHES.md at {REPOSITORY}/tree/{tag}"
    source = f"https://crates.io/crates/quinn-proto/{manifest['version'].split('+')[0]}"
    return Entry("quinn-proto", manifest["version"], manifest["license"], source, notices, lines, [note], headers)


def rust(tag):
    """Rust's core, alloc and compiler_builtins, which every program has, and
    its std, which the policy decision point has."""
    ours = ROOT / "third_party/rust-std"
    sysroot, release = toolchain()
    library, doc = sysroot / "lib/rustlib/src/rust/library", sysroot / "share/doc/rust"

    def read(path):
        if not path.is_file():
            fail(f"the toolchain has no {path.relative_to(sysroot)}")
        return path.name, decode(path.read_bytes(), path.name)

    vendored, own = [], []
    for line in (ours / "crates.txt").read_text().splitlines():
        if line and not line.startswith("#"):
            name, place, license = [part.strip() for part in line.split("|")]
            (vendored if place.startswith("vendor/") else own).append((name, place, license))
    # What the toolchain itself says of its source files.
    page = read(doc / "COPYRIGHT-library.html")[1]
    page = re.search(r'id="in-tree-files".*?(?=<h2 id="out-of-tree)', page, re.S)
    if not page:
        fail("the toolchain's COPYRIGHT-library.html has another form now")
    said = re.sub(r"<[^>]+>", " ", page.group(0))
    lines = [f"Copyright: {plain(c)}" for c in re.findall(r"Copyright: (.+)", said)]
    if not lines:
        fail("the toolchain's COPYRIGHT-library.html names nobody")
    texts = [read(ours / "LICENSE-MIT"), read(ours / "LICENSE-APACHE")]
    texts += [read(library / "compiler-builtins/LICENSE.txt"), read(library / "compiler-builtins/libm/LICENSE.txt")]
    texts += [read(doc / "licenses/LLVM-exception.txt"), unicode_text()]
    for part in ("backtrace", "stdarch", "portable-simd"):
        texts += [read(library / part / f"LICENSE-{n}") for n in ("MIT", "APACHE")]
    lines += [c for _, t in texts for c in copyrights(t) if c not in lines]
    headers = []
    for part in ("core", "alloc", "std", "compiler-builtins"):
        _, more, found = sift(files_under(library / part))
        headers += more
        lines += [c for c in found if c not in lines]
    source = f"https://github.com/rust-lang/rust/tree/{release}/library"
    license = "(MIT OR Apache-2.0) AND MIT AND Apache-2.0 WITH LLVM-exception AND Unicode-3.0"
    names = ", ".join(name for name, _, _ in own)
    notes = [
        f"these parts of it: {names}. Every program has core and compiler_builtins.",
        "std is in the policy decision point alone, changed by ASPIS: "
        f"third_party/rust-std/PATCHES.md at {REPOSITORY}/tree/{tag}",
    ]
    if headers:
        notes.append(from_comments(headers))
    entries = [Entry("Rust's standard library", release, license, source, texts, lines, notes, headers)]
    for name, place, license in vendored:
        notices, headers, lines = sift(files_under(library / place))
        version = place.removeprefix(f"vendor/{name}-")
        if not notices:
            fail(f"{place} in the toolchain has no license text")
        source = f"https://crates.io/crates/{name}/{version}"
        if not lines:
            lines = ["No copyright line."]
        entries.append(Entry(name, version, license, source, notices, lines, ["a part of Rust's std."], headers))
    return entries


def fonts():
    top = ROOT / "assets/fonts"
    entries, known = [], set()
    for font in tomllib.loads((top / "fonts.lock").read_text())["font"]:
        known.add(font["file"])
        if hashlib.sha512((top / font["file"]).read_bytes()).hexdigest() != font["sha512"]:
            fail(f"{font['file']} isn't the one in fonts.lock")
        text = decode((top / font["license-file"]).read_bytes(), font["license-file"])
        entries.append(
            Entry(
                f"{font['family']} {font['style']}",
                font["release"].split("-v")[-1],
                font["license"],
                font["url"],
                [(font["license-file"], text)],
                copyrights(text),
            )
        )
    there = {p.name for p in top.iterdir() if p.suffix in (".ttf", ".otf", ".ttc") and " " not in p.name}
    if there != known:
        fail(f"fonts.lock and assets/fonts differ: {sorted(there ^ known)}")
    return entries


def roots():
    """The public root certificates. REUSE.toml has their license."""
    named = tomllib.loads((ROOT / "REUSE.toml").read_text())["annotations"]
    here = [a for a in named if a["path"] == "crates/public-cert/roots/*.der"]
    if len(here) != 1:
        fail("REUSE.toml doesn't say whose the public root certificates are")
    text = (ROOT / "LICENSE").read_text()
    return Entry(
        "Public root certificates",
        "",
        here[0]["SPDX-License-Identifier"],
        "certdata.txt of Mozilla's Network Security Services, https://hg.mozilla.org/projects/nss",
        [("LICENSE", text)],
        [f"Copyright: {here[0]['SPDX-FileCopyrightText']}"],
        [f"{len(list((ROOT / 'crates/public-cert/roots').glob('*.der')))} certificates, for the public time servers"],
    )


def grub(tarball, tag):
    docker = (ROOT / "tools/grub/Dockerfile").read_text()
    version = re.search(r"^ARG GRUB_VERSION=(\S+)$", docker, re.M).group(1)
    pinned = re.search(r"^ARG GRUB_SHA256=([0-9a-f]{64})$", docker, re.M).group(1)
    octets = tarball.read_bytes()
    if hashlib.sha256(octets).hexdigest() != pinned:
        fail(f"{tarball.name} isn't the GRUB that tools/grub/Dockerfile names")
    texts = []
    with tarfile.open(fileobj=io.BytesIO(octets), mode="r:xz") as tar:
        # The second is for the tables in the modules `normal` and `font`.
        for name in ("COPYING", "unicode/COPYING"):
            member = tar.extractfile(f"grub-{version}/{name}")
            texts.append((name, decode(member.read(), name)))
        main = tar.extractfile(f"grub-{version}/grub-core/kern/main.c").read().decode()
    line = next(c for c in (plain(x).strip("* ") for x in main.splitlines()) if c.startswith("Copyright"))
    return Entry(
        "GNU GRUB",
        version,
        "GPL-3.0-or-later",
        f"https://ftp.gnu.org/gnu/grub/grub-{version}.tar.xz, SHA-256 {pinned}",
        texts,
        [line, "and the others whom its source files name", *copyrights(texts[1][1])],
        [
            "it is the file /EFI/BOOT/BOOTAA64.EFI on the disk image, a program of its own "
            "that starts ASPIS. It is unchanged. It was built with tools/grub/Dockerfile, and "
            f"carries tools/grub/early.cfg, both at {REPOSITORY}/tree/{tag}/tools/grub",
            "its complete source is that archive and those two files. It comes with this release: in the "
            f"folder grub-source here, or at {REPOSITORY}/releases/tag/{tag}",
        ],
    )


def mtools(tarball):
    """What mformat puts into the boot sector of the disk image's FAT file system."""
    version, pinned = MTOOLS
    grubs = re.search(r"^ARG GRUB_VERSION=(\S+)$", (ROOT / "tools/grub/Dockerfile").read_text(), re.M).group(1)
    with tarfile.open(tarball, mode="r:xz") as tar:
        # The same text as mtools' own COPYING.
        text = decode(tar.extractfile(f"grub-{grubs}/COPYING").read(), "COPYING")
    return Entry(
        "GNU mtools",
        version,
        "GPL-3.0-or-later",
        f"https://ftp.gnu.org/gnu/mtools/mtools-{version}.tar.gz, SHA-256 {pinned}",
        [("COPYING", text)],
        ["Copyright 1986-1992 Emmet P. Gray.", "Copyright 1994,1996-2009 Alain Knaff."],
        [
            "only 47 octets of it are on the disk image: the array bootprog of its mformat.c, in the boot "
            "sector of the FAT file system and in that sector's copy. It is code for PCs, which an Arm machine never runs. ASPIS "
            "has nothing else of mtools, whose mformat made that file system.",
        ],
    )


RULE = "=" * 76


def main():
    parser = argparse.ArgumentParser(description="Writes THIRD-PARTY-NOTICES.txt.")
    parser.add_argument("--grub-source", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--tag", default="v0.01a")
    args = parser.parse_args()

    linked, tools = crates()
    sections = [
        ("GRUB, which starts ASPIS", [grub(args.grub_source, args.tag)]),
        ("In the boot sector of the disk image's file system", [mtools(args.grub_source)]),
        (
            "Fonts: as files in the images, and, but for the bold face, as the pictures of "
            "letters that the kernel draws with, which are under the same license",
            fonts(),
        ),
        ("Rust's own libraries", rust(args.tag)),
        ("Changed by ASPIS, and kept in its repository", [quinn(args.tag)]),
        ("Certificates", [roots()]),
        ("Crates from crates.io, unchanged", linked),
        (
            "Crates that ran while the images were built: macros and generators, whose output "
            "may be in the images, and what they are made of",
            tools,
        ),
    ]
    texts, out = Texts(), []
    out += [
        "THIRD-PARTY NOTICES FOR ASPIS",
        "",
        "ASPIS itself is Copyright 2026-2027 Nicole Roy, under the Mozilla Public License 2.0,",
        "without warranty of any kind. The file LICENSE has its text. ASPIS's source code is at",
        f"{REPOSITORY}/tree/{args.tag}",
        "",
        "ASPIS's images also hold the work of others, which is listed here with its licenses.",
        "The list has every crate that ASPIS's programs can be built with, so it may name one",
        "that isn't in this image. After the list come the texts, each once, by their numbers.",
        "",
    ]
    for title, entries in sections:
        out += [RULE, title, RULE, ""]
        for entry in entries:
            entry.write(out, texts)
    for number, text in enumerate(texts.texts, 1):
        out += [RULE, f"Text {number}", RULE, "", text, ""]
    args.out.write_text("\n".join(out), encoding="utf-8")
    for title, entries in sections:
        print(f"{len(entries):4}  {title[:60]}", file=sys.stderr)
    print(f"{len(texts.texts):4}  texts; {args.out.stat().st_size} octets", file=sys.stderr)


if __name__ == "__main__":
    main()
