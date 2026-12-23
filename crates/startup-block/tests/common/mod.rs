// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Shared by the startup block's tests: the golden blocks' values, the
//! writer runs that make them, and the hex files that hold them.

#![allow(dead_code)]

use std::fs;
use std::path::PathBuf;

use aspis_startup_block::layout::{self, StartArea};
use aspis_startup_block::{
    Cap, Environment, Id, Image, Library, MainThread, MemoryRange, PAGE, Piece, Prefix, SelfRecord,
    Systype, Writer, Written, feature, root_server, spawn_prefix,
};

/// A child's SELF (section 3.7's slots): radix 8, guard size 56.
pub fn child_self() -> SelfRecord {
    SelfRecord {
        root_cnode: 1,
        radix: 8,
        guard_size: 56,
        guard: 0,
        address_space: 2,
        main_thread: 3,
        main_sc: 4,
        fault_endpoint: 5,
        manager_session: 0,
        first_free: 128,
    }
}

/// The root server's SELF, from the shared table the kernel checks its own
/// against: radix 7, guard size 50, the bridge in root slot 34 naming the
/// root CNode, first free slot 38.
pub fn root_self() -> SelfRecord {
    let s = root_server::self_record();
    assert_eq!(
        (s.root_cnode, s.radix, s.guard_size, s.first_free),
        ((34 << 7) | 1, 7, 50, 38 << 7)
    );
    s
}

pub fn library() -> Library {
    Library {
        base: layout::LIBRARY_BASE,
        size: 0x6000,
    }
}

/// The default start area's main thread, with no TLS.
pub fn main_thread() -> MainThread {
    let a = StartArea::new(1, layout::DEFAULT_STACK).unwrap();
    MainThread {
        stack_base: a.stack_base,
        stack_size: a.stack_size,
        guard_size: a.guard_size,
        ipc_buffer: a.ipc_buffer,
        thread_pointer: a.tp_base,
        ..MainThread::default()
    }
}

pub fn image() -> Image {
    Image {
        base: layout::PROGRAM_BASE,
        phdrs: layout::PROGRAM_BASE + 64,
        phentsize: 56,
        phnum: 8,
    }
}

/// An ID's octets.
pub fn an_id() -> [u8; 32] {
    core::array::from_fn(|i| 0xa0 + i as u8)
}

/// Writes the required records around `extra`, which writes the optional
/// ones between LIBRARY and ID, and `after`, which writes after IMAGE.
pub fn write(
    minor: Option<u16>,
    s: &SelfRecord,
    id: &Id,
    before_self: impl FnOnce(&mut Writer<'_>),
    after_self: impl FnOnce(&mut Writer<'_>),
    after: impl FnOnce(&mut Writer<'_>),
) -> (Vec<u8>, Written) {
    let mut page = [0u8; PAGE];
    let mut w = match minor {
        Some(m) => Writer::with_minor(&mut page, m),
        None => Writer::new(&mut page),
    };
    w.library(library()).unwrap();
    before_self(&mut w);
    w.self_record(s).unwrap();
    after_self(&mut w);
    w.id(id).unwrap();
    w.main_thread(&main_thread()).unwrap();
    w.image(&image()).unwrap();
    after(&mut w);
    let written = w.finish().unwrap();
    (page[..written.len].to_vec(), written)
}

/// The smallest block: the required records only, no ID yet.
pub fn minimum() -> Vec<u8> {
    write(None, &child_self(), &Id::absent(7), |_| {}, |_| {}, |_| {}).0
}

/// A capability name of 32 octets, distinct for each `i`.
pub fn long_name(i: usize) -> String {
    format!("cap_{i:02}_{}", "x".repeat(32 - 7))
}

/// The largest spawned block: 64 capabilities with 32-octet names, a
/// memory endpoint, 48 pieces, an environment, a request-ID prefix, the
/// feature word and 8 prefixes of 48 octets.
pub fn maximum() -> Vec<u8> {
    let paths: Vec<String> = (0..8).map(long_prefix).collect();
    largest(None, |w| {
        w.request_prefix(spawn_prefix(1)).unwrap();
        w.cpu_features(feature::RNG).unwrap();
        let prefixes = paths.iter().enumerate().map(|(i, p)| Prefix {
            path: p.as_bytes(),
            // The last capability is one of them.
            cap: 63 - i as u8,
            grant: i % 2 == 0,
        });
        w.namespace(Some(Systype::Posix), prefixes).unwrap();
    })
}

/// A prefix of 48 octets, distinct for each `i` below 10, in order.
pub fn long_prefix(i: usize) -> String {
    format!("/{i}/{}", "p".repeat(48 - 3))
}

/// 1.1's largest spawned block, as C19a wrote it.
pub fn maximum_1_1() -> Vec<u8> {
    largest(Some(1), |w| {
        w.request_prefix(spawn_prefix(1)).unwrap();
        w.cpu_features(feature::RNG).unwrap();
    })
}

/// 1.0's largest spawned block, as C17b wrote it: no record of a later
/// minor.
pub fn maximum_1_0() -> Vec<u8> {
    largest(Some(0), |_| {})
}

/// A small block with a namespace: `/` through a bind grant, `/tmp` through
/// a session, and the network root, whose value of `SYSTYPE` is `native`.
pub fn namespace() -> Vec<u8> {
    let cap = |address, name| Cap { address, name };
    let caps = [cap(16, b"log"), cap(17, b"names"), cap(18, b"scratch")];
    let prefix = |path, cap, grant| Prefix { path, cap, grant };
    write(
        None,
        &child_self(),
        &Id::absent(7),
        |w| w.caps(caps).unwrap(),
        |_| {},
        |w| {
            let prefixes = [
                prefix(b"/", 1, true),
                prefix(b"//", 1, true),
                prefix(b"/tmp", 2, false),
            ];
            w.namespace(Some(Systype::Native), prefixes).unwrap();
        },
    )
    .0
}

/// The largest spawned block of 1.0's records at `minor`, then `after`'s.
fn largest(minor: Option<u16>, after: impl FnOnce(&mut Writer<'_>)) -> Vec<u8> {
    let names: Vec<String> = (0..64).map(long_name).collect();
    write(
        minor,
        &child_self(),
        &Id::present(an_id(), 7),
        |w| {
            w.caps(names.iter().enumerate().map(|(i, n)| Cap {
                address: 16 + i as u64,
                name: n.as_bytes(),
            }))
            .unwrap();
            w.memory_endpoint(8).unwrap();
        },
        |w| {
            w.untyped(
                80,
                (0..48).map(|k| Piece {
                    bits: 12 + (k % 20) as u8,
                    device: false,
                }),
            )
            .unwrap();
            w.environment(Environment {
                address: layout::ENVIRONMENT_BASE,
                length: 300,
            })
            .unwrap();
        },
        after,
    )
    .0
}

/// The root server's block: the kernel's 17 CAPS names, each through the
/// bridge, `(34 << 7) | r` (`aspis_startup_block::root_server`); 2048
/// pieces; first free `38 << 7`; the prefix numbered 0, 48 ranges and the
/// feature word, still 0 as the kernel first writes it.
pub fn root_server() -> Vec<u8> {
    write(
        None,
        &root_self(),
        &Id::absent(0),
        |w| {
            w.caps(root_server::CAPS.iter().map(|&(n, r)| Cap {
                address: root_server::bridged(r),
                name: n.as_bytes(),
            }))
            .unwrap();
        },
        |w| {
            w.untyped(
                root_server::FIRST_UNTYPED << root_server::RADIX,
                (0..2048).map(|k| Piece {
                    bits: 12 + (k % 30) as u8,
                    device: k % 7 == 3,
                }),
            )
            .unwrap();
        },
        |w| {
            w.request_prefix(spawn_prefix(0)).unwrap();
            w.ranges(some_ranges(48)).unwrap();
            w.cpu_features(0).unwrap();
        },
    )
    .0
}

/// `n` ranges, two thirds of them RAM: some touch the one before, and the
/// device ranges start below the RAM.
pub fn some_ranges(n: u64) -> impl Iterator<Item = MemoryRange> {
    let ram = n - n / 3;
    (0..n).map(move |i| {
        let device = i >= ram;
        let k = if device { i - ram } else { i };
        MemoryRange {
            base: if device { 0x0800_0000 } else { 0x4000_0000 } + k * 0x20_0000,
            size: if k % 2 == 0 { 0x20_0000 } else { 0x3000 },
            device,
        }
    })
}

/// The smallest block with a request-ID prefix, a spawner's third.
pub fn request_id_prefix() -> Vec<u8> {
    minimum_and(|w| {
        w.request_prefix(spawn_prefix(3)).unwrap();
    })
}

/// The smallest block with RANGES: two of RAM, which touch, and one of
/// device memory.
pub fn ranges() -> Vec<u8> {
    minimum_and(|w| w.ranges(some_ranges(3)).unwrap())
}

/// The smallest block with the feature word, FEAT_RNG and a bit a later
/// minor may give a meaning, which a reader keeps.
pub fn cpu_features() -> Vec<u8> {
    minimum_and(|w| {
        w.cpu_features(feature::RNG | 1 << 63).unwrap();
    })
}

/// [`minimum`] and `after`'s records.
fn minimum_and(after: impl FnOnce(&mut Writer<'_>)) -> Vec<u8> {
    write(None, &child_self(), &Id::absent(7), |_| {}, |_| {}, after).0
}

/// No ID yet, with an ID eventcount to wait on.
pub fn id_absent() -> Vec<u8> {
    minimum()
}

/// An ID.
pub fn id_present() -> Vec<u8> {
    write(
        None,
        &child_self(),
        &Id::present(an_id(), 7),
        |_| {},
        |_| {},
        |_| {},
    )
    .0
}

/// The type of the unknown records: past NAMESPACE's.
pub const UNKNOWN_TYPE: u32 = 14;

/// The payload of the unknown records.
pub const UNKNOWN: &[u8] = b"a later minor's record";

/// An unknown non-critical record after the known ones.
pub fn unknown_record() -> Vec<u8> {
    write(
        None,
        &child_self(),
        &Id::absent(7),
        |_| {},
        |_| {},
        |w| w.record(UNKNOWN_TYPE, UNKNOWN).unwrap(),
    )
    .0
}

/// The same record marked critical: a refusal.
pub fn unknown_critical() -> Vec<u8> {
    let mut b = unknown_record();
    let at = b.len() - 32;
    assert_eq!(&b[at..at + 4], &UNKNOWN_TYPE.to_le_bytes());
    b[at + 3] |= 0x80;
    b
}

/// A higher minor, with two records it added.
pub fn higher_minor() -> Vec<u8> {
    write(
        Some(3),
        &child_self(),
        &Id::absent(7),
        |_| {},
        |_| {},
        |w| {
            w.record(UNKNOWN_TYPE, UNKNOWN).unwrap();
            w.record(0x1234, &[1, 2, 3]).unwrap();
        },
    )
    .0
}

/// Two unknown non-critical records of one type: a later minor's type
/// that repeats, which a reader skips and keeps (K65, "Versions").
pub fn repeated_unknown() -> Vec<u8> {
    write(
        None,
        &child_self(),
        &Id::absent(7),
        |_| {},
        |_| {},
        |w| {
            w.record(UNKNOWN_TYPE, UNKNOWN).unwrap();
            w.record(UNKNOWN_TYPE, &[1, 2, 3]).unwrap();
        },
    )
    .0
}

/// The default start area's main thread with a TLS template: 0x40
/// octets of file data in 0x100, aligned to 64, which the thread pointer,
/// on a page, meets.
pub fn tls_main_thread() -> MainThread {
    MainThread {
        tls_template: layout::PROGRAM_BASE + 0x2100,
        tls_filesz: 0x40,
        tls_memsz: 0x100,
        tls_align: 64,
        ..main_thread()
    }
}

/// The required records with a TLS template in MAIN_THREAD: no other
/// golden block has one, so without it the decoder's TLS checks start
/// from no seed (C17b's coverage review).
pub fn tls() -> Vec<u8> {
    let mut page = [0u8; PAGE];
    let mut w = Writer::new(&mut page);
    w.library(library()).unwrap();
    w.self_record(&child_self()).unwrap();
    w.id(&Id::absent(7)).unwrap();
    w.main_thread(&tls_main_thread()).unwrap();
    w.image(&image()).unwrap();
    let n = w.finish().unwrap().len;
    page[..n].to_vec()
}

/// A golden block: its file's name, what it is, and its maker.
pub type Golden = (&'static str, &'static str, fn() -> Vec<u8>);

/// Every golden block.
pub const GOLDEN: [Golden; 16] = [
    ("minimum", "The required records only, no ID yet.", minimum),
    (
        "maximum",
        "A spawned process's largest block: 64 capabilities with 32-octet names, a memory endpoint, 48 untyped pieces, an environment, a request-ID prefix, the feature word and 8 namespace prefixes of 48 octets.",
        maximum,
    ),
    (
        "maximum-1-0",
        "Minor 0's largest spawned block, as C17b wrote it: no record of a later minor.",
        maximum_1_0,
    ),
    (
        "maximum-1-1",
        "Minor 1's largest spawned block, as C19a wrote it: minor 0's records, a request-ID prefix and the feature word.",
        maximum_1_1,
    ),
    (
        "root-server",
        "The root server's shape: the kernel's 17 CAPS names, each through the bridge, (34 << 7) | r; 2048 untyped pieces; radix 7 and guard size 50, first free slot 38 << 7; the prefix numbered 0, 48 ranges and the feature word.",
        root_server,
    ),
    (
        "id-absent",
        "No ID yet, with an ID eventcount at address 7.",
        id_absent,
    ),
    ("id-present", "An ID, present.", id_present),
    (
        "request-id-prefix",
        "A request-ID prefix: a spawner's process number 3.",
        request_id_prefix,
    ),
    (
        "ranges",
        "Three ranges: two of RAM, then one of device memory.",
        ranges,
    ),
    (
        "cpu-features",
        "The feature word: FEAT_RNG, and bit 63, which this minor doesn't define and a reader keeps.",
        cpu_features,
    ),
    (
        "namespace",
        "A namespace: / and // through a bind grant, /tmp through a session, and SYSTYPE native.",
        namespace,
    ),
    (
        "unknown-record",
        "An unknown non-critical record, type 14, after the known ones: skipped and kept.",
        unknown_record,
    ),
    (
        "unknown-critical",
        "The same record with the critical bit set: refused.",
        unknown_critical,
    ),
    (
        "higher-minor",
        "Minor 3, with two records it added: accepted.",
        higher_minor,
    ),
    (
        "repeated-unknown",
        "Two unknown non-critical records of one type, 14: both skipped and kept.",
        repeated_unknown,
    ),
    (
        "tls",
        "The required records, with a TLS template of 0x40 octets in 0x100, aligned to 64.",
        tls,
    ),
];

pub fn data_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/data")
}

/// A golden file: SPDX and description comments, then the block in hex,
/// 32 octets a line.
pub fn to_hex(about: &str, b: &[u8]) -> String {
    let mut s = String::from(
        "# SPDX-FileCopyrightText: 2026 Nicole Roy\n# SPDX-License-Identifier: MPL-2.0\n",
    );
    s.push_str(&format!(
        "# A startup block (kernel specification K65), {} octets. {about}\n",
        b.len()
    ));
    s.push_str("# Generated by tests/golden.rs with ASPIS_WRITE_GOLDEN=1.\n");
    for line in b.chunks(32) {
        for o in line {
            s.push_str(&format!("{o:02x}"));
        }
        s.push('\n');
    }
    s
}

/// Reads a golden file's octets: hex digits, with `#` comment lines.
pub fn from_hex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text
        .lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .flat_map(|l| l.bytes().filter(|b| !b.is_ascii_whitespace()))
        .collect();
    assert!(
        digits.len().is_multiple_of(2),
        "an odd number of hex digits"
    );
    digits
        .chunks(2)
        .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
        .collect()
}

/// The payload offset of `block`'s first record of type `ty`, which it
/// must hold.
pub fn record_payload(block: &[u8], ty: u32) -> usize {
    let mut at = aspis_startup_block::HEADER_LEN;
    loop {
        let t = u32::from_le_bytes(block[at..at + 4].try_into().unwrap());
        let len = u32::from_le_bytes(block[at + 4..at + 8].try_into().unwrap()) as usize;
        if t == ty {
            return at + 8;
        }
        at += len.div_ceil(8) * 8;
    }
}

pub fn read_golden(name: &str) -> Vec<u8> {
    from_hex(&fs::read_to_string(data_dir().join(format!("{name}.hex"))).unwrap())
}
