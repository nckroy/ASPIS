// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The skeleton's prediction against the kernel's own retype
//! (`kmem::untyped`): for seeded record counts, environments and memory
//! sizes, the watermark the engine predicts is where kmem's retype of the
//! same objects, in the same order, from a fresh piece ends, and the
//! untyped pieces past it are made exactly where kmem puts them and fill
//! the memory to its end. 10,000 runs per change; `KSCHED_RUNS_SCALE`
//! times as many in the nightly run, as for the other seeded host tests.
//!
//! Also each segment shape's load (in place, cloned, zero-filled), and
//! the tail's nonzero runs.

use aspis_elf::writer::Writer;
use aspis_elf::{PF_R, PF_W, PF_X, Segment};
use aspis_rt::untyped::Object;
use aspis_spawn::nonzero_runs;
use aspis_spawn::skeleton::{
    DEFAULT_TABLE_BITS, Load, MAX_BITS, MAX_PIECES, Made, Records, TABLE_BITS, guard_size, order,
    pieces, watermark,
};
use kmem::untyped::{ObjectType, Untyped};

/// The number of seeded runs: 10,000 per change, times
/// `KSCHED_RUNS_SCALE` if it is set.
fn runs() -> u64 {
    let scale = std::env::var("KSCHED_RUNS_SCALE")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(1)
        .max(1);
    10_000u64.saturating_mul(scale)
}

/// A small seeded generator (xorshift64*).
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

/// kmem's object for one of the engine's.
fn kmem_type(o: Object) -> ObjectType {
    match o {
        Object::Untyped(b) => ObjectType::Untyped(b),
        Object::CNode(r) => ObjectType::CNode(r),
        Object::AddressSpace => ObjectType::AddressSpace,
        Object::Endpoint => ObjectType::Endpoint,
        Object::Thread => ObjectType::Thread,
        Object::SchedContext(b) => ObjectType::SchedContext(b),
        Object::Reply => ObjectType::Reply,
        Object::Eventcount => ObjectType::Eventcount,
        Object::WaitSet(b) => ObjectType::WaitSet(b),
    }
}

/// kmem's retype of the skeleton, call by call as the engine makes it:
/// one object a call, each memory object's record its own call. The
/// watermark after it, or None when a retype fails.
fn kmem_skeleton(u: &mut Untyped, records: Records, table: u8) -> Option<u64> {
    for m in order(records, table) {
        match m {
            Made::Objects(o, n) => {
                for _ in 0..n {
                    u.retype(kmem_type(o), 1).ok()?;
                }
            }
            Made::Records(n) => {
                for _ in 0..n {
                    u.retype(ObjectType::MemoryObject, 1).ok()?;
                }
            }
        }
    }
    Some(u.watermark())
}

#[test]
fn the_prediction_is_kmems_retype() {
    let mut rng = Rng(0xc17b_5a3e_1e70_0001);
    let mut fitted = 0u64;
    let mut most = 0usize;
    for _ in 0..runs() {
        let records = Records {
            segments: rng.below(33),
            environment: rng.below(2) == 1,
        };
        // Half have the usual table.
        let table = match rng.below(10) {
            n @ 0..5 => DEFAULT_TABLE_BITS + n as u8,
            _ => DEFAULT_TABLE_BITS,
        };
        // Mostly small memories, where the skeleton may not fit, some
        // large. A larger table gets a larger one.
        let bits = if rng.below(4) == 0 {
            12 + rng.below(36) as u8
        } else {
            12 + rng.below(6) as u8 + (table - DEFAULT_TABLE_BITS)
        };
        let predicted = watermark(records, table, bits);
        let mut u = Untyped::new(0, bits, false).expect("a piece at 0");
        let actual = kmem_skeleton(&mut u, records, table);
        assert_eq!(predicted, actual, "{records:?}, table {table}, in 2^{bits}");
        let Some(w) = predicted else { continue };
        fitted += 1;

        // The pieces: each made where kmem's retype puts it, and together
        // they fill the memory.
        let mut n = 0;
        for (offset, piece) in pieces(w, bits) {
            assert_eq!(
                u.retype(ObjectType::Untyped(piece), 1),
                Ok(offset),
                "piece {n} of {records:?} in 2^{bits}"
            );
            assert_eq!(offset % (1 << piece), 0, "aligned to its size");
            n += 1;
        }
        assert!(n <= 35, "{n} pieces");
        const { assert!(35 <= MAX_PIECES) };
        most = most.max(n);
        if w.next_multiple_of(4096) < 1 << bits {
            assert_eq!(u.watermark(), 1 << bits, "the pieces fill the memory");
        } else {
            assert_eq!(n, 0);
        }
    }
    assert!(fitted > runs() / 2, "most runs fit: {fitted}");
    assert!(most >= 30, "large memories make many pieces: {most}");
}

#[test]
fn the_order_never_pads() {
    let records = Records {
        segments: 3,
        environment: true,
    };
    for table in TABLE_BITS {
        let sizes: Vec<u8> = order(records, table)
            .iter()
            .map(|m| m.bits_and_count().0)
            .collect();
        assert!(sizes.windows(2).all(|w| w[0] >= w[1]), "{sizes:?}");
        assert_eq!(table + guard_size(table), 64);
    }
    // 8 KiB + 8 KiB + 2 KiB + 8 records of 512 + 256 + 64.
    assert_eq!(
        watermark(records, 8, 20),
        Some(18 * 1024 + 8 * 512 + 256 + 64)
    );
    assert_eq!(records.count(), 3 + 4 + 1);
    // Too small, and sizes that aren't a piece's.
    assert_eq!(watermark(records, 8, 14), None);
    assert_eq!(watermark(records, 8, 11), None);
    assert_eq!(watermark(records, 8, 48), None);
    assert_eq!(pieces(4096, 12).count(), 0);
}

/// A larger table moves the rest up by just what it is larger. The build's
/// check of a boot manifest counts on that (`aspis_boot::check`, rule 8).
#[test]
fn a_larger_table_adds_its_own_size() {
    let octets = |table: u8| 32u64 << table;
    for segments in 0..33 {
        for environment in [false, true] {
            let records = Records {
                segments,
                environment,
            };
            let usual = watermark(records, DEFAULT_TABLE_BITS, MAX_BITS).unwrap();
            for table in TABLE_BITS {
                let ends = usual + octets(table) - octets(DEFAULT_TABLE_BITS);
                assert_eq!(watermark(records, table, MAX_BITS), Some(ends));
            }
            for table in [0, 7, 13, 255] {
                assert_eq!(watermark(records, table, MAX_BITS), None);
            }
        }
    }
}

fn seg(vaddr: u64, filesz: u64, memsz: u64, flags: u32) -> Segment {
    Segment {
        vaddr,
        memsz,
        filesz,
        offset: vaddr,
        align: 4096,
        flags,
    }
}

#[test]
fn each_segment_shape_loads_its_own_way() {
    // Read-only and executable, all file data: in place.
    let l = Load::of(&seg(0x1000, 0x1800, 0x1800, PF_R | PF_X));
    assert_eq!((l.start, l.in_place, l.clone, l.zero), (0x1000, 2, 0, 0));
    assert!(!l.cloned());
    assert_eq!(l.records(), 0);
    // Writable, starting mid-page, its file data ending mid-page and a
    // zero-filled part past it: the file pages cloned, the rest zero.
    let l = Load::of(&seg(0x3800, 0x900, 0x3000, PF_R | PF_W));
    assert_eq!((l.start, l.in_place, l.clone, l.zero), (0x3000, 0, 2, 2));
    assert_eq!(l.zero_start(), 0x5000);
    assert_eq!(l.records(), 2);
    // Writable with no file data: all zero-filled.
    let l = Load::of(&seg(0x8000, 0, 0x10, PF_R | PF_W));
    assert_eq!((l.clone, l.zero), (0, 1));
    assert_eq!(l.records(), 1);
    // Writable, its zero-filled part inside its last file page.
    let l = Load::of(&seg(0x9000, 0x10, 0x100, PF_R | PF_W));
    assert_eq!((l.clone, l.zero), (1, 0));
    // Read-only with a zero-filled tail, as another toolchain may emit:
    // cloned, so its tail can be zeroed.
    let l = Load::of(&seg(0xa000, 0x10, 0x2000, PF_R));
    assert_eq!((l.in_place, l.clone, l.zero), (0, 1, 1));

    // The canonical program: two read-only segments in place; the RELRO
    // segment and the data segment cloned, each with its zero-filled part
    // inside its last file page.
    let plan = aspis_elf::plan(&Writer::program().build()).expect("accepted");
    let loads: Vec<Load> = plan.segments().iter().map(Load::of).collect();
    assert_eq!(loads[0].in_place, 1);
    assert_eq!(loads[1].in_place, 1);
    assert_eq!((loads[2].clone, loads[2].zero), (1, 0));
    assert_eq!((loads[3].clone, loads[3].zero), (1, 0));
    assert_eq!(Records::of(&plan, false).segments, 2);
}

#[test]
fn the_tails_nonzero_runs() {
    let runs = |b: &[u8]| nonzero_runs(b).collect::<Vec<_>>();
    assert_eq!(runs(&[]), []);
    assert_eq!(runs(&[0; 100]), []);
    assert_eq!(runs(&[1, 2, 3]), [(0, 3)]);
    assert_eq!(runs(&[0, 1, 0, 0, 2, 2, 0]), [(1, 1), (4, 2)]);
    assert_eq!(runs(&[0, 0, 9]), [(2, 1)]);
}
