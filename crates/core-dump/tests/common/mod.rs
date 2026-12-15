// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Synthetic snapshots, shared by this crate's tests and by `fuzz/gate`'s
//! cross-check, which parses the same cores with the `object` crate
//! (`fuzz/gate/tests/core_dump.rs` includes this file by its path).
//!
//! [`cases`] are the golden cores in `tests/data/`; [`generated`] makes
//! more from a seed. Every page's octets come from [`page_contents`], so a
//! check knows what each segment must hold without the snapshot.

#![allow(dead_code)]

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::vec::Vec;

use aspis_core_dump::{
    Absent, FaultKind, FpRegisters, Mapping, PAGE, Process, Program, Registers, Run, Sink,
    SinkError, Snapshot, Thread, Written, write,
};

/// A thread, owning its fault message.
#[derive(Clone, Debug)]
pub struct OwnedThread {
    pub join: u64,
    pub state: u64,
    pub registers: Registers,
    pub fp: FpRegisters,
    pub tpidr: u64,
    pub fault: Option<(FaultKind, Option<u64>, Vec<u8>)>,
}

/// A process, owning what the writer borrows.
#[derive(Clone, Debug)]
pub struct Fixture {
    /// The golden file's stem.
    pub name: &'static str,
    pub process_name: Vec<u8>,
    pub arguments: Vec<u8>,
    pub id: Option<Vec<u8>>,
    pub executable: Option<[u8; 32]>,
    pub load_base: u64,
    pub kernel_build_id: Option<[u8; 32]>,
    pub program: Option<Program>,
    pub threads: Vec<OwnedThread>,
    pub mappings: Vec<Mapping>,
    /// The pages `resident` says are resident.
    pub resident: BTreeSet<u64>,
    /// Pages that are resident at the plan, but whose read fails after.
    pub evicted: BTreeSet<u64>,
    pub limit: u64,
    /// The run table's size.
    pub runs: usize,
    /// Every page `resident` was asked about, in order.
    pub asked: Vec<u64>,
    /// A thread index `thread` gives nothing for, below the count.
    pub missing_thread: Option<usize>,
}

impl Snapshot for Fixture {
    fn process(&self) -> Process<'_> {
        Process {
            name: &self.process_name,
            arguments: &self.arguments,
            id: self.id.as_deref(),
            executable: self.executable,
            load_base: self.load_base,
            kernel_build_id: self.kernel_build_id,
            program: self.program,
        }
    }

    fn thread_count(&self) -> usize {
        self.threads.len()
    }

    fn thread(&self, index: usize) -> Option<Thread<'_>> {
        if self.missing_thread == Some(index) {
            return None;
        }
        let t = self.threads.get(index)?;
        Some(Thread {
            join: t.join,
            state: t.state,
            registers: t.registers,
            fp: t.fp,
            tpidr: t.tpidr,
            fault: t
                .fault
                .as_ref()
                .map(|(kind, address, message)| aspis_core_dump::Fault {
                    kind: *kind,
                    address: *address,
                    message,
                }),
        })
    }

    fn mapping_count(&self) -> usize {
        self.mappings.len()
    }

    fn mapping(&self, index: usize) -> Option<Mapping> {
        self.mappings.get(index).copied()
    }

    fn resident(&mut self, address: u64) -> bool {
        self.asked.push(address);
        self.resident.contains(&address)
    }

    fn read_page(&mut self, address: u64, page: &mut [u8; PAGE]) -> Result<(), Absent> {
        if !self.resident.contains(&address) || self.evicted.contains(&address) {
            return Err(Absent);
        }
        *page = page_contents(address);
        Ok(())
    }
}

/// A sink that grows, and records every write so a test can check each
/// octet is written once.
#[derive(Default)]
pub struct VecSink {
    pub data: Vec<u8>,
    pub writes: Vec<(u64, usize)>,
}

impl Sink for VecSink {
    fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<(), SinkError> {
        let at = usize::try_from(offset).map_err(|_| SinkError)?;
        let end = at.checked_add(data.len()).ok_or(SinkError)?;
        if self.data.len() < end {
            self.data.resize(end, 0xee);
        }
        self.data[at..end].copy_from_slice(data);
        self.writes.push((offset, data.len()));
        Ok(())
    }
}

/// A page's octets: each word is its own address, with the page's top
/// octet changed so neighboring pages differ in every word.
pub fn page_contents(address: u64) -> [u8; PAGE] {
    let mut p = [0u8; PAGE];
    for (i, c) in p.as_chunks_mut::<8>().0.iter_mut().enumerate() {
        let a = address + 8 * i as u64;
        *c = (a ^ 0x5a00_0000_0000_0000).to_le_bytes();
    }
    p
}

/// Writes `f`'s core with its limit and run table.
pub fn write_core(f: &mut Fixture) -> Result<(Vec<u8>, Written), aspis_core_dump::Error> {
    let mut runs = vec![Run::EMPTY; f.runs];
    let mut sink = VecSink::default();
    let limit = f.limit;
    let w = write(f, &mut sink, limit, &mut runs)?;
    Ok((sink.data, w))
}

/// The golden files' directory.
pub fn data_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("crates/core-dump/tests/data")
}

/// The flags a mapping's listing gives: rights, the object's kind and
/// whether it is immutable.
const fn flags(rights: u64, kind: u64, immutable: bool) -> u64 {
    rights | kind << 4 | if immutable { 1 << 8 } else { 0 }
}

const R: u64 = 1;
const W: u64 = 2;
const X: u64 = 4;
const ANONYMOUS: u64 = 1;
const DEVICE: u64 = 4;

pub const TEXT: u64 = 0x40_0000;
pub const DATA: u64 = 0x40_2000;
pub const LIBRARY: u64 = 0x10_0000_0000;
pub const DEVICE_AT: u64 = 0x7000_0000_0000;
pub const STACK: u64 = 0x7fef_fff0_0000;

fn registers(seed: u64, sp: u64, pc: u64) -> Registers {
    let mut x = [0u64; 31];
    for (i, r) in x.iter_mut().enumerate() {
        *r = seed << 32 | i as u64;
    }
    Registers {
        x,
        sp,
        pc,
        pstate: 0x6000_0000,
    }
}

fn fp(seed: u64) -> FpRegisters {
    let mut v = [0u64; 64];
    for (i, w) in v.iter_mut().enumerate() {
        *w = seed << 40 | 0xf0_0000 | i as u64;
    }
    FpRegisters {
        v,
        fpsr: 0x10,
        fpcr: 0x0300_0000,
    }
}

/// A stand-in fault message: 37 octets, so the note's padding is
/// exercised. The writer copies it and decodes nothing.
pub fn message() -> Vec<u8> {
    (0u8..37).map(|i| i.wrapping_mul(7) ^ 0xa5).collect()
}

/// The two-thread process the golden cores dump: a main thread and a
/// second thread that faulted on an unmapped address, listed second, so
/// the writer puts it first.
pub fn two_threads() -> Fixture {
    let mut resident = BTreeSet::new();
    for a in [
        TEXT,
        TEXT + 0x1000,
        DATA,
        DATA + 0x2000,
        LIBRARY,
        STACK,
        STACK + 0x1000,
        STACK + 0x2000,
    ] {
        resident.insert(a);
    }
    Fixture {
        name: "two-threads",
        process_name: b"test-child".to_vec(),
        arguments: b"test-child D".to_vec(),
        id: Some(b"stand-in process ID".to_vec()),
        executable: Some(core::array::from_fn(|i| 0xa0 ^ i as u8)),
        load_base: TEXT,
        kernel_build_id: Some(core::array::from_fn(|i| 0x30 + i as u8)),
        program: Some(Program {
            phdr: TEXT + 0x40,
            phent: 56,
            phnum: 6,
            entry: TEXT + 0x10,
        }),
        threads: vec![
            OwnedThread {
                join: 1,
                state: 0b101 | 3 << 8,
                registers: registers(1, STACK + 0x2f00, TEXT + 0x100),
                fp: fp(1),
                tpidr: 0x7fef_ffe0_0010,
                fault: None,
            },
            OwnedThread {
                join: 2,
                state: 0b101 | 9 << 8 | 2 << 16,
                registers: registers(2, STACK + 0x1f80, TEXT + 0x1234),
                fp: fp(2),
                tpidr: 0x7fef_ffe0_0020,
                fault: Some((FaultKind::Unmapped, Some(0xdead_0000), message())),
            },
        ],
        mappings: vec![
            Mapping {
                address: TEXT,
                pages: 2,
                offset: 0,
                flags: flags(R | X, ANONYMOUS, true),
                fetch_timeout: 0,
            },
            Mapping {
                address: DATA,
                pages: 3,
                offset: 2,
                flags: flags(R | W, ANONYMOUS, false),
                fetch_timeout: 0,
            },
            Mapping {
                address: LIBRARY,
                pages: 1,
                offset: 0,
                flags: flags(R | X, ANONYMOUS, true),
                fetch_timeout: 0,
            },
            Mapping {
                address: DEVICE_AT,
                pages: 1,
                offset: 0,
                flags: flags(R | W, DEVICE, false),
                fetch_timeout: 0,
            },
            Mapping {
                address: STACK,
                pages: 3,
                offset: 0,
                flags: flags(R | W, ANONYMOUS, false),
                fetch_timeout: 5_000_000,
            },
        ],
        resident,
        evicted: BTreeSet::new(),
        limit: u64::MAX,
        runs: 16,
        asked: Vec::new(),
        missing_thread: None,
    }
}

/// The smallest process: one thread with no fault, one page, nothing
/// optional.
pub fn minimal() -> Fixture {
    let mut resident = BTreeSet::new();
    resident.insert(TEXT);
    Fixture {
        name: "minimal",
        process_name: b"m".to_vec(),
        arguments: Vec::new(),
        id: None,
        executable: None,
        load_base: TEXT,
        kernel_build_id: None,
        program: None,
        threads: vec![OwnedThread {
            join: 0,
            state: 0b010,
            registers: registers(3, TEXT + 0x800, TEXT + 4),
            fp: FpRegisters::default(),
            tpidr: 0,
            fault: None,
        }],
        mappings: vec![Mapping {
            address: TEXT,
            pages: 1,
            offset: 0,
            flags: flags(R | W | X, ANONYMOUS, false),
            fetch_timeout: 0,
        }],
        resident,
        evicted: BTreeSet::new(),
        limit: u64::MAX,
        runs: 4,
        asked: Vec::new(),
        missing_thread: None,
    }
}

/// [`two_threads`] with a limit that holds the headers, the notes and
/// three pages: the faulting thread's two stack pages, then the first
/// text page.
pub fn truncated() -> Fixture {
    let mut f = two_threads();
    let (_, full) = write_core(&mut two_threads()).expect("the full core");
    let data_at = full.size - full.pages * PAGE as u64;
    f.name = "truncated";
    f.limit = data_at + 3 * PAGE as u64;
    f
}

/// The golden cases, in `tests/data/<name>.core`.
pub fn cases() -> Vec<Fixture> {
    vec![two_threads(), minimal(), truncated()]
}

/// A small deterministic generator (xorshift64*), so the cases need no
/// dependency.
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Rng {
        Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1)
    }

    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    pub fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

/// A process made from `seed`: 1 to 4 threads, any of them faulted, 1 to
/// 6 mappings with gaps between them, random residency, sometimes a page
/// evicted after the plan, a limit and a small run table.
pub fn generated(seed: u64) -> Fixture {
    let mut r = Rng::new(seed);
    let mut mappings = Vec::new();
    let mut resident = BTreeSet::new();
    let mut evicted = BTreeSet::new();
    let mut at = 0x1_0000 + r.below(16) * PAGE as u64;
    for _ in 0..1 + r.below(6) {
        let pages = 1 + r.below(5);
        let rights = 1 + r.below(7);
        mappings.push(Mapping {
            address: at,
            pages,
            offset: r.below(8),
            flags: flags(rights, 1 + r.below(4), r.below(2) == 0),
            fetch_timeout: r.below(3) * 1000,
        });
        for p in 0..pages {
            let a = at + p * PAGE as u64;
            if r.below(4) != 0 {
                resident.insert(a);
                if r.below(16) == 0 {
                    evicted.insert(a);
                }
            }
        }
        at += (pages + r.below(4)) * PAGE as u64;
    }
    // A stack pointer inside some mapping, or nowhere.
    let m = mappings[r.below(mappings.len() as u64) as usize];
    let sp = m.address + r.below(m.pages * PAGE as u64);
    let threads = (0..1 + r.below(4))
        .map(|i| OwnedThread {
            join: r.next() >> r.below(64),
            state: r.next() & 0xff_ff07,
            registers: registers(
                r.next() & 0xffff,
                if i == 0 { sp } else { r.next() },
                r.next(),
            ),
            fp: fp(r.next() & 0xff),
            tpidr: r.next(),
            fault: (r.below(3) == 0).then(|| {
                let kind = [
                    FaultKind::Unmapped,
                    FaultKind::PageUnavailable,
                    FaultKind::Debug,
                    FaultKind::Undefined,
                    FaultKind::Other,
                ][r.below(5) as usize];
                let address = (r.below(2) == 0).then(|| r.next());
                let len = r.below(64) as usize;
                (kind, address, (0..len).map(|_| r.next() as u8).collect())
            }),
        })
        .collect();
    Fixture {
        name: "generated",
        process_name: (0..r.below(24)).map(|i| b'a' + i as u8).collect(),
        arguments: (0..r.below(100)).map(|i| b'0' + (i % 10) as u8).collect(),
        id: (r.below(2) == 0).then(|| (0..r.below(40)).map(|_| b'x').collect()),
        executable: (r.below(2) == 0).then(|| core::array::from_fn(|i| i as u8)),
        load_base: mappings[0].address,
        kernel_build_id: (r.below(2) == 0).then_some([0x42; 32]),
        program: (r.below(2) == 0).then(|| Program {
            phdr: r.next(),
            phent: 56,
            phnum: r.below(12),
            entry: r.next(),
        }),
        threads,
        mappings,
        resident,
        evicted,
        limit: if r.below(3) == 0 {
            4096 * (1 + r.below(6))
        } else {
            u64::MAX
        },
        runs: if r.below(4) == 0 {
            r.below(4) as usize
        } else {
            64
        },
        asked: Vec::new(),
        missing_thread: None,
    }
}

/// The threads in the order the core writes them: faulted first.
pub fn ordered(f: &Fixture) -> Vec<&OwnedThread> {
    let mut v: Vec<&OwnedThread> = f.threads.iter().filter(|t| t.fault.is_some()).collect();
    v.extend(f.threads.iter().filter(|t| t.fault.is_none()));
    v
}
