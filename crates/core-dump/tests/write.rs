// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The writer, checked through the reader: what every note holds, the
//! thread order, the limit and the run table, holes, refusals, and that
//! the reader never panics on a damaged core.

mod common;

use aspis_core_dump::read::Core;
use aspis_core_dump::{
    Error, FaultKind, Mapping, NT_ARM_TLS, NT_ASPIS_MAPPINGS, NT_ASPIS_PROCESS, NT_ASPIS_THREAD,
    NT_ASPIS_TRUNCATED, NT_AUXV, NT_FPREGSET, NT_PRPSINFO, NT_PRSTATUS, NT_SIGINFO, OWNER_ASPIS,
    OWNER_CORE, OWNER_LINUX, PAGE, Run, SinkError, SliceSink, display_pid, signal, truncated,
    write,
};
use common::{Fixture, VecSink};

/// The seeded cases each run makes; `KSCHED_RUNS_SCALE` scales them, as
/// it does the other crates' seeded tests.
fn seeds() -> u64 {
    let scale = std::env::var("KSCHED_RUNS_SCALE")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(1);
    300 * scale
}

/// Checks everything the reader can see of `f`'s core against `f`.
fn check(f: &mut Fixture) {
    let (data, w) = common::write_core(f).expect("the core writes");
    assert_eq!(data.len() as u64, w.size);
    assert!(w.size <= f.limit);
    let core = Core::parse(&data).expect("the core parses");

    // The notes, in Linux's order, then the ASPIS notes.
    let order = common::ordered(f);
    let mut expected: Vec<(&[u8], u32)> = Vec::new();
    for (i, t) in order.iter().enumerate() {
        expected.push((OWNER_CORE, NT_PRSTATUS));
        if i == 0 {
            expected.push((OWNER_CORE, NT_PRPSINFO));
            if t.fault.is_some() {
                expected.push((OWNER_CORE, NT_SIGINFO));
            }
            if f.program.is_some() {
                expected.push((OWNER_CORE, NT_AUXV));
            }
        }
        expected.push((OWNER_CORE, NT_FPREGSET));
        expected.push((OWNER_LINUX, NT_ARM_TLS));
    }
    expected.push((OWNER_ASPIS, NT_ASPIS_PROCESS));
    for _ in &order {
        expected.push((OWNER_ASPIS, NT_ASPIS_THREAD));
    }
    expected.push((OWNER_ASPIS, NT_ASPIS_MAPPINGS));
    expected.push((OWNER_ASPIS, NT_ASPIS_TRUNCATED));
    let got: Vec<(&[u8], u32)> = core.notes().map(|n| (n.owner, n.kind)).collect();
    assert_eq!(got, expected);

    // Each thread's registers, in the written order.
    let threads: Vec<_> = core.threads().collect();
    assert_eq!(threads.len(), order.len());
    for (c, t) in threads.iter().zip(&order) {
        assert_eq!(c.pid, display_pid(t.join));
        assert_ne!(c.pid, 0);
        assert_eq!(c.registers, t.registers);
        assert_eq!(c.fp, Some(t.fp));
        assert_eq!(c.tpidr, Some(t.tpidr));
        let sig = t.fault.as_ref().map_or(0, |(k, _, _)| signal(*k).0);
        assert_eq!(i32::from(c.signal), sig);
    }
    let notes: Vec<_> = core.thread_notes().collect();
    assert_eq!(notes.len(), order.len());
    for (n, t) in notes.iter().zip(&order) {
        assert_eq!(
            (n.join, n.state, n.pid),
            (t.join, t.state, display_pid(t.join))
        );
        assert_eq!(
            n.message,
            t.fault.as_ref().map_or(&[][..], |(_, _, m)| &m[..])
        );
    }
    match order.first().and_then(|t| t.fault.as_ref()) {
        Some((kind, address, _)) => {
            let s = core.siginfo().expect("NT_SIGINFO");
            assert_eq!((s.signo, s.code), signal(*kind));
            assert_eq!(s.address, address.unwrap_or(0));
        }
        None => assert!(core.siginfo().is_none()),
    }

    // The process.
    let (name, args) = core.psinfo().expect("NT_PRPSINFO");
    assert_eq!(name, &f.process_name[..f.process_name.len().min(16)]);
    assert_eq!(args, &f.arguments[..f.arguments.len().min(80)]);
    let p = core.process().expect("the process note");
    assert_eq!(p.id, f.id.as_deref());
    assert_eq!(p.executable, f.executable);
    assert_eq!(p.load_base, f.load_base);
    assert_eq!(p.kernel_build_id, f.kernel_build_id);
    match f.program {
        Some(prog) => {
            assert_eq!(core.auxv(3), Some(prog.phdr));
            assert_eq!(core.auxv(4), Some(prog.phent));
            assert_eq!(core.auxv(5), Some(prog.phnum));
            assert_eq!(core.auxv(6), Some(PAGE as u64));
            assert_eq!(core.auxv(7), Some(0));
            assert_eq!(core.auxv(9), Some(prog.entry));
        }
        None => assert!(core.auxv(9).is_none()),
    }
    let mappings: Vec<Mapping> = core.mappings().collect();
    assert_eq!(mappings, f.mappings);

    // Memory: each segment is resident pages of one mapping, holding their
    // octets, or zeros for a page evicted after the plan.
    let t = core.truncation().expect("the truncation note");
    let mut pages = 0u64;
    let mut holes = Vec::new();
    for s in core.segments() {
        assert_eq!(s.data.len() as u64, s.memsz);
        assert_eq!(s.data.len() % PAGE, 0);
        let m = f
            .mappings
            .iter()
            .find(|m| s.address >= m.address && s.address < m.address + m.pages * PAGE as u64)
            .expect("a segment lies in a mapping");
        let end = s.address + s.data.len() as u64;
        assert!(end <= m.address + m.pages * PAGE as u64);
        let mut want_flags = 0;
        if m.flags & 1 != 0 {
            want_flags |= 4;
        }
        if m.flags & 2 != 0 {
            want_flags |= 2;
        }
        if m.flags & 4 != 0 {
            want_flags |= 1;
        }
        assert_eq!(s.flags, want_flags);
        for (i, page) in s.data.as_chunks::<PAGE>().0.iter().enumerate() {
            let a = s.address + (i * PAGE) as u64;
            assert!(f.resident.contains(&a));
            if f.evicted.contains(&a) {
                assert!(page.iter().all(|b| *b == 0));
                holes.push(a);
            } else {
                assert_eq!(*page, common::page_contents(a));
            }
            pages += 1;
        }
    }
    assert_eq!(pages, w.pages);
    assert_eq!(holes.len() as u64, t.holes);
    assert_eq!(t.holes, w.holes);
    assert_eq!(t.listed(), &holes[..holes.len().min(16)]);
    assert_eq!(t.left_out, w.left_out);
    assert_eq!(t.flags & truncated::HOLES != 0, !holes.is_empty());
    assert_eq!(t.flags & truncated::MORE_HOLES != 0, holes.len() > 16);
    // Every resident page is written or counted as left out.
    assert_eq!(pages + t.left_out, f.resident.len() as u64);
    if t.left_out == 0 {
        assert_eq!(t.flags & (truncated::LIMIT | truncated::RUNS), 0);
    }

    // Under the limit alone, the pages kept are the first thread's stack
    // from its stack pointer's page up, then the others in address order.
    if t.flags & truncated::RUNS == 0 {
        let sp = order.first().map(|t| t.registers.sp & !(PAGE as u64 - 1));
        let in_stack = |a: u64| {
            sp.is_some_and(|sp| {
                f.mappings.iter().any(|m| {
                    let end = m.address + m.pages * PAGE as u64;
                    sp >= m.address && sp < end && a >= sp && a < end
                })
            })
        };
        let stack: Vec<u64> = f
            .resident
            .iter()
            .copied()
            .filter(|a| in_stack(*a))
            .collect();
        let others: Vec<u64> = f
            .resident
            .iter()
            .copied()
            .filter(|a| !in_stack(*a))
            .collect();
        let room = pages as usize;
        let mut want: Vec<u64> = stack[..room.min(stack.len())].to_vec();
        want.extend(&others[..room.saturating_sub(stack.len())]);
        want.sort_unstable();
        let kept: Vec<u64> = core
            .segments()
            .flat_map(|s| (0..s.data.len() / PAGE).map(move |i| s.address + (i * PAGE) as u64))
            .collect();
        assert_eq!(kept, want);
    }

    // Each mapping's pages are asked about once, in order.
    let asked: Vec<u64> = f
        .mappings
        .iter()
        .flat_map(|m| (0..m.pages).map(move |p| m.address + p * PAGE as u64))
        .collect();
    assert_eq!(f.asked, asked);
}

#[test]
fn the_golden_cases_hold_what_their_snapshots_give() {
    for mut f in common::cases() {
        check(&mut f);
    }
}

#[test]
fn generated_snapshots_hold_what_they_give() {
    // Each case the seeds must reach: a refusal, the limit, a full run
    // table, a hole, a cut stack, several threads with faults.
    let mut seen = [false; 6];
    for seed in 0..seeds() {
        let mut f = common::generated(seed);
        let mut probe = f.clone();
        match common::write_core(&mut probe) {
            Ok((data, _)) => {
                check(&mut f);
                let t = Core::parse(&data).unwrap().truncation().unwrap();
                seen[1] |= t.flags & truncated::LIMIT != 0;
                seen[2] |= t.flags & truncated::RUNS != 0;
                seen[3] |= t.flags & truncated::HOLES != 0;
                let first = common::ordered(&f)[0].registers.sp & !0xfff;
                seen[4] |= t.flags & truncated::LIMIT != 0 && f.resident.contains(&first);
                seen[5] |= f.threads.iter().filter(|t| t.fault.is_some()).count() > 1;
            }
            Err(Error::LimitTooSmall { needed }) => {
                assert!(needed > f.limit);
                seen[0] = true;
            }
            Err(e) => panic!("seed {seed}: {e:?}"),
        }
    }
    assert_eq!(seen, [true; 6]);
}

#[test]
fn the_faulting_thread_comes_first() {
    let mut f = common::two_threads();
    let (data, _) = common::write_core(&mut f).unwrap();
    let core = Core::parse(&data).unwrap();
    let pids: Vec<i32> = core.threads().map(|t| t.pid).collect();
    assert_eq!(pids, [2, 1]);
    // Only the faulting thread shows a signal.
    let signals: Vec<i16> = core.threads().map(|t| t.signal).collect();
    assert_eq!(signals, [11, 0]);
}

#[test]
fn a_page_evicted_after_the_plan_is_a_hole() {
    let mut f = common::two_threads();
    f.evicted.insert(common::DATA + 0x2000);
    f.evicted.insert(common::STACK);
    let (data, w) = common::write_core(&mut f.clone()).unwrap();
    assert_eq!(w.holes, 2);
    let core = Core::parse(&data).unwrap();
    let t = core.truncation().unwrap();
    assert_eq!(t.flags, truncated::HOLES);
    assert_eq!(t.listed(), [common::DATA + 0x2000, common::STACK]);
    check(&mut f);
}

#[test]
fn more_holes_than_the_note_lists_are_counted() {
    let mut f = common::two_threads();
    f.mappings.push(Mapping {
        address: 0x7fff_0000_0000,
        pages: 20,
        offset: 0,
        flags: 3 | 1 << 4,
        fetch_timeout: 0,
    });
    for p in 0..20 {
        let a = 0x7fff_0000_0000 + p * PAGE as u64;
        f.resident.insert(a);
        f.evicted.insert(a);
    }
    let (data, w) = common::write_core(&mut f.clone()).unwrap();
    assert_eq!(w.holes, 20);
    let t = Core::parse(&data).unwrap().truncation().unwrap();
    assert_eq!(t.flags, truncated::HOLES | truncated::MORE_HOLES);
    assert_eq!(t.listed().len(), 16);
    check(&mut f);
}

#[test]
fn a_full_run_table_keeps_the_stack() {
    // Two entries: text and data's first run fill it; data's second run
    // and the library are left out; the stack's runs take the place of
    // the last run that isn't the stack.
    let mut f = common::two_threads();
    f.runs = 2;
    let (data, w) = common::write_core(&mut f.clone()).unwrap();
    let core = Core::parse(&data).unwrap();
    let segments: Vec<(u64, usize)> = core
        .segments()
        .map(|s| (s.address, s.data.len() / PAGE))
        .collect();
    assert_eq!(segments, [(common::TEXT, 2), (common::STACK + 0x1000, 2)]);
    let t = core.truncation().unwrap();
    assert_eq!(t.flags, truncated::RUNS);
    assert_eq!(w.left_out, 4);
    check(&mut f);

    // With no table at all, nothing is kept, and the core still parses.
    let mut f = common::two_threads();
    f.runs = 0;
    let (data, w) = common::write_core(&mut f.clone()).unwrap();
    assert_eq!((w.segments, w.pages, w.left_out), (0, 0, 8));
    assert_eq!(Core::parse(&data).unwrap().segments().count(), 0);
    check(&mut f);
}

#[test]
fn a_limit_below_the_notes_is_refused_and_one_at_them_keeps_no_memory() {
    let mut f = common::two_threads();
    let (_, full) = common::write_core(&mut f.clone()).unwrap();
    let mut runs = [Run::EMPTY; 16];
    let mut sink = VecSink::default();
    let e = write(&mut f.clone(), &mut sink, 100, &mut runs).unwrap_err();
    let Error::LimitTooSmall { needed } = e else {
        panic!("{e:?}");
    };
    assert!(needed > 100 && needed < full.size);
    assert!(sink.data.is_empty(), "a refusal writes nothing");
    f.limit = needed;
    let (data, w) = common::write_core(&mut f.clone()).unwrap();
    assert_eq!((w.pages, w.segments), (0, 0));
    assert!(data.len() as u64 <= needed);
    check(&mut f);
}

/// A limit between the notes alone and the notes with every run's
/// program header writes a core with no memory, not a refusal; and a
/// limit that holds the notes, one program header and the stack's pages
/// keeps exactly the stack.
#[test]
fn a_limit_that_holds_the_notes_but_not_every_header_still_writes() {
    let mut f = common::two_threads();
    let mut runs = [Run::EMPTY; 16];
    let mut sink = VecSink::default();
    let Error::LimitTooSmall { needed } =
        write(&mut f.clone(), &mut sink, 100, &mut runs).unwrap_err()
    else {
        panic!("not refused");
    };
    // Every run's header would need this much more.
    let (_, full) = common::write_core(&mut f.clone()).unwrap();
    let headers = 56 * full.segments as u64;
    assert!(headers > 0);
    f.limit = needed + headers - 1;
    let (data, w) = common::write_core(&mut f.clone()).unwrap();
    assert_eq!((w.segments, w.pages), (0, 0));
    assert_eq!(data.len() as u64, needed);
    check(&mut f.clone());

    // The notes, one more program header, padded to a page, and the
    // stack's pages: the stack alone is kept.
    let page = PAGE as u64;
    let stack_pages = f
        .resident
        .iter()
        .filter(|a| **a >= common::STACK + 0x1000 && **a < common::STACK + 0x3000)
        .count() as u64;
    assert_eq!(stack_pages, 2);
    f.limit = (needed + 56).div_ceil(page) * page + stack_pages * page;
    let (data, w) = common::write_core(&mut f.clone()).unwrap();
    assert_eq!((w.segments, w.pages), (1, stack_pages));
    let core = Core::parse(&data).unwrap();
    let segments: Vec<(u64, usize)> = core
        .segments()
        .map(|s| (s.address, s.data.len() / PAGE))
        .collect();
    assert_eq!(segments, [(common::STACK + 0x1000, 2)]);
    check(&mut f);
}

/// A snapshot that gives no thread at an index below its count is
/// refused, not written with a thread missing.
#[test]
fn a_missing_thread_is_refused() {
    let mut f = common::two_threads();
    f.missing_thread = Some(1);
    let mut runs = [Run::EMPTY; 16];
    let mut sink = VecSink::default();
    assert_eq!(
        write(&mut f, &mut sink, u64::MAX, &mut runs),
        Err(Error::Snapshot)
    );
}

#[test]
fn bad_mappings_are_refused() {
    let base = common::two_threads();
    let cases: [fn(&mut Fixture); 4] = [
        |f| f.mappings.swap(0, 1),
        |f| f.mappings[1].address = common::TEXT + 0x1000,
        |f| f.mappings[0].pages = 0,
        |f| f.mappings[2].address += 8,
    ];
    for change in cases {
        let mut f = base.clone();
        change(&mut f);
        let mut runs = [Run::EMPTY; 16];
        let mut sink = VecSink::default();
        assert_eq!(
            write(&mut f, &mut sink, u64::MAX, &mut runs),
            Err(Error::Mappings)
        );
        assert!(f.asked.is_empty() && sink.data.is_empty());
    }
    let mut f = base.clone();
    f.mappings.push(Mapping {
        address: !0xfff,
        pages: 2,
        offset: 0,
        flags: 1,
        fetch_timeout: 0,
    });
    let mut runs = [Run::EMPTY; 16];
    assert_eq!(
        write(&mut f, &mut VecSink::default(), u64::MAX, &mut runs),
        Err(Error::Mappings)
    );
}

#[test]
fn every_octet_is_written_once_and_the_core_is_deterministic() {
    for seed in 0..50 {
        let f = common::generated(seed);
        let mut runs = vec![Run::EMPTY; f.runs];
        let mut sink = VecSink::default();
        let limit = f.limit;
        let Ok(w) = write(&mut f.clone(), &mut sink, limit, &mut runs) else {
            continue;
        };
        let mut covered = vec![0u8; w.size as usize];
        for (at, len) in &sink.writes {
            for c in &mut covered[*at as usize..*at as usize + len] {
                *c += 1;
            }
        }
        assert!(covered.iter().all(|c| *c == 1), "seed {seed}");
        let (again, _) = common::write_core(&mut f.clone()).unwrap();
        assert_eq!(again, sink.data);
    }
}

#[test]
fn a_slice_sink_refuses_past_its_end() {
    let mut buf = [0u8; 8];
    let mut s = SliceSink(&mut buf);
    use aspis_core_dump::Sink;
    assert_eq!(s.write_at(4, &[1, 2, 3, 4]), Ok(()));
    assert_eq!(s.write_at(5, &[1, 2, 3, 4]), Err(SinkError));
    assert_eq!(s.write_at(u64::MAX, &[1]), Err(SinkError));
    assert_eq!(buf, [0, 0, 0, 0, 1, 2, 3, 4]);

    // A core into a buffer too small for it fails as a sink error.
    let mut small = [0u8; 4096];
    let mut runs = [Run::EMPTY; 16];
    assert_eq!(
        write(
            &mut common::two_threads(),
            &mut SliceSink(&mut small),
            u64::MAX,
            &mut runs
        ),
        Err(Error::Sink)
    );
}

#[test]
fn the_display_numbers_and_signals() {
    assert_eq!(display_pid(1), 1);
    assert_eq!(display_pid(0), 0x7fff_ffff);
    assert_eq!(display_pid(0x8000_0000), 0x7fff_ffff);
    assert_eq!(display_pid(0x8000_0001), 1);
    assert_eq!(display_pid(u64::MAX), 0x7fff_ffff);
    assert_eq!(signal(FaultKind::Unmapped), (11, 1));
    assert_eq!(signal(FaultKind::PageUnavailable), (7, 2));
    assert_eq!(signal(FaultKind::Debug), (5, 1));
    assert_eq!(signal(FaultKind::Undefined), (4, 1));
    assert_eq!(signal(FaultKind::Other), (11, 0));
}

#[test]
fn the_aspis_note_types_are_clear_of_linux_and_generic_numbers() {
    // Every Linux core note type (include/uapi/linux/elf.h: the generic
    // ones, NT_PRFPREG to NT_LOONGARCH_*, the architecture blocks from
    // 0x100 to 0xaff), GNU's NT_GNU_* and NT_GO_BUILDID, NT_FILE,
    // NT_SIGINFO, GDB's NT_GDB_TDESC and FreeBSD's procstat notes: BFD
    // reads a note of an unknown owner by type alone.
    let known = |t: u32| {
        t <= 0xaff
            || t == 0x4649_4c45
            || t == 0x5349_4749
            || t == 0xff00_0000
            || t == 0x4643
            || (0x4000_0000..0x4000_0100).contains(&t)
    };
    for t in [
        NT_ASPIS_PROCESS,
        NT_ASPIS_THREAD,
        NT_ASPIS_MAPPINGS,
        NT_ASPIS_TRUNCATED,
    ] {
        assert!(!known(t), "{t:#x}");
        assert_eq!(t >> 16, 0x4153, "{t:#x}: \"AS\" in the top half");
    }
}

#[test]
fn the_reader_never_panics_on_a_damaged_core() {
    let mut f = common::two_threads();
    let (data, _) = common::write_core(&mut f).unwrap();
    // Every cut of the headers and notes.
    let notes_end = data.len().min(4 * PAGE);
    for n in 0..notes_end {
        if let Ok(c) = Core::parse(&data[..n]) {
            let _ = (
                c.threads().count(),
                c.thread_notes().count(),
                c.mappings().count(),
            );
            let _ = (
                c.process(),
                c.truncation(),
                c.psinfo(),
                c.siginfo(),
                c.auxv(9),
            );
        }
    }
    // Changed octets in the headers and notes.
    let mut r = common::Rng::new(7);
    for _ in 0..seeds() * 4 {
        let mut d = data.clone();
        for _ in 0..1 + r.below(8) {
            let at = r.below(notes_end as u64) as usize;
            d[at] = r.next() as u8;
        }
        if let Ok(c) = Core::parse(&d) {
            let _ = (
                c.threads().count(),
                c.thread_notes().count(),
                c.mappings().count(),
            );
            let _ = (
                c.process(),
                c.truncation(),
                c.psinfo(),
                c.siginfo(),
                c.auxv(9),
            );
            let mut out = [0u8; 16];
            let _ = c.read(common::STACK + 0x1ff8, &mut out);
        }
    }
}

#[test]
fn the_reader_reads_memory_within_one_segment() {
    let mut f = common::two_threads();
    let (data, _) = common::write_core(&mut f).unwrap();
    let core = Core::parse(&data).unwrap();
    let mut w = [0u8; 8];
    assert!(core.read(common::DATA + 0x2008, &mut w));
    assert_eq!(
        u64::from_le_bytes(w),
        (common::DATA + 0x2008) ^ 0x5a00_0000_0000_0000
    );
    // The absent middle data page, the device page and an unmapped
    // address aren't in the core.
    assert!(!core.read(common::DATA + 0x1000, &mut w));
    assert!(!core.read(common::DEVICE_AT, &mut w));
    assert!(!core.read(0x1000, &mut w));
    // Nor a read crossing out of a segment.
    assert!(!core.read(common::DATA + 0xffc, &mut w));
}
