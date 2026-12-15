// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The writer: the plan, then the file (the crate's docs describe both).

use crate::{
    ARGUMENTS_LEN, BUILD_ID_SHA3_256, Error, FPREGSET_SIZE, MAPPING_ENTRY, MAX_HOLES, MAX_SEGMENTS,
    Mapping, NAME_LEN, NT_ARM_TLS, NT_ASPIS_MAPPINGS, NT_ASPIS_PROCESS, NT_ASPIS_THREAD,
    NT_ASPIS_TRUNCATED, NT_AUXV, NT_FPREGSET, NT_PRPSINFO, NT_PRSTATUS, NT_SIGINFO, OWNER_ASPIS,
    OWNER_CORE, OWNER_LINUX, PAGE, PAGE_U64, PROCESS_FIXED, PRPSINFO_SIZE, PRSTATUS_REGS,
    PRSTATUS_SIZE, Run, SIGINFO_SIZE, Sink, Snapshot, THREAD_FIXED, TRUNCATED_SIZE, Thread,
    Written, display_pid, process_flags, signal, truncated,
};

/// The ELF header's size.
const EHDR: u64 = 64;
/// A program header's size.
const PHDR: u64 = 56;

const ET_CORE: u16 = 4;
const EM_AARCH64: u16 = 183;
const PT_LOAD: u32 = 1;
const PT_NOTE: u32 = 4;
const PF_X: u32 = 1;
const PF_W: u32 = 2;
const PF_R: u32 = 4;

/// The auxiliary vector's keys (`NT_AUXV`).
const AT_NULL: u64 = 0;
const AT_PHDR: u64 = 3;
const AT_PHENT: u64 = 4;
const AT_PHNUM: u64 = 5;
const AT_PAGESZ: u64 = 6;
const AT_BASE: u64 = 7;
const AT_ENTRY: u64 = 9;

/// `pr_state` and `pr_sname` in `NT_PRPSINFO`: stopped, as Linux reports
/// a traced process.
const PR_STATE_STOPPED: u8 = 3;
const PR_SNAME_STOPPED: u8 = b'T';

/// Writes the core file of `snapshot` into `sink`, at most `limit` octets
/// of it (the crate's docs give the layout and the rules). `runs` is the
/// table the plan keeps its runs of resident pages in: a run past its
/// length is left out, and counted in the truncation note, except the
/// first thread's stack, which takes the place of the last other run.
///
/// The sink sees every octet from 0 to the returned size, once. On an
/// error, it may have seen some of them.
pub fn write<S, K>(
    snapshot: &mut S,
    sink: &mut K,
    limit: u64,
    runs: &mut [Run],
) -> Result<Written, Error>
where
    S: Snapshot + ?Sized,
    K: Sink + ?Sized,
{
    check_mappings(snapshot)?;
    check_threads(snapshot)?;
    let table = runs.len().min(MAX_SEGMENTS);
    let runs = runs.get_mut(..table).ok_or(Error::Snapshot)?;
    let mut plan = Plan::new(runs);
    plan.collect(snapshot)?;

    // The notes don't depend on the runs, except the truncation note's
    // place, which is always at their end.
    let (notes_size, truncation_rel) = {
        let mut m = Emit::<K>::measure();
        let at = notes(snapshot, &mut m)?;
        (m.offset, at)
    };
    // The notes alone, with the one PT_NOTE header, must fit; then each
    // run kept costs its own program header and its pages.
    let needed = headers(0, notes_size).ok_or(Error::Mappings)?;
    if needed > limit {
        return Err(Error::LimitTooSmall { needed });
    }
    plan.choose(limit, notes_size)?;
    let kept = plan.kept();
    let phdrs = u64::try_from(kept.saturating_add(1)).map_err(|_| Error::Mappings)?;
    let notes_at = EHDR
        .checked_add(PHDR.checked_mul(phdrs).ok_or(Error::Mappings)?)
        .ok_or(Error::Mappings)?;
    let notes_end = notes_at.checked_add(notes_size).ok_or(Error::Mappings)?;
    let pages = plan.kept_pages();
    let data_at = if pages == 0 {
        notes_end
    } else {
        align(notes_end).ok_or(Error::Mappings)?
    };
    let size = data_at
        .checked_add(pages.checked_mul(PAGE_U64).ok_or(Error::Mappings)?)
        .ok_or(Error::Mappings)?;

    // The ELF header and the program headers.
    let phnum = u16::try_from(kept.saturating_add(1)).map_err(|_| Error::Mappings)?;
    sink.write_at(0, &ehdr(phnum))?;
    let mut at = EHDR;
    sink.write_at(at, &phdr(PT_NOTE, 0, notes_at, 0, notes_size, 0, 4))?;
    let mut offset = data_at;
    for r in plan.runs.iter().take(plan.count).filter(|r| r.keep != 0) {
        at = at.checked_add(PHDR).ok_or(Error::Mappings)?;
        let size = r.keep.checked_mul(PAGE_U64).ok_or(Error::Mappings)?;
        sink.write_at(
            at,
            &phdr(PT_LOAD, r.flags, offset, r.address, size, size, PAGE_U64),
        )?;
        offset = offset.checked_add(size).ok_or(Error::Mappings)?;
    }

    // The notes; the truncation note's place is kept for last.
    let mut e = Emit::write(sink, notes_at);
    let truncation_at = notes(snapshot, &mut e)?;
    // A snapshot whose answers changed since the notes were measured
    // would overrun the layout: refuse it before any memory is written.
    if truncation_at.checked_sub(notes_at) != Some(truncation_rel) {
        return Err(Error::Snapshot);
    }
    // The padding up to the first segment.
    let mut pad = notes_end;
    while pad < data_at {
        let n = data_at.saturating_sub(pad).min(ZEROS.len() as u64);
        sink.write_at(pad, ZEROS.get(..n as usize).unwrap_or(&ZEROS))?;
        pad = pad.checked_add(n).ok_or(Error::Mappings)?;
    }

    // The memory.
    let mut holes = Holes::default();
    let mut page = [0u8; PAGE];
    let mut offset = data_at;
    for r in plan.runs.iter().take(plan.count).filter(|r| r.keep != 0) {
        for i in 0..r.keep {
            let address = r.address.wrapping_add(i.wrapping_mul(PAGE_U64));
            if snapshot.read_page(address, &mut page).is_err() {
                page.fill(0);
                holes.add(address);
            }
            sink.write_at(offset, &page)?;
            offset = offset.checked_add(PAGE_U64).ok_or(Error::Mappings)?;
        }
    }

    // The truncation note, now that the holes are known.
    let left_out = plan.left_out;
    let mut flags = plan.flags;
    if holes.count != 0 {
        flags |= truncated::HOLES;
    }
    if holes.count > MAX_HOLES as u64 {
        flags |= truncated::MORE_HOLES;
    }
    let mut d = [0u8; TRUNCATED_SIZE];
    put32(&mut d, 0, flags);
    put32(&mut d, 4, holes.listed() as u32);
    put64(&mut d, 8, left_out);
    put64(&mut d, 16, holes.count);
    put_words(
        &mut d,
        24,
        holes.addresses.get(..holes.listed()).unwrap_or(&[]),
    );
    let mut e = Emit::write(sink, truncation_at);
    note(&mut e, OWNER_ASPIS, NT_ASPIS_TRUNCATED, &[&d])?;

    Ok(Written {
        size,
        threads: snapshot.thread_count(),
        segments: kept,
        pages,
        left_out,
        holes: holes.count,
    })
}

static ZEROS: [u8; 512] = [0; 512];

/// The headers and notes' size with `runs` segments, before the padding.
fn headers(runs: usize, notes: u64) -> Option<u64> {
    let phdrs = PHDR.checked_mul(u64::try_from(runs).ok()?.checked_add(1)?)?;
    EHDR.checked_add(phdrs)?.checked_add(notes)
}

/// `n` rounded up to a page.
fn align(n: u64) -> Option<u64> {
    Some(n.checked_add(PAGE_U64 - 1)? & !(PAGE_U64 - 1))
}

/// Refuses mappings out of order, overlapping, empty, unaligned or past
/// the address space.
fn check_mappings<S: Snapshot + ?Sized>(s: &S) -> Result<(), Error> {
    let mut end = 0u64;
    for i in 0..s.mapping_count() {
        let m = s.mapping(i).ok_or(Error::Snapshot)?;
        let size = m.pages.checked_mul(PAGE_U64).ok_or(Error::Mappings)?;
        let last = m.address.checked_add(size).ok_or(Error::Mappings)?;
        if m.pages == 0 || m.address % PAGE_U64 != 0 || m.address < end {
            return Err(Error::Mappings);
        }
        end = last;
    }
    Ok(())
}

/// Refuses a snapshot that gives no thread at an index below its count.
fn check_threads<S: Snapshot + ?Sized>(s: &S) -> Result<(), Error> {
    for i in 0..s.thread_count() {
        s.thread(i).ok_or(Error::Snapshot)?;
    }
    Ok(())
}

/// The order the threads are written in: every thread with a fault, then
/// the rest, each in the snapshot's order.
fn ordered<S: Snapshot + ?Sized>(s: &S) -> impl Iterator<Item = Thread<'_>> {
    let n = s.thread_count();
    let faulted = (0..n)
        .filter_map(|i| s.thread(i))
        .filter(|t| t.fault.is_some());
    let rest = (0..n)
        .filter_map(|i| s.thread(i))
        .filter(|t| t.fault.is_none());
    faulted.chain(rest)
}

/// The plan: the runs of resident pages, and how many of each to keep.
struct Plan<'r> {
    runs: &'r mut [Run],
    count: usize,
    left_out: u64,
    flags: u32,
}

impl<'r> Plan<'r> {
    fn new(runs: &'r mut [Run]) -> Plan<'r> {
        Plan {
            runs,
            count: 0,
            left_out: 0,
            flags: 0,
        }
    }

    /// Asks the snapshot about every page of every mapping, once, and
    /// records the runs of resident pages. A run is cut at the first
    /// thread's stack pointer's page, so the stack from there up is runs
    /// of its own.
    fn collect<S: Snapshot + ?Sized>(&mut self, s: &mut S) -> Result<(), Error> {
        let sp_page = ordered(s).next().map(|t| t.registers.sp & !(PAGE_U64 - 1));
        for i in 0..s.mapping_count() {
            let m = s.mapping(i).ok_or(Error::Snapshot)?;
            let size = m.pages.wrapping_mul(PAGE_U64);
            // The mapping holding the stack pointer: its pages from the
            // stack pointer's up are the stack.
            let stack_from = sp_page.filter(|p| p.checked_sub(m.address).is_some_and(|o| o < size));
            let mut current: Option<Run> = None;
            for p in 0..m.pages {
                let address = m.address.wrapping_add(p.wrapping_mul(PAGE_U64));
                let stack = stack_from.is_some_and(|from| address >= from);
                if !s.resident(address) {
                    if let Some(r) = current.take() {
                        self.push(r);
                    }
                    continue;
                }
                match current.as_mut() {
                    Some(r) if r.stack == stack => r.pages = r.pages.wrapping_add(1),
                    _ => {
                        if let Some(r) = current.take() {
                            self.push(r);
                        }
                        current = Some(Run {
                            address,
                            pages: 1,
                            flags: p_flags(&m),
                            stack,
                            keep: 0,
                        });
                    }
                }
            }
            if let Some(r) = current.take() {
                self.push(r);
            }
        }
        Ok(())
    }

    /// Adds a run. When the table is full, a stack run takes the place of
    /// the last run that isn't the stack; any other is left out.
    fn push(&mut self, r: Run) {
        if self.count < self.runs.len() {
            if let Some(slot) = self.runs.get_mut(self.count) {
                *slot = r;
                self.count = self.count.saturating_add(1);
            }
            return;
        }
        self.flags |= truncated::RUNS;
        let last_other = self.runs.iter().take(self.count).rposition(|x| !x.stack);
        match last_other {
            Some(i) if r.stack => {
                let dropped = self.runs.get(i).map_or(0, |x| x.pages);
                self.left_out = self.left_out.saturating_add(dropped);
                if let Some(tail) = self.runs.get_mut(i..self.count) {
                    tail.rotate_left(1);
                }
                if let Some(slot) = self.count.checked_sub(1).and_then(|l| self.runs.get_mut(l)) {
                    *slot = r;
                }
            }
            _ => self.left_out = self.left_out.saturating_add(r.pages),
        }
    }

    /// Keeps what fits in `limit` octets: the stack's runs first, then
    /// the others in address order, the last one cut to fit. Each run
    /// kept costs a program header as well as its pages, and the first
    /// page kept costs the padding up to a page boundary, so a run is
    /// kept only if at least one of its pages fits with its header.
    fn choose(&mut self, limit: u64, notes: u64) -> Result<(), Error> {
        let mut segments = 0usize;
        let mut pages = 0u64;
        for stack in [true, false] {
            for r in self
                .runs
                .iter_mut()
                .take(self.count)
                .filter(|r| r.stack == stack)
            {
                let with = segments.checked_add(1).ok_or(Error::Mappings)?;
                let start =
                    align(headers(with, notes).ok_or(Error::Mappings)?).ok_or(Error::Mappings)?;
                let room = limit
                    .checked_sub(start)
                    .map_or(0, |n| n / PAGE_U64)
                    .saturating_sub(pages);
                r.keep = r.pages.min(room);
                if r.keep != 0 {
                    segments = with;
                    pages = pages.saturating_add(r.keep);
                }
                let out = r.pages.saturating_sub(r.keep);
                if out != 0 {
                    self.left_out = self.left_out.saturating_add(out);
                    self.flags |= truncated::LIMIT;
                }
            }
        }
        Ok(())
    }

    /// The runs kept, each one segment.
    fn kept(&self) -> usize {
        self.runs
            .iter()
            .take(self.count)
            .filter(|r| r.keep != 0)
            .count()
    }

    fn kept_pages(&self) -> u64 {
        self.runs
            .iter()
            .take(self.count)
            .fold(0u64, |n, r| n.saturating_add(r.keep))
    }
}

/// A segment's `p_flags`, from the mapping's rights.
fn p_flags(m: &Mapping) -> u32 {
    let mut f = 0;
    if m.flags & 1 != 0 {
        f |= PF_R;
    }
    if m.flags & 2 != 0 {
        f |= PF_W;
    }
    if m.flags & 4 != 0 {
        f |= PF_X;
    }
    f
}

/// The holes a failed page read left.
#[derive(Default)]
struct Holes {
    count: u64,
    addresses: [u64; MAX_HOLES],
}

impl Holes {
    fn add(&mut self, address: u64) {
        if let Some(slot) = usize::try_from(self.count)
            .ok()
            .and_then(|i| self.addresses.get_mut(i))
        {
            *slot = address;
        }
        self.count = self.count.saturating_add(1);
    }

    fn listed(&self) -> usize {
        usize::try_from(self.count).map_or(MAX_HOLES, |c| c.min(MAX_HOLES))
    }
}

/// Where the notes go: a sink at an offset, or nowhere, to measure them.
struct Emit<'k, K: Sink + ?Sized> {
    sink: Option<&'k mut K>,
    offset: u64,
}

impl<'k, K: Sink + ?Sized> Emit<'k, K> {
    fn measure() -> Emit<'k, K> {
        Emit {
            sink: None,
            offset: 0,
        }
    }

    fn write(sink: &'k mut K, offset: u64) -> Emit<'k, K> {
        Emit {
            sink: Some(sink),
            offset,
        }
    }

    fn bytes(&mut self, data: &[u8]) -> Result<(), Error> {
        if let Some(s) = self.sink.as_mut() {
            s.write_at(self.offset, data)?;
        }
        self.offset = self
            .offset
            .checked_add(data.len() as u64)
            .ok_or(Error::Mappings)?;
        Ok(())
    }

    /// Zeros up to a multiple of 4.
    fn pad4(&mut self, len: usize) -> Result<(), Error> {
        let n = len.wrapping_neg() & 3;
        self.bytes(ZEROS.get(..n).unwrap_or(&[]))
    }
}

/// A note's header and its owner, padded to 4; its description of
/// `descsz` octets follows, then [`Emit::pad4`].
fn note_header<K: Sink + ?Sized>(
    e: &mut Emit<'_, K>,
    owner: &[u8],
    kind: u32,
    descsz: usize,
) -> Result<(), Error> {
    let namesz = owner.len().saturating_add(1);
    let mut h = [0u8; 12];
    put32(
        &mut h,
        0,
        u32::try_from(namesz).map_err(|_| Error::Snapshot)?,
    );
    put32(
        &mut h,
        4,
        u32::try_from(descsz).map_err(|_| Error::Snapshot)?,
    );
    put32(&mut h, 8, kind);
    e.bytes(&h)?;
    e.bytes(owner)?;
    e.bytes(&[0])?;
    e.pad4(namesz)
}

/// One note, its description given in parts.
fn note<K: Sink + ?Sized>(
    e: &mut Emit<'_, K>,
    owner: &[u8],
    kind: u32,
    parts: &[&[u8]],
) -> Result<(), Error> {
    let descsz = parts.iter().fold(0usize, |n, p| n.saturating_add(p.len()));
    note_header(e, owner, kind, descsz)?;
    for p in parts {
        e.bytes(p)?;
    }
    e.pad4(descsz)
}

/// Every note, in order. Returns where the truncation note goes, after
/// them: it is measured here, but written once the holes are known.
fn notes<S, K>(s: &S, e: &mut Emit<'_, K>) -> Result<u64, Error>
where
    S: Snapshot + ?Sized,
    K: Sink + ?Sized,
{
    let process = s.process();
    let first_pid = ordered(s).next().map_or(0, |t| display_pid(t.join));
    for (i, t) in ordered(s).enumerate() {
        note(e, OWNER_CORE, NT_PRSTATUS, &[&prstatus(&t, first_pid)])?;
        if i == 0 {
            note(
                e,
                OWNER_CORE,
                NT_PRPSINFO,
                &[&prpsinfo(&process, first_pid)],
            )?;
            if let Some(f) = t.fault {
                note(e, OWNER_CORE, NT_SIGINFO, &[&siginfo(f.kind, f.address)])?;
            }
            if let Some(p) = process.program {
                let auxv = [
                    AT_PHDR, p.phdr, AT_PHENT, p.phent, AT_PHNUM, p.phnum, AT_PAGESZ, PAGE_U64,
                    AT_BASE, 0, AT_ENTRY, p.entry, AT_NULL, 0,
                ];
                let mut d = [0u8; 112];
                put_words(&mut d, 0, &auxv);
                note(e, OWNER_CORE, NT_AUXV, &[&d])?;
            }
        }
        note(e, OWNER_CORE, NT_FPREGSET, &[&fpregset(&t)])?;
        note(e, OWNER_LINUX, NT_ARM_TLS, &[&t.tpidr.to_le_bytes()])?;
    }

    // The process.
    let mut d = [0u8; PROCESS_FIXED];
    let mut flags = 0;
    let id = process.id.unwrap_or(&[]);
    if process.id.is_some() {
        flags |= process_flags::ID;
    }
    put64(&mut d, 8, process.load_base);
    if let Some(x) = process.executable {
        flags |= process_flags::EXECUTABLE;
        put(&mut d, 16, &x);
    }
    if let Some(b) = process.kernel_build_id {
        flags |= process_flags::KERNEL_BUILD_ID;
        put(&mut d, 48, &BUILD_ID_SHA3_256.to_le_bytes());
        put(&mut d, 50, &32u16.to_le_bytes());
        put(&mut d, 56, &b);
    }
    put32(&mut d, 0, flags);
    put32(
        &mut d,
        4,
        u32::try_from(id.len()).map_err(|_| Error::Snapshot)?,
    );
    note(e, OWNER_ASPIS, NT_ASPIS_PROCESS, &[&d, id])?;

    // Each thread.
    for t in ordered(s) {
        let message = t.fault.map_or(&[][..], |f| f.message);
        let mut d = [0u8; THREAD_FIXED];
        put64(&mut d, 0, t.join);
        put64(&mut d, 8, t.state);
        put32(&mut d, 16, display_pid(t.join) as u32);
        put32(
            &mut d,
            20,
            u32::try_from(message.len()).map_err(|_| Error::Snapshot)?,
        );
        note(e, OWNER_ASPIS, NT_ASPIS_THREAD, &[&d, message])?;
    }

    // The mappings, given entry by entry.
    let count = s.mapping_count();
    let mut h = [0u8; 8];
    put32(&mut h, 0, MAPPING_ENTRY as u32);
    put32(
        &mut h,
        4,
        u32::try_from(count).map_err(|_| Error::Mappings)?,
    );
    let size = count
        .checked_mul(MAPPING_ENTRY)
        .and_then(|n| n.checked_add(8))
        .ok_or(Error::Mappings)?;
    note_header(e, OWNER_ASPIS, NT_ASPIS_MAPPINGS, size)?;
    e.bytes(&h)?;
    for i in 0..count {
        let m = s.mapping(i).ok_or(Error::Snapshot)?;
        let mut d = [0u8; MAPPING_ENTRY];
        put_words(
            &mut d,
            0,
            &[m.address, m.pages, m.offset, m.flags, m.fetch_timeout],
        );
        e.bytes(&d)?;
    }
    e.pad4(size)?;

    // The truncation note's place, then its size.
    let at = e.offset;
    if e.sink.is_none() {
        note(
            e,
            OWNER_ASPIS,
            NT_ASPIS_TRUNCATED,
            &[&[0u8; TRUNCATED_SIZE]],
        )?;
    }
    Ok(at)
}

/// `NT_PRSTATUS`: Linux's `struct elf_prstatus` on AArch64.
fn prstatus(t: &Thread<'_>, first_pid: i32) -> [u8; PRSTATUS_SIZE] {
    let mut d = [0u8; PRSTATUS_SIZE];
    let (signo, code) = t.fault.map_or((0, 0), |f| signal(f.kind));
    let pid = display_pid(t.join);
    // pr_info: si_signo, si_code, si_errno; then pr_cursig.
    put32(&mut d, 0, signo as u32);
    put32(&mut d, 4, code as u32);
    put(&mut d, 12, &(signo as i16).to_le_bytes());
    // pr_pid, pr_ppid, pr_pgrp, pr_sid.
    put32(&mut d, 32, pid as u32);
    put32(&mut d, 40, first_pid as u32);
    put32(&mut d, 44, first_pid as u32);
    let r = &t.registers;
    put_words(&mut d, PRSTATUS_REGS, &r.x);
    put_words(&mut d, PRSTATUS_REGS + 8 * 31, &[r.sp, r.pc, r.pstate]);
    // pr_fpvalid: NT_FPREGSET follows.
    put32(&mut d, 384, 1);
    d
}

/// `NT_FPREGSET`: Linux's `struct user_fpsimd_state`.
fn fpregset(t: &Thread<'_>) -> [u8; FPREGSET_SIZE] {
    let mut d = [0u8; FPREGSET_SIZE];
    put_words(&mut d, 0, &t.fp.v);
    put32(&mut d, 512, t.fp.fpsr);
    put32(&mut d, 516, t.fp.fpcr);
    d
}

/// `NT_PRPSINFO`: Linux's `struct elf_prpsinfo` on AArch64.
fn prpsinfo(p: &crate::Process<'_>, pid: i32) -> [u8; PRPSINFO_SIZE] {
    let mut d = [0u8; PRPSINFO_SIZE];
    put(&mut d, 0, &[PR_STATE_STOPPED, PR_SNAME_STOPPED]);
    // pr_pid, pr_ppid, pr_pgrp, pr_sid.
    put32(&mut d, 24, pid as u32);
    put32(&mut d, 32, pid as u32);
    put32(&mut d, 36, pid as u32);
    put(&mut d, 40, p.name.get(..NAME_LEN).unwrap_or(p.name));
    put(
        &mut d,
        56,
        p.arguments.get(..ARGUMENTS_LEN).unwrap_or(p.arguments),
    );
    d
}

/// `NT_SIGINFO`: `si_signo`, `si_errno`, `si_code`, then `si_addr`.
fn siginfo(kind: crate::FaultKind, address: Option<u64>) -> [u8; SIGINFO_SIZE] {
    let mut d = [0u8; SIGINFO_SIZE];
    let (signo, code) = signal(kind);
    put32(&mut d, 0, signo as u32);
    put32(&mut d, 8, code as u32);
    put64(&mut d, 16, address.unwrap_or(0));
    d
}

/// The ELF header of a core with `phnum` program headers.
fn ehdr(phnum: u16) -> [u8; 64] {
    let mut d = [0u8; 64];
    // ELF64, little-endian, version 1, OS ABI 0 (System V), as Linux writes.
    put(&mut d, 0, &[0x7f, b'E', b'L', b'F', 2, 1, 1, 0]);
    put(&mut d, 16, &ET_CORE.to_le_bytes());
    put(&mut d, 18, &EM_AARCH64.to_le_bytes());
    put32(&mut d, 20, 1);
    put64(&mut d, 32, EHDR);
    put(&mut d, 52, &(EHDR as u16).to_le_bytes());
    put(&mut d, 54, &(PHDR as u16).to_le_bytes());
    put(&mut d, 56, &phnum.to_le_bytes());
    d
}

/// One program header.
fn phdr(
    kind: u32,
    flags: u32,
    offset: u64,
    address: u64,
    filesz: u64,
    memsz: u64,
    align: u64,
) -> [u8; 56] {
    let mut d = [0u8; 56];
    put32(&mut d, 0, kind);
    put32(&mut d, 4, flags);
    put64(&mut d, 8, offset);
    put64(&mut d, 16, address);
    put64(&mut d, 32, filesz);
    put64(&mut d, 40, memsz);
    put64(&mut d, 48, align);
    d
}

/// Copies `data` into `d` at `at`; the callers' fixed layouts keep it in
/// bounds, and the golden tests check them.
fn put(d: &mut [u8], at: usize, data: &[u8]) {
    if let Some(b) = d.get_mut(at..).and_then(|b| b.get_mut(..data.len())) {
        b.copy_from_slice(data);
    }
}

fn put32(d: &mut [u8], at: usize, v: u32) {
    put(d, at, &v.to_le_bytes());
}

fn put64(d: &mut [u8], at: usize, v: u64) {
    put(d, at, &v.to_le_bytes());
}

/// Copies `words` into `d` from `at`, one little-endian word each.
fn put_words(d: &mut [u8], at: usize, words: &[u64]) {
    if let Some(b) = d.get_mut(at..) {
        for (c, w) in b.as_chunks_mut::<8>().0.iter_mut().zip(words) {
            *c = w.to_le_bytes();
        }
    }
}
