// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The reader (feature `reader`): parses a core file back, for the test
//! root program's in-guest check of a dump it wrote and for the host
//! tests. It reads the layout the crate's docs give, and any ELF64
//! little-endian core with the same notes.
//!
//! [`Core::parse`] checks the ELF header, every program header and every
//! note once, so the accessors after it never fail on the file's framing.
//! Nothing here panics, whatever the octets.

use crate::{
    FPREGSET_SIZE, FpRegisters, MAPPING_ENTRY, MAX_HOLES, Mapping, NT_ARM_TLS, NT_ASPIS_MAPPINGS,
    NT_ASPIS_PROCESS, NT_ASPIS_THREAD, NT_ASPIS_TRUNCATED, NT_AUXV, NT_FPREGSET, NT_PRPSINFO,
    NT_PRSTATUS, NT_SIGINFO, OWNER_ASPIS, OWNER_CORE, OWNER_LINUX, PROCESS_FIXED, PRSTATUS_REGS,
    PRSTATUS_SIZE, Registers, THREAD_FIXED, TRUNCATED_SIZE, process_flags,
};

const PT_LOAD: u32 = 1;
const PT_NOTE: u32 = 4;

/// Why [`Core::parse`] refused a file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadError {
    /// Not an ELF64 little-endian AArch64 core file.
    Header,
    /// A program header lies outside the file, or its segment does.
    ProgramHeader,
    /// A note runs past its segment.
    Note,
}

/// A parsed core file.
#[derive(Clone, Copy, Debug)]
pub struct Core<'a> {
    data: &'a [u8],
    phoff: usize,
    phnum: usize,
}

/// One `PT_LOAD` segment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Segment<'a> {
    pub address: u64,
    pub flags: u32,
    /// Its octets in the file.
    pub data: &'a [u8],
    /// Its size in memory.
    pub memsz: u64,
}

/// One note.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Note<'a> {
    /// The owner, without its terminating zero.
    pub owner: &'a [u8],
    pub kind: u32,
    pub desc: &'a [u8],
}

/// A thread, from its `NT_PRSTATUS` note and the notes after it, up to the
/// next thread's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CoreThread {
    pub pid: i32,
    /// `pr_cursig`: the display signal, 0 for none.
    pub signal: i16,
    pub registers: Registers,
    pub fp: Option<FpRegisters>,
    /// `TPIDR_EL0`, from `NT_ARM_TLS`.
    pub tpidr: Option<u64>,
}

/// The ASPIS process note.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CoreProcess<'a> {
    pub id: Option<&'a [u8]>,
    pub executable: Option<[u8; 32]>,
    pub load_base: u64,
    pub kernel_build_id: Option<[u8; 32]>,
}

/// An ASPIS thread note.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CoreThreadNote<'a> {
    pub join: u64,
    pub state: u64,
    pub pid: i32,
    /// The fault message, empty for none.
    pub message: &'a [u8],
}

/// The ASPIS truncation note.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Truncation {
    pub flags: u32,
    /// The pages left out.
    pub left_out: u64,
    /// The holes in all.
    pub holes: u64,
    listed: usize,
    addresses: [u64; MAX_HOLES],
}

impl Truncation {
    /// The holes the note lists.
    pub fn listed(&self) -> &[u64] {
        self.addresses.get(..self.listed).unwrap_or(&[])
    }
}

/// `NT_SIGINFO`'s fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SigInfo {
    pub signo: i32,
    pub code: i32,
    pub address: u64,
}

impl<'a> Core<'a> {
    /// Parses `data` as a core file.
    pub fn parse(data: &'a [u8]) -> Result<Core<'a>, ReadError> {
        let ident = data.get(..8).ok_or(ReadError::Header)?;
        if ident != [0x7f, b'E', b'L', b'F', 2, 1, 1, 0]
            || u16_at(data, 16) != Some(4)
            || u16_at(data, 18) != Some(183)
            || u16_at(data, 54) != Some(56)
        {
            return Err(ReadError::Header);
        }
        let phoff = usize::try_from(u64_at(data, 32).ok_or(ReadError::Header)?)
            .map_err(|_| ReadError::Header)?;
        let phnum = usize::from(u16_at(data, 56).ok_or(ReadError::Header)?);
        let end = phnum
            .checked_mul(56)
            .and_then(|n| n.checked_add(phoff))
            .ok_or(ReadError::ProgramHeader)?;
        if end > data.len() {
            return Err(ReadError::ProgramHeader);
        }
        let core = Core { data, phoff, phnum };
        for i in 0..phnum {
            let (kind, _, offset, _, filesz, _) = core.phdr(i).ok_or(ReadError::ProgramHeader)?;
            let body = range(data, offset, filesz).ok_or(ReadError::ProgramHeader)?;
            if kind == PT_NOTE {
                let mut rest = body;
                while !rest.is_empty() {
                    let (_, next) = split_note(rest).ok_or(ReadError::Note)?;
                    rest = next;
                }
            }
        }
        Ok(core)
    }

    /// Program header `i`: type, flags, offset, address, file size,
    /// memory size.
    fn phdr(&self, i: usize) -> Option<(u32, u32, u64, u64, u64, u64)> {
        let at = i.checked_mul(56)?.checked_add(self.phoff)?;
        let h = self.data.get(at..)?.get(..56)?;
        Some((
            u32_at(h, 0)?,
            u32_at(h, 4)?,
            u64_at(h, 8)?,
            u64_at(h, 16)?,
            u64_at(h, 32)?,
            u64_at(h, 40)?,
        ))
    }

    /// The program headers' count, the `PT_NOTE` included.
    pub fn program_headers(&self) -> usize {
        self.phnum
    }

    /// The `PT_LOAD` segments, in the file's order.
    pub fn segments(&self) -> impl Iterator<Item = Segment<'a>> + '_ {
        (0..self.phnum).filter_map(move |i| {
            let (kind, flags, offset, address, filesz, memsz) = self.phdr(i)?;
            if kind != PT_LOAD {
                return None;
            }
            Some(Segment {
                address,
                flags,
                data: range(self.data, offset, filesz)?,
                memsz,
            })
        })
    }

    /// Every note, in order.
    pub fn notes(&self) -> impl Iterator<Item = Note<'a>> + '_ {
        let data = self.data;
        (0..self.phnum)
            .filter_map(move |i| {
                let (kind, _, offset, _, filesz, _) = self.phdr(i)?;
                (kind == PT_NOTE).then_some(range(data, offset, filesz)?)
            })
            .flat_map(|body| {
                let mut rest = body;
                core::iter::from_fn(move || {
                    let (n, next) = split_note(rest)?;
                    rest = next;
                    Some(n)
                })
            })
    }

    /// The first note of `owner` and `kind`.
    pub fn note(&self, owner: &[u8], kind: u32) -> Option<Note<'a>> {
        self.notes().find(|n| n.owner == owner && n.kind == kind)
    }

    /// Reads `out.len()` octets at `address` from the segments; false if
    /// any of them isn't in one segment.
    pub fn read(&self, address: u64, out: &mut [u8]) -> bool {
        let len = out.len() as u64;
        for s in self.segments() {
            let Some(off) = address.checked_sub(s.address) else {
                continue;
            };
            let Some(end) = off.checked_add(len) else {
                continue;
            };
            if end <= s.data.len() as u64
                && let Some(src) = range(s.data, off, len)
            {
                out.copy_from_slice(src);
                return true;
            }
        }
        false
    }

    /// The threads, in the order of their `NT_PRSTATUS` notes.
    pub fn threads(&self) -> impl Iterator<Item = CoreThread> + '_ {
        let mut notes = self.notes().peekable();
        core::iter::from_fn(move || {
            let status = loop {
                let n = notes.next()?;
                if n.owner == OWNER_CORE && n.kind == NT_PRSTATUS {
                    break n;
                }
            };
            let mut t = prstatus(status.desc)?;
            while let Some(n) = notes.next_if(|n| !(n.owner == OWNER_CORE && n.kind == NT_PRSTATUS))
            {
                if n.owner == OWNER_CORE && n.kind == NT_FPREGSET {
                    t.fp = fpregset(n.desc);
                } else if n.owner == OWNER_LINUX && n.kind == NT_ARM_TLS {
                    t.tpidr = n.desc.get(..8).and_then(|d| u64_at(d, 0));
                }
            }
            Some(t)
        })
    }

    /// `NT_PRPSINFO`'s program name and arguments, without their padding.
    pub fn psinfo(&self) -> Option<(&'a [u8], &'a [u8])> {
        let d = self.note(OWNER_CORE, NT_PRPSINFO)?.desc;
        Some((cstr(d.get(40..56)?), cstr(d.get(56..136)?)))
    }

    /// `NT_SIGINFO`'s fields.
    pub fn siginfo(&self) -> Option<SigInfo> {
        let d = self.note(OWNER_CORE, NT_SIGINFO)?.desc;
        Some(SigInfo {
            signo: u32_at(d, 0)? as i32,
            code: u32_at(d, 8)? as i32,
            address: u64_at(d, 16)?,
        })
    }

    /// The value of the auxiliary vector's key `key`, from `NT_AUXV`.
    pub fn auxv(&self, key: u64) -> Option<u64> {
        let d = self.note(OWNER_CORE, NT_AUXV)?.desc;
        d.as_chunks::<16>()
            .0
            .iter()
            .map(|c| (u64_at(c, 0), u64_at(c, 8)))
            .find(|(k, _)| *k == Some(key))
            .and_then(|(_, v)| v)
    }

    /// The ASPIS process note.
    pub fn process(&self) -> Option<CoreProcess<'a>> {
        let d = self.note(OWNER_ASPIS, NT_ASPIS_PROCESS)?.desc;
        let flags = u32_at(d, 0)?;
        let id_len = usize::try_from(u32_at(d, 4)?).ok()?;
        let id = d.get(PROCESS_FIXED..)?.get(..id_len)?;
        let digest = |at: usize| -> Option<[u8; 32]> { d.get(at..)?.get(..32)?.try_into().ok() };
        Some(CoreProcess {
            id: (flags & process_flags::ID != 0).then_some(id),
            executable: if flags & process_flags::EXECUTABLE != 0 {
                Some(digest(16)?)
            } else {
                None
            },
            load_base: u64_at(d, 8)?,
            kernel_build_id: if flags & process_flags::KERNEL_BUILD_ID != 0 {
                Some(digest(56)?)
            } else {
                None
            },
        })
    }

    /// The ASPIS thread notes, in order.
    pub fn thread_notes(&self) -> impl Iterator<Item = CoreThreadNote<'a>> + '_ {
        self.notes()
            .filter(|n| n.owner == OWNER_ASPIS && n.kind == NT_ASPIS_THREAD)
            .filter_map(|n| {
                let d = n.desc;
                let len = usize::try_from(u32_at(d, 20)?).ok()?;
                Some(CoreThreadNote {
                    join: u64_at(d, 0)?,
                    state: u64_at(d, 8)?,
                    pid: u32_at(d, 16)? as i32,
                    message: d.get(THREAD_FIXED..)?.get(..len)?,
                })
            })
    }

    /// The mappings, from the ASPIS mappings note.
    pub fn mappings(&self) -> impl Iterator<Item = Mapping> + 'a {
        let d = self
            .note(OWNER_ASPIS, NT_ASPIS_MAPPINGS)
            .map_or(&[][..], |n| n.desc);
        let size = u32_at(d, 0).and_then(|s| usize::try_from(s).ok());
        let count = u32_at(d, 4)
            .and_then(|c| usize::try_from(c).ok())
            .unwrap_or(0);
        let entries = match size {
            Some(s) if s >= MAPPING_ENTRY => d.get(8..).unwrap_or(&[]).chunks_exact(s),
            _ => [].chunks_exact(MAPPING_ENTRY),
        };
        entries.take(count).filter_map(|e| {
            Some(Mapping {
                address: u64_at(e, 0)?,
                pages: u64_at(e, 8)?,
                offset: u64_at(e, 16)?,
                flags: u64_at(e, 24)?,
                fetch_timeout: u64_at(e, 32)?,
            })
        })
    }

    /// The ASPIS truncation note.
    pub fn truncation(&self) -> Option<Truncation> {
        let d = self.note(OWNER_ASPIS, NT_ASPIS_TRUNCATED)?.desc;
        let d = d.get(..TRUNCATED_SIZE)?;
        let mut addresses = [0u64; MAX_HOLES];
        for (a, c) in addresses.iter_mut().zip(d.get(24..)?.as_chunks::<8>().0) {
            *a = u64::from_le_bytes(*c);
        }
        Some(Truncation {
            flags: u32_at(d, 0)?,
            listed: usize::try_from(u32_at(d, 4)?).ok()?.min(MAX_HOLES),
            left_out: u64_at(d, 8)?,
            holes: u64_at(d, 16)?,
            addresses,
        })
    }
}

/// `NT_PRSTATUS`'s thread number, signal and registers.
fn prstatus(d: &[u8]) -> Option<CoreThread> {
    if d.len() < PRSTATUS_SIZE {
        return None;
    }
    let mut registers = Registers::default();
    let regs = d.get(PRSTATUS_REGS..)?;
    let mut words = regs
        .as_chunks::<8>()
        .0
        .iter()
        .map(|c| u64::from_le_bytes(*c));
    for x in registers.x.iter_mut() {
        *x = words.next()?;
    }
    registers.sp = words.next()?;
    registers.pc = words.next()?;
    registers.pstate = words.next()?;
    Some(CoreThread {
        pid: u32_at(d, 32)? as i32,
        signal: u16_at(d, 12)? as i16,
        registers,
        fp: None,
        tpidr: None,
    })
}

/// `NT_FPREGSET`'s registers.
fn fpregset(d: &[u8]) -> Option<FpRegisters> {
    if d.len() < FPREGSET_SIZE {
        return None;
    }
    let mut fp = FpRegisters::default();
    for (v, c) in fp.v.iter_mut().zip(d.as_chunks::<8>().0) {
        *v = u64::from_le_bytes(*c);
    }
    fp.fpsr = u32_at(d, 512)?;
    fp.fpcr = u32_at(d, 516)?;
    Some(fp)
}

/// Splits the first note off `rest`: the note and what follows it.
fn split_note(rest: &[u8]) -> Option<(Note<'_>, &[u8])> {
    let namesz = usize::try_from(u32_at(rest, 0)?).ok()?;
    let descsz = usize::try_from(u32_at(rest, 4)?).ok()?;
    let kind = u32_at(rest, 8)?;
    let name_end = namesz.checked_add(12)?;
    let desc_at = round4(name_end)?;
    let desc_end = desc_at.checked_add(descsz)?;
    let next = round4(desc_end)?.min(rest.len());
    if desc_end > rest.len() {
        return None;
    }
    let name = rest.get(12..name_end)?;
    let owner = name.strip_suffix(&[0]).unwrap_or(name);
    Some((
        Note {
            owner,
            kind,
            desc: rest.get(desc_at..desc_end)?,
        },
        rest.get(next..)?,
    ))
}

fn round4(n: usize) -> Option<usize> {
    Some(n.checked_add(3)? & !3)
}

/// The octets before the first zero.
fn cstr(d: &[u8]) -> &[u8] {
    d.split(|b| *b == 0).next().unwrap_or(d)
}

fn range(d: &[u8], offset: u64, len: u64) -> Option<&[u8]> {
    let at = usize::try_from(offset).ok()?;
    let len = usize::try_from(len).ok()?;
    d.get(at..)?.get(..len)
}

fn u16_at(d: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(d.get(at..)?.get(..2)?.try_into().ok()?))
}

fn u32_at(d: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(d.get(at..)?.get(..4)?.try_into().ok()?))
}

fn u64_at(d: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(d.get(at..)?.get(..8)?.try_into().ok()?))
}
