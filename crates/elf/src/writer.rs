// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A small ELF writer, for tests and fuzz seeds (feature `writer`).
//!
//! [`Writer::program`] describes a program in the shape ASPIS's own link
//! gives (`-z separate-loadable-segments`; kernel specification K79): a
//! read-only segment holding the headers and the relocation table, a code
//! segment, a writable segment that RELRO and `PT_DYNAMIC` cover, and a
//! writable data segment with a zero-filled tail. Every field is public,
//! so a test changes one thing and [`Writer::build`]s the file.
//! [`Writer::separate_code`] and [`Writer::packed`] are the two other
//! layouts lld gives: segments that share a file page but no virtual page.
//!
//! The writer checks nothing: it writes what it is told, so tests can
//! build every refusal.

// A test tool: a misuse is a panic.
#![allow(clippy::indexing_slicing, clippy::panic, clippy::expect_used)]

use alloc::vec;
use alloc::vec::Vec;

use crate::{
    DF_1_PIE, DT_DEBUG, DT_FLAGS_1, DT_NULL, DT_RELA, DT_RELACOUNT, DT_RELAENT, DT_RELASZ,
    EHDR_LEN, ELFCLASS64, ELFDATA2LSB, EM_AARCH64, ET_DYN, EV_CURRENT, MAGIC, PF_R, PF_W, PF_X,
    PHDR_LEN, PT_DYNAMIC, PT_GNU_RELRO, PT_GNU_STACK, PT_LOAD, PT_PHDR, R_AARCH64_NONE,
    R_AARCH64_RELATIVE, RELA_LEN,
};

/// One program header.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Phdr {
    pub kind: u32,
    pub flags: u32,
    pub offset: u64,
    pub vaddr: u64,
    pub filesz: u64,
    pub memsz: u64,
    pub align: u64,
}

impl Phdr {
    /// A `PT_LOAD` whose file offset is its address.
    pub const fn load(vaddr: u64, filesz: u64, memsz: u64, flags: u32) -> Self {
        Self {
            kind: PT_LOAD,
            flags,
            offset: vaddr,
            vaddr,
            filesz,
            memsz,
            align: 0x1000,
        }
    }
}

/// One RELA entry, as written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rela {
    pub offset: u64,
    pub info: u64,
    pub addend: u64,
}

impl Rela {
    /// `R_AARCH64_RELATIVE` at `offset`.
    pub const fn relative(offset: u64, addend: u64) -> Self {
        Self {
            offset,
            info: R_AARCH64_RELATIVE as u64,
            addend,
        }
    }

    /// `R_AARCH64_NONE`.
    pub const fn none() -> Self {
        Self {
            offset: 0,
            info: R_AARCH64_NONE as u64,
            addend: 0,
        }
    }
}

/// An ELF file to build (module docs).
#[derive(Clone, Debug)]
pub struct Writer {
    /// `e_ident[4..7]`: class, data encoding and version.
    pub class: u8,
    pub encoding: u8,
    pub ident_version: u8,
    pub version: u32,
    pub machine: u16,
    pub kind: u16,
    pub entry: u64,
    pub phoff: u64,
    pub phentsize: u16,
    /// `e_phnum`, or `None` for `phdrs.len()`.
    pub phnum: Option<u16>,
    pub phdrs: Vec<Phdr>,
    /// Where the dynamic tags are written, and the tags. `DT_NULL` follows
    /// them when `terminate` is set.
    pub dynamic_at: u64,
    pub dynamic: Vec<(u64, u64)>,
    pub terminate: bool,
    /// Where the relocation table is written, and its entries.
    pub rela_at: u64,
    pub relas: Vec<Rela>,
    /// The file's length before anything is written; a write past it
    /// grows the file.
    pub len: u64,
    /// Octets written last, over everything else.
    pub patches: Vec<(u64, Vec<u8>)>,
}

/// The canonical program's layout: [`Writer::program`].
pub mod layout {
    /// The program headers' offset and address.
    pub const PHOFF: u64 = 64;
    /// The relocation table's offset and address, in the read-only
    /// segment, clear of 32 program headers.
    pub const RELA: u64 = 0x800;
    /// The code segment, and the entry point at its start.
    pub const TEXT: u64 = 0x1000;
    /// The RELRO segment: RELRO covers all of it.
    pub const RELRO: u64 = 0x2000;
    /// `PT_DYNAMIC`, inside the RELRO segment, room for 79 tags.
    pub const DYNAMIC: u64 = 0x2300;
    pub const DYNAMIC_LEN: u64 = 0x500;
    /// The data segment: 0x10 octets of data, then a zero-filled tail.
    pub const DATA: u64 = 0x3000;
    /// The file's length.
    pub const LEN: u64 = 0x4000;
}

impl Writer {
    /// The canonical program (module docs): 8 program headers (`PT_PHDR`,
    /// four `PT_LOAD`s, `PT_DYNAMIC`, `PT_GNU_RELRO`, `PT_GNU_STACK`), three
    /// relative relocations and one `R_AARCH64_NONE`.
    pub fn program() -> Self {
        use layout::*;
        let relas = vec![
            Rela::relative(RELRO, TEXT),
            Rela::relative(RELRO + 8, DATA),
            Rela::none(),
            Rela::relative(DATA, RELRO),
        ];
        let phnum = 8;
        let mut w = Self {
            class: ELFCLASS64,
            encoding: ELFDATA2LSB,
            ident_version: EV_CURRENT,
            version: u32::from(EV_CURRENT),
            machine: EM_AARCH64,
            kind: ET_DYN,
            entry: TEXT,
            phoff: PHOFF,
            phentsize: PHDR_LEN,
            phnum: None,
            phdrs: vec![
                Phdr {
                    kind: PT_PHDR,
                    flags: PF_R,
                    offset: PHOFF,
                    vaddr: PHOFF,
                    filesz: phnum * u64::from(PHDR_LEN),
                    memsz: phnum * u64::from(PHDR_LEN),
                    align: 8,
                },
                Phdr::load(0, RELA + 0x100, RELA + 0x100, PF_R),
                Phdr::load(TEXT, 0x100, 0x100, PF_R | PF_X),
                Phdr::load(RELRO, 0x800, 0x1000, PF_R | PF_W),
                Phdr::load(DATA, 0x10, 0x100, PF_R | PF_W),
                Phdr {
                    kind: PT_DYNAMIC,
                    flags: PF_R | PF_W,
                    offset: DYNAMIC,
                    vaddr: DYNAMIC,
                    filesz: DYNAMIC_LEN,
                    memsz: DYNAMIC_LEN,
                    align: 8,
                },
                Phdr {
                    kind: PT_GNU_RELRO,
                    flags: PF_R,
                    offset: RELRO,
                    vaddr: RELRO,
                    filesz: 0x800,
                    memsz: 0x1000,
                    align: 1,
                },
                Phdr {
                    kind: PT_GNU_STACK,
                    flags: PF_R | PF_W,
                    ..Phdr::default()
                },
            ],
            dynamic_at: DYNAMIC,
            dynamic: vec![
                (DT_FLAGS_1, DF_1_PIE),
                (DT_DEBUG, 0),
                (DT_RELA, RELA),
                (DT_RELASZ, relas.len() as u64 * RELA_LEN),
                (DT_RELAENT, RELA_LEN),
                (DT_RELACOUNT, 3),
            ],
            terminate: true,
            rela_at: RELA,
            relas,
            len: LEN,
            patches: Vec::new(),
        };
        // Recognizable contents: code, the RELRO data and the data.
        w.patch(TEXT, &[0xd5; 0x100]);
        w.patch(RELRO + 0x10, &[0x11; 0x20]);
        w.patch(DATA + 8, &[0x22; 8]);
        w
    }

    /// The program as `-z separate-code` lays it out: the data segment
    /// starts mid-page in the file, in the RELRO segment's last file page,
    /// at an address one page further on, so the two share a file page
    /// but no virtual page.
    pub fn separate_code() -> Self {
        let mut w = Self::program();
        let data = w.load(3);
        data.offset = layout::RELRO + 0x800;
        data.vaddr = layout::DATA + 0x800;
        let r = w.relas.last_mut().expect("the data relocation");
        r.offset = layout::DATA + 0x800;
        w.patches.retain(|(at, _)| *at != layout::DATA + 8);
        w.patch(layout::RELRO + 0x808, &[0x22; 8]);
        w
    }

    /// The program as lld lays it out without `-z separate-code`: each
    /// segment's file data follows the last one's in the file, and its
    /// address is a page further on, so neighbors share file pages but no
    /// virtual page.
    pub fn packed() -> Self {
        let mut w = Self::program();
        // Text right after the read-only segment's 0x900 octets.
        let text = w.load(1);
        text.offset = 0x900;
        text.vaddr = 0x1900;
        w.entry = 0x1900;
        w.patches.retain(|(at, _)| *at != layout::TEXT);
        w.patch(0x900, &[0xd5; 0x100]);
        w
    }

    /// The `n`th `PT_LOAD`, counting from 0.
    pub fn load(&mut self, n: usize) -> &mut Phdr {
        self.phdrs
            .iter_mut()
            .filter(|p| p.kind == PT_LOAD)
            .nth(n)
            .expect("no such PT_LOAD")
    }

    /// The first program header of `kind`.
    pub fn find(&mut self, kind: u32) -> &mut Phdr {
        self.phdrs
            .iter_mut()
            .find(|p| p.kind == kind)
            .expect("no such program header")
    }

    /// Drops every program header of `kind`.
    pub fn remove(&mut self, kind: u32) {
        self.phdrs.retain(|p| p.kind != kind);
    }

    /// Sets dynamic tag `tag` to `v`, adding it if it is missing.
    pub fn set_tag(&mut self, tag: u64, v: u64) {
        match self.dynamic.iter_mut().find(|(t, _)| *t == tag) {
            Some(e) => e.1 = v,
            None => self.dynamic.push((tag, v)),
        }
    }

    /// Drops dynamic tag `tag`.
    pub fn remove_tag(&mut self, tag: u64) {
        self.dynamic.retain(|(t, _)| *t != tag);
    }

    /// Writes `bytes` at `at` last.
    pub fn patch(&mut self, at: u64, bytes: &[u8]) {
        self.patches.push((at, bytes.to_vec()));
    }

    /// Builds the file.
    pub fn build(&self) -> Vec<u8> {
        let mut f = vec![0u8; self.len as usize];
        let mut ident = [0u8; 16];
        ident[..4].copy_from_slice(&MAGIC);
        ident[4] = self.class;
        ident[5] = self.encoding;
        ident[6] = self.ident_version;
        put(&mut f, 0, &ident);
        put(&mut f, 16, &self.kind.to_le_bytes());
        put(&mut f, 18, &self.machine.to_le_bytes());
        put(&mut f, 20, &self.version.to_le_bytes());
        put(&mut f, 24, &self.entry.to_le_bytes());
        put(&mut f, 32, &self.phoff.to_le_bytes());
        put(&mut f, 52, &(EHDR_LEN as u16).to_le_bytes());
        put(&mut f, 54, &self.phentsize.to_le_bytes());
        let phnum = self.phnum.unwrap_or(self.phdrs.len() as u16);
        put(&mut f, 56, &phnum.to_le_bytes());
        put(&mut f, 58, &64u16.to_le_bytes());
        for (i, p) in self.phdrs.iter().enumerate() {
            let at = self.phoff + i as u64 * u64::from(PHDR_LEN);
            let mut h = [0u8; PHDR_LEN as usize];
            h[0..4].copy_from_slice(&p.kind.to_le_bytes());
            h[4..8].copy_from_slice(&p.flags.to_le_bytes());
            h[8..16].copy_from_slice(&p.offset.to_le_bytes());
            h[16..24].copy_from_slice(&p.vaddr.to_le_bytes());
            h[24..32].copy_from_slice(&p.vaddr.to_le_bytes());
            h[32..40].copy_from_slice(&p.filesz.to_le_bytes());
            h[40..48].copy_from_slice(&p.memsz.to_le_bytes());
            h[48..56].copy_from_slice(&p.align.to_le_bytes());
            put(&mut f, at, &h);
        }
        for (i, r) in self.relas.iter().enumerate() {
            let at = self.rela_at + i as u64 * RELA_LEN;
            put(&mut f, at, &r.offset.to_le_bytes());
            put(&mut f, at + 8, &r.info.to_le_bytes());
            put(&mut f, at + 16, &r.addend.to_le_bytes());
        }
        let tags = self
            .dynamic
            .iter()
            .copied()
            .chain(self.terminate.then_some((DT_NULL, 0)));
        for (i, (t, v)) in tags.enumerate() {
            let at = self.dynamic_at + i as u64 * 16;
            put(&mut f, at, &t.to_le_bytes());
            put(&mut f, at + 8, &v.to_le_bytes());
        }
        for (at, bytes) in &self.patches {
            put(&mut f, *at, bytes);
        }
        f
    }
}

/// Writes `bytes` at `at`, growing `f` if it must.
fn put(f: &mut Vec<u8>, at: u64, bytes: &[u8]) {
    let at = at as usize;
    let end = at + bytes.len();
    if f.len() < end {
        f.resize(end, 0);
    }
    f[at..end].copy_from_slice(bytes);
}
