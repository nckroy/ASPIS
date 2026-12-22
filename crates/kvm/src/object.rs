// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A memory object's record (ADR 0057, rule 1; kernel specification K07,
//! "Memory objects and mappings").
//!
//! 512 bytes, aligned to its size, retyped from RAM untyped memory, as an
//! anonymous object ([`kmem::untyped::ObjectType::MemoryObject`]) or a
//! pager-backed one ([`kmem::untyped::ObjectType::PagerObject`]); the
//! boot memory objects are records the kernel makes at boot. Its first 64
//! bytes are its two capability slots, which kcap clears as any object's
//! ([`kcap::cap::SlotArray::of_memory_object`]): slot 0 its park slot,
//! slot 1 a pager-backed object's copy of its pager's endpoint, or a
//! read-through clone's read-only copy of its root's capability (K78). The
//! rest is this crate's:
//!
//! | Offset | Bytes | Field |
//! |---|---|---|
//! | 0x000 | 64 | Slots 0 and 1 |
//! | 0x040 | 8 | Kind and flags ([`Flags`]) |
//! | 0x048 | 8 | Size in pages, at most 2^36 |
//! | 0x050 | 8 | Its job; 0 for a boot object |
//! | 0x058 | 8 | The page index's root node, 0 when empty |
//! | 0x060 | 8 | Resident pages it owns |
//! | 0x068 | 8 | Pins: IPC-buffer registrations, summed over its pages |
//! | 0x070 | 8 | A pager-backed object's default fetch timeout; a contiguous object's base |
//! | 0x078 | 16 | Its mapping records: list head, count |
//! | 0x088 | 16 | Its read-through root and the offset into it, in pages |
//! | 0x098 | 8 | The object it was cloned from, or that makes it |
//! | 0x0a0 | 16 | Its snapshot clones: list head, count |
//! | 0x0b0 | 16 | Its links in its origin's list of clones |
//! | 0x0c0 | 16 | The objects that read through it: list head, count |
//! | 0x0d0 | 16 | Its links in its root's list of readers |
//! | 0x0e0 | 16 | Its page requests not yet received: list head, count ([`crate::pager`]) |
//! | 0x0f0 | 72 | Its op record ([`Op`]) |
//! | 0x138 | 8 | The page index's height and root count ([`crate::index::Root`]) |
//! | 0x140 | 16 | Its IPC-buffer registrations: list head, count |
//! | 0x150 | 16 | Its other pending-page records: received, read ahead, or decided with waiters left ([`crate::pager`]) |
//! | 0x160 | 8 | A clone's first page in the object it was cloned from |
//! | 0x168 | 16 | A read-through clone's cut cursor: mapping record, address ([`crate::reader`]; K78) |
//! | 0x178 | 16 | The kernel interface library's code segment: its first page and its length in pages; only the library's own record, which carries [`Flags::library`], holds them ([`create_library`]; C17a) |
//! | 0x188 | 120 | Spare: a job keeps no list of its objects (kernel specification K07) |
//!
//! Retype leaves the record zero, which is no object: the kernel writes
//! its kind before the capability is handed out.

use crate::index::{self, Entry, Root};
use crate::job;
use crate::store::Records;
use crate::{Job, Obj, PAGE_SIZE, PhysWords};

/// The record's size, in bits: 512 bytes.
pub const BITS: u8 = kmem::untyped::MEMORY_OBJECT_BITS;

const FLAGS: u64 = 0x040;
const SIZE: u64 = 0x048;
const JOB: u64 = 0x050;
const INDEX: u64 = 0x058;
const RESIDENT: u64 = 0x060;
const PINNED: u64 = 0x068;
const PARAM: u64 = 0x070;
const MAPPINGS: u64 = 0x078;
const ROOT: u64 = 0x088;
const SOURCE: u64 = 0x098;
const CLONES: u64 = 0x0a0;
const CLONE_LINKS: u64 = 0x0b0;
const READERS: u64 = 0x0c0;
const READER_LINKS: u64 = 0x0d0;
const PENDING: u64 = 0x0e0;
const OP: u64 = 0x0f0;
const SHAPE: u64 = 0x138;
const BUFFERS: u64 = 0x140;
const HELD: u64 = 0x150;
const SOURCE_OFFSET: u64 = 0x160;
const CUT: u64 = 0x168;
const CODE: u64 = 0x178;
/// Where the spare part starts.
pub const KEPT: u64 = 0x188;

/// What kind of object it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Anonymous: its pages start zero, from its job's free memory.
    Anonymous,
    /// Pager-backed: a pager supplies its pages (ADR 0057, rule 6).
    PagerBacked,
    /// Contiguous and resident: a boot object's pages, the ones the boot
    /// left in memory, from its base, never paged.
    Contiguous,
}

impl Kind {
    const fn code(self) -> u64 {
        match self {
            Kind::Anonymous => 1,
            Kind::PagerBacked => 2,
            Kind::Contiguous => 3,
        }
    }

    const fn from_code(c: u64) -> Option<Kind> {
        match c {
            1 => Some(Kind::Anonymous),
            2 => Some(Kind::PagerBacked),
            3 => Some(Kind::Contiguous),
            _ => None,
        }
    }
}

/// The object's kind and flags, in one word: the kind in bits 0 to 1, a
/// flag a bit from bit 8.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Flags {
    pub kind: Kind,
    /// Its pages are never written (ADR 0057, rule 1): mapped read-only,
    /// never decommitted, and its pager capability has no write right.
    pub immutable: bool,
    /// Its drain has begun: every operation on it fails "object destroyed",
    /// and a clone's fault through it sees the mark first (K46).
    pub destroyed: bool,
    /// The read-through root it reads from is destroyed for it: its copy
    /// of the root's capability is being unbound, or is gone (K78), or the
    /// source it was cloned from had none (K46). Every page it doesn't
    /// hold itself is then a page-unavailable fault.
    pub root_destroyed: bool,
    /// A Clone is still making it: every operation but Clone's continuation
    /// fails "busy".
    pub being_made: bool,
    /// A snapshot clone, which shares its origin's pages.
    pub snapshot: bool,
    /// A boot object, of no job.
    pub boot: bool,
    /// Outside the direct map, as the seed's page is: the kernel refuses
    /// every call that would make it touch the page.
    pub outside_direct_map: bool,
    /// Mapped normal non-cacheable, never executable: the boot
    /// framebuffer's, matching the kernel's own mapping of it, so no alias
    /// has mismatched attributes (kernel specification, "Memory types").
    pub non_cacheable: bool,
    /// Its pager endpoint is being unset: the copy's unbind has begun, so
    /// a missing page sends no request and takes a page-unavailable fault
    /// with the key `no_pager` ([`crate::pager`]).
    pub pager_gone: bool,
    /// Destroyed by its original's destruction while capabilities to it
    /// still exist: a snapshot clone's kill ([`crate::destroy`]). Its
    /// killer, not its own drain, takes it out of its original's list.
    pub killed: bool,
    /// Its copy of its read-through root's capability is being unbound,
    /// and the cut's walk of its mappings is under way, its cursor in the
    /// record ([`crate::reader`]; K78).
    pub cutting: bool,
    /// The kernel interface library's boot object (ADR 0059, rule 3; C17a):
    /// its record holds the code segment's range, and an executable mapping
    /// of it follows the library's Map rules ([`crate::mapping::map`]).
    /// Only [`create_library`] sets it, and nothing copies it: a clone's
    /// record is a new one ([`ObjRec::new`]), so a clone of the library is
    /// a plain anonymous object.
    pub library: bool,
}

impl Flags {
    /// An object of `kind` with no flag set.
    pub const fn of(kind: Kind) -> Flags {
        Flags {
            kind,
            immutable: false,
            destroyed: false,
            root_destroyed: false,
            being_made: false,
            snapshot: false,
            boot: false,
            outside_direct_map: false,
            non_cacheable: false,
            pager_gone: false,
            killed: false,
            cutting: false,
            library: false,
        }
    }

    pub const fn encode(&self) -> u64 {
        self.kind.code()
            | (self.immutable as u64) << 8
            | (self.destroyed as u64) << 9
            | (self.root_destroyed as u64) << 10
            | (self.being_made as u64) << 11
            | (self.snapshot as u64) << 12
            | (self.boot as u64) << 13
            | (self.outside_direct_map as u64) << 14
            | (self.non_cacheable as u64) << 15
            | (self.pager_gone as u64) << 16
            | (self.killed as u64) << 17
            | (self.cutting as u64) << 18
            | (self.library as u64) << 19
    }

    /// The flags a word holds, or `None` for a word that holds no object.
    pub const fn decode(w: u64) -> Option<Flags> {
        let Some(kind) = Kind::from_code(w & 3) else {
            return None;
        };
        let f = Flags {
            kind,
            immutable: w & 1 << 8 != 0,
            destroyed: w & 1 << 9 != 0,
            root_destroyed: w & 1 << 10 != 0,
            being_made: w & 1 << 11 != 0,
            snapshot: w & 1 << 12 != 0,
            boot: w & 1 << 13 != 0,
            outside_direct_map: w & 1 << 14 != 0,
            non_cacheable: w & 1 << 15 != 0,
            pager_gone: w & 1 << 16 != 0,
            killed: w & 1 << 17 != 0,
            cutting: w & 1 << 18 != 0,
            library: w & 1 << 19 != 0,
        };
        if f.encode() == w { Some(f) } else { None }
    }
}

/// A list's head and count, as a record keeps it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct List {
    pub head: u64,
    pub count: u64,
}

/// A record's links in a list.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Links {
    pub prev: u64,
    pub next: u64,
}

/// A long operation in progress on the object (kernel specification K23):
/// at most one an object, which anything else that would change its
/// mappings or pages in its range runs first.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Op {
    /// The operation, 0 for none, with its phase and a result-held flag:
    /// C15's later stages number them.
    pub what: u64,
    /// The range, in pages: first, end.
    pub first: u64,
    pub end: u64,
    /// The cursor: an object, a mapping record, an address or offset.
    pub cursor_obj: u64,
    pub cursor_map: u64,
    pub cursor_at: u64,
    /// The argument: the clone a Clone makes.
    pub arg: u64,
    /// A result kept for whoever finishes it: Query's dirty and accessed
    /// masks.
    pub result: [u64; 2],
}

/// A memory object's record, read whole.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ObjRec {
    pub flags: Flags,
    pub size: u64,
    pub job: Job,
    pub index: Root,
    pub resident: u64,
    /// Pins: IPC-buffer registrations and DMA mappings (C20a), summed over
    /// its pages, so a page two threads register counts twice.
    pub pinned: u64,
    /// A pager-backed object's default fetch timeout, in counts; a
    /// contiguous object's base physical address; 0 otherwise.
    pub param: u64,
    pub mappings: List,
    /// The read-through root, 0 for none, and the offset into it in pages.
    pub root: u64,
    pub root_offset: u64,
    pub source: u64,
    pub clones: List,
    pub clone_links: Links,
    pub readers: List,
    pub reader_links: Links,
    /// Its page requests not yet received.
    pub pending: List,
    pub op: Op,
    pub buffers: List,
    /// Its other pending-page records.
    pub held: List,
    /// A clone's first page in [`ObjRec::source`]'s pages, so a Clone made
    /// again knows its own clone.
    pub source_offset: u64,
    /// A read-through clone's cut cursor: the mapping record its walk is
    /// at, 0 past the last, and the address in it ([`crate::reader`]).
    pub cut_map: u64,
    pub cut_at: u64,
}

impl ObjRec {
    /// A new object of `kind`, `size` pages, of `job`.
    pub const fn new(kind: Kind, size: u64, job: Job) -> ObjRec {
        ObjRec {
            flags: Flags::of(kind),
            size,
            job,
            index: Root {
                node: 0,
                height: 0,
                count: 0,
            },
            resident: 0,
            pinned: 0,
            param: 0,
            mappings: List { head: 0, count: 0 },
            root: 0,
            root_offset: 0,
            source: 0,
            clones: List { head: 0, count: 0 },
            clone_links: Links { prev: 0, next: 0 },
            readers: List { head: 0, count: 0 },
            reader_links: Links { prev: 0, next: 0 },
            pending: List { head: 0, count: 0 },
            op: Op {
                what: 0,
                first: 0,
                end: 0,
                cursor_obj: 0,
                cursor_map: 0,
                cursor_at: 0,
                arg: 0,
                result: [0, 0],
            },
            buffers: List { head: 0, count: 0 },
            held: List { head: 0, count: 0 },
            source_offset: 0,
            cut_map: 0,
            cut_at: 0,
        }
    }
}

fn list<M: PhysWords>(mem: &M, at: u64) -> List {
    List {
        head: mem.read(at),
        count: mem.read(at + 8),
    }
}

fn set_list<M: PhysWords>(mem: &mut M, at: u64, l: &List) {
    mem.write(at, l.head);
    mem.write(at + 8, l.count);
}

fn links<M: PhysWords>(mem: &M, at: u64) -> Links {
    Links {
        prev: mem.read(at),
        next: mem.read(at + 8),
    }
}

fn set_links<M: PhysWords>(mem: &mut M, at: u64, l: &Links) {
    mem.write(at, l.prev);
    mem.write(at + 8, l.next);
}

/// The record of `o`, or `None` if it holds no object.
pub fn read<M: PhysWords>(mem: &M, o: Obj) -> Option<ObjRec> {
    let b = o.0;
    let flags = Flags::decode(mem.read(b + FLAGS))?;
    let op = b + OP;
    Some(ObjRec {
        flags,
        size: mem.read(b + SIZE),
        job: Job(mem.read(b + JOB)),
        index: Root::from_words(mem.read(b + INDEX), mem.read(b + SHAPE)),
        resident: mem.read(b + RESIDENT),
        pinned: mem.read(b + PINNED),
        param: mem.read(b + PARAM),
        mappings: list(mem, b + MAPPINGS),
        root: mem.read(b + ROOT),
        root_offset: mem.read(b + ROOT + 8),
        source: mem.read(b + SOURCE),
        clones: list(mem, b + CLONES),
        clone_links: links(mem, b + CLONE_LINKS),
        readers: list(mem, b + READERS),
        reader_links: links(mem, b + READER_LINKS),
        pending: list(mem, b + PENDING),
        op: Op {
            what: mem.read(op),
            first: mem.read(op + 8),
            end: mem.read(op + 16),
            cursor_obj: mem.read(op + 24),
            cursor_map: mem.read(op + 32),
            cursor_at: mem.read(op + 40),
            arg: mem.read(op + 48),
            result: [mem.read(op + 56), mem.read(op + 64)],
        },
        buffers: list(mem, b + BUFFERS),
        held: list(mem, b + HELD),
        source_offset: mem.read(b + SOURCE_OFFSET),
        cut_map: mem.read(b + CUT),
        cut_at: mem.read(b + CUT + 8),
    })
}

/// Writes the record of `o` whole. The slots and the part kept for later
/// chunks are left as they are.
pub fn write<M: PhysWords>(mem: &mut M, o: Obj, r: &ObjRec) {
    let b = o.0;
    mem.write(b + FLAGS, r.flags.encode());
    mem.write(b + SIZE, r.size);
    mem.write(b + JOB, r.job.0);
    mem.write(b + INDEX, r.index.node);
    mem.write(b + SHAPE, r.index.shape_word());
    mem.write(b + RESIDENT, r.resident);
    mem.write(b + PINNED, r.pinned);
    mem.write(b + PARAM, r.param);
    set_list(mem, b + MAPPINGS, &r.mappings);
    mem.write(b + ROOT, r.root);
    mem.write(b + ROOT + 8, r.root_offset);
    mem.write(b + SOURCE, r.source);
    set_list(mem, b + CLONES, &r.clones);
    set_links(mem, b + CLONE_LINKS, &r.clone_links);
    set_list(mem, b + READERS, &r.readers);
    set_links(mem, b + READER_LINKS, &r.reader_links);
    set_list(mem, b + PENDING, &r.pending);
    let op = b + OP;
    for (i, w) in [
        r.op.what,
        r.op.first,
        r.op.end,
        r.op.cursor_obj,
        r.op.cursor_map,
        r.op.cursor_at,
        r.op.arg,
        r.op.result[0],
        r.op.result[1],
    ]
    .into_iter()
    .enumerate()
    {
        mem.write(op + 8 * i as u64, w);
    }
    set_list(mem, b + BUFFERS, &r.buffers);
    set_list(mem, b + HELD, &r.held);
    mem.write(b + SOURCE_OFFSET, r.source_offset);
    mem.write(b + CUT, r.cut_map);
    mem.write(b + CUT + 8, r.cut_at);
}

/// Where the head of the object's list of mapping records is.
pub const fn mappings_head(o: Obj) -> u64 {
    o.0 + MAPPINGS
}

/// Where the head of the object's list of IPC-buffer registrations is.
pub const fn buffers_head(o: Obj) -> u64 {
    o.0 + BUFFERS
}

/// Where the head of the object's list of page requests not yet received
/// is ([`crate::pager`]).
pub const fn queued_head(o: Obj) -> u64 {
    o.0 + PENDING
}

/// Where the head of the object's list of its other pending-page records
/// is ([`crate::pager`]).
pub const fn held_head(o: Obj) -> u64 {
    o.0 + HELD
}

/// Where the object's op record is ([`crate::range`]).
pub const fn op_at(o: Obj) -> u64 {
    o.0 + OP
}

/// Where the head of the object's list of snapshot clones is.
pub const fn clones_head(o: Obj) -> u64 {
    o.0 + CLONES
}

/// Where an object's links in its source's list of clones are, from the
/// object's address.
pub const CLONE_LINKS_AT: u64 = CLONE_LINKS;

/// Where the head of the list of objects that read through the object is.
pub const fn readers_head(o: Obj) -> u64 {
    o.0 + READERS
}

/// Where an object's links in its root's list of readers are, from the
/// object's address.
pub const READER_LINKS_AT: u64 = READER_LINKS;

/// The object's flags, or `None` if the record holds no object.
pub fn flags<M: PhysWords>(mem: &M, o: Obj) -> Option<Flags> {
    Flags::decode(mem.read(o.0 + FLAGS))
}

/// Rewrites the object's flags.
pub fn set_flags<M: PhysWords>(mem: &mut M, o: Obj, f: &Flags) {
    mem.write(o.0 + FLAGS, f.encode());
}

/// The object's page index, as its record keeps it.
pub fn index_root<M: PhysWords>(mem: &M, o: Obj) -> Root {
    Root::from_words(mem.read(o.0 + INDEX), mem.read(o.0 + SHAPE))
}

/// Writes the object's page index back.
pub fn set_index_root<M: PhysWords>(mem: &mut M, o: Obj, r: &Root) {
    mem.write(o.0 + INDEX, r.node);
    mem.write(o.0 + SHAPE, r.shape_word());
}

/// The object's op record ([`crate::range`]).
pub fn op<M: PhysWords>(mem: &M, o: Obj) -> Op {
    let at = o.0 + OP;
    Op {
        what: mem.read(at),
        first: mem.read(at + 8),
        end: mem.read(at + 16),
        cursor_obj: mem.read(at + 24),
        cursor_map: mem.read(at + 32),
        cursor_at: mem.read(at + 40),
        arg: mem.read(at + 48),
        result: [mem.read(at + 56), mem.read(at + 64)],
    }
}

/// Writes the object's op record.
pub fn set_op<M: PhysWords>(mem: &mut M, o: Obj, op: &Op) {
    let at = o.0 + OP;
    for (i, w) in [
        op.what,
        op.first,
        op.end,
        op.cursor_obj,
        op.cursor_map,
        op.cursor_at,
        op.arg,
        op.result[0],
        op.result[1],
    ]
    .into_iter()
    .enumerate()
    {
        mem.write(at + 8 * i as u64, w);
    }
}

/// Raises or lowers the count of resident pages the object owns.
pub(crate) fn add_resident<M: PhysWords>(mem: &mut M, o: Obj, up: bool) {
    let n = mem.read(o.0 + RESIDENT);
    mem.write(o.0 + RESIDENT, if up { n + 1 } else { n.saturating_sub(1) });
}

/// Makes the record at `o`, which retype left zero, an object of `kind`
/// and `size` pages, of `job` (ADR 0057, rule 1): before its capability is
/// handed out. `size` was checked ([`crate::args::object_size`]).
pub fn create<M: PhysWords>(mem: &mut M, o: Obj, kind: Kind, size: u64, job: Job) {
    write(mem, o, &ObjRec::new(kind, size, job));
}

/// Makes the record at `o` a boot memory object (kernel specification,
/// "What the root server receives"): `pages` resident pages from `base`,
/// of no job, never paged and never destroyed. `flags` says whether it is
/// immutable, outside the direct map or non-cacheable. It never makes the
/// library's object: only [`create_library`] does.
pub fn create_boot<M: PhysWords>(mem: &mut M, o: Obj, base: u64, pages: u64, flags: Flags) {
    let mut r = ObjRec::new(Kind::Contiguous, pages, Job::NONE);
    r.flags = Flags {
        kind: Kind::Contiguous,
        boot: true,
        library: false,
        ..flags
    };
    r.param = base;
    // Every page is resident, so MO_INFO reports them all.
    r.resident = pages;
    write(mem, o, &r);
}

/// Makes the record at `o` the kernel interface library's boot object
/// (ADR 0059, rule 3; kernel specification, "The kernel interface
/// library"): a boot object of `pages` resident pages from `base`,
/// immutable, carrying [`Flags::library`], whose code segment is
/// `code_pages` pages from page `code_first`. Only the kernel's boot makes
/// it, once.
pub fn create_library<M: PhysWords>(
    mem: &mut M,
    o: Obj,
    base: u64,
    pages: u64,
    code_first: u64,
    code_pages: u64,
) {
    debug_assert!(code_pages != 0 && code_first + code_pages <= pages);
    let mut r = ObjRec::new(Kind::Contiguous, pages, Job::NONE);
    r.flags = Flags {
        boot: true,
        immutable: true,
        library: true,
        ..Flags::of(Kind::Contiguous)
    };
    r.param = base;
    r.resident = pages;
    write(mem, o, &r);
    mem.write(o.0 + CODE, code_first);
    mem.write(o.0 + CODE + 8, code_pages);
}

/// The library's code segment, its first page and its length in pages, if
/// `o` is the library's object ([`create_library`]).
pub fn library_code<M: PhysWords>(mem: &M, o: Obj) -> Option<(u64, u64)> {
    let f = Flags::decode(mem.read(o.0 + FLAGS))?;
    f.library
        .then(|| (mem.read(o.0 + CODE), mem.read(o.0 + CODE + 8)))
}

/// Why [`anonymous_page`] has no frame for a page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PageError {
    /// The job has no free page for the frame.
    NoFrame,
    /// The job has no free page for the index nodes the entry needs.
    NoNodes,
    /// The page is shared, pending, or read through: the fault path's
    /// copy-on-write or page request, not a zero-fill.
    NotOwned,
}

/// The frame that holds page `page` of an anonymous object, taking a
/// zeroed one from the object's job if it has none (ADR 0057, rule 1):
/// what a fault on an absent page of an object that reads through to no
/// root does. A job with no free memory changes nothing (K51).
pub fn anonymous_page<S: Records>(
    s: &mut S,
    o: Obj,
    job: Job,
    page: u64,
) -> Result<u64, PageError> {
    let mut root = index_root(s, o);
    match index::lookup(s, &root, page) {
        Entry::Resident { frame, .. } => Ok(frame),
        Entry::Absent => {
            let frame = job::take_frame(s, job).ok_or(PageError::NoFrame)?;
            let e = Entry::Resident {
                frame,
                dirty: false,
                accessed: true,
                pins: 0,
            };
            if index::set(s, job, &mut root, page, e).is_err() {
                job::give_frame(s, job, frame);
                return Err(PageError::NoNodes);
            }
            set_index_root(s, o, &root);
            add_resident(s, o, true);
            Ok(frame)
        }
        Entry::Shared(_) | Entry::Pending(_) => Err(PageError::NotOwned),
    }
}

/// The resident frame of page `page` of the object, if the object holds
/// one: its own entry, a page it shares with a snapshot clone, or for a
/// contiguous object the page at its base. A clone's page it reads through
/// from its root is its root's ([`page_frame`]). Whether a page is resident
/// is the object's to say, never the page tables' (kernel specification,
/// "Access to user memory").
pub fn resident_frame<M: PhysWords>(mem: &M, r: &ObjRec, page: u64) -> Option<u64> {
    if page >= r.size {
        return None;
    }
    match r.flags.kind {
        Kind::Contiguous => Some(r.param + page * PAGE_SIZE),
        Kind::Anonymous | Kind::PagerBacked => match index::lookup(mem, &r.index, page) {
            Entry::Resident { frame, .. } => Some(frame),
            Entry::Shared(sh) => Some(crate::share::read(mem, crate::Share(sh)).frame),
            _ => None,
        },
    }
}

/// Where page `page` of the object `r` is held: by the object itself, or
/// for a page a clone hasn't written, by its read-through root (ADR 0057,
/// rule 4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Held {
    /// The object's own entry: owned, shared or pending.
    Own(Entry),
    /// Not held by the object, which reads through to its root `root`, at
    /// page `page` there, whose entry is `entry` (absent for a contiguous
    /// root's page is never the case: its pages are all resident).
    Root { root: Obj, page: u64, entry: Entry },
    /// Not held, and the object's root is destroyed (K46), or destroyed
    /// for it alone: its read-through is cut (K78).
    RootDestroyed,
    /// Not held, and the object reads through to nothing: a zero page.
    Absent,
}

/// Where page `page` of the object `r` is held ([`Held`]). A contiguous
/// root's page is [`Entry::Resident`] at its base.
pub fn held<M: PhysWords>(mem: &M, r: &ObjRec, page: u64) -> Held {
    if r.flags.kind == Kind::Contiguous {
        return Held::Own(Entry::Resident {
            frame: r.param + page * PAGE_SIZE,
            dirty: false,
            accessed: true,
            pins: 0,
        });
    }
    let e = index::lookup(mem, &r.index, page);
    if !e.is_absent() {
        return Held::Own(e);
    }
    if r.flags.root_destroyed {
        return Held::RootDestroyed;
    }
    if r.root == 0 {
        return Held::Absent;
    }
    let root = Obj(r.root);
    let page = r.root_offset + page;
    match read(mem, root) {
        Some(rr) if rr.flags.destroyed => Held::RootDestroyed,
        Some(rr) if rr.flags.kind == Kind::Contiguous => Held::Root {
            root,
            page,
            entry: Entry::Resident {
                frame: rr.param + page * PAGE_SIZE,
                dirty: false,
                accessed: true,
                pins: 0,
            },
        },
        Some(rr) => Held::Root {
            root,
            page,
            entry: index::lookup(mem, &rr.index, page),
        },
        None => Held::RootDestroyed,
    }
}

/// The frame page `page` of the object `r` reads, wherever it is held: its
/// own, a shared one, or its root's. `None` if it isn't resident.
pub fn page_frame<M: PhysWords>(mem: &M, r: &ObjRec, page: u64) -> Option<u64> {
    if page >= r.size {
        return None;
    }
    match held(mem, r, page) {
        Held::Own(Entry::Resident { frame, .. }) => Some(frame),
        Held::Own(Entry::Shared(sh)) => Some(crate::share::read(mem, crate::Share(sh)).frame),
        Held::Root {
            entry: Entry::Resident { frame, .. },
            ..
        } => Some(frame),
        _ => None,
    }
}

/// One step of a memory object's drain, once its last capability is gone
/// ([`crate::destroy::drain_step`]). Returns true when nothing is left, and
/// the zombie may clear its slots.
pub fn drain_step<S: crate::store::VmStore>(s: &mut S, o: Obj) -> bool {
    crate::destroy::drain_step(s, o)
}

/// Whether an operation may act on the object: [`crate::Status::ObjectDestroyed`]
/// once its drain has begun, [`crate::Status::Busy`] while a Clone still
/// makes it (K30). Every operation on a memory-object or pager capability
/// asks first; Clone's continuation is the one exception.
pub const fn live(r: &ObjRec) -> Result<(), crate::Status> {
    if r.flags.destroyed {
        Err(crate::Status::ObjectDestroyed)
    } else if r.flags.being_made {
        Err(crate::Status::Busy)
    } else {
        Ok(())
    }
}
