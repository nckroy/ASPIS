// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The messages the kernel sends: faults to a thread's fault handler, page
//! requests to a pager (C15) and memory requests to a job's memory
//! endpoint (C16; ADR 0056, rules 1 to 3; ADR 0057, rule 6; ADR 0058,
//! rule 6; ADR 0064, rule 9; docs/design/call-language.md, "Messages the
//! kernel sends"; kernel specification, "Fault delivery", "The pager
//! protocol" and "Memory requests and reclaim").
//!
//! Each is a request of a `[local]` interface written in the IDL,
//! `aspis.kernel.fault/1` (`interfaces/aspis/kernel/fault/v1.idl`),
//! `aspis.kernel.pager/1` (`interfaces/aspis/kernel/pager/v1.idl`) or
//! `aspis.kernel.memory_request/1`
//! (`interfaces/aspis/kernel/memory_request/v1.idl`), and its body is
//! encoded by that interface's generated binding, from
//! `aspis-interfaces`, so the kernel's messages and every handler's
//! decoder come from one source (ADR 0059, rule 2). The bindings build
//! `no_std`, without `alloc` and without `unsafe`, so the kernel calls them
//! directly; there are no hand encoders.
//!
//! **The message.** The common call header, 32 octets: word 0 (version 1,
//! type request, flags 0, the method, 4 header words), a deadline of 0 and
//! an all-zero request ID. Then the method's request struct, which the
//! kernel copies into the receiver's IPC buffer as octets. The kernel puts
//! the first 32 octets in the receiver's x2 to x5 as big-endian words, as
//! every message's register words travel, so the receiver sees one octet
//! string ([`register_words`]). The message carries no capabilities, label
//! 0, and its exact length in octets. Handlers read it tolerantly,
//! skipping tail fields they don't know (kernel specification K76).
//!
//! This crate is apart from `kipc` so that the crates whose traces TLC
//! checks (ksched, kipc, kvm, kcap, kmem) don't depend on the IDL's crates:
//! an interface's change then doesn't run the TLC job. It is `no_std`,
//! forbids `unsafe`, allocates nothing, and never panics.

#![no_std]
#![forbid(unsafe_code)]
#![deny(
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::unreachable
)]

use aspis_interfaces::aspis::kernel::fault::v1 as fault_v1;
use aspis_interfaces::aspis::kernel::memory_request::v1 as memory_v1;
use aspis_interfaces::aspis::kernel::pager::v1 as pager_v1;
use idl_rt::view::Unknown;
use idl_rt::wire::{DecodeCx, EncodeCx, Mode, Reader, Writer, decode_all};

/// The longest message, in octets (ADR 0054, rule 3).
pub const MAX_LEN: usize = 960;
/// The call header's octets: four words, which travel in registers.
pub const HEADER: usize = 32;
/// The protocol version in word 0.
pub const VERSION: u8 = 1;
/// The message type in word 0: a request.
pub const TYPE_REQUEST: u8 = 1;
/// The header's length in words: an IPC request's four.
pub const HEADER_WORDS: u8 = 4;

/// Word 0 of a kernel-sent request for `method`, as a register value:
/// `version << 56 | type << 48 | flags << 32 | method << 16 | header_words
/// << 8`, flags 0 (call-language note, "Word 0").
pub const fn word0(method: u16) -> u64 {
    (VERSION as u64) << 56
        | (TYPE_REQUEST as u64) << 48
        | (method as u64) << 16
        | (HEADER_WORDS as u64) << 8
}

/// The first 32 octets of a message as the four register words, x2 to x5:
/// each the big-endian reading of its octets.
pub fn register_words(msg: &[u8; MAX_LEN]) -> [u64; 4] {
    let mut w = [0u64; 4];
    for (i, x) in w.iter_mut().enumerate() {
        let mut o = [0u8; 8];
        o.copy_from_slice(&msg[i * 8..i * 8 + 8]);
        *x = u64::from_be_bytes(o);
    }
    w
}

/// Whether `FAR_EL1` holds the address of the exception `esr` describes:
/// only on an instruction or data abort whose `ISS.FnV` (bit 10) is clear,
/// a PC alignment fault and a watchpoint. Otherwise the Arm ARM makes it
/// UNKNOWN, and a core keeps the address of the last abort it took, which
/// may be another job's, so the message leaves it out (kernel
/// specification K49).
pub const fn far_defined(esr: u64) -> bool {
    const FNV: u64 = 1 << 10;
    // EC is bits 31:26; bits 55:32 are ISS2, which features such as
    // FEAT_LS64 and FEAT_GCS fill.
    match exception_class(esr) {
        // Instruction and data aborts from a lower exception level.
        0x20 | 0x24 => esr & FNV == 0,
        // A PC alignment fault, and a watchpoint from a lower level.
        0x22 | 0x34 => true,
        _ => false,
    }
}

/// The exception class of a syndrome: `ESR_EL1.EC`.
pub const fn exception_class(esr: u64) -> u8 {
    ((esr >> 26) & 0x3f) as u8
}

/// The instruction-specific syndrome: `ESR_EL1.ISS`, 25 bits.
pub const fn iss(esr: u64) -> u32 {
    (esr & 0x1ff_ffff) as u32
}

/// The access an abort's syndrome describes: an instruction abort is an
/// execute, a data abort a write when `ISS.WnR` (bit 6) is set and
/// `ISS.CM` (bit 8) is clear, and a read otherwise: a cache maintenance
/// instruction's abort reports WnR set, but reads (Arm ARM, ISS encoding
/// for a data abort). The kernel's fault path decides with this decoder
/// too.
pub const fn access_of(esr: u64) -> Access {
    match exception_class(esr) {
        0x20 | 0x21 => Access::Execute,
        _ if esr & 1 << 6 != 0 && esr & 1 << 8 == 0 => Access::Write,
        _ => Access::Read,
    }
}

/// What every fault carries (K49): the program counter, the raw
/// `ESR_EL1`, and `FAR_EL1` where the architecture defines it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Site {
    pub pc: u64,
    pub esr: u64,
    pub far: Option<u64>,
}

impl Site {
    /// The site of a fault at `pc` with syndrome `esr`, whose `FAR_EL1` was
    /// `far`: kept only where [`far_defined`] says it holds this
    /// exception's address.
    pub const fn new(pc: u64, esr: u64, far: u64) -> Site {
        Site {
            pc,
            esr,
            far: if far_defined(esr) { Some(far) } else { None },
        }
    }
}

/// The access that faulted, in a fault or a page request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Access {
    Read = 1,
    Write = 2,
    Execute = 3,
}

/// What a capability fault found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum CapProblem {
    Empty = 1,
    WrongKind = 2,
    MissingRight = 3,
}

/// Why a page-deadline fault ended the wait (ADR 0056, rule 4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum DeadlineCause {
    TimedOut = 1,
    Canceled = 2,
}

/// What a memory fault's memory was for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum MemoryNeed {
    Frame = 1,
    KernelMemory = 2,
}

/// Why a memory fault's memory couldn't be had (ADR 0058, rules 6 and 7;
/// kernel specification K51, "Memory requests and reclaim"): the memory
/// server refused, with a limit binding when it received the request (the
/// paying job's or an ancestor's) or none; the paying job is ending, which
/// is "refused" with no request sent; the wait timed out or was canceled;
/// or no request was sent, the paying job having no memory endpoint, or
/// the memory being a boot object's, which no job's record covers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum MemoryCause {
    AtLimit = 1,
    Refused = 2,
    TimedOut = 3,
    Canceled = 4,
    NoRequest = 5,
}

/// The kind of a debug event (ADR 0061, rule 3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum DebugEvent {
    Breakpoint = 1,
    Watchpoint = 2,
    SingleStep = 3,
}

/// An error key: the interface, its major and a code, 36 octets (ADR
/// 0065, rules 1 and 2): `aspis.rpc`'s `error_key`. A pager's Fail carries
/// one, and the page-unavailable fault hands it on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Key {
    pub interface: [u8; 32],
    pub major: u16,
    /// Never 0.
    pub code: u16,
}

impl Key {
    /// The key's octets.
    pub const LEN: usize = 36;
    /// The code of `aspis.kernel.fault/1!original_destroyed`.
    pub const ORIGINAL_DESTROYED_CODE: u16 = 1;
    /// The code of `aspis.kernel.fault/1!no_pager`.
    pub const NO_PAGER_CODE: u16 = 2;
    /// A clone read a page through to a destroyed pager-backed original
    /// (kernel specification K46).
    pub const ORIGINAL_DESTROYED: Key = Key::kernel(Key::ORIGINAL_DESTROYED_CODE);
    /// The page's object has no pager endpoint any more.
    pub const NO_PAGER: Key = Key::kernel(Key::NO_PAGER_CODE);

    /// One of the kernel's own keys, an error of `aspis.kernel.fault/1`.
    pub const fn kernel(code: u16) -> Key {
        Key {
            interface: fault_v1::ID,
            major: fault_v1::MAJOR,
            code,
        }
    }

    /// Whether the key names an error of `aspis.kernel.fault`, any major:
    /// a pager's Fail may not forge the kernel's keys (C15).
    pub fn is_kernels(&self) -> bool {
        self.interface == fault_v1::ID
    }

    /// The key in its wire form: the interface's 32 octets, then the major
    /// and the code, big-endian.
    pub fn to_octets(&self) -> [u8; Key::LEN] {
        let mut o = [0u8; Key::LEN];
        o[..32].copy_from_slice(&self.interface);
        o[32..34].copy_from_slice(&self.major.to_be_bytes());
        o[34..].copy_from_slice(&self.code.to_be_bytes());
        o
    }

    /// The key whose wire form is `o`, or `None` if its code is 0.
    pub fn from_octets(o: &[u8; Key::LEN]) -> Option<Key> {
        let mut interface = [0u8; 32];
        interface.copy_from_slice(&o[..32]);
        let major = u16::from_be_bytes([o[32], o[33]]);
        let code = u16::from_be_bytes([o[34], o[35]]);
        (code != 0).then_some(Key {
            interface,
            major,
            code,
        })
    }
}

/// A fault, with what its kind adds (kernel specification, "Fault
/// delivery"). Each is a method of `aspis.kernel.fault/1`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    Capability {
        address: u64,
        problem: CapProblem,
    },
    Unmapped {
        address: u64,
        access: Access,
    },
    /// `badge` is the memory object's.
    PageUnavailable {
        address: u64,
        badge: u64,
        key: Key,
    },
    /// `badge` is the memory object's.
    PageDeadline {
        address: u64,
        badge: u64,
        cause: DeadlineCause,
    },
    Memory {
        address: u64,
        need: MemoryNeed,
        cause: MemoryCause,
    },
    UserException {
        class: u8,
        iss: u32,
    },
    UnknownSyscall {
        number: u64,
    },
    /// `badge` is the scheduling context's; `used` the time it used, in
    /// counts of the virtual count, since `aspis.kernel.sched_context`'s
    /// `consumed` or the last timeout fault read it, as seL4 MCS's
    /// `consumed` is: the delivery resets that count (C17a).
    Timeout {
        badge: u64,
        used: u64,
    },
    ContextWithdrawn {
        badge: u64,
    },
    Debug {
        event: DebugEvent,
        address: u64,
    },
}

impl Fault {
    /// The method number: the fault's kind (ADR 0056, rule 3).
    pub const fn method(&self) -> u16 {
        use fault_v1::methods as m;
        match self {
            Fault::Capability { .. } => m::capability::NUMBER,
            Fault::Unmapped { .. } => m::unmapped::NUMBER,
            Fault::PageUnavailable { .. } => m::page_unavailable::NUMBER,
            Fault::PageDeadline { .. } => m::page_deadline::NUMBER,
            Fault::Memory { .. } => m::memory::NUMBER,
            Fault::UserException { .. } => m::user_exception::NUMBER,
            Fault::UnknownSyscall { .. } => m::unknown_syscall::NUMBER,
            Fault::Timeout { .. } => m::timeout::NUMBER,
            Fault::ContextWithdrawn { .. } => m::context_withdrawn::NUMBER,
            Fault::Debug { .. } => m::debug::NUMBER,
        }
    }
}

/// A page request's fields (ADR 0057, rule 6): the page's offset in the
/// object in octets, the pages the kernel suggests supplying from it, and
/// the access that faulted. The badge is the message's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PageRequest {
    pub offset: u64,
    pub length: u32,
    pub access: Access,
}

/// What a memory request's pages are for: `aspis.kernel.memory_request/1`'s
/// `memory_use`. A fault's `memory_need` says "kernel memory" for both a
/// kernel record and a table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum MemoryUse {
    Frame = 1,
    KernelRecord = 2,
    Table = 3,
}

/// A memory request's fields (ADR 0058, rule 6; kernel specification K51
/// and K54): its sequence number, which the answer names; the pages the
/// paying job's faults need; what the first needs them for; and the job
/// whose limit binds: the badge of its memory endpoint's copy, 0 for
/// none, and its generations up from the paying job, [`NO_LIMIT`] when no
/// limit binds. The badge is the message's: the paying job's memory
/// endpoint copy's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemoryRequest {
    pub seq: u32,
    pub pages: u32,
    pub usage: MemoryUse,
    pub limit_badge: u64,
    pub limit_up: u8,
}

/// `limit_up` when no job's limit binds: `no_limit`.
pub const NO_LIMIT: u8 = memory_v1::consts::NO_LIMIT;

/// The interface ID of `aspis.kernel.fault`, which the kernel's own error
/// keys name, and which a pager's Fail may not name (kernel specification
/// K74).
pub const FAULT_INTERFACE: [u8; 32] = fault_v1::ID;

/// The most pages a page request suggests: `max_suggested`.
pub const MAX_SUGGESTED: u32 = pager_v1::consts::MAX_SUGGESTED;

/// Writes the header for `method` into `out`.
fn header(out: &mut [u8; MAX_LEN], method: u16) {
    out[..8].copy_from_slice(&word0(method).to_be_bytes());
    // The deadline, 0, and the request ID, all zero: only the kernel sends
    // a request whose ID is all zero.
    out[8..HEADER].fill(0);
}

/// Writes the message for the fault `f` at `site` into `out`, and returns
/// its length in octets. Every fault's body fits, so the encoding never
/// fails; were it to, as for a key whose code is 0, which no caller makes,
/// the message is the header alone, and the handler's decoder refuses it.
pub fn fault(site: &Site, f: &Fault, out: &mut [u8; MAX_LEN]) -> usize {
    header(out, f.method());
    let (_, body) = out.split_at_mut(HEADER);
    let mut w = Writer::new(body);
    match encode_fault(site, f, &mut w) {
        Ok(()) => HEADER + w.len(),
        Err(_) => HEADER,
    }
}

fn encode_fault(
    site: &Site,
    f: &Fault,
    w: &mut Writer<'_>,
) -> Result<(), idl_rt::wire::EncodeError> {
    use fault_v1::methods as m;
    use fault_v1::types as t;
    let cx = EncodeCx::ANY;
    let site = t::Site {
        pc: site.pc,
        esr: site.esr,
        far: site.far,
    };
    let none = Unknown::default;
    match *f {
        Fault::Capability { address, problem } => m::capability::Request {
            site,
            address,
            problem: t::CapProblem(problem as u8),
            unknown_: none(),
        }
        .encode(w, &cx),
        Fault::Unmapped { address, access } => m::unmapped::Request {
            site,
            address,
            access: t::Access(access as u8),
            unknown_: none(),
        }
        .encode(w, &cx),
        Fault::PageUnavailable {
            address,
            badge,
            key,
        } => m::page_unavailable::Request {
            site,
            address,
            badge,
            key: t::u1::ErrorKey {
                interface: key.interface,
                major: key.major,
                code: key.code,
            },
            unknown_: none(),
        }
        .encode(w, &cx),
        Fault::PageDeadline {
            address,
            badge,
            cause,
        } => m::page_deadline::Request {
            site,
            address,
            badge,
            cause: t::DeadlineCause(cause as u8),
            unknown_: none(),
        }
        .encode(w, &cx),
        Fault::Memory {
            address,
            need,
            cause,
        } => m::memory::Request {
            site,
            address,
            need: t::MemoryNeed(need as u8),
            cause: t::MemoryCause(cause as u8),
            unknown_: none(),
        }
        .encode(w, &cx),
        Fault::UserException { class, iss } => m::user_exception::Request {
            site,
            class,
            iss,
            unknown_: none(),
        }
        .encode(w, &cx),
        Fault::UnknownSyscall { number } => m::unknown_syscall::Request {
            site,
            number,
            unknown_: none(),
        }
        .encode(w, &cx),
        Fault::Timeout { badge, used } => m::timeout::Request {
            site,
            badge,
            used,
            unknown_: none(),
        }
        .encode(w, &cx),
        Fault::ContextWithdrawn { badge } => m::context_withdrawn::Request {
            site,
            badge,
            unknown_: none(),
        }
        .encode(w, &cx),
        Fault::Debug { event, address } => m::debug::Request {
            site,
            event: t::DebugEvent(event as u8),
            address,
            unknown_: none(),
        }
        .encode(w, &cx),
    }
}

/// Writes the page request `p` into `out`, and returns its length in
/// octets. It never fails.
pub fn page_request(p: &PageRequest, out: &mut [u8; MAX_LEN]) -> usize {
    use pager_v1::methods::page_request as m;
    header(out, m::NUMBER);
    let (_, body) = out.split_at_mut(HEADER);
    let mut w = Writer::new(body);
    let req = m::Request {
        offset: p.offset,
        length: p.length,
        access: pager_v1::types::Access(p.access as u8),
        unknown_: Unknown::default(),
    };
    match req.encode(&mut w, &EncodeCx::ANY) {
        Ok(()) => HEADER + w.len(),
        Err(_) => HEADER,
    }
}

/// Writes the memory request `r` into `out`, and returns its length in
/// octets. It never fails.
pub fn memory_request(r: &MemoryRequest, out: &mut [u8; MAX_LEN]) -> usize {
    use memory_v1::methods::memory_request as m;
    header(out, m::NUMBER);
    let (_, body) = out.split_at_mut(HEADER);
    let mut w = Writer::new(body);
    let req = m::Request {
        seq: r.seq,
        pages: r.pages,
        r#use: memory_v1::types::MemoryUse(r.usage as u8),
        limit_badge: r.limit_badge,
        limit_up: r.limit_up,
        unknown_: Unknown::default(),
    };
    match req.encode(&mut w, &EncodeCx::ANY) {
        Ok(()) => HEADER + w.len(),
        Err(_) => HEADER,
    }
}

/// The method of a kernel-sent request: its header is the kernel's
/// (version 1, a request, flags 0, 4 header words, deadline 0, an all-zero
/// request ID), or `None`.
pub fn method_of(msg: &[u8]) -> Option<u16> {
    let h = msg.get(..HEADER)?;
    let mut w0 = [0u8; 8];
    w0.copy_from_slice(&h[..8]);
    let w0 = u64::from_be_bytes(w0);
    let method = (w0 >> 16) as u16;
    (w0 == word0(method) && h[8..].iter().all(|&b| b == 0) && method != 0).then_some(method)
}

fn access(v: u8) -> Option<Access> {
    Some(match v {
        1 => Access::Read,
        2 => Access::Write,
        3 => Access::Execute,
        _ => return None,
    })
}

/// Decodes a fault message, as a handler's generated decoder reads it,
/// tolerantly: the kernel's tests and test handlers read faults through
/// this. `None` if it isn't a fault the kernel sends, or holds a value this
/// crate doesn't know.
pub fn decode_fault(msg: &[u8]) -> Option<(Site, Fault)> {
    use fault_v1::methods as m;
    let method = method_of(msg)?;
    let body = msg.get(HEADER..)?;
    let mut cx = DecodeCx::new(fault_v1::MINOR, Mode::Tolerant, 0);
    macro_rules! read {
        ($m:ident) => {
            decode_all(body, &mut cx, |r: &mut Reader<'_>, cx| {
                m::$m::Request::decode(r, cx)
            })
            .ok()?
        };
    }
    let site_of = |s: &fault_v1::types::Site| Site {
        pc: s.pc,
        esr: s.esr,
        far: s.far,
    };
    Some(match method {
        m::capability::NUMBER => {
            let r = read!(capability);
            let problem = match r.problem.0 {
                1 => CapProblem::Empty,
                2 => CapProblem::WrongKind,
                3 => CapProblem::MissingRight,
                _ => return None,
            };
            (
                site_of(&r.site),
                Fault::Capability {
                    address: r.address,
                    problem,
                },
            )
        }
        m::unmapped::NUMBER => {
            let r = read!(unmapped);
            (
                site_of(&r.site),
                Fault::Unmapped {
                    address: r.address,
                    access: access(r.access.0)?,
                },
            )
        }
        m::page_unavailable::NUMBER => {
            let r = read!(page_unavailable);
            (
                site_of(&r.site),
                Fault::PageUnavailable {
                    address: r.address,
                    badge: r.badge,
                    key: Key {
                        interface: r.key.interface,
                        major: r.key.major,
                        code: r.key.code,
                    },
                },
            )
        }
        m::page_deadline::NUMBER => {
            let r = read!(page_deadline);
            let cause = match r.cause.0 {
                1 => DeadlineCause::TimedOut,
                2 => DeadlineCause::Canceled,
                _ => return None,
            };
            (
                site_of(&r.site),
                Fault::PageDeadline {
                    address: r.address,
                    badge: r.badge,
                    cause,
                },
            )
        }
        m::memory::NUMBER => {
            let r = read!(memory);
            let need = match r.need.0 {
                1 => MemoryNeed::Frame,
                2 => MemoryNeed::KernelMemory,
                _ => return None,
            };
            let cause = match r.cause.0 {
                1 => MemoryCause::AtLimit,
                2 => MemoryCause::Refused,
                3 => MemoryCause::TimedOut,
                4 => MemoryCause::Canceled,
                5 => MemoryCause::NoRequest,
                _ => return None,
            };
            (
                site_of(&r.site),
                Fault::Memory {
                    address: r.address,
                    need,
                    cause,
                },
            )
        }
        m::user_exception::NUMBER => {
            let r = read!(user_exception);
            (
                site_of(&r.site),
                Fault::UserException {
                    class: r.class,
                    iss: r.iss,
                },
            )
        }
        m::unknown_syscall::NUMBER => {
            let r = read!(unknown_syscall);
            (site_of(&r.site), Fault::UnknownSyscall { number: r.number })
        }
        m::timeout::NUMBER => {
            let r = read!(timeout);
            (
                site_of(&r.site),
                Fault::Timeout {
                    badge: r.badge,
                    used: r.used,
                },
            )
        }
        m::context_withdrawn::NUMBER => {
            let r = read!(context_withdrawn);
            (site_of(&r.site), Fault::ContextWithdrawn { badge: r.badge })
        }
        m::debug::NUMBER => {
            let r = read!(debug);
            let event = match r.event.0 {
                1 => DebugEvent::Breakpoint,
                2 => DebugEvent::Watchpoint,
                3 => DebugEvent::SingleStep,
                _ => return None,
            };
            (
                site_of(&r.site),
                Fault::Debug {
                    event,
                    address: r.address,
                },
            )
        }
        _ => return None,
    })
}

/// Decodes a page request, as a pager's generated decoder reads it,
/// tolerantly. `None` if it isn't one the kernel sends.
pub fn decode_page_request(msg: &[u8]) -> Option<PageRequest> {
    use pager_v1::methods::page_request as m;
    if method_of(msg)? != m::NUMBER {
        return None;
    }
    let mut cx = DecodeCx::new(pager_v1::MINOR, Mode::Tolerant, 0);
    let r = decode_all(msg.get(HEADER..)?, &mut cx, |r: &mut Reader<'_>, cx| {
        m::Request::decode(r, cx)
    })
    .ok()?;
    Some(PageRequest {
        offset: r.offset,
        length: r.length,
        access: access(r.access.0)?,
    })
}

/// Decodes a memory request, as a memory server's generated decoder reads
/// it, tolerantly. `None` if it isn't one the kernel sends, or holds a use
/// this crate doesn't know.
pub fn decode_memory_request(msg: &[u8]) -> Option<MemoryRequest> {
    use memory_v1::methods::memory_request as m;
    if method_of(msg)? != m::NUMBER {
        return None;
    }
    let mut cx = DecodeCx::new(memory_v1::MINOR, Mode::Tolerant, 0);
    let r = decode_all(msg.get(HEADER..)?, &mut cx, |r: &mut Reader<'_>, cx| {
        m::Request::decode(r, cx)
    })
    .ok()?;
    let usage = match r.r#use.0 {
        1 => MemoryUse::Frame,
        2 => MemoryUse::KernelRecord,
        3 => MemoryUse::Table,
        _ => return None,
    };
    Some(MemoryRequest {
        seq: r.seq,
        pages: r.pages,
        usage,
        limit_badge: r.limit_badge,
        limit_up: r.limit_up,
    })
}
