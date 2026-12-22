// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The log ring's calls (`aspis.kernel.log_ring`; ADR 0042, rule 5;
//! kernel specification, "The log ring"; module docs of
//! `crate::log_ring`), with the ring's capability in x0. `read` and `wait`
//! need its read right, and `write` its write right.
//!
//! **read** (0x1001) reads one record, by ring position, in O(1). The
//! decision is `klog::Ring::read`'s (`crate::log::read`), which a seeded
//! model of writers and lagging readers tests on the host, through
//! `aspis-rt`'s stream reader (`crates/klog/tests/model.rs`):
//!
//! - x1 the position to read from, if x3 is 1; with x3 0, the oldest
//!   record the ring holds, and x1 must be 0 ("invalid argument" else). A
//!   position before the oldest reads the oldest, and reports that
//!   records were lost, unless only a pad lay between them: a reader that
//!   read a lap's last record holds the position of the pad after it, and
//!   a writer may drop that pad while the next lap's first record stays
//!   (`klog::Ring::dropped_pad`). One past the head is "invalid
//!   argument". A pad at the position is skipped, at most one, since past
//!   it the next lap starts with a record or the head.
//! - x2 the offset in the record's text to write from, for a text longer
//!   than the buffer's room (below). An offset past the text's end writes
//!   the record with none of its text: a reader reads a record's later
//!   pieces from the position it read the first from, and if a writer
//!   overwrote the record in between, the read starts at the oldest record
//!   instead, which may be shorter: positions are never reused
//!   (`klog`, "Positions"), and its prefix, or its position or loss flag,
//!   tells the reader to start again.
//! - Results: x1 the record's end position, the position to read next, its
//!   resume token, or with no record the position to read again; x2 the
//!   octets of text written; x3 the text's whole length; x4 1 if a record
//!   was written, 0 if none is there yet; x5 1 if records before it were
//!   lost.
//!
//! The record goes into the caller's IPC buffer, from its buffer words on
//! (`kipc::msg::buffer::BUFFER_WORDS`), in the interface's `log_record`
//! layout, little-endian words (`idl_rt::kernel`; `klog::encode`): the
//! sequence number, the ticks, the level and the core, a word each; the
//! tag, a length word and its octets padded to a word; then the text's
//! length word, its whole length, and its octets from x2's offset, as many
//! as the message area's room holds, padded to a word. A reader puts the
//! pieces together, each after the same prefix, and decodes the whole. A
//! caller with no IPC buffer is refused "invalid argument".
//!
//! A position that isn't a record's start reads whatever the ring holds
//! there, bounded by the ring and the record's lengths, or is refused
//! "invalid argument" (`klog::Ring::read_at`): it harms only the caller's
//! own read.
//!
//! **wait** (0x1002) waits on the ring's event count until it reaches x1
//! plus one, saturating, or until the deadline in x7, as an eventcount
//! wait does (ADR 0053): x1 the count on return.
//!
//! **write** (0x1003; C19a; ADR 0042, rules 2, 3 and 5) adds one record for
//! the caller: x1 its level, and in the IPC buffer, from its buffer words
//! on, the text's length word, then its octets, as
//! `address_space/write_memory` takes its own (`crate::vm::debug`). In
//! order:
//!
//! 1. The capability is the ring's, with the write right.
//! 2. The caller has an IPC buffer, and the level is below `panic`, which
//!    only the kernel writes.
//! 3. The length is read once, and the text copied out of the buffer, once:
//!    another thread can write the buffer meanwhile, so everything after
//!    this looks at the kernel's copy only.
//! 4. The copy is a user record's text (`klog::user_text`): 1 to 512 octets
//!    of UTF-8 with no control character, so it is one line.
//! 5. The badge's bucket has room for the record (`klog::limit`), else the
//!    call is "busy": it never waits. Copies of one badge share a bucket.
//! 6. The record is written, tagged with the capability's badge
//!    (`klog::user_tag`), and shown on the UART as the kernel's own are, but
//!    never on the framebuffer (`crate::log::user`).
//!
//! What fails in steps 2 to 4 is "invalid argument". A call that is refused
//! writes nothing, and takes nothing from its bucket.

use super::results;
use crate::ipc::endpoint::set_status;
use crate::log::Level;
use crate::sched::object::Tcb;
use kcap::cap::Cap;
use kcap::rights::Rights;
use kipc::msg::{self, Status};

/// The octets of the message area a record may fill: the 960-octet
/// message area less its first 32, which mirror registers (K28), as for
/// every buffer-borne value (`idl::kernel::BUFFER_ROOM`).
const ROOM: u64 = msg::buffer::USER_DATA - msg::buffer::BUFFER_WORDS;

// A user record's text and its length word fit there.
const _: () = assert!(msg::WORD + klog::MAX_USER_TEXT as u64 <= ROOM);

/// Checks that the capability at `addr` is the log ring's, with the right
/// `need`. Returns its badge.
fn ring(t: Tcb, addr: u64, need: Rights) -> Result<u64, Status> {
    match crate::ipc::syscall::lookup(t, addr)?.1 {
        Cap::LogRing { rights, badge } if rights.contains(need) => Ok(badge),
        Cap::LogRing { .. } => Err(Status::MissingRight),
        _ => Err(Status::WrongKind),
    }
}

/// The page of `t`'s IPC buffer: "invalid argument" without one.
fn buffer_page(t: Tcb) -> Result<u64, Status> {
    match crate::ipc::object::ipc(t).buf_pa {
        0 => Err(Status::InvalidArgument),
        pa => Ok(pa),
    }
}

/// `log_ring/read` (module docs).
pub fn read(t: Tcb, x: &[u64; 8]) {
    let r = (|| {
        ring(t, x[0], Rights::READ)?;
        let pa = buffer_page(t)?;
        let after = match x[3] {
            0 if x[1] != 0 => return Err(Status::InvalidArgument),
            0 => None,
            1 => Some(x[1]),
            _ => return Err(Status::InvalidArgument),
        };
        // Word i of the record's layout, at word i of the buffer words.
        let put = |i: usize, v: u64| {
            crate::ipc::buffer::write_word(pa, msg::buffer::BUFFER_WORDS + i as u64 * msg::WORD, v)
        };
        let piece = crate::log::read(after, x[2], ROOM as usize, put)
            .map_err(|crate::log::Invalid| Status::InvalidArgument)?;
        if piece.present {
            crate::ipc::buffer::written(t);
        }
        Ok(piece.words())
    })();
    results(t, r);
}

/// `log_ring/wait` (module docs).
pub fn wait(t: Tcb, x: &[u64; 8]) {
    match ring(t, x[0], Rights::READ) {
        Ok(_) => {
            let target = x[1].saturating_add(1);
            let e = crate::log_ring::eventcount();
            let _ = crate::ipc::eventcount::wait(t, e, Rights::READ, target, x[7]);
        }
        Err(s) => set_status(t, s),
    }
}

/// `log_ring/write` (module docs).
pub fn write(t: Tcb, x: &[u64; 8]) {
    let r = (|| {
        let badge = ring(t, x[0], Rights::WRITE)?;
        let pa = buffer_page(t)?;
        if x[1] >= Level::Panic as u64 {
            return Err(Status::InvalidArgument);
        }
        // Below `panic`, so the cast is exact.
        let level = Level::from_u8(x[1] as u8);
        let length = crate::ipc::buffer::read_word(pa, msg::buffer::BUFFER_WORDS);
        let mut copy = [0u8; klog::MAX_USER_TEXT];
        let octets = usize::try_from(length)
            .ok()
            .and_then(|n| copy.get_mut(..n))
            .ok_or(Status::InvalidArgument)?;
        for (i, chunk) in octets.chunks_mut(msg::WORD as usize).enumerate() {
            let off = msg::buffer::BUFFER_WORDS + (1 + i as u64) * msg::WORD;
            let w = crate::ipc::buffer::read_word(pa, off).to_le_bytes();
            chunk.copy_from_slice(&w[..chunk.len()]);
        }
        let text = klog::user_text(octets).ok_or(Status::InvalidArgument)?;
        crate::log::user(level, badge, text).map_err(|klog::limit::Busy| Status::Busy)
    })();
    set_status(t, r.err().unwrap_or(Status::Ok));
}
