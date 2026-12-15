// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A debugger's reads and writes of an address space's memory (C70; ADR
//! 0061, rule 3; kernel specification, "Debugger access to threads and
//! memory", K69, K71): `aspis.kernel.address_space` 1.1's `read_memory`
//! and `write_memory`, over `kvm::debug`'s three phases.
//!
//! x0 is the address space's capability, x1 the address. The octets travel
//! in the caller's IPC buffer, from its buffer words on
//! (`kipc::msg::buffer::BUFFER_WORDS`), in the IDL's buffer layout
//! (`idl_rt::kernel`): a read's octets alone, padded with zeros to a whole
//! word, their count in x1; a write's length word, then its octets. A
//! caller with no IPC buffer is refused "invalid argument".
//!
//! - `read_memory`: x2 the length, 1 to 512. Needs the read right.
//! - `write_memory`: x2 the memory object capability rule 3's private clone
//!   of code needs, 0 for none. Needs the write right.
//!
//! The capability and its right are checked first, then the buffer, then
//! the range. A call whose first phase helps a long operation is made
//! again from its `svc` ([`crate::sched::entry::restart`]), preempted or
//! not, having copied nothing, so its restart is idempotent; it never
//! waits, and never sends a memory request.

use super::store::KStore;
use crate::ipc::endpoint::set_status;
use crate::ipc::syscall::lookup;
use crate::sched::entry::restart;
use crate::sched::object::Tcb;
use kcap::cap::Cap;
use kcap::rights::Rights;
use kipc::msg::{self, Status};
use kvm::debug::{self, MAX_LENGTH, Step};

/// The address space at `space` in `t`'s space, with `right`.
fn space_of(t: Tcb, space: u64, right: Rights) -> Result<u64, Status> {
    match lookup(t, space)?.1 {
        Cap::AddressSpace { base, rights } if rights.contains(right) => Ok(base),
        Cap::AddressSpace { .. } => Err(Status::MissingRight),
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

/// `address_space/read_memory` (0x0905): `length` octets from `va` of the
/// space at `space`, into the caller's IPC buffer, their count in x1
/// (module docs).
pub fn read_memory(t: Tcb, space: u64, va: u64, length: u64) {
    let r = (|| -> Result<Option<u64>, Status> {
        let base = space_of(t, space, Rights::READ)?;
        let pa = buffer_page(t)?;
        debug::range_ok(va, length)?;
        // At most 512, so the cast is exact.
        let n = length as usize;
        let mut out = [0u8; MAX_LENGTH];
        let step = debug::read(
            &mut KStore,
            base,
            va,
            &mut out[..n],
            &mut crate::syscall::budget(),
        )?;
        if step == Step::Helped {
            return Ok(None);
        }
        // The octets, little-endian in words, the last padded with zeros.
        for (i, chunk) in out[..n].chunks(msg::WORD as usize).enumerate() {
            let mut w = [0u8; 8];
            w[..chunk.len()].copy_from_slice(chunk);
            let off = msg::buffer::BUFFER_WORDS + i as u64 * msg::WORD;
            crate::ipc::buffer::write_word(pa, off, u64::from_le_bytes(w));
        }
        crate::ipc::buffer::written(t);
        Ok(Some(length))
    })();
    match r {
        Ok(None) => restart(t),
        Ok(Some(n)) => {
            t.with(|b| b.ctx.x[1] = n);
            set_status(t, Status::Ok);
        }
        Err(s) => set_status(t, s),
    }
}

/// `address_space/write_memory` (0x0906): the octets in the caller's IPC
/// buffer, to `va` of the space at `space`, presenting the memory object
/// capability at `memory`, 0 for none (module docs).
pub fn write_memory(t: Tcb, space: u64, va: u64, memory: u64) {
    let r = (|| -> Result<Step, Status> {
        let base = space_of(t, space, Rights::WRITE)?;
        let presented = match memory {
            0 => None,
            m => match lookup(t, m)?.1 {
                c @ Cap::MemoryObject { .. } => Some(c),
                _ => return Err(Status::WrongKind),
            },
        };
        let pa = buffer_page(t)?;
        let length = crate::ipc::buffer::read_word(pa, msg::buffer::BUFFER_WORDS);
        debug::range_ok(va, length)?;
        let n = length as usize;
        let mut data = [0u8; MAX_LENGTH];
        for (i, chunk) in data[..n].chunks_mut(msg::WORD as usize).enumerate() {
            let off = msg::buffer::BUFFER_WORDS + (1 + i as u64) * msg::WORD;
            let w = crate::ipc::buffer::read_word(pa, off).to_le_bytes();
            chunk.copy_from_slice(&w[..chunk.len()]);
        }
        debug::write(
            &mut KStore,
            base,
            va,
            &data[..n],
            presented.as_ref(),
            &mut crate::syscall::budget(),
        )
    })();
    match r {
        Ok(Step::Helped) => restart(t),
        Ok(Step::Done) => set_status(t, Status::Ok),
        Err(s) => set_status(t, s),
    }
}
