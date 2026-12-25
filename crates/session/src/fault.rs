// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a process reads of a fault of a thread of its own, which it handles
//! itself (ADR 0056, rules 1 to 3): whether a page was missing, and where. A
//! server whose thread loads from its clients' memory asks this
//! ([`aspis_rt::row_copier`]).

use aspis_call::header::Message;
use aspis_interfaces::aspis::kernel::fault::v1 as fault;
use idl_rt::wire::{DecodeCx, Mode, decode_all};

use fault::methods as m;

/// Why an access found no page. Whoever owns the memory decides all four, but
/// for one case of [`Missing::Memory`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Missing {
    /// Nothing is mapped there, or not for this access. A mapping ends with
    /// the capability that it was made with, and with its object.
    Unmapped,
    /// The object's pager can't supply it, or the kernel can't.
    Unavailable,
    /// It didn't come within the mapping's fetch timeout.
    Deadline,
    /// There was no memory to make it of, in the job of whoever owns the
    /// object. Or the page table for the address is missing, and the job of
    /// the thread's own process has no page for that. The message doesn't say
    /// which. A process that has made its tables ahead
    /// ([`aspis_rt::window::Area::with_tables`]) never sees the second.
    Memory,
}

/// An access that found no page, and its address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NoPage {
    pub why: Missing,
    pub address: u64,
}

/// Why a thread's access to somebody else's memory found no page, if that is
/// what the kernel's message says. `holds` says which addresses are that
/// memory's. None for every other fault, one at any other address among them:
/// that is the process's own mistake.
pub fn missed(octets: &[u8], holds: impl FnOnce(u64) -> bool) -> Option<Missing> {
    let fault = no_page(octets)?;
    holds(fault.address).then_some(fault.why)
}

/// What the kernel's message says, if it is a fault of this kind. None for
/// every other fault, which is the thread's own mistake, and for octets that
/// are no fault. That the kernel sent it, the badge that it came on says.
pub fn no_page(octets: &[u8]) -> Option<NoPage> {
    let Ok(Message::Request(r)) = Message::decode(octets) else {
        return None;
    };
    let mut cx = DecodeCx::new(fault::MINOR, Mode::Tolerant, 0);
    let body = r.body.inline();
    let (why, address) = match r.head.method {
        m::unmapped::NUMBER => {
            let read = |r: &mut _, cx: &mut _| m::unmapped::Request::decode(r, cx);
            (
                Missing::Unmapped,
                decode_all(body, &mut cx, read).ok()?.address,
            )
        }
        m::page_unavailable::NUMBER => {
            let read = |r: &mut _, cx: &mut _| m::page_unavailable::Request::decode(r, cx);
            (
                Missing::Unavailable,
                decode_all(body, &mut cx, read).ok()?.address,
            )
        }
        m::page_deadline::NUMBER => {
            let read = |r: &mut _, cx: &mut _| m::page_deadline::Request::decode(r, cx);
            (
                Missing::Deadline,
                decode_all(body, &mut cx, read).ok()?.address,
            )
        }
        m::memory::NUMBER => {
            let read = |r: &mut _, cx: &mut _| m::memory::Request::decode(r, cx);
            (
                Missing::Memory,
                decode_all(body, &mut cx, read).ok()?.address,
            )
        }
        _ => return None,
    };
    Some(NoPage { why, address })
}
