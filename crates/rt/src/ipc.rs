// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! K28's regions in the IPC buffer: a message to send, the receive slots,
//! and what a receive delivers (ADR 0054, rules 3 and 4; kernel
//! specification K28).
//!
//! A message is one octet string of up to 960 octets in the buffer's
//! message area, from its start; the library moves its first 32 octets
//! to and from registers x2 to x5, and the kernel copies the rest a word
//! at a time. Its capabilities' addresses go in the buffer's capability
//! words, and the info word, which the call passes in x1, gives the label,
//! the length and the capability count. A receive names up to three slots
//! for the capabilities it may get, and gets back the info word, the
//! sender's badge, the message, and the badges of the capabilities that
//! named the endpoint it came through (ADR 0054, rule 7).
//!
//! The info word's codec is `idl_rt::kernel::MessageInfo`'s; this module
//! only places octets and words.

use idl_rt::kernel::{Bounded, Bytes, MessageInfo, buffer};

use crate::buffer::Page;
use crate::kernel::Local;

/// Writes a message into the buffer, and returns its info word: a label
/// past 48 bits, or more than three capabilities, is
/// [`Local::Overflow`], with nothing sent.
pub(crate) fn put_message(page: Page, label: u64, data: &[u8], caps: &[u64]) -> Result<u64, Local> {
    let info = MessageInfo {
        label,
        length: u16::try_from(data.len()).map_err(|_| Local::Overflow)?,
        caps: u8::try_from(caps.len()).map_err(|_| Local::Overflow)?,
        unwrapped: 0,
        advance: false,
    }
    .for_send()
    .ok_or(Local::Overflow)?;
    page.write(buffer::MSG, data);
    // Zeros to the word's end, so no stale octets travel.
    let end = data.len().next_multiple_of(8);
    let pad = end.saturating_sub(data.len());
    page.write(buffer::MSG + data.len(), [0u8; 8].get(..pad).unwrap_or(&[]));
    for i in 0..buffer::MAX_CAPS {
        page.write_word(buffer::CAPS + 8 * i, caps.get(i).copied().unwrap_or(0));
    }
    Ok(info)
}

/// Writes the receive slots, each a CNode's address, an index and a
/// depth; the rest are zero, which names no slot. More than three is
/// [`Local::Overflow`].
pub(crate) fn put_receive_slots(
    page: Page,
    slots: impl Iterator<Item = (u64, u64, u8)>,
) -> Result<(), Local> {
    let mut words = [0u64; 3 * buffer::MAX_CAPS];
    for (n, (cnode, index, depth)) in slots.enumerate() {
        let w = words.get_mut(3 * n..3 * n + 3).ok_or(Local::Overflow)?;
        w.copy_from_slice(&[cnode, index, u64::from(depth)]);
    }
    for (i, w) in words.iter().enumerate() {
        page.write_word(buffer::RECV_SLOTS + 8 * i, *w);
    }
    Ok(())
}

/// What a receive delivered: the generated `delivery` struct's fields,
/// which the glue copies into the interface's own type.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Delivered {
    pub label: u64,
    pub data: Bytes<960>,
    /// How many capabilities were transferred into the receive slots.
    pub transferred: u8,
    /// Bit i set when capability i named the endpoint it came through,
    /// and its badge came instead.
    pub unwrapped: u8,
    /// The badges at the positions of the capabilities transferred: an
    /// unwrapped one's badge, otherwise 0.
    pub badges: Bounded<u64, 3>,
    /// A bound eventcount's advance, not a message (ADR 0053, rule 5):
    /// then `badge` holds the count.
    pub advance: bool,
    /// The sender's badge; 0 for a reply.
    pub badge: u64,
}

/// Reads what a receive delivered: the info word and badge the function
/// returned, and the message and badges from the buffer. What the kernel
/// never writes is [`Local::Malformed`]: an info word
/// [`MessageInfo::received`] refuses, or a nonzero badge at a transferred
/// capability's position that isn't unwrapped (K28: zero elsewhere).
pub(crate) fn take_delivery(page: Page, info: u64, badge: u64) -> Result<Delivered, Local> {
    let i = MessageInfo::received(info)?;
    let mut data = [0u8; buffer::MSG_LEN];
    let len = usize::from(i.length);
    let octets = data.get_mut(..len).ok_or(Local::Malformed)?;
    page.read(buffer::MSG, octets);
    let mut badges = Bounded::new();
    for k in 0..usize::from(i.caps).min(buffer::MAX_CAPS) {
        let b = page.read_word(buffer::BADGES + 8 * k);
        if b != 0 && i.unwrapped & 1 << k == 0 {
            return Err(Local::Malformed);
        }
        badges.push(b).map_err(|_| Local::Malformed)?;
    }
    Ok(Delivered {
        label: i.label,
        data: Bytes::from_slice(octets).ok_or(Local::Malformed)?,
        transferred: i.caps,
        unwrapped: i.unwrapped,
        badges,
        advance: i.advance,
        badge,
    })
}
