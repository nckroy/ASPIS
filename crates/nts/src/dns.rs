// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! One question to a name server (RFC 1035): which IPv6 addresses a host
//! has (AAAA, RFC 3596).
//!
//! **The answer is a hint.** Nothing vouches for it, and a false one leads
//! to a server that can't show the right certificate. So this checks what
//! keeps a stranger from answering, which is the number, the question and
//! the address it came from, and what keeps an answer from costing much:
//!
//! - at most [`MAX_ANSWER`] octets, as without an extension;
//! - at most [`MAX_ALIASES`] aliases (CNAME) one after the other;
//! - at most [`MAX_ADDRESSES`] addresses, and only those that
//!   [`reaches`](crate::name::reaches) allows;
//! - a name that points elsewhere in the message points backward each time,
//!   so reading it ends.

use core::net::Ipv6Addr;

use crate::name::{Name, reaches};

/// The longest answer that is read.
pub const MAX_ANSWER: usize = 512;
/// The longest question: the header, the longest name, and its type and
/// class.
pub const MAX_QUESTION: usize = 12 + 255 + 4;
/// How many aliases may follow one another.
pub const MAX_ALIASES: usize = 8;
/// How many addresses are kept.
pub const MAX_ADDRESSES: usize = 16;
/// The name servers' port.
pub const PORT: u16 = 53;

const AAAA: u16 = 28;
const CNAME: u16 = 5;
const INTERNET: u16 = 1;

/// A name as a message writes it, in lower case: each label after its
/// length, with the empty one at the end.
#[derive(Clone, Copy)]
struct Labels {
    octets: [u8; 255],
    len: usize,
}

impl PartialEq for Labels {
    fn eq(&self, other: &Labels) -> bool {
        self.octets() == other.octets()
    }
}

impl Labels {
    const NONE: Labels = Labels {
        octets: [0; 255],
        len: 0,
    };

    fn octets(&self) -> &[u8] {
        self.octets.get(..self.len).unwrap_or_default()
    }

    fn push(&mut self, label: &[u8]) -> Option<()> {
        let len = u8::try_from(label.len()).ok().filter(|n| *n < 64)?;
        let (first, rest) = self.octets.get_mut(self.len..)?.split_first_mut()?;
        *first = len;
        let rest = rest.get_mut(..label.len())?;
        rest.copy_from_slice(label);
        rest.make_ascii_lowercase();
        self.len = self.len.checked_add(label.len())?.checked_add(1)?;
        Some(())
    }

    fn of(name: &Name) -> Option<Labels> {
        let mut labels = Labels::NONE;
        for label in name.as_str().split('.') {
            labels.push(label.as_bytes())?;
        }
        labels.push(&[])?;
        Some(labels)
    }

    /// Reads the name at `at`, and says where what follows it begins.
    fn read(message: &[u8], at: usize) -> Option<(Labels, usize)> {
        let mut labels = Labels::NONE;
        let mut after = None;
        // Where this run of labels began. A pointer leads before it.
        let (mut start, mut at) = (at, at);
        loop {
            let len = *message.get(at)?;
            let next = at.checked_add(1)?;
            match len {
                0 => {
                    labels.push(&[])?;
                    return Some((labels, after.unwrap_or(next)));
                }
                1..64 => {
                    let end = next.checked_add(len.into())?;
                    labels.push(message.get(next..end)?)?;
                    at = end;
                }
                192.. => {
                    let to = u16::from_be_bytes([len & 0x3f, *message.get(next)?]);
                    let to = usize::from(to);
                    if to >= start {
                        return None;
                    }
                    after = after.or(next.checked_add(1));
                    (start, at) = (to, to);
                }
                _ => return None,
            }
        }
    }
}

/// Writes the question for a host's addresses, and says how long it is.
pub fn question(id: u16, name: &Name, out: &mut [u8; MAX_QUESTION]) -> usize {
    let [a, b] = id.to_be_bytes();
    // One question, and the name server is to ask others for us.
    let header = [a, b, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    let labels = Labels::of(name).unwrap_or(Labels::NONE);
    let [t0, t1] = AAAA.to_be_bytes();
    let [c0, c1] = INTERNET.to_be_bytes();
    let parts = [&header[..], labels.octets(), &[t0, t1, c0, c1]];
    let octets = parts.into_iter().flatten();
    out.iter_mut()
        .zip(octets)
        .map(|(to, from)| *to = *from)
        .count()
}

/// Why an answer gives no address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoAddress {
    /// It isn't the answer to this question. The right one may still come.
    NotOurs,
    /// It can't be read.
    Malformed,
    /// The name server says no, with this number: 3 is "no such name".
    Refused(u8),
    /// The host has no address that can be asked, or there are more aliases
    /// than are followed.
    None,
}

/// The addresses of a host, in the answer's order.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Addresses {
    list: [Ipv6Addr; MAX_ADDRESSES],
    len: usize,
}

impl Addresses {
    pub const NONE: Addresses = Addresses {
        list: [Ipv6Addr::UNSPECIFIED; MAX_ADDRESSES],
        len: 0,
    };

    pub fn one(address: Ipv6Addr) -> Addresses {
        let mut one = Addresses::NONE;
        one.push(address);
        one
    }

    pub fn as_slice(&self) -> &[Ipv6Addr] {
        self.list.get(..self.len).unwrap_or_default()
    }

    /// Adds one that can be asked, if there is room and it is new.
    fn push(&mut self, address: Ipv6Addr) {
        if !reaches(&address) || self.as_slice().contains(&address) {
            return;
        }
        if let Some(to) = self.list.get_mut(self.len) {
            *to = address;
            self.len = self.len.saturating_add(1);
        }
    }
}

impl core::fmt::Debug for Addresses {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_list().entries(self.as_slice()).finish()
    }
}

/// One record of an answer.
struct Record {
    owner: Labels,
    kind: u16,
    class: u16,
    /// Where its data begins and ends.
    data: (usize, usize),
}

impl Record {
    fn read(message: &[u8], at: usize) -> Option<Record> {
        let (owner, at) = Labels::read(message, at)?;
        let (head, _) = message.get(at..)?.split_first_chunk::<10>()?;
        let [t0, t1, c0, c1, _, _, _, _, l0, l1] = *head;
        let start = at.checked_add(head.len())?;
        let end = start.checked_add(u16::from_be_bytes([l0, l1]).into())?;
        message.get(start..end)?;
        Some(Record {
            owner,
            kind: u16::from_be_bytes([t0, t1]),
            class: u16::from_be_bytes([c0, c1]),
            data: (start, end),
        })
    }
}

/// Reads the answer to [`question`].
///
/// An answer that was cut short is read as far as it is whole. It is a hint
/// in any case.
pub fn answer(id: u16, name: &Name, message: &[u8]) -> Result<Addresses, NoAddress> {
    let Some((header, _)) = message.split_first_chunk::<12>() else {
        return Err(NoAddress::NotOurs);
    };
    let [i0, i1, f0, f1, q0, q1, a0, a1, ..] = *header;
    // An answer to an ordinary question, and one question.
    if u16::from_be_bytes([i0, i1]) != id
        || f0 & 0xf8 != 0x80
        || u16::from_be_bytes([q0, q1]) != 1
        || message.len() > MAX_ANSWER
    {
        return Err(NoAddress::NotOurs);
    }
    let asked = Labels::of(name).unwrap_or(Labels::NONE);
    let (read, at) = Labels::read(message, header.len()).ok_or(NoAddress::NotOurs)?;
    let rest = message.get(at..).unwrap_or_default();
    let what = [AAAA.to_be_bytes(), INTERNET.to_be_bytes()];
    let start = match rest.split_first_chunk::<4>() {
        Some((w, _)) if read == asked && w.as_slice() == what.as_flattened() => {
            at.saturating_add(w.len())
        }
        _ => return Err(NoAddress::NotOurs),
    };
    let code = f1 & 0x0f;
    if code != 0 {
        return Err(NoAddress::Refused(code));
    }
    let count = u16::from_be_bytes([a0, a1]);
    let cut = f0 & 2 != 0;
    let mut owner = asked;
    // Each turn goes through the records once, for one name.
    for _ in 0..=MAX_ALIASES {
        let mut found = Addresses::NONE;
        let mut alias = None;
        let mut at = start;
        for _ in 0..count {
            // Each record has at least 11 octets, so this ends with the
            // message.
            let Some(record) = Record::read(message, at) else {
                if cut {
                    break;
                }
                return Err(NoAddress::Malformed);
            };
            at = record.data.1;
            if record.owner != owner || record.class != INTERNET {
                continue;
            }
            let data = message.get(record.data.0..record.data.1);
            let data = data.unwrap_or_default();
            if record.kind == AAAA {
                let octets = <[u8; 16]>::try_from(data).map_err(|_| NoAddress::Malformed)?;
                found.push(octets.into());
            } else if record.kind == CNAME {
                let (to, end) = Labels::read(message, record.data.0).ok_or(NoAddress::Malformed)?;
                if end != record.data.1 {
                    return Err(NoAddress::Malformed);
                }
                alias = Some(to);
            }
        }
        if !found.as_slice().is_empty() {
            return Ok(found);
        }
        owner = alias.ok_or(NoAddress::None)?;
    }
    Err(NoAddress::None)
}
