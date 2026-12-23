// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! One question for the time and its answer: NTPv4 (RFC 5905) with the
//! extension fields of Network Time Security (RFC 8915, section 5).
//!
//! **An answer counts only with a good tag,** our 32 random octets and our
//! random transmit time. Everything else is [`NotUsed::NotOurs`], and the
//! round goes on waiting: an answer without a tag, a forged "go away", or an
//! old answer again. What stands after the tag isn't covered by it, and is
//! never read.
//!
//! The question tells a server nothing of the node's clock. A random number
//! stands where a client's own time would.

use aspis_crypto::outside::siv::{
    AesSivCmac256Key, AesSivCmac512Key, KEY_256_LEN, KEY_512_LEN, TAG_LEN,
};
use aspis_time::{Date, SECOND};

use crate::ke::{Aead, MAX_COOKIE};

/// The header's length.
pub const HEADER: usize = 48;
/// The longest question: the header, the random octets, a cookie of
/// [`MAX_COOKIE`] and the tag's field.
pub const MAX_QUESTION: usize = HEADER + 4 + UNIQUE + 4 + MAX_COOKIE + 8 + NONCE + TAG_LEN;
/// The longest answer that is read: what fits in every IPv6 packet.
pub const MAX_ANSWER: usize = 1_232;
/// The length of the random octets that an answer must repeat.
pub const UNIQUE: usize = 32;
/// The length of our nonces.
pub const NONCE: usize = 16;
/// The furthest that a server may be from its own source: half the delay to
/// it, and the dispersion.
pub const MAX_DISTANCE: u64 = 250_000_000;

/// The extension fields' numbers.
pub mod field {
    pub const UNIQUE: u16 = 0x0104;
    pub const COOKIE: u16 = 0x0204;
    pub const TAG: u16 = 0x0404;
}

/// The seconds from 1900, where NTP's count begins, to 1970.
const TO_1970: i64 = 2_208_988_800;
/// How far below the image's build date an answer may still be.
const BELOW_BUILD: i64 = 86_400;

/// One of the two keys.
enum Key {
    Siv256(AesSivCmac256Key),
    Siv512(AesSivCmac512Key),
}

impl Key {
    /// None if there are fewer octets than the cipher takes.
    fn new(aead: Aead, octets: &[u8]) -> Option<Key> {
        Some(match aead {
            Aead::Siv256 => {
                let key = octets.first_chunk::<KEY_256_LEN>()?;
                Key::Siv256(AesSivCmac256Key::from_bytes(key))
            }
            Aead::Siv512 => {
                let key = octets.first_chunk::<KEY_512_LEN>()?;
                Key::Siv512(AesSivCmac512Key::from_bytes(key))
            }
        })
    }

    /// The tag of an empty text.
    fn tag(&self, nonce: &[u8], over: &[u8]) -> Option<[u8; TAG_LEN]> {
        match self {
            Key::Siv256(k) => k.seal_in_place(nonce, over, &mut []),
            Key::Siv512(k) => k.seal_in_place(nonce, over, &mut []),
        }
        .ok()
    }

    /// Whether the tag at the start of `sealed` is good.
    fn opens(&self, nonce: &[u8], over: &[u8], sealed: &[u8]) -> bool {
        // New cookies are in there. Each round makes new keys, so none is
        // kept.
        let mut text = [0; MAX_ANSWER];
        match self {
            Key::Siv256(k) => k.open(nonce, over, sealed, &mut text),
            Key::Siv512(k) => k.open(nonce, over, sealed, &mut text),
        }
        .is_ok()
    }
}

/// The keys of both ways. They authenticate the public time, and protect no
/// secret.
pub struct Keys {
    out: Key,
    back: Key,
}

impl core::fmt::Debug for Keys {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Keys(..)")
    }
}

impl Keys {
    /// From what TLS's exporter gives for each way (RFC 8915, section 5.1),
    /// [`Aead::key_len`] octets of each. None if there are fewer.
    pub fn new(aead: Aead, out: &[u8], back: &[u8]) -> Option<Keys> {
        Some(Keys {
            out: Key::new(aead, out)?,
            back: Key::new(aead, back)?,
        })
    }
}

/// The random numbers of one question.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fresh {
    pub unique: [u8; UNIQUE],
    pub transmit: [u8; 8],
    pub nonce: [u8; NONCE],
}

/// How many octets of [`Fresh`] there are.
pub const FRESH: usize = UNIQUE + 8 + NONCE;

impl Fresh {
    pub fn new(random: &[u8; FRESH]) -> Fresh {
        let mut fresh = Fresh {
            unique: [0; UNIQUE],
            transmit: [0; 8],
            nonce: [0; NONCE],
        };
        let to = fresh.unique.iter_mut();
        let to = to.chain(&mut fresh.transmit).chain(&mut fresh.nonce);
        to.zip(random).for_each(|(to, from)| *to = *from);
        fresh
    }
}

/// Writes octets one after the other.
struct Out<'a> {
    to: &'a mut [u8],
    len: usize,
}

impl Out<'_> {
    fn put(&mut self, octets: &[u8]) -> Option<()> {
        let end = self.len.checked_add(octets.len())?;
        self.to.get_mut(self.len..end)?.copy_from_slice(octets);
        self.len = end;
        Some(())
    }

    /// An extension field's head, for a body of this many octets.
    fn field(&mut self, kind: u16, body: usize) -> Option<()> {
        let len = u16::try_from(body.checked_add(4)?).ok()?;
        self.put(&kind.to_be_bytes())?;
        self.put(&len.to_be_bytes())
    }
}

/// The next multiple of 4.
fn padded(len: usize) -> Option<usize> {
    len.checked_next_multiple_of(4)
}

/// Writes a question with one cookie, and says how long it is. None if the
/// cookie is longer than [`MAX_COOKIE`].
pub fn question(
    keys: &Keys,
    cookie: &[u8],
    fresh: &Fresh,
    out: &mut [u8; MAX_QUESTION],
) -> Option<usize> {
    let mut o = Out { to: out, len: 0 };
    // Version 4, from a client. All that is optional is zero.
    o.put(&[0x23])?;
    o.put(&[0; HEADER - 1 - 8])?;
    o.put(&fresh.transmit)?;
    o.field(field::UNIQUE, UNIQUE)?;
    o.put(&fresh.unique)?;
    // A field has 16 octets at least (RFC 7822), and whole words.
    let body = padded(cookie.len())?.max(12);
    o.field(field::COOKIE, body)?;
    o.put(cookie)?;
    let zeros = [0; 12];
    o.put(zeros.get(..body.checked_sub(cookie.len())?)?)?;
    let over = o.to.get(..o.len)?;
    let tag = keys.out.tag(&fresh.nonce, over)?;
    o.field(field::TAG, 4 + NONCE + TAG_LEN)?;
    o.put(&u16::try_from(NONCE).ok()?.to_be_bytes())?;
    o.put(&u16::try_from(TAG_LEN).ok()?.to_be_bytes())?;
    o.put(&fresh.nonce)?;
    o.put(&tag)?;
    Some(o.len)
}

/// Why an answer isn't used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotUsed {
    /// Nothing shows that the server gave it to this question. The right one
    /// may still come.
    NotOurs,
    /// The server gave it, and it is no good.
    Unfit(Unfit),
}

/// A "kiss of death" (RFC 5905, section 7.4), of the kinds that a client has
/// to obey: the server wants fewer questions, or none. It has a tag, so it is
/// the server's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kiss {
    /// `DENY` or `RSTR`: no more questions.
    Deny,
    /// `RATE`: they come too often.
    Rate,
}

/// Why a server's own answer is no good.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unfit {
    Kiss(Kiss),
    /// The server says that its clock isn't set.
    NotSet,
    /// It is too many steps from a clock, or gives no number of them.
    Stratum(u8),
    /// It is over [`MAX_DISTANCE`] from its source.
    Far,
    /// The way there and back took too long.
    Slow,
    /// Its time isn't inside its certificates' dates.
    Certificate,
}

/// What a server says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Told {
    /// When it sent the answer: seconds since 1900 in the upper half,
    /// without those that didn't fit, and parts of a second in the lower.
    pub transmit: u64,
    /// How far its clock may be off, in nanoseconds.
    pub distance: u64,
}

/// Reads the answer to a question.
pub fn answer(keys: &Keys, fresh: &Fresh, packet: &[u8]) -> Result<Told, NotUsed> {
    let ours = authentic(keys, fresh, packet).ok_or(NotUsed::NotOurs)?;
    ours.map_err(NotUsed::Unfit)
}

/// None if the packet isn't an answer to this question with a good tag.
fn authentic(keys: &Keys, fresh: &Fresh, packet: &[u8]) -> Option<Result<Told, Unfit>> {
    if packet.len() > MAX_ANSWER {
        return None;
    }
    let (header, _) = packet.split_first_chunk::<HEADER>()?;
    // Version 4, from a server.
    let [first, stratum, ..] = *header;
    if first & 0x3f != 0x24 || *header.get(24..32)? != fresh.transmit {
        return None;
    }
    let mut at = HEADER;
    let mut unique = false;
    // Each field has at least 4 octets, so this ends with the packet.
    loop {
        let rest = packet.get(at..)?;
        let (head, _) = rest.split_first_chunk::<4>()?;
        let [k0, k1, l0, l1] = *head;
        let len = usize::from(u16::from_be_bytes([l0, l1]));
        if len < head.len() || !len.is_multiple_of(4) {
            return None;
        }
        let body = rest.get(head.len()..len)?;
        match u16::from_be_bytes([k0, k1]) {
            field::UNIQUE => {
                if unique || *body != fresh.unique {
                    return None;
                }
                unique = true;
            }
            field::TAG => {
                if !unique {
                    return None;
                }
                let (lens, rest) = body.split_first_chunk::<4>()?;
                let [n0, n1, c0, c1] = *lens;
                let nonce = usize::from(u16::from_be_bytes([n0, n1]));
                let sealed = usize::from(u16::from_be_bytes([c0, c1]));
                let (first, rest) = rest.split_at_checked(padded(nonce)?)?;
                let (second, _) = rest.split_at_checked(padded(sealed)?)?;
                let (nonce, sealed) = (first.get(..nonce)?, second.get(..sealed)?);
                if !keys.back.opens(nonce, packet.get(..at)?, sealed) {
                    return None;
                }
                break;
            }
            // It is under the tag, and nothing to us.
            _ => {}
        }
        at = at.checked_add(len)?;
    }
    Some(fit(first, stratum, header))
}

/// What an authentic header says, or why it is no good.
fn fit(first: u8, stratum: u8, header: &[u8; HEADER]) -> Result<Told, Unfit> {
    let word = |at: usize| {
        let octets = header.get(at..).and_then(<[u8]>::first_chunk::<4>);
        octets.map_or(0, |o| u32::from_be_bytes(*o))
    };
    if stratum == 0 {
        // The code is where others name their source. Whatever else is in
        // such an answer means nothing.
        match &word(12).to_be_bytes() {
            b"DENY" | b"RSTR" => return Err(Unfit::Kiss(Kiss::Deny)),
            b"RATE" => return Err(Unfit::Kiss(Kiss::Rate)),
            _ => {}
        }
    }
    let (high, low) = (word(40), word(44));
    if first >> 6 == 3 || (high, low) == (0, 0) {
        return Err(Unfit::NotSet);
    }
    if !(1..=15).contains(&stratum) {
        return Err(Unfit::Stratum(stratum));
    }
    // Both in seconds, with 16 bits after the point. Half of the first.
    let (delay, dispersion) = (u64::from(word(4)), u64::from(word(8)));
    let twice = delay.saturating_add(dispersion.saturating_mul(2));
    let distance = twice.saturating_mul(SECOND / 2).div_ceil(1 << 16);
    if distance > MAX_DISTANCE {
        return Err(Unfit::Far);
    }
    Ok(Told {
        transmit: u64::from(high) << 32 | u64::from(low),
        distance,
    })
}

/// The date of a server's time, in nanoseconds since 1970: the first that
/// fits its 32 bits of seconds and isn't over a day before the image was
/// built.
///
/// They start again on 7 February 2036, and every 136 years. **The stored
/// floor doesn't help here:** it may be wrong, and one that is a year ahead
/// would turn an honest answer into one of 2162.
pub fn since_1970(transmit: u64, build: Date) -> i128 {
    let base = build.seconds().saturating_sub(BELOW_BUILD);
    let modulus = 1i64 << 32;
    let seconds = i64::try_from(transmit >> 32).unwrap_or(0);
    let after = seconds
        .saturating_sub(base.saturating_add(TO_1970))
        .rem_euclid(modulus);
    let second = i128::from(SECOND);
    let part = i128::from(transmit & 0xffff_ffff)
        .saturating_mul(second)
        .div_euclid(modulus.into());
    i128::from(base.saturating_add(after))
        .saturating_mul(second)
        .saturating_add(part)
}
