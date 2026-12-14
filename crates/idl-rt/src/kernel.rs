// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The values of `[kernel]` interfaces, and the word codec of the ones that
//! travel in the IPC buffer (ADR 0059, rule 1; ADR 0067, rule 10;
//! docs/design/call-language.md, "Back ends"; kernel specification, "The
//! kernel interface library").
//!
//! A `[kernel]` method's generated call takes plain values: integers, bool,
//! enums, flags, a [`Slot`] for each `slot<...>`, and for the one value in
//! each direction that is too large for registers, a fixed-capacity
//! [`Bounded`], [`Bytes`] or [`Text`], or a generated struct of them. None
//! of them borrows or allocates, so the same types serve the `no_std`
//! runtime, `aspis-rt`, and host tools.
//!
//! **The buffer layout.** A value that travels in the IPC buffer is a run
//! of little-endian 64-bit words, one a field, in declaration order:
//!
//! - an integer, a bool (0 or 1), an enum's or a flags type's value, or a
//!   slot's capability address, is one word;
//! - an optional slot is one word, 0 for none;
//! - a struct is its fields' words, in order;
//! - an array is its elements, with no count;
//! - a sequence is a count word, then its elements; a sequence that is a
//!   method's result has its count in a result register instead, and the
//!   buffer holds the elements alone ([`Bounded::get_counted`]);
//! - bytes and a string are a length word, then the octets, padded with
//!   zeros to a whole word.
//!
//! The layout of each buffer-borne value is part of the library's public
//! ABI for its interface major, and freezes with the major's first
//! published minor. The generated `buffer` module of each `[kernel]`
//! interface encodes and decodes its values through [`Words`].
//!
//! **Decoding is strict.** It is for what the kernel or the library
//! wrote, and refuses ([`Malformed`]) anything their writers never make:
//! input that is too short, a count or a length past its bound, a word
//! past its field's width (a signed one not sign-extended), a bool other
//! than 0 or 1, a string that isn't UTF-8, and a nonzero octet in the
//! padding after bytes or a string, which every writer zeroes. So each
//! value has one encoding, and a value decoded and encoded again gives
//! back the octets it was read from. It never panics (ADR 0068, rule 2).
//! Only what the layout itself fixes is checked: an enum's or a flags
//! type's value the binding doesn't name is kept, since a later minor may
//! write it, and a word field's own bits, such as a listing's flags word,
//! are the interface's to read. The info word's checks are
//! [`MessageInfo::received`]'s.

/// The octets of one word.
pub const WORD: usize = 8;

/// The IPC buffer's layout: one page, page-aligned (kernel specification
/// K28; `kipc::msg::buffer` is the kernel's copy, which aspis-rt's tests
/// compare). Offsets in octets. It is public ABI: the library and the
/// runtime both place values by it.
pub mod buffer {
    /// The buffer's size: one page.
    pub const SIZE: usize = 4096;
    /// The message area, 960 octets. Its first 32 octets mirror registers
    /// x2 to x5: the library writes and reads them, the kernel never does.
    pub const MSG: usize = 0x000;
    /// The message area's length.
    pub const MSG_LEN: usize = 960;
    /// Where a buffer-borne value starts: the message area past the 32
    /// octets that mirror registers.
    pub const BUFFER_WORDS: usize = 0x020;
    /// The octets a buffer-borne value may fill, from [`BUFFER_WORDS`] to
    /// [`USER_DATA`].
    pub const ROOM: usize = USER_DATA - BUFFER_WORDS;
    /// A word the kernel and the library never touch (seL4's `userData`),
    /// which aspis-rt owns.
    pub const USER_DATA: usize = 0x3c0;
    /// The addresses of up to three capabilities to send.
    pub const CAPS: usize = 0x3c8;
    /// The badges of unwrapped capabilities a receive delivered, at their
    /// positions.
    pub const BADGES: usize = 0x3e0;
    /// Three receive slots, each a CNode's address, an index and a depth.
    pub const RECV_SLOTS: usize = 0x3f8;
    /// The most capabilities a message carries, and receive slots.
    pub const MAX_CAPS: usize = 3;
}

/// A message's info word (K28): what an endpoint call sends in x1 and a
/// receive returns there.
///
/// | Bits | Field |
/// |---|---|
/// | 0-9 | The length in octets, 0 to 960 |
/// | 10-11 | The number of capabilities, 0 to 3; on receive, how many were transferred |
/// | 12-14 | Receive only: the unwrapped mask, one bit per capability position, below the count |
/// | 15 | Receive only: a bound eventcount's advance, with every other bit 0 |
/// | 16-63 | A 48-bit label |
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MessageInfo {
    pub label: u64,
    /// The length in octets.
    pub length: u16,
    pub caps: u8,
    pub unwrapped: u8,
    pub advance: bool,
}

impl MessageInfo {
    /// The largest label: 48 bits.
    pub const MAX_LABEL: u64 = (1 << 48) - 1;

    /// A sender's info word: `None` for a label past 48 bits, a length
    /// past 960 octets or more than three capabilities, which the word
    /// can't carry (the kernel refuses rather than clamp; ADR 0064, rule
    /// 2). The receive-only fields must be clear.
    pub fn for_send(&self) -> Option<u64> {
        if self.label > Self::MAX_LABEL
            || usize::from(self.length) > buffer::MSG_LEN
            || usize::from(self.caps) > buffer::MAX_CAPS
            || self.unwrapped != 0
            || self.advance
        {
            return None;
        }
        Some(self.label << 16 | u64::from(self.length) | u64::from(self.caps) << 10)
    }

    /// A received info word, checked: it is [`Malformed`] unless the
    /// kernel could have written it (K28). The length is at most 960
    /// octets, and the unwrapped mask has no bit at or past the count of
    /// capabilities transferred. A bound eventcount's advance is the
    /// advance bit alone: label 0, length 0 and no capabilities.
    pub fn received(w: u64) -> Result<MessageInfo, Malformed> {
        let i = MessageInfo {
            label: w >> 16,
            length: (w & 0x3ff) as u16,
            caps: ((w >> 10) & 3) as u8,
            unwrapped: ((w >> 12) & 7) as u8,
            advance: w & Self::ADVANCE != 0,
        };
        if usize::from(i.length) > buffer::MSG_LEN
            || i.unwrapped >> i.caps != 0
            || (i.advance && w != Self::ADVANCE)
        {
            return Err(Malformed);
        }
        Ok(i)
    }

    /// The advance bit: a receive that reports a bound eventcount's
    /// advance, whose info word is this bit alone.
    pub const ADVANCE: u64 = 1 << 15;
}

/// The word a `deadline: u64?` passes (K19): 0 for none, and a deadline
/// of 0, which would read as none, as 1, which has passed too.
pub const fn deadline(d: Option<u64>) -> u64 {
    match d {
        None => 0,
        Some(0) => 1,
        Some(d) => d,
    }
}

/// A one-word value's register word: an integer, a bool, an enum's or a
/// flags type's value, a slot's address, or an optional slot (0 for
/// none), as the buffer layout writes it.
pub fn word<T: Words>(v: &T) -> u64 {
    let mut b = [0u8; WORD];
    // A one-word value fills the eight octets exactly; a larger one has
    // no register word, and the generator never asks for one.
    let _ = v.put(&mut Writer::new(&mut b));
    u64::from_le_bytes(b)
}

/// The one-word value a register word holds: [`Malformed`] for a word past
/// its type's width, or a bool other than 0 or 1.
pub fn from_word<T: Words>(w: u64) -> Result<T, Malformed> {
    T::get(&mut Reader::new(&w.to_le_bytes()))
}

/// A buffer-borne value or an info word the decoder refuses: anything the
/// kernel's or the library's writer never makes (module docs): too short,
/// a count or a length past its bound, a word past its field's width, a
/// bool other than 0 or 1, a string that isn't UTF-8, nonzero padding, or
/// an info word the kernel never writes ([`MessageInfo::received`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Malformed;

/// A value that doesn't fit the room given to encode it, or a count past
/// a bound.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Overflow;

/// A capability address naming a capability of the kernel object whose
/// interface has ADR 0070 number `I`: `slot<aspis.kernel.thread/1>` is
/// `Slot<0x0104>`. The address is resolved in the caller's root CNode
/// (kernel specification K28).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Slot<const I: u16>(pub u64);

impl<const I: u16> Slot<I> {
    /// The ADR 0070 number of the interface the slot names.
    pub const INTERFACE: u16 = I;

    /// The capability address.
    pub const fn address(self) -> u64 {
        self.0
    }
}

/// Up to `N` values: a `seq<T, N>` (and, for octets, the storage of
/// [`Bytes`]).
#[derive(Clone, Copy)]
pub struct Bounded<T, const N: usize> {
    len: usize,
    items: [T; N],
}

impl<T: Copy + Default, const N: usize> Bounded<T, N> {
    /// An empty one.
    pub fn new() -> Self {
        Bounded {
            len: 0,
            items: [T::default(); N],
        }
    }

    /// A copy of `s`, or None when it holds more than `N`.
    pub fn from_slice(s: &[T]) -> Option<Self> {
        let mut b = Self::new();
        b.items.get_mut(..s.len())?.copy_from_slice(s);
        b.len = s.len();
        Some(b)
    }

    /// Appends `v`, or refuses when `N` are held.
    pub fn push(&mut self, v: T) -> Result<(), Overflow> {
        let slot = self.items.get_mut(self.len).ok_or(Overflow)?;
        *slot = v;
        self.len += 1;
        Ok(())
    }

    /// Decodes `count` elements, with no count word: a sequence result,
    /// whose count came back in a register.
    pub fn get_counted(r: &mut Reader<'_>, count: u64) -> Result<Self, Malformed>
    where
        T: Words,
    {
        let n = usize::try_from(count).map_err(|_| Malformed)?;
        if n > N {
            return Err(Malformed);
        }
        let mut b = Self::new();
        for i in 0..n {
            if let Some(slot) = b.items.get_mut(i) {
                *slot = T::get(r)?;
            }
        }
        b.len = n;
        Ok(b)
    }

    /// Encodes the elements, with no count word.
    pub fn put_elements(&self, w: &mut Writer<'_>) -> Result<(), Overflow>
    where
        T: Words,
    {
        self.as_slice().iter().try_for_each(|v| v.put(w))
    }
}

impl<T, const N: usize> Bounded<T, N> {
    /// The values held.
    pub fn as_slice(&self) -> &[T] {
        self.items.get(..self.len).unwrap_or(&[])
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The most it holds.
    pub const fn capacity(&self) -> usize {
        N
    }
}

impl<T: Copy + Default, const N: usize> Default for Bounded<T, N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T: core::fmt::Debug, const N: usize> core::fmt::Debug for Bounded<T, N> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_list().entries(self.as_slice()).finish()
    }
}

impl<T: PartialEq, const N: usize> PartialEq for Bounded<T, N> {
    fn eq(&self, o: &Self) -> bool {
        self.as_slice() == o.as_slice()
    }
}

impl<T: Eq, const N: usize> Eq for Bounded<T, N> {}

/// Up to `N` octets: a `bytes<N>`.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub struct Bytes<const N: usize>(Bounded<u8, N>);

impl<const N: usize> Bytes<N> {
    /// A copy of `s`, or None when it is longer than `N`.
    pub fn from_slice(s: &[u8]) -> Option<Self> {
        Bounded::from_slice(s).map(Bytes)
    }

    pub fn as_slice(&self) -> &[u8] {
        self.0.as_slice()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl<const N: usize> core::fmt::Debug for Bytes<N> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Bytes({:02x?})", self.as_slice())
    }
}

/// UTF-8 text of up to `N` octets: a `string<N>`. It is checked when made
/// and when decoded, so [`Text::as_str`] never fails.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub struct Text<const N: usize>(Bytes<N>);

impl<const N: usize> Text<N> {
    /// A copy of `s`, or None when it is longer than `N` octets.
    pub fn new(s: &str) -> Option<Self> {
        Bytes::from_slice(s.as_bytes()).map(Text)
    }

    pub fn as_str(&self) -> &str {
        // Every way to make one checks the octets, so this never falls
        // back.
        core::str::from_utf8(self.0.as_slice()).unwrap_or("")
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl<const N: usize> core::fmt::Debug for Text<N> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        core::fmt::Debug::fmt(self.as_str(), f)
    }
}

/// Writes words into a buffer from its start.
pub struct Writer<'b> {
    out: &'b mut [u8],
    at: usize,
}

impl<'b> Writer<'b> {
    pub fn new(out: &'b mut [u8]) -> Self {
        Writer { out, at: 0 }
    }

    /// The octets written.
    pub fn len(&self) -> usize {
        self.at
    }

    pub fn is_empty(&self) -> bool {
        self.at == 0
    }

    pub fn word(&mut self, v: u64) -> Result<(), Overflow> {
        let end = self.at.checked_add(WORD).ok_or(Overflow)?;
        self.out
            .get_mut(self.at..end)
            .ok_or(Overflow)?
            .copy_from_slice(&v.to_le_bytes());
        self.at = end;
        Ok(())
    }

    /// A length word, then the octets, padded with zeros to a whole word.
    pub fn octets(&mut self, s: &[u8]) -> Result<(), Overflow> {
        self.word(s.len() as u64)?;
        let padded = s.len().div_ceil(WORD).checked_mul(WORD).ok_or(Overflow)?;
        let end = self.at.checked_add(padded).ok_or(Overflow)?;
        let room = self.out.get_mut(self.at..end).ok_or(Overflow)?;
        let (data, pad) = room.split_at_mut(s.len());
        data.copy_from_slice(s);
        pad.fill(0);
        self.at = end;
        Ok(())
    }
}

/// Reads words from a buffer's start. Octets past the value are ignored:
/// the buffer is larger than any one value.
pub struct Reader<'b> {
    input: &'b [u8],
    at: usize,
}

impl<'b> Reader<'b> {
    pub fn new(input: &'b [u8]) -> Self {
        Reader { input, at: 0 }
    }

    /// The octets read.
    pub fn position(&self) -> usize {
        self.at
    }

    pub fn word(&mut self) -> Result<u64, Malformed> {
        let end = self.at.checked_add(WORD).ok_or(Malformed)?;
        let w = self.input.get(self.at..end).ok_or(Malformed)?;
        let mut b = [0u8; WORD];
        b.copy_from_slice(w);
        self.at = end;
        Ok(u64::from_le_bytes(b))
    }

    /// A length word of at most `max`, then that many octets, padded with
    /// zeros to a whole word: a nonzero padding octet is [`Malformed`].
    pub fn octets(&mut self, max: usize) -> Result<&'b [u8], Malformed> {
        let n = self.word()?;
        self.octets_counted(n, max)
    }

    /// `length` octets, at most `max`, with no length word, padded with
    /// zeros to a whole word: a result's bytes or string, whose length came
    /// back in a register. A nonzero padding octet is [`Malformed`].
    pub fn octets_counted(&mut self, length: u64, max: usize) -> Result<&'b [u8], Malformed> {
        let n = usize::try_from(length).map_err(|_| Malformed)?;
        if n > max {
            return Err(Malformed);
        }
        let padded = n.div_ceil(WORD).checked_mul(WORD).ok_or(Malformed)?;
        let end = self.at.checked_add(padded).ok_or(Malformed)?;
        let all = self.input.get(self.at..end).ok_or(Malformed)?;
        let (octets, pad) = all.split_at_checked(n).ok_or(Malformed)?;
        if pad.iter().any(|&o| o != 0) {
            return Err(Malformed);
        }
        self.at = end;
        Ok(octets)
    }
}

/// A value in the buffer layout (module docs).
pub trait Words: Sized {
    fn put(&self, w: &mut Writer<'_>) -> Result<(), Overflow>;
    fn get(r: &mut Reader<'_>) -> Result<Self, Malformed>;
}

macro_rules! unsigned {
    ($($t:ty),*) => {$(
        impl Words for $t {
            fn put(&self, w: &mut Writer<'_>) -> Result<(), Overflow> {
                w.word(u64::from(*self))
            }
            fn get(r: &mut Reader<'_>) -> Result<Self, Malformed> {
                <$t>::try_from(r.word()?).map_err(|_| Malformed)
            }
        }
    )*};
}
unsigned!(u8, u16, u32, u64);

macro_rules! signed {
    ($($t:ty),*) => {$(
        /// Sign-extended to 64 bits.
        impl Words for $t {
            fn put(&self, w: &mut Writer<'_>) -> Result<(), Overflow> {
                w.word(i64::from(*self) as u64)
            }
            fn get(r: &mut Reader<'_>) -> Result<Self, Malformed> {
                <$t>::try_from(r.word()? as i64).map_err(|_| Malformed)
            }
        }
    )*};
}
signed!(i8, i16, i32, i64);

impl Words for bool {
    fn put(&self, w: &mut Writer<'_>) -> Result<(), Overflow> {
        w.word(u64::from(*self))
    }
    fn get(r: &mut Reader<'_>) -> Result<Self, Malformed> {
        match r.word()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(Malformed),
        }
    }
}

impl<const I: u16> Words for Slot<I> {
    fn put(&self, w: &mut Writer<'_>) -> Result<(), Overflow> {
        w.word(self.0)
    }
    fn get(r: &mut Reader<'_>) -> Result<Self, Malformed> {
        r.word().map(Slot)
    }
}

/// An optional slot: 0 for none, as in a register.
impl<const I: u16> Words for Option<Slot<I>> {
    fn put(&self, w: &mut Writer<'_>) -> Result<(), Overflow> {
        w.word(self.map_or(0, |s| s.0))
    }
    fn get(r: &mut Reader<'_>) -> Result<Self, Malformed> {
        let a = r.word()?;
        Ok((a != 0).then_some(Slot(a)))
    }
}

/// A sequence: a count word, then the elements.
impl<T: Words + Copy + Default, const N: usize> Words for Bounded<T, N> {
    fn put(&self, w: &mut Writer<'_>) -> Result<(), Overflow> {
        w.word(self.len as u64)?;
        self.put_elements(w)
    }
    fn get(r: &mut Reader<'_>) -> Result<Self, Malformed> {
        let count = r.word()?;
        Self::get_counted(r, count)
    }
}

/// An array: its elements, with no count.
impl<T: Words + Copy + Default, const N: usize> Words for [T; N] {
    fn put(&self, w: &mut Writer<'_>) -> Result<(), Overflow> {
        self.iter().try_for_each(|v| v.put(w))
    }
    fn get(r: &mut Reader<'_>) -> Result<Self, Malformed> {
        let mut a = [T::default(); N];
        for v in a.iter_mut() {
            *v = T::get(r)?;
        }
        Ok(a)
    }
}

impl<const N: usize> Words for Bytes<N> {
    fn put(&self, w: &mut Writer<'_>) -> Result<(), Overflow> {
        w.octets(self.as_slice())
    }
    fn get(r: &mut Reader<'_>) -> Result<Self, Malformed> {
        Bytes::from_slice(r.octets(N)?).ok_or(Malformed)
    }
}

impl<const N: usize> Words for Text<N> {
    fn put(&self, w: &mut Writer<'_>) -> Result<(), Overflow> {
        w.octets(self.0.as_slice())
    }
    fn get(r: &mut Reader<'_>) -> Result<Self, Malformed> {
        let s = core::str::from_utf8(r.octets(N)?).map_err(|_| Malformed)?;
        Text::new(s).ok_or(Malformed)
    }
}

/// Encodes `v` from the start of `out`: the octets written.
pub fn encode<T: Words>(v: &T, out: &mut [u8]) -> Result<usize, Overflow> {
    let mut w = Writer::new(out);
    v.put(&mut w)?;
    Ok(w.len())
}

/// Decodes a `T` from the start of `input`.
pub fn decode<T: Words>(input: &[u8]) -> Result<T, Malformed> {
    T::get(&mut Reader::new(input))
}

/// Decodes a `T` from the start of `input`, with the octets it took. Since
/// decoding is strict, encoding the value again gives exactly those octets.
pub fn decode_span<T: Words>(input: &[u8]) -> Result<(T, usize), Malformed> {
    let mut r = Reader::new(input);
    let v = T::get(&mut r)?;
    Ok((v, r.position()))
}
