// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The methods of the `[kernel]` interfaces, generated from the IDL at
//! build time (`build.rs`): one [`Method`] each, with the type of every
//! word of its request and its result, in the order of the ABI modules'
//! `In` and `Out`, what travels in the IPC buffer, and the errors it
//! declares. `tests/table.rs` holds the table against the kernel's own
//! (`kabi`).

use idl_rt::kernel::MessageInfo;

include!(concat!(env!("OUT_DIR"), "/methods.rs"));

/// The most words a request holds: the registers x1 to x7.
pub const MAX_WORDS: usize = 7;

/// The type of one word.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Type {
    /// A capability's address: its kind ([`kind`]), the rights it needs,
    /// and whether 0 means none.
    Slot {
        kind: u16,
        rights: u8,
        optional: bool,
    },
    /// When a wait ends: an absolute count, 0 for never.
    Deadline,
    /// A message's info word, to send.
    Info,
    /// A message's info word, as a receive returns it.
    Received,
    Bool,
    /// A number, at most this.
    Uint(u64),
    /// One of these values.
    Enum(&'static [(u64, &'static str)]),
    /// Any of these bits.
    Flags(&'static [(u64, &'static str)]),
    /// An error's detail, which means something only with that error.
    Detail,
}

/// One word of a request or a result.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Word {
    pub name: &'static str,
    pub ty: Type,
}

/// A value in the IPC buffer, in `idl_rt::kernel`'s layout.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shape {
    Word(Type),
    /// A length word, then at most this many octets, padded to a word.
    Octets(u64),
    /// The same, of octets that are UTF-8.
    Text(u64),
    /// A count word, then at most this many elements.
    Seq(&'static Shape, u64),
    /// This many elements.
    Array(&'static Shape, u64),
    Struct(&'static [(&'static str, Shape)]),
}

/// One method.
#[derive(Debug, PartialEq, Eq)]
pub struct Method {
    /// Its place in [`METHODS`].
    pub place: u8,
    /// The interface's ADR 0070 number, which is the target's kind too.
    pub interface: u16,
    /// The interface's last name: `thread` for `aspis.kernel.thread`.
    pub interface_name: &'static str,
    pub major: u16,
    /// The method's number, `@n` in its IDL file.
    pub index: u16,
    pub name: &'static str,
    /// Whether it ignores its target.
    pub is_static: bool,
    /// The rights it needs on its target.
    pub needs: u8,
    /// Bit c for each of the interface's errors, of code c, that it
    /// declares.
    pub errors: u64,
    /// Whether the request carries a message in the IPC buffer.
    pub message: bool,
    /// Whether the request carries receive slots there.
    pub receive: bool,
    /// The other value the request carries there, and its name.
    pub value: Option<(&'static str, Shape)>,
    /// Whether the result uses the IPC buffer.
    pub buffer_out: bool,
    /// The request's words, at most [`MAX_WORDS`].
    pub words: &'static [Word],
    /// The result's words, then the errors' details.
    pub outs: &'static [Word],
}

impl Method {
    /// The type of its target's address, unless it has none.
    pub fn target(&self) -> Option<Type> {
        (!self.is_static).then_some(Type::Slot {
            kind: self.interface,
            rights: self.needs,
            optional: false,
        })
    }

    /// Operand `i`'s name and type: 0 is the target, and `i` from 1 the
    /// request's word `i - 1`. None for one the method doesn't have.
    pub fn operand(&self, i: usize) -> Option<(&'static str, Type)> {
        match i.checked_sub(1) {
            None => self.target().map(|t| ("target", t)),
            Some(w) => self.words.get(w).map(|w| (w.name, w.ty)),
        }
    }

    /// The operand called `name`.
    pub fn operand_of(&self, name: &str) -> Option<usize> {
        (0..=MAX_WORDS).find(|&i| self.operand(i).is_some_and(|(n, _)| n == name))
    }

    /// Whether the request uses the IPC buffer.
    pub fn buffer_in(&self) -> bool {
        self.message || self.receive || self.value.is_some()
    }

    /// Checks the result's words after a call that succeeded: the name of
    /// the first that its type can't hold, if any. The kernel and the
    /// caller are of one build here, so a value the type doesn't name is
    /// wrong, not new.
    pub fn misfit(&self, out: &[u64]) -> Option<&'static str> {
        self.outs
            .iter()
            .zip(out)
            .find(|(w, v)| !w.ty.holds(**v))
            .map(|(w, _)| w.name)
    }
}

impl Type {
    /// Whether `v` is a value of the type, as a result.
    pub fn holds(&self, v: u64) -> bool {
        match *self {
            Type::Bool => v <= 1,
            Type::Uint(max) => v <= max,
            Type::Enum(values) => values.iter().any(|(x, _)| *x == v),
            Type::Flags(bits) => v & !mask(bits) == 0,
            Type::Received => MessageInfo::received(v).is_ok(),
            Type::Slot { .. } | Type::Deadline | Type::Info | Type::Detail => true,
        }
    }
}

/// The bits a flags type names.
pub fn mask(bits: &[(u64, &str)]) -> u64 {
    bits.iter().fold(0, |a, (b, _)| a | b)
}

/// A method, by its place in [`METHODS`]. It means nothing outside one
/// build: a program's octets hold the method's numbers instead.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MethodId(u8);

const _: () = assert!(METHODS.len() <= u8::MAX as usize && !METHODS.is_empty());

impl MethodId {
    /// Every method.
    pub fn all() -> impl Iterator<Item = MethodId> {
        (0..METHODS.len() as u8).map(MethodId)
    }

    /// The method number `n` modulo how many there are.
    pub const fn wrap(n: u64) -> MethodId {
        MethodId((n % METHODS.len() as u64) as u8)
    }

    /// The method with these numbers.
    pub fn find(interface: u16, major: u16, index: u16) -> Option<MethodId> {
        MethodId::all().find(|i| {
            let m = i.get();
            m.interface == interface && m.major == major && m.index == index
        })
    }

    /// The method `name` of the interface whose last name is `interface`,
    /// at its first major.
    pub fn named(interface: &str, name: &str) -> Option<MethodId> {
        MethodId::all().find(|i| {
            let m = i.get();
            m.interface_name == interface && m.name == name
        })
    }

    /// Its place in [`METHODS`], for a caller's own table of counts.
    pub const fn place(self) -> usize {
        self.0 as usize
    }

    pub fn get(self) -> &'static Method {
        // Every MethodId is below METHODS' length: `all` and `wrap` are the
        // only makers, and the table isn't empty.
        METHODS.get(self.place()).unwrap_or(&METHODS[0])
    }
}

/// A kind's name, or `?`.
pub fn kind_name(k: u16) -> &'static str {
    kind::ALL
        .iter()
        .find(|(n, _)| *n == k)
        .map_or("?", |(_, name)| name)
}
