// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! An entry's environment (C19): `NAME=value` with a zero octet after
//! each, at most a page in all.
//!
//! The format is C19's own, from this one module, until the design backlog's D107
//! settles a real one. The spawn engine takes an environment as opaque
//! octets.
//!
//! - A **name** starts with a letter or `_`, and goes on with letters,
//!   digits, `_`, `-` and `.`. So every kernel argument's key is a name.
//! - A **value** is any octets but zero.
//! - A name is given once.
//!
//! [`compose`] writes what a process gets, from three sources:
//!
//! 1. [`RUN`], the number of the entry's run, which a server takes as its
//!    epoch. No other source can set it;
//! 2. the manifest's variables;
//! 3. the kernel arguments `root.<entry>.<key>=v` (ADR 0073, rule 10),
//!    each `key=v` here with the key unchanged. One of the manifest's name
//!    replaces its value. One that doesn't fit is left out, and the caller
//!    is told, and the manifest's value stands.

use kargs::{Arg, Value};

/// The most octets an environment takes: a page.
pub const MAX: usize = 4096;

/// The variable that holds the number of the entry's run, in decimal, from
/// 1 to [`MAX_RUN`].
pub const RUN: &str = "ASPIS_RUN";

/// The last run an entry may have: a server's epoch has 12 bits.
pub const MAX_RUN: u16 = 4095;

/// What starts the names that the system gives. No manifest may set one,
/// and no kernel argument can, since its keys are in lower case.
pub const RESERVED: &str = "ASPIS_";

/// What an environment, or a variable for one, breaks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The last variable has no zero octet after it.
    Unended,
    /// A variable has no `=`.
    NoValue,
    /// A name isn't one (module docs).
    BadName,
    /// A value holds a zero octet.
    BadValue,
    /// A name is there twice.
    Duplicate,
    /// The manifest sets a name that starts with [`RESERVED`].
    Reserved,
    /// The variable doesn't fit in what is left.
    TooLong,
}

/// Whether `s` is a variable's name (module docs).
pub fn is_name(s: &[u8]) -> bool {
    let [first, rest @ ..] = s else {
        return false;
    };
    (first.is_ascii_alphabetic() || *first == b'_')
        && rest
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

/// An environment's variables, each a name and its value, in order. The
/// first thing that breaks the format is given once, and ends them.
/// [`check`] refuses a name given twice, which this doesn't look for.
#[derive(Clone, Debug)]
pub struct Vars<'a> {
    rest: &'a [u8],
}

/// The variables of `block`.
pub fn vars(block: &[u8]) -> Vars<'_> {
    Vars { rest: block }
}

impl<'a> Iterator for Vars<'a> {
    type Item = Result<(&'a str, &'a [u8]), Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.rest.is_empty() {
            return None;
        }
        let block = core::mem::take(&mut self.rest);
        let Some(end) = block.iter().position(|&b| b == 0) else {
            return Some(Err(Error::Unended));
        };
        let (var, rest) = block.split_at(end);
        let Some(eq) = var.iter().position(|&b| b == b'=') else {
            return Some(Err(Error::NoValue));
        };
        let (name, value) = var.split_at(eq);
        // A name is ASCII, so the conversion can't fail once it is one.
        let Some(name) = core::str::from_utf8(name)
            .ok()
            .filter(|n| is_name(n.as_bytes()))
        else {
            return Some(Err(Error::BadName));
        };
        // Past the zero octet, and past the `=`.
        self.rest = rest.get(1..).unwrap_or(&[]);
        Some(Ok((name, value.get(1..).unwrap_or(&[]))))
    }
}

/// The value of `name` in `block`, if it is there before anything that
/// breaks the format.
pub fn get<'a>(block: &'a [u8], name: &str) -> Option<&'a [u8]> {
    vars(block)
        .map_while(Result::ok)
        .find(|(n, _)| *n == name)
        .map(|(_, v)| v)
}

/// The number of the entry's run, as [`compose`] wrote it.
pub fn run(block: &[u8]) -> Option<u16> {
    let v = get(block, RUN)?;
    if v.starts_with(b"0") || !v.iter().all(u8::is_ascii_digit) {
        return None;
    }
    core::str::from_utf8(v)
        .ok()?
        .parse()
        .ok()
        .filter(|n| (1..=MAX_RUN).contains(n))
}

/// Checks that `block` is an environment.
pub fn check(block: &[u8]) -> Result<(), Error> {
    for (i, v) in vars(block).enumerate() {
        let (name, _) = v?;
        if vars(block).take(i).any(|e| e.is_ok_and(|(n, _)| n == name)) {
            return Err(Error::Duplicate);
        }
    }
    Ok(())
}

/// Checks a manifest entry's variables: an environment with no
/// [`RESERVED`] name.
pub fn check_manifest(block: &[u8]) -> Result<(), Error> {
    check(block)?;
    if vars(block).any(|v| v.is_ok_and(|(n, _)| n.starts_with(RESERVED))) {
        return Err(Error::Reserved);
    }
    Ok(())
}

/// Writes an environment into a caller's buffer, of which it uses at most
/// [`MAX`] octets.
#[derive(Debug)]
pub struct Writer<'b> {
    buf: &'b mut [u8],
    len: usize,
}

impl<'b> Writer<'b> {
    /// An empty environment.
    pub fn new(buf: &'b mut [u8]) -> Writer<'b> {
        let n = buf.len().min(MAX);
        Writer {
            buf: buf.get_mut(..n).unwrap_or_default(),
            len: 0,
        }
    }

    /// What was written.
    pub fn written(&self) -> &[u8] {
        self.buf.get(..self.len).unwrap_or(&[])
    }

    /// What was written, for as long as the buffer lives.
    pub fn finish(self) -> &'b [u8] {
        self.buf.get(..self.len).unwrap_or(&[])
    }

    /// Sets `name` to `value`: replaces the variable if there is one, and
    /// writes a new one at the end. On an error nothing changes.
    pub fn set(
        &mut self,
        name: &str,
        value: impl Iterator<Item = u8> + Clone,
    ) -> Result<(), Error> {
        if !is_name(name.as_bytes()) {
            return Err(Error::BadName);
        }
        if value.clone().any(|b| b == 0) {
            return Err(Error::BadValue);
        }
        let old = self.place(name);
        let gone = old.as_ref().map_or(0, |r| r.len());
        // The `=` and the zero octet.
        let new = name.len() + 2 + value.clone().count();
        if self.len - gone + new > self.buf.len() {
            return Err(Error::TooLong);
        }
        if let Some(r) = old {
            self.buf.copy_within(r.end..self.len, r.start);
            self.len -= gone;
        }
        let octets = name.bytes().chain(*b"=").chain(value).chain([0]);
        for (to, b) in self.buf.iter_mut().skip(self.len).zip(octets) {
            *to = b;
        }
        self.len += new;
        Ok(())
    }

    /// Where `name`'s variable lies, its zero octet included.
    fn place(&self, name: &str) -> Option<core::ops::Range<usize>> {
        let mut at = 0;
        for (n, v) in vars(self.written()).map_while(Result::ok) {
            let end = at + n.len() + 2 + v.len();
            if n == name {
                return Some(at..end);
            }
            at = end;
        }
        None
    }
}

/// Whose a `root.` kernel argument is (ADR 0073, rule 10).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RootKey<'a> {
    /// `root.<key>`: the root server's own.
    Own(&'a str),
    /// `root.<entry>.<key>`: an entry's, by its name. An entry's name has
    /// no dot, so the first one ends it.
    Entry { entry: &'a str, key: &'a str },
}

/// Reads a kernel argument's key. None for one that isn't under `root.`.
pub fn root_key(key: &str) -> Option<RootKey<'_>> {
    let own = key.strip_prefix("root.")?;
    Some(match own.split_once('.') {
        Some((entry, key)) => RootKey::Entry { entry, key },
        None => RootKey::Own(own),
    })
}

/// The root server's argument that multiplies every deadline of the boot,
/// for a slow machine: a whole number from 1.
pub const DEADLINE_SCALE: &str = "root.deadline-scale";

/// [`DEADLINE_SCALE`]'s value in the kernel arguments `line`, 1 if it isn't
/// there. None for one that is no such number.
pub fn deadline_scale(line: &[u8]) -> Option<u32> {
    match kargs::lookup(line, DEADLINE_SCALE).value {
        None => Some(1),
        Some(v) => {
            let v = v?.raw();
            // `parse` would take a sign.
            let digits = v.bytes().all(|b| b.is_ascii_digit());
            v.parse().ok().filter(|&n| digits && n >= 1)
        }
    }
}

/// The octets of an argument's value, without its quotes and escapes. An
/// argument with no value gives none.
fn value_octets<'a>(v: Option<Value<'a>>) -> impl Iterator<Item = u8> + Clone + use<'a> {
    let quoted = matches!(v, Some(Value::Quoted(_)));
    let mut raw = v.map_or("", |v| v.raw()).bytes();
    core::iter::from_fn(move || match raw.next()? {
        // The parser took the value, so an escape has an octet after it.
        b'\\' if quoted => raw.next(),
        b => Some(b),
    })
}

/// Writes the environment of the entry `entry`'s run `run` into `buf`
/// (module docs), from the manifest's `variables` and the kernel
/// arguments, and returns it. `left_out` hears of each argument left out,
/// by its key and why. Fails only for a run past [`MAX_RUN`], or a
/// manifest's variable that [`check_manifest`] would refuse or that
/// doesn't fit in `buf`.
pub fn compose<'b, 'a>(
    buf: &'b mut [u8],
    entry: &str,
    run: u16,
    variables: &[u8],
    args: impl Iterator<Item = Arg<'a>>,
    mut left_out: impl FnMut(&'a str, Error),
) -> Result<&'b [u8], Error> {
    let mut w = Writer::new(buf);
    if !(1..=MAX_RUN).contains(&run) {
        return Err(Error::BadValue);
    }
    let digits = [run / 1000 % 10, run / 100 % 10, run / 10 % 10, run % 10];
    w.set(
        RUN,
        digits
            .into_iter()
            .skip_while(|&d| d == 0)
            .map(|d| b'0' + d as u8),
    )?;
    check_manifest(variables)?;
    for v in vars(variables) {
        let (name, value) = v?;
        w.set(name, value.iter().copied())?;
    }
    for a in args {
        if let Some(RootKey::Entry { entry: e, key }) = root_key(a.key)
            && e == entry
            && let Err(err) = w.set(key, value_octets(a.value))
        {
            left_out(a.key, err);
        }
    }
    Ok(w.finish())
}
