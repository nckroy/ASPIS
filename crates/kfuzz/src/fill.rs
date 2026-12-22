// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a record puts in its thread's IPC buffer before its call: a
//! message with its capabilities and receive slots (kernel specification
//! K28), or the one value the method takes there, in
//! `idl_rt::kernel`'s layout. The words come from the record's seed, so
//! the record needn't carry them.

use idl_rt::kernel::{
    WORD,
    buffer::{BUFFER_WORDS, CAPS, MAX_CAPS, MSG, MSG_LEN, RECV_SLOTS, USER_DATA},
};

use crate::pool::{self, Seed};
use crate::program::{Env, Fill, Record, resolve};
use crate::rng::{Rng, interesting};
use crate::rows::{self, Row};
use crate::table::{MAX_WORDS, Method, Shape, Type};

/// Hands `put` each word that `r` puts in the IPC buffer, with its offset
/// there, a multiple of 8. The words never reach the runtime's own word, at
/// `USER_DATA`.
pub fn fill(r: &Record, env: &impl Env, put: &mut dyn FnMut(usize, u64)) {
    let Some(m) = r.method().filter(|_| r.fill != Fill::Stale) else {
        return;
    };
    // The word to spoil, if one is: any of those the call fills.
    let mut spoiled = None;
    if r.fill == Fill::OneWrong {
        let mut n = 0;
        walk(r, m, env, None, &mut |_, _| n += 1);
        spoiled = Some(Rng::new(!r.fill_seed).below(n));
    }
    walk(r, m, env, spoiled, put);
}

/// [`fill`], with word `spoiled` wrong.
fn walk(
    r: &Record,
    m: &Method,
    env: &impl Env,
    spoiled: Option<u64>,
    put: &mut dyn FnMut(usize, u64),
) {
    let mut w = Walk {
        rng: Rng::new(r.fill_seed),
        row: rows::of(m),
        env,
        noise: r.fill == Fill::Noise,
        spoiled,
        done: 0,
        put,
    };
    if m.message {
        let info = r.words(env);
        let at = m.words.iter().position(|x| x.ty == Type::Info);
        let info = at.and_then(|i| info.get(i)).copied().unwrap_or(0);
        w.message(r.id, (info & 0x3ff).min(MSG_LEN as u64) as usize);
    }
    if m.receive {
        w.receive_slots(r.id);
    }
    if let Some((name, shape)) = &m.value {
        let mut at = BUFFER_WORDS;
        w.shape(name, shape, &mut at);
    }
}

struct Walk<'a, E> {
    rng: Rng,
    row: Option<&'static Row>,
    env: &'a E,
    noise: bool,
    spoiled: Option<u64>,
    /// The words put so far.
    done: u64,
    put: &'a mut dyn FnMut(usize, u64),
}

impl<E: Env> Walk<'_, E> {
    /// Puts `v` at `at`, or something else if this word is to be wrong.
    fn word(&mut self, at: usize, v: u64) {
        let v = if self.noise || self.spoiled == Some(self.done) {
            interesting(&mut self.rng)
        } else {
            v
        };
        self.done += 1;
        (self.put)(at, v);
    }

    /// A message of `len` octets, with three capabilities' addresses,
    /// however many the info word says.
    fn message(&mut self, id: u8, len: usize) {
        for i in 0..len.div_ceil(WORD) {
            let v = self.rng.word();
            self.word(MSG + WORD * i, v);
        }
        for i in 0..MAX_CAPS {
            let v = self.any_slot(id);
            self.word(CAPS + WORD * i, v);
        }
    }

    /// Three receive slots among the record's own.
    fn receive_slots(&mut self, id: u8) {
        for i in 0..MAX_CAPS {
            let slot = pool::made(id, i as u64);
            let words = [
                self.env.pool_cnode(),
                self.env.slot(slot),
                pool::RADIX as u64,
            ];
            for (k, v) in words.into_iter().enumerate() {
                self.word(RECV_SLOTS + WORD * (3 * i + k), v);
            }
        }
    }

    /// The address of some slot: a seed's, or one an earlier record may
    /// have filled.
    fn any_slot(&mut self, id: u8) -> u64 {
        match self.rng.pick(Seed::ALL) {
            Some(s) if self.rng.chance(3, 4) => self.env.seed(*s),
            _ => {
                let before = self.rng.below(id.max(1) as u64) as u8;
                self.env.slot(pool::made(before, 0))
            }
        }
    }

    /// The value called `name`, from octet `at` on.
    fn shape(&mut self, name: &str, s: &Shape, at: &mut usize) {
        let role = self.row.and_then(|r| r.role(name));
        match s {
            Shape::Word(ty) => {
                let o = crate::typed::value(&mut self.rng, *ty, role);
                let v = resolve(o, self.env);
                self.next(at, v);
            }
            Shape::Struct(fields) => {
                for (n, f) in *fields {
                    self.shape(n, f, at);
                }
            }
            Shape::Array(e, n) => {
                for _ in 0..*n {
                    self.shape(name, e, at);
                }
            }
            Shape::Seq(e, max) => {
                // A sequence of structs has a role for its count, since
                // its fields have their own. Others are mostly short.
                let n = match (e, role) {
                    (Shape::Struct(_), Some(_)) => {
                        let o = crate::typed::value(&mut self.rng, Type::Uint(*max), role);
                        resolve(o, self.env)
                    }
                    _ if self.rng.chance(1, 8) => self.rng.below(max + 1),
                    _ => self.rng.below(4),
                }
                .min(*max);
                self.next(at, n);
                for _ in 0..n {
                    self.shape(name, e, at);
                }
            }
            Shape::Octets(max) => {
                let n = self.length(*max);
                self.next(at, n);
                for i in 0..n.div_ceil(WORD as u64) {
                    // Zeros past the last octet, as every writer pads.
                    let left = n - i * WORD as u64;
                    let mask = match left {
                        0..8 => (1 << (8 * left)) - 1,
                        _ => u64::MAX,
                    };
                    let v = self.rng.word() & mask;
                    self.next(at, v);
                }
            }
            Shape::Text(max) => {
                let n = self.length(*max);
                self.next(at, n);
                self.text(n, at);
            }
        }
    }

    /// How many octets a value of at most `max` has: mostly a few.
    fn length(&mut self, max: u64) -> u64 {
        if self.rng.chance(3, 4) {
            self.rng.range(1, 16)
        } else {
            self.rng.range(1, max)
        }
        .min(max)
    }

    /// `n` octets of UTF-8, from octet `at` on, padded with zeros to a
    /// word: mostly letters, some characters of more octets, and in one
    /// text in eight a control character, which `log_ring/write` refuses.
    fn text(&mut self, n: u64, at: &mut usize) {
        const WIDE: &[char] = &['é', '€', '𝄞', ' '];
        const CONTROLS: &[char] = &['\n', '\r', '\x1b', '\0', '\x7f', '\u{85}'];
        let control = self.rng.chance(1, 8).then(|| self.rng.below(n));
        let (mut word, mut i) = (0, 0);
        while i < n {
            let from = match control {
                Some(c) if c == i => CONTROLS,
                _ if self.rng.chance(1, 16) => WIDE,
                _ => &[],
            };
            let c = match self.rng.pick(from) {
                Some(c) if i + c.len_utf8() as u64 <= n => *c,
                _ => char::from(b'a' + self.rng.below(26) as u8),
            };
            for o in c.encode_utf8(&mut [0; 4]).bytes() {
                word |= u64::from(o) << (8 * (i % 8));
                i += 1;
                if i.is_multiple_of(8) || i == n {
                    self.next(at, word);
                    word = 0;
                }
            }
        }
    }

    /// Puts `v` at octet `at`, and moves on. A value never outgrows the
    /// message area (`idl::kernel`'s checks), and nothing is put past it.
    fn next(&mut self, at: &mut usize, v: u64) {
        if *at + WORD <= USER_DATA {
            self.word(*at, v);
            *at += WORD;
        }
    }
}

const _: () = assert!(MAX_WORDS == 7);
