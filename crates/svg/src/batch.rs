// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A batch in octets.
//!
//! **This form is a stand-in.** The operations belong in the interface of
//! Display SVG (ADR 0010, rule 7). Once `aspis.surface` has their types,
//! [`Written`] and [`write`] go, and only the document's own paths and lists
//! of points are kept in this form.
//!
//! Every number is big-endian (ADR 0062). There is one way to write each
//! batch, and the reader takes no other:
//!
//! | What | Octets |
//! |---|---|
//! | An operation, an attribute, a piece of a path, a step of a transform | 1 for its number, then its parts in the order in which its type has them |
//! | An element, an `id`, a class | 4 |
//! | A kind, a name, any other word with few values | 1 |
//! | A place, a length, a factor, an angle | 4, signed |
//! | An opacity, a weight | 2 |
//! | The number of a surface | 8 |
//! | A color | 4: red, green, blue, alpha |
//! | An [`Ink`](crate::Ink) | 1, and a color after a 1 |
//! | Something that may be missing | 1: 0, or 1 and the thing |
//! | A list, a text | 4 for its length in octets, then its items |

use alloc::vec::Vec;

use crate::{
    Batch, Op, Problem, Refused,
    octets::{Octets, Packed},
};

/// A batch in octets, as a client sends it. Places are octets from its start.
#[derive(Clone, Copy, Debug)]
pub struct Written<'a>(pub &'a [u8]);

impl Batch for Written<'_> {
    fn each(
        &self,
        take: &mut dyn FnMut(u32, Op<'_>) -> Result<(), Refused>,
    ) -> Result<(), Refused> {
        let mut octets = Octets::new(self.0);
        while !octets.is_empty() {
            let at = place(self.0.len() - octets.len());
            let op = Op::read(&mut octets).ok_or(Refused::Bad {
                problem: Problem::Malformed,
                at,
                element: None,
            })?;
            take(at, op)?;
        }
        Ok(())
    }

    fn end(&self) -> u32 {
        place(self.0.len())
    }
}

fn place(at: usize) -> u32 {
    at.try_into().unwrap_or(u32::MAX)
}

/// The octets of a batch.
pub fn write(ops: &[Op<'_>]) -> Vec<u8> {
    let mut octets = Vec::new();
    ops.iter().for_each(|op| op.write(&mut octets));
    octets
}
