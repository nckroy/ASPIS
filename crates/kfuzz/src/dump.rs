// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A program as text: a line for its header, then one a record. It is for
//! people to read. No tool reads it back: one that did would need a grammar
//! (ADR 0013).
//!
//! ```text
//! 2 executors, 1 victim (wait), force-preempt, victim seed 0x2a
//! r0 x1 untyped/retype(on untyped, type endpoint, size_bits 0, ...)
//! r1 x2 cnode/mint(on pool, index r1.0, depth 10, ...)
//! r2 supervisor interrupt_control/get(on good, intid 7, ...) must be refused
//! r3 supervisor raises the shared interrupt
//! ```
//!
//! `r1.0` is slot 0 of those record 1 fills, `run 3.0` slot 0 of run 3,
//! `pool` the pool CNode, `good` the supervisor's own legal value, and
//! `own-ram` one of what it keeps to break a call with. A record is named
//! by its number, not its place, so the lines of a shrunk program name the
//! same slots as before.

use core::fmt::{Display, Formatter, Result, Write as _};

use crate::hostile::Own;
use crate::pool::{Seed, Window};
use crate::program::{Choice, Fill, Flags, Op, Operand, Program, Record, SUPERVISOR};
use crate::rows::{self, Class};
use crate::table::Type;

impl Display for Program {
    fn fmt(&self, f: &mut Formatter<'_>) -> Result {
        let h = self.header();
        let many = |n: u8| if n == 1 { "" } else { "s" };
        write!(
            f,
            "{} executor{}, {} victim{} (",
            h.executors,
            many(h.executors),
            h.victims,
            many(h.victims)
        )?;
        for (i, m) in h.modes.iter().take(h.victims as usize).enumerate() {
            if i > 0 {
                f.write_str(", ")?;
            }
            f.write_str(m.name())?;
        }
        f.write_char(')')?;
        for (flag, name) in Flags::ALL {
            if h.flags.has(flag) {
                write!(f, ", {name}")?;
            }
        }
        writeln!(f, ", victim seed {:#x}", h.victim_seed)?;
        for r in self.records() {
            writeln!(f, "{r}")?;
        }
        Ok(())
    }
}

impl Display for Record {
    fn fmt(&self, f: &mut Formatter<'_>) -> Result {
        write!(f, "r{} ", self.id)?;
        match self.actor {
            SUPERVISOR => f.write_str("supervisor ")?,
            n => write!(f, "x{n} ")?,
        }
        let m = match self.op {
            Op::Call(m) => m.get(),
            Op::RaiseSpi => return f.write_str("raises the shared interrupt"),
            Op::RaiseMsi => return f.write_str("raises the message-signaled interrupt"),
        };
        write!(f, "{}/{}(", m.interface_name, m.name)?;
        let mut first = true;
        for (i, o) in self.operands.iter().enumerate() {
            let Some((name, ty)) = m.operand(i) else {
                continue;
            };
            if !first {
                f.write_str(", ")?;
            }
            first = false;
            // A lend has a word called `target` too.
            f.write_str(if i == 0 { "on" } else { name })?;
            f.write_char(' ')?;
            operand(f, *o, ty)?;
        }
        f.write_char(')')?;
        if self.fill != Fill::Stale {
            write!(f, " buffer {} {:#x}", self.fill.name(), self.fill_seed)?;
        }
        if rows::class(m) == Class::Global {
            f.write_str(" must be refused")?;
        }
        Ok(())
    }
}

/// One operand.
fn operand(f: &mut Formatter<'_>, o: Operand, ty: Type) -> Result {
    let Operand { choice, pick, raw } = o;
    match choice {
        Choice::Raw => match ty {
            Type::Enum(values) => match values.iter().find(|(v, _)| *v == raw) {
                Some((_, name)) => f.write_str(name),
                None => number(f, raw),
            },
            Type::Slot { .. } if raw == 0 => f.write_str("none"),
            _ => number(f, raw),
        },
        Choice::Seed => f.write_str(Seed::wrap(pick).name()),
        Choice::Made => write!(f, "r{pick}.{raw}"),
        Choice::Run => write!(f, "run {pick}.{raw}"),
        Choice::PoolCnode => f.write_str("pool"),
        Choice::Page => write!(f, "{}+{raw:#x}", Window::wrap(pick).name()),
        Choice::Past => f.write_str("past"),
        Choice::Soon => write!(f, "in {raw} us"),
        Choice::Never => f.write_str("never"),
        Choice::Good => f.write_str("good"),
        Choice::Own => f.write_str(Own::wrap(pick).name()),
    }
}

/// A number: small ones in decimal.
fn number(f: &mut Formatter<'_>, v: u64) -> Result {
    if v < 1024 {
        write!(f, "{v}")
    } else {
        write!(f, "{v:#x}")
    }
}
