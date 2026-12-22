// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A program from a seed and an index.
//!
//! **Generation never looks at results.** It keeps its own idea of what
//! each record makes, which is right when the calls succeed. So two numbers
//! give the same program on the host and in the guest, and a finding's
//! program can be made again without the log of what happened before it.
//!
//! **The mix.** Of 100 executors' records, about [`WELL_TYPED`] are right in
//! every operand the table knows about, [`ONE_WRONG`] have one thing wrong,
//! and the rest are noise. A wrong thing is a capability of another kind or
//! without a right, an empty or stale slot, an address in the last octets of
//! the address space, a number at some limit, an enum's unknown value, a
//! reserved bit, a wait with no deadline, or one wrong word in the IPC
//! buffer. One record in [`SUPERVISOR_IN`] is the
//! supervisor's: a global call with one thing wrong, a lend or a take-back,
//! or an interrupt. Methods come by their rows' weights
//! ([`crate::rows`]), and the ones that end a job or revoke an arena mostly
//! in the last quarter of the program, so the rest has something to work
//! on.

use crate::pool::{self, Seed};
use crate::program::{
    Choice, Fill, Flags, Header, MAX_RECORDS, Mode, OPERANDS, Op, Operand, Program, Record,
    SUPERVISOR,
};
use crate::rng::{Rng, interesting, mix};
use crate::rows::{self, Class, Makes, Role, Row};
use crate::sandbox::{MAX_EXECUTORS, MAX_VICTIMS};
use crate::table::{Method, MethodId, Type, kind};
use crate::typed;

/// Of 100 executors' records, how many are right in every operand.
pub const WELL_TYPED: u64 = 70;
/// Of 100 executors' records, how many have one thing wrong.
pub const ONE_WRONG: u64 = 20;
/// One record in this many is the supervisor's.
pub const SUPERVISOR_IN: u64 = 12;
/// One program in this many forces preemption, and one in this many has a
/// round of legal global calls.
pub const FLAG_IN: u64 = 8;

/// Makes program `index` of `seed`, in `out`, which a caller with a small
/// stack keeps in a static.
pub fn generate(seed: u64, index: u64, out: &mut Program) {
    let mut rng = Rng::new(mix(seed, index));
    out.clear();
    let mut flags = 0;
    for (f, _) in Flags::ALL {
        if rng.chance(1, FLAG_IN) {
            flags |= f;
        }
    }
    out.set_header(Header {
        executors: rng.range(1, MAX_EXECUTORS as u64) as u8,
        victims: rng.range(1, MAX_VICTIMS as u64) as u8,
        modes: core::array::from_fn(|_| rng.pick(&Mode::ALL).copied().unwrap_or(Mode::Compute)),
        flags: Flags(flags),
        victim_seed: rng.word(),
    });
    // Mostly full programs: making the arena costs the same for a short
    // one.
    let len = if rng.chance(3, 4) {
        MAX_RECORDS as u64
    } else {
        rng.range(1, MAX_RECORDS as u64)
    };
    let mut g = Gen {
        rng,
        id: 0,
        late: false,
        dests: 0,
        made: [(0, 0); MAX_RECORDS],
        runs: [0; pool::WINDOWS as usize],
    };
    for i in 0..len {
        g.id = i as u8;
        g.dests = 0;
        g.late = i * 4 >= len * 3 || g.rng.chance(1, 16);
        let executors = out.header().executors;
        let r = if g.rng.chance(1, SUPERVISOR_IN) {
            g.supervisor()
        } else {
            g.executor(executors)
        };
        out.push(r);
    }
}

struct Gen {
    rng: Rng,
    /// The record's number, which is its place.
    id: u8,
    /// Whether calls that end much may come now.
    late: bool,
    /// The destinations the record has used.
    dests: u64,
    /// What each record makes if its call succeeds: a kind, and how many.
    made: [(u16, u8); MAX_RECORDS],
    /// The kind that each run of slots holds, or 0.
    runs: [u16; pool::WINDOWS as usize],
}

impl Gen {
    /// A record of the supervisor's. Its operands are noise, which the
    /// normal form turns into the supervisor's own values and one wrong.
    fn supervisor(&mut self) -> Record {
        let which = self.rng.below(4);
        let wanted = |id: &MethodId| match which {
            0 | 1 => rows::class(id.get()) == Class::Global,
            _ => rows::is_lending(id.get()),
        };
        let n = MethodId::all().filter(wanted).count() as u64;
        let m = MethodId::all()
            .filter(wanted)
            .nth(self.rng.below(n) as usize)
            .unwrap_or(MethodId::wrap(0));
        let mut r = Record::new(m);
        self.noise(&mut r);
        r.id = self.id;
        r.actor = SUPERVISOR;
        r.fill_seed = self.rng.word();
        if which == 3 {
            r.op = if self.rng.chance(1, 2) {
                Op::RaiseSpi
            } else {
                Op::RaiseMsi
            };
        }
        r
    }

    fn executor(&mut self, executors: u8) -> Record {
        let (id, row) = self.method();
        let m = id.get();
        let mut r = Record::new(id);
        r.id = self.id;
        r.actor = self.rng.range(1, executors as u64) as u8;
        r.fill_seed = self.rng.word();
        let what = self.rng.below(100);
        if what >= WELL_TYPED + ONE_WRONG {
            self.noise(&mut r);
            r.fill = Fill::Noise;
            return r;
        }
        r.fill = Fill::Typed;
        if m.name == "retype" {
            self.retype(m, &mut r);
        } else {
            for i in 0..OPERANDS {
                if let Some((name, ty)) = m.operand(i) {
                    let o = self.operand(m, row, i, name, ty, &r);
                    if let Some(to) = r.operands.get_mut(i) {
                        *to = o;
                    }
                }
            }
        }
        if what >= WELL_TYPED {
            self.spoil(m, row, &mut r);
        }
        self.note(m, row, &r);
        r
    }

    /// A method, by the rows' weights.
    fn method(&mut self) -> (MethodId, &'static Row) {
        let late = self.late;
        let weight = |id: MethodId| {
            let row = rows::of(id.get())
                .filter(|r| !matches!(r.class, Class::Global | Class::Unbuilt))
                .filter(|r| late || !r.late)?;
            Some((id, row))
        };
        let all = || MethodId::all().filter_map(weight);
        let mut at = self
            .rng
            .below(all().map(|(_, r)| u64::from(r.weight)).sum());
        for (id, row) in all() {
            match at.checked_sub(u64::from(row.weight)) {
                Some(rest) => at = rest,
                None => return (id, row),
            }
        }
        (MethodId::wrap(0), &rows::ROWS[0])
    }

    /// A right value for operand `i` of `m`, given the ones before it.
    fn operand(
        &mut self,
        m: &Method,
        row: &Row,
        i: usize,
        name: &str,
        ty: Type,
        r: &Record,
    ) -> Operand {
        match row.role(name) {
            // The target has no role: a word of the same name may.
            _ if i == 0 => {}
            Some(Role::Dest) => return self.dest(),
            Some(Role::MaybeDest) => {
                return if self.rng.chance(1, 2) {
                    self.dest()
                } else {
                    Operand::ZERO
                };
            }
            Some(Role::MaybeRun) => {
                // A record's runs differ, and the runs are used in turn.
                let n = self.dests;
                self.dests += 1;
                return if self.rng.chance(1, 2) {
                    let run = (2 * u64::from(self.id) + n) % pool::WINDOWS;
                    Operand::of(Choice::Run, run as u8, 0)
                } else {
                    Operand::ZERO
                };
            }
            Some(Role::Empty) => return self.dest(),
            Some(Role::Usually(seed)) if self.rng.chance(3, 4) => return Operand::seed(seed),
            Some(Role::Full) => return self.full(),
            Some(Role::Spare) => return self.spare(),
            Some(Role::PoolCnode) => return Operand::of(Choice::PoolCnode, 0, 0),
            Some(Role::Data) => return self.data(m, r),
            Some(Role::Amount) => {
                // `unit` comes just before: 0 is pages, 1 a piece.
                let piece = m.operand_of("unit").and_then(|u| r.operands.get(u));
                return if piece.is_some_and(|o| o.raw == 1) {
                    self.slot(kind::UNTYPED, 0)
                } else {
                    Operand::raw(self.rng.range(1, 32))
                };
            }
            _ => {}
        }
        match ty {
            Type::Slot {
                kind,
                rights,
                optional,
            } => {
                if optional && self.rng.chance(1, 3) {
                    Operand::ZERO
                } else if kind == kind::CNODE
                    && i == 0
                    && m.name != "copy_table"
                    && self.rng.chance(9, 10)
                {
                    // What the CNode calls' indexes mean something in.
                    Operand::of(Choice::PoolCnode, 0, 0)
                } else if m.name == "copy_table" && kind == kind::CNODE {
                    // The layout is this CNode's, and the copy's
                    // destination has the same shape.
                    Operand::seed(if i == 0 {
                        Seed::CnodeFull
                    } else {
                        Seed::CnodeEmpty
                    })
                } else {
                    self.slot(kind, rights)
                }
            }
            _ => typed::value(&mut self.rng, ty, row.role(name).filter(|_| i != 0)),
        }
    }

    /// `untyped/retype`'s operands: a size and a count that suit the type,
    /// into the record's own slots.
    fn retype(&mut self, m: &Method, r: &mut Record) {
        // Each type, with the sizes it takes: 0 for one of fixed size.
        const TYPES: &[(u16, u64, u64)] = &[
            (kind::UNTYPED, 12, 14),
            (kind::CNODE, 1, 5),
            (kind::ADDRESS_SPACE, 0, 0),
            (kind::ENDPOINT, 0, 0),
            (kind::THREAD, 0, 0),
            (kind::SCHED_CONTEXT, 8, 10),
            (kind::REPLY, 0, 0),
            (kind::EVENTCOUNT, 0, 0),
            (kind::WAIT_SET, 7, 9),
        ];
        let (ty, lo, hi) = self.rng.pick(TYPES).copied().unwrap_or((0, 0, 0));
        for (name, o) in [
            ("target", self.slot(kind::UNTYPED, 0)),
            ("type", Operand::raw(ty.into())),
            ("size_bits", Operand::raw(self.rng.range(lo, hi))),
            ("root", Operand::of(Choice::PoolCnode, 0, 0)),
            ("offset", self.dest()),
            ("count", Operand::raw(self.rng.range(1, 4))),
        ] {
            if let Some(to) = m.operand_of(name).and_then(|i| r.operands.get_mut(i)) {
                *to = o;
            }
        }
    }

    /// The record's next empty slot.
    fn dest(&mut self) -> Operand {
        let k = self.dests;
        self.dests += 1;
        Operand::of(Choice::Made, self.id, k)
    }

    /// A slot that holds a capability of kind `k` with these rights, if any
    /// may: a seed's, or one an earlier record made.
    fn slot(&mut self, k: u16, rights: u8) -> Operand {
        let seeded = |s: &&Seed| s.kind() == k && s.rights() & rights == rights;
        let seeds = Seed::ALL.iter().filter(seeded).count() as u64;
        let records = self.made.iter().filter(|(x, _)| *x == k).count() as u64;
        let runs = self.runs.iter().filter(|x| **x == k).count() as u64;
        if records + runs > 0 && (seeds == 0 || self.rng.chance(3, 5)) {
            let n = self.rng.below(records + runs);
            if let Some(run) = n.checked_sub(records) {
                let places = self.runs.iter().enumerate().filter(|(_, x)| **x == k);
                let w = places.map(|(w, _)| w).nth(run as usize).unwrap_or(0);
                return Operand::of(Choice::Run, w as u8, self.rng.below(2));
            }
            let mut places = self.made.iter().enumerate().filter(|(_, (x, _))| *x == k);
            if let Some((id, (_, count))) = places.nth(n as usize) {
                let slot = self.rng.below(u64::from(*count));
                return Operand::of(Choice::Made, id as u8, slot);
            }
        }
        let n = self.rng.below(seeds) as usize;
        match Seed::ALL.iter().filter(seeded).nth(n) {
            Some(s) => Operand::seed(*s),
            None => self.full(),
        }
    }

    /// A slot that holds something.
    fn full(&mut self) -> Operand {
        let records = self.made.iter().filter(|(_, n)| *n > 0).count() as u64;
        if records > 0 && self.rng.chance(1, 2) {
            let n = self.rng.below(records) as usize;
            let mut places = self.made.iter().enumerate().filter(|(_, (_, n))| *n > 0);
            if let Some((id, (_, count))) = places.nth(n) {
                return Operand::of(Choice::Made, id as u8, self.rng.below(u64::from(*count)));
            }
        }
        Operand::of(
            Choice::Seed,
            self.rng.below(Seed::ALL.len() as u64) as u8,
            0,
        )
    }

    /// The same, of something the program can lose, until late.
    fn spare(&mut self) -> Operand {
        for _ in 0..16 {
            let o = self.full();
            if self.late || o.choice != Choice::Seed || !Seed::wrap(o.pick).is_precious() {
                return o;
            }
        }
        // Its own slot, which is empty: the call finds nothing to take.
        Operand::of(Choice::Made, self.id, 0)
    }

    /// What `cnode/mint` or `mutate` adds to its source: mostly what the
    /// source's kind takes.
    fn data(&mut self, m: &Method, r: &Record) -> Operand {
        match self.source(m, r) {
            kind::ENDPOINT => Operand::raw(self.rng.below(1 << 16)),
            // A guard: its size in bits 0 to 5, its value from bit 6.
            kind::CNODE => {
                let size = self.rng.below(54);
                let value = self.rng.word() & ((1 << size.min(4)) - 1);
                Operand::raw(size | value << 6)
            }
            // A badge below 2^44 is right, and half of these are.
            kind::LOG_RING => Operand::raw(self.rng.below(1 << 45)),
            _ => Operand::ZERO,
        }
    }

    /// The kind of what a copy's source holds.
    fn source(&self, m: &Method, r: &Record) -> u16 {
        let from = m
            .operand_of("source_index")
            .and_then(|i| r.operands.get(i))
            .copied()
            .unwrap_or(Operand::ZERO);
        match from.choice {
            Choice::Seed => Seed::wrap(from.pick).kind(),
            Choice::Made => self.made.get(from.pick as usize).map_or(0, |(k, _)| *k),
            _ => 0,
        }
    }

    /// Breaks one operand of a right record, or a word of what it puts in
    /// the IPC buffer.
    fn spoil(&mut self, m: &Method, row: &Row, r: &mut Record) {
        let first = u64::from(m.is_static);
        let last = m.words.len() as u64 + u64::from(m.buffer_in());
        if first > last {
            return;
        }
        let i = self.rng.range(first, last) as usize;
        let (Some((name, ty)), Some(to)) = (m.operand(i), r.operands.get_mut(i)) else {
            r.fill = Fill::OneWrong;
            return;
        };
        // An address in the last octets of the address space, where an
        // address and a length added unchecked wrap.
        if i != 0 && matches!(row.role(name), Some(Role::Address(..))) && self.rng.chance(1, 2) {
            *to = Operand::raw(u64::MAX - self.rng.below(16));
            return;
        }
        *to = match ty {
            Type::Slot { kind, .. } => match self.rng.below(5) {
                0 | 1 => Operand::of(Choice::Seed, self.rng.word() as u8, 0),
                // Empty, stale, or made by another record by now.
                2 => {
                    let id = self.rng.below(MAX_RECORDS as u64) as u8;
                    Operand::of(Choice::Made, id, self.rng.word())
                }
                // The right kind, whatever its rights.
                3 => self.slot(kind, 0),
                _ => Operand::raw(interesting(&mut self.rng)),
            },
            Type::Deadline => Operand::of(Choice::Never, 0, 0),
            Type::Enum(values) => {
                let past = values.iter().map(|(v, _)| *v).max().unwrap_or(0);
                Operand::raw(past.wrapping_add(self.rng.range(1, 4)))
            }
            Type::Flags(bits) => {
                // Some bit that names nothing, or the last if it does.
                let spare = !crate::table::mask(bits);
                let bit = 1 << self.rng.below(64);
                Operand::raw(to.raw | if bit & spare != 0 { bit } else { 1 << 63 })
            }
            _ => Operand::raw(interesting(&mut self.rng)),
        };
    }

    /// Any operands at all. The normal form takes out those the method
    /// doesn't have.
    fn noise(&mut self, r: &mut Record) {
        for o in &mut r.operands {
            *o = Operand::of(
                Choice::ALL[self.rng.below(Choice::ALL.len() as u64) as usize],
                self.rng.word() as u8,
                interesting(&mut self.rng),
            );
        }
    }

    /// Notes what the record makes if its call succeeds.
    fn note(&mut self, m: &Method, row: &Row, r: &Record) {
        let raw = |name| {
            let i = m.operand_of(name)?;
            r.operands.get(i).map(|o| o.raw)
        };
        let (k, n) = match row.makes {
            Makes::Nothing => return,
            // A piece of a carve or a lend only, and a listing's only when
            // it was asked for.
            Makes::One(_) if self.dests == 0 || raw("unit") == Some(0) => return,
            Makes::One(k) => (k, 1),
            Makes::Asked => (
                raw("type").unwrap_or(0) as u16,
                raw("count").unwrap_or(0).min(pool::PER_RECORD) as u8,
            ),
            Makes::Copy => (self.source(m, r), 1),
            Makes::Runs(kinds) => {
                // The kinds are in the order of the runs' words, some of
                // which the call may leave out.
                let runs = row.roles.iter().filter(|(_, x)| *x == Role::MaybeRun);
                for ((name, _), k) in runs.zip(kinds) {
                    let o = m.operand_of(name).and_then(|i| r.operands.get(i));
                    if let Some(o) = o.filter(|o| o.choice == Choice::Run)
                        && let Some(to) = self.runs.get_mut(o.pick as usize)
                    {
                        *to = *k;
                    }
                }
                return;
            }
        };
        if k != 0
            && n != 0
            && let Some(to) = self.made.get_mut(self.id as usize)
        {
            *to = (k, n);
        }
    }
}
