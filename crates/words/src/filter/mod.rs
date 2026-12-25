// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The commands that stand after a `|`: `fpat`, `srf` and `flen`, and a chain of
//! them for a checked line.
//!
//! - **They work in steps.** Each takes at most [`STEP`] lines, hands on as many,
//!   and puts as many in order, so whoever runs a chain can ask between two steps whether to stop,
//!   and nothing waits for something that is behind it.
//! - **They compare what a field says, and hand a line on as it came.** The text
//!   that `fpat` looks for is found within a field, and not across two.
//! - **An input that was cut stays so.** What `fpat` found by then goes on, and
//!   the text's end says that it is cut. `flen`, `srf` and `fpat -c` hand
//!   nothing on, and say why.
//! - Work is linear in the lines, whatever text is looked for, but for the
//!   sorting.

mod count;
mod find;
mod sort;

use alloc::vec::Vec;

use crate::{
    NoMemory,
    check::Asked,
    limits::STEP,
    pipe::{End, Pipe, Put, Record, Taken, Unfit},
    table::{Column, Command, Holds, Means, Shown},
    written::{Unread, decode},
};
use count::Count;
use find::Find;
use sort::Sort;

/// How a filter ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stop {
    /// It did all that it was asked for. That is so too when nobody reads what
    /// it makes any more.
    Done,
    /// What it got was cut, and it hands nothing on that is made from a part.
    InputCut,
    /// `srf` got more than it can keep.
    Much,
    Unfit(Unfit),
}

/// What came of a step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Turn {
    /// It did something, and may go on at once.
    More,
    /// It did nothing: it waits for a line, or for room.
    Waits,
    Ended(Stop),
}

enum Work {
    Find(Find),
    Sort(Sort),
    Count(Count),
}

/// One filter that runs.
pub struct Filter {
    command: &'static Command,
    work: Work,
    ended: Option<Stop>,
}

impl Filter {
    /// The filter for a checked command, or none if it is no filter.
    pub fn new(asked: &Asked) -> Result<Option<Self>, NoMemory> {
        let work = match asked.command.name {
            "fpat" => Work::Find(Find::new(asked)?),
            "srf" => Work::Sort(Sort::new(asked)),
            "flen" => Work::Count(Count::new(asked)),
            _ => return Ok(None),
        };
        Ok(Some(Filter {
            command: asked.command,
            work,
            ended: None,
        }))
    }

    /// Works for a while: takes lines from one pipe, and puts lines into the
    /// other.
    pub fn step(&mut self, from: &mut Pipe, to: &mut Pipe) -> Turn {
        if let Some(stop) = self.ended {
            return Turn::Ended(stop);
        }
        let turn = self.work(from, to).unwrap_or_else(|unfit| {
            to.finish(End::Cut);
            Turn::Ended(Stop::Unfit(unfit))
        });
        if let Turn::Ended(stop) = turn {
            self.ended = Some(stop);
            // All that it kept goes, and who writes for it can end.
            self.work = Work::Count(Count::default());
            from.close();
        }
        turn
    }

    fn work(&mut self, from: &mut Pipe, to: &mut Pipe) -> Result<Turn, Unfit> {
        for done in 0..STEP {
            let waits = if done > 0 { Turn::More } else { Turn::Waits };
            if to.is_unread() {
                return Ok(Turn::Ended(Stop::Done));
            }
            // So whatever is handed on fits.
            if !to.has_room() {
                return Ok(waits);
            }
            if let Work::Sort(sort) = &mut self.work
                && sort.is_sorting()
            {
                sort.step(STEP);
                return Ok(Turn::More);
            }
            // Sorted lines need no more input.
            if let Work::Sort(sort) = &mut self.work
                && sort.is_sorted()
            {
                match sort.next()? {
                    Some(record) => hand_on(to, &record)?,
                    None => return Ok(end(to, End::Complete, Stop::Done)),
                }
                continue;
            }
            let record = match from.take()? {
                Taken::Record(record) => record,
                Taken::Waits => return Ok(waits),
                Taken::End(came) => return self.at_end(came, to),
            };
            match &mut self.work {
                Work::Find(find) => {
                    if let Some(record) = find.take(record)? {
                        hand_on(to, &record)?;
                    }
                    if find.has_enough() {
                        find.finish(to)?;
                        return Ok(end(to, End::Complete, Stop::Done));
                    }
                }
                Work::Sort(sort) => {
                    if !sort.take(&record)? {
                        return Ok(end(to, End::Cut, Stop::Much));
                    }
                }
                Work::Count(count) => count.take(&record)?,
            }
        }
        Ok(Turn::More)
    }

    /// Its input has ended.
    fn at_end(&mut self, came: End, to: &mut Pipe) -> Result<Turn, Unfit> {
        let from_all = match &self.work {
            Work::Find(find) => find.counts(),
            Work::Sort(_) | Work::Count(_) => true,
        };
        if came == End::Cut {
            let stop = if from_all { Stop::InputCut } else { Stop::Done };
            return Ok(end(to, End::Cut, stop));
        }
        match &mut self.work {
            Work::Find(find) => find.finish(to)?,
            Work::Count(count) => hand_on(to, &count.record()?)?,
            Work::Sort(sort) => {
                sort.begin()?;
                return Ok(Turn::More);
            }
        }
        Ok(end(to, End::Complete, Stop::Done))
    }
}

fn end(to: &mut Pipe, how: End, stop: Stop) -> Turn {
    to.finish(how);
    Turn::Ended(stop)
}

/// There is room, or nobody reads any more. Then the next step ends.
fn hand_on(to: &mut Pipe, record: &Record) -> Result<(), Unfit> {
    match to.put(record)? {
        Put::Taken | Put::Unread => Ok(()),
        // It was asked whether any line fits.
        Put::Full => Err(Unfit::Long),
    }
}

/// The filters of a line, with a pipe before each and one behind the last.
pub struct Chain {
    filters: Vec<Filter>,
    pipes: Vec<Pipe>,
}

impl Chain {
    /// The filters behind the first command of a checked line. The check lets
    /// only filters stand there. If the table has one that this crate doesn't
    /// know, there is no chain.
    pub fn new(line: &[Asked]) -> Result<Option<Self>, NoMemory> {
        let behind = line.get(1..).unwrap_or(&[]);
        let mut chain = Chain {
            filters: Vec::new(),
            pipes: Vec::new(),
        };
        chain.filters.try_reserve_exact(behind.len())?;
        chain.pipes.try_reserve_exact(behind.len() + 1)?;
        chain.pipes.push(Pipe::new());
        for asked in behind {
            let Some(filter) = Filter::new(asked)? else {
                return Ok(None);
            };
            chain.filters.push(filter);
            chain.pipes.push(Pipe::new());
        }
        Ok(Some(chain))
    }

    /// Where the first command writes. Once it [is unread](Pipe::is_unread) that
    /// command can end.
    pub fn input(&mut self) -> Option<&mut Pipe> {
        self.pipes.first_mut()
    }

    /// What comes out. Without a filter it is the first command's own text.
    pub fn output(&mut self) -> Option<&mut Pipe> {
        self.pipes.last_mut()
    }

    /// Lets each filter work once, the last one first, so that it makes room for
    /// the others. Says whether any of them did something.
    pub fn step(&mut self) -> bool {
        let mut worked = false;
        for (n, filter) in self.filters.iter_mut().enumerate().rev() {
            let Some([from, to]) = self.pipes.get_mut(n..n + 2) else {
                continue;
            };
            let went_on = filter.ended.is_none();
            worked |= went_on && filter.step(from, to) != Turn::Waits;
        }
        worked
    }

    /// How each filter ended, in the line's order. None goes on.
    pub fn stops(&self) -> impl Iterator<Item = (&'static Command, Option<Stop>)> {
        let filters = self.filters.iter();
        filters.map(|filter| (filter.command, filter.ended))
    }
}

/// A column that no table has: what a filter puts there itself, and the lines of
/// a command that prints no table.
const OWN: Column = Column {
    name: "",
    shown: Shown::Always,
    may_lack: false,
    holds: Holds::Number,
    means: Means::Words(""),
};
static NUMBER: Column = OWN;
static TEXT: Column = Column {
    holds: Holds::Own,
    ..OWN
};

/// Which columns the lines have that come out of a checked line's last command,
/// so that the screen can show them as it shows the first one's.
pub fn columns(line: &[Asked]) -> Result<Vec<&'static Column>, NoMemory> {
    let mut columns = Vec::new();
    let Some((first, behind)) = line.split_first() else {
        return Ok(columns);
    };
    // At most one more for each filter.
    columns.try_reserve_exact(first.columns.len() + line.len() + 3)?;
    columns.extend(first.columns.iter().copied());
    if columns.is_empty() {
        columns.push(&TEXT);
    }
    for asked in behind {
        match asked.command.name {
            "fpat" if asked.has("c") => {
                columns.clear();
                columns.push(&NUMBER);
            }
            "fpat" if asked.has("l") => columns.insert(0, &NUMBER),
            "flen" => {
                columns.clear();
                columns.extend(Count::new(asked).shown().map(|_| &NUMBER));
            }
            _ => {}
        }
    }
    Ok(columns)
}

/// What a line's fields say, one after another, and where each ends.
#[derive(Default)]
struct Decoded {
    text: Vec<u8>,
    ends: Vec<usize>,
}

impl Decoded {
    fn read(&mut self, record: &Record) -> Result<(), NoMemory> {
        self.text.clear();
        self.ends.clear();
        for field in record.fields() {
            #[cfg(any(test, feature = "steps"))]
            crate::steps::count();
            // A record is in the written form, whoever made it.
            if let Err(Unread::NoMemory) = decode(field, &mut self.text) {
                return Err(NoMemory);
            }
            self.ends.try_reserve(1)?;
            self.ends.push(self.text.len());
        }
        Ok(())
    }

    fn fields(&self) -> impl Iterator<Item = &[u8]> {
        let mut from = 0;
        self.ends.iter().map(move |end| {
            let field = self.text.get(from..*end).unwrap_or(&[]);
            from = *end;
            field
        })
    }
}
