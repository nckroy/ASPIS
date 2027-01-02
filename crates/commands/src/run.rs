// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A line of commands that runs: the first command, the filters behind it, the
//! screen, and how each ended.
//!
//! - **A command is a function that gets a [`Run`],** and nothing else. It looks
//!   for a stop between two steps ([`Run::step`]), and wherever it hands a row
//!   on ([`Run::flow`]).
//! - **A change is always sent in one order** ([`Run::sends`]): somebody else is
//!   told of it, then comes the look whether to stop, then the call. Whatever
//!   ends the command after that, the ending says whether anybody knows what
//!   happened. The message stands in the pad before that somebody hears that all
//!   is said.
//! - Nothing is sent again by itself. Whoever wants it again types it again.
//! - If the first command doesn't come to its end, what it handed on is cut, and
//!   the filters know.

use alloc::{string::String, vec::Vec};
use core::marker::PhantomData;

use aspis_interfaces::aspis::{node::v1 as node, rpc::v1 as rpc};
use aspis_session::{Kernel, Session, Until};
use aspis_words::{
    NoMemory,
    check::{Asked, Value, Wants},
    ending::{Ending, Failure, Report, Severity, Whole, Why, Work},
    filter::{self, Chain, Stop},
    fold::sentence,
    help,
    pipe::{End, Put, Record, Taken, Unfit},
    screen::{Around, Kind as Means, Line, Screen, Span, as_in_a_pipe},
    table::{Command, Holds, Kind},
    when::Moment,
    written::{in_double, plain, word},
};
use idl_rt::{
    channel::CallOptions,
    error::{AppError, CallError, ErrorKey, Outcome, RpcError},
    meta::InterfaceMeta,
    view::Unknown,
    wire::Id,
};

use crate::{
    commands,
    limits::{DEADLINE, GROUPS},
    sentences::{MISTAKE, UNTOLD},
    text::To,
    world::{Ask, Setting, World},
};

/// Why a command goes no further. It carries [`Why::Done`] if nobody reads any
/// more what it hands on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Halt(pub Why);

impl From<NoMemory> for Halt {
    fn from(_: NoMemory) -> Self {
        Halt(Why::Unfit(Unfit::NoMemory))
    }
}

impl From<Unfit> for Halt {
    fn from(unfit: Unfit) -> Self {
        Halt(Why::Unfit(unfit))
    }
}

/// An error in this crate's own words.
pub fn said(text: &'static str) -> Halt {
    Halt(Why::Said(Severity::Error, text))
}

/// The same for what is no failure of anything.
pub fn warned(text: &'static str) -> Halt {
    Halt(Why::Said(Severity::Warning, text))
}

/// How a command of a line ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Told {
    pub command: &'static Command,
    pub ending: Ending,
    /// The ID of the request that failed, if the server may have it.
    pub request: Option<[u8; 16]>,
}

/// How a line ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ended {
    pub whole: Whole,
    /// Each command, in the line's order. It lacks those for which there was no
    /// memory.
    pub each: Vec<Told>,
    /// The pad is closed, so nobody has read all of it. **A change whose ending
    /// is unknown is still open then** ([`World::changed`] wasn't called), so
    /// whoever watches says it.
    pub gone: bool,
}

/// What a command's rows go through.
struct Out<'r> {
    line: &'r [Asked],
    chain: Chain,
    screen: Option<Screen<'r>>,
    /// The directory whose entries are shown, as it was typed.
    directory: &'r [u8],
    gone: bool,
}

/// A command that runs (module docs).
pub struct Run<'r, 'a, K: Kernel + 'a, W: World<'a, K>> {
    world: &'r mut W,
    asked: &'r Asked,
    setting: &'r Setting<'r>,
    work: Work<'r>,
    /// How many names it works on, and with how many it is through.
    names: usize,
    through: usize,
    out: Out<'r>,
    /// The count at which the command's time is over.
    until: u64,
    /// The change that somebody was told of, and not yet that it is answered.
    open: Option<u64>,
    request: Option<[u8; 16]>,
    of: PhantomData<(&'a (), K)>,
}

/// Runs a checked line, and shows what comes of it. An empty line is nothing.
///
/// `own` runs a command that isn't of this crate: one of the shell's own. It
/// says None if it knows none of that name either.
pub fn run<'a, K, W>(
    world: &mut W,
    line: &[Asked],
    setting: &Setting<'_>,
    own: impl FnOnce(&mut Run<'_, 'a, K, W>) -> Option<Result<(), Halt>>,
) -> Ended
where
    K: Kernel + 'a,
    W: World<'a, K>,
{
    let mut ended = Ended {
        whole: Whole::of([]),
        each: Vec::new(),
        gone: false,
    };
    let Some(first) = line.first() else {
        return ended;
    };
    let (names, chain) = match begin(line, first, &mut ended) {
        Ok(begun) => begun,
        Err(NoMemory) => {
            let work = Work::new(first.command, &[]);
            tell(
                world,
                &mut ended,
                work.ends(Halt::from(NoMemory).0),
                first,
                None,
            );
            return ended;
        }
    };
    let mut run = Run {
        until: 0,
        asked: first,
        setting,
        work: Work::new(first.command, &names),
        names: names.len(),
        through: 0,
        out: Out {
            line,
            chain,
            screen: None,
            directory: &[],
            gone: false,
        },
        open: None,
        request: None,
        of: PhantomData,
        world,
    };
    run.begin();
    let went = match first.wants {
        Wants::Run => match commands::call(&mut run) {
            Some(went) => went,
            // The check lets no other command through.
            None => own(&mut run).unwrap_or(Err(said(MISTAKE))),
        },
        Wants::Help => run.shows(help::help(first.command)),
        Wants::Usage => run.shows(help::usage(first.command)),
        Wants::Version => run.shows(help::version(first.command, setting.build)),
    };
    let why = match went {
        Ok(()) => Why::Done,
        Err(Halt(why)) => why,
    };
    run.finish(why, ended)
}

/// What a line needs before it runs: the names that its first command works on,
/// and its filters.
fn begin<'r>(
    line: &'r [Asked],
    first: &'r Asked,
    ended: &mut Ended,
) -> Result<(Vec<&'r [u8]>, Chain), NoMemory> {
    ended.each.try_reserve_exact(line.len())?;
    let arguments = &first.command.arguments;
    let is_path = |kind: Kind| kind == Kind::Path;
    let most = match arguments.each.first() {
        Some(argument) if is_path(argument.kind) && arguments.more => usize::MAX,
        Some(argument) if is_path(argument.kind) => 1,
        _ => 0,
    };
    let mut names = Vec::new();
    for value in first.arguments.iter().take(most) {
        if let Value::Octets(name) = value {
            names.try_reserve(1)?;
            names.push(&name[..]);
        }
    }
    let chain = Chain::new(line)?.ok_or(NoMemory)?;
    Ok((names, chain))
}

/// Shows what there is to say of a command that has ended, and keeps its record.
fn tell<'a, K: Kernel + 'a, W: World<'a, K>>(
    world: &mut W,
    ended: &mut Ended,
    report: Report,
    asked: &Asked,
    request: Option<[u8; 16]>,
) {
    let Report { ending, lines } = report;
    match lines {
        Ok(lines) if lines.is_empty() => {}
        Ok(_) if ended.gone => {}
        Ok(lines) => ended.gone = world.show(lines).is_err(),
        Err(NoMemory) => world.tell(ending.in_short()),
    }
    ended.whole = Whole {
        severity: ended.whole.severity.max(ending.severity),
        changed: ended.whole.changed.max(ending.changed),
    };
    // There is room, unless there was no memory for that.
    if ended.each.len() < ended.each.capacity() {
        ended.each.push(Told {
            command: asked.command,
            ending,
            request,
        });
    }
}

impl<'r, 'a, K: Kernel + 'a, W: World<'a, K>> Run<'r, 'a, K, W> {
    /// The command as it was checked.
    pub fn asked(&self) -> &'r Asked {
        self.asked
    }

    pub fn setting(&self) -> &'r Setting<'r> {
        self.setting
    }

    /// Whoever runs the line. **A command of this crate has no need of it:** it
    /// is for the shell's own.
    pub fn world(&mut self) -> &mut W {
        self.world
    }

    /// The octets of argument `n`, if there is one.
    pub fn argument(&self, n: usize) -> Option<&'r [u8]> {
        match self.asked.arguments.get(n)? {
            Value::Octets(octets) => Some(octets),
            _ => None,
        }
    }

    /// Whether the table shows this column.
    pub fn shows_column(&self, name: &str) -> bool {
        self.asked.columns.iter().any(|column| column.name == name)
    }

    /// The time of the command begins anew.
    pub fn begin(&mut self) {
        let caller = self.world.caller();
        let long = DEADLINE.saturating_mul(caller.timing.hz);
        self.until = caller.kernel.now().saturating_add(long);
    }

    pub fn until(&self) -> Until {
        Until::At(self.until)
    }

    pub fn options(&self) -> CallOptions {
        CallOptions::new(self.until().deadline())
    }

    /// Between two steps: whether to go on.
    pub fn step(&self) -> Result<(), Halt> {
        if self.world.stopped() {
            return Err(Halt(Why::Stopped));
        }
        Ok(())
    }

    /// A session of an interface, for these of its methods. The command's row
    /// names each. The session closes itself when it is dropped, and never sends
    /// a call again by itself.
    pub fn session(
        &mut self,
        interface: &'static InterfaceMeta,
        object: Option<Id>,
        methods: &[&str],
    ) -> Result<Session<'a, K>, Halt> {
        self.step()?;
        let mut groups = [""; GROUPS];
        let mut len = 0;
        let mut minimum_minor = 0;
        for name in methods {
            let mut all = interface.methods.iter();
            let method = all.find(|method| method.name == *name);
            let method = method.filter(|_| self.may_call(interface, name));
            let method = method.ok_or(Halt(MAY_NOT))?;
            minimum_minor = method.since.max(minimum_minor);
            let has = |group: &&str| groups.contains(group);
            // Any one of its groups lets a session call it.
            if let Some(group) = method.groups.first()
                && !has(group)
            {
                *groups.get_mut(len).ok_or(Halt(MAY_NOT))? = group;
                len += 1;
            }
        }
        let ask = Ask {
            object,
            interface,
            minimum_minor,
            groups: groups.get(..len).unwrap_or(&[]),
        };
        let until = self.until();
        match self.world.session(&ask, until) {
            Ok(mut session) => {
                session.set_auto_retries(0);
                Ok(session)
            }
            Err(failure) => Err(self.failure(failure)),
        }
    }

    /// Whether the command's row names this method.
    fn may_call(&self, interface: &InterfaceMeta, method: &str) -> bool {
        self.asked.command.calls.iter().any(|call| {
            let mut of = call.interface.split('/');
            of.next() == Some(interface.name)
                && of.next().and_then(|major| major.parse().ok()) == Some(interface.major)
                && call.methods.contains(&method)
        })
    }

    /// A call that brought no result, for the ending.
    pub fn failed<E: AppError>(&mut self, error: &CallError<'_, E>) -> Halt {
        self.request = error.sent.map(|sent| sent.request_id);
        self.failure(Failure::of(error))
    }

    /// The same, once what the call said is known.
    ///
    /// A person who stops a command hears that, and not that a call was
    /// canceled. **Of a change it still depends on whether the server may have
    /// it:** then nobody knows what happened.
    pub fn failure(&mut self, failure: Failure) -> Halt {
        if self.world.stopped() && failure.key == canceled() {
            if matches!(failure.outcome, Outcome::Refused | Outcome::Unreachable) {
                self.work.refused();
            }
            return Halt(Why::Stopped);
        }
        // The error itself says that the change may have been made, so its
        // outcome is the one of a call without an answer.
        if self.work.is_sent() && failure.key == no_answer() {
            return Halt(Why::Failed(Failure {
                outcome: Outcome::Indeterminate,
                ..failure
            }));
        }
        Halt(Why::Failed(failure))
    }

    /// A call that asked how a change goes brought no result. **The change was
    /// begun,** so whatever this error says, nobody knows what came of it.
    pub fn lost<E: AppError>(&mut self, error: &CallError<'_, E>) -> Halt {
        if self.world.stopped() {
            return Halt(Why::Stopped);
        }
        self.request = error.sent.map(|sent| sent.request_id);
        Halt(Why::Failed(Failure {
            outcome: Outcome::Indeterminate,
            ..Failure::of(error)
        }))
    }

    /// Waits for so many milliseconds, or until somebody stops the line. The
    /// command's time begins anew.
    pub fn pause(&mut self, millis: u64) -> Result<(), Halt> {
        let caller = self.world.caller();
        let long = millis.saturating_mul(caller.timing.hz) / 1_000;
        let until = caller.kernel.now().saturating_add(long);
        self.world.pause(until);
        self.step()?;
        self.begin();
        Ok(())
    }

    /// A change is sent next: somebody else hears of it, and then this looks
    /// whether to stop. `words` are what the command does it to. The call comes
    /// at once after this, and then [`did`](Run::did), [`refused`](Run::refused)
    /// or an end with [`failed`](Run::failed).
    pub fn sends(&mut self, words: &[&[u8]]) -> Result<CallOptions, Halt> {
        let mut text = String::new();
        write!(To(&mut text), "{}", self.asked.command.name)?;
        for octets in words {
            write!(To(&mut text), " {}", word(octets)?)?;
        }
        self.step()?;
        let Some(number) = self.world.changing(&text) else {
            return Err(said(UNTOLD));
        };
        self.open = Some(number);
        self.step()?;
        self.work.sends();
        Ok(self.options())
    }

    /// The answer came: the change happened, and there is nothing to say of it.
    /// For a command that only reads, this name is through.
    pub fn did(&mut self) {
        self.work.did();
        self.through += 1;
        self.close();
    }

    /// The change happened, and the command names what it was made to. The path
    /// stands there as it can be typed, and somebody who chooses it gets it into
    /// the input line.
    pub fn did_to(&mut self, path: &[u8]) -> Result<(), Halt> {
        self.did_as(path, aspis_words::screen::Kind::Path)
    }

    /// The same with a name that is no path.
    pub fn did_name(&mut self, name: &[u8]) -> Result<(), Halt> {
        self.did_as(name, aspis_words::screen::Kind::Object)
    }

    fn did_as(&mut self, path: &[u8], kind: aspis_words::screen::Kind) -> Result<(), Halt> {
        self.work.did();
        self.through += 1;
        let mut lines = Vec::new();
        let mut line = Vec::new();
        push(
            &mut line,
            Span {
                // As a table has it.
                text: match plain(path) {
                    Some(_) => word(path)?,
                    None => in_double(path)?,
                },
                kind,
                names: Some(word(path)?),
            },
        )?;
        push(&mut lines, line)?;
        self.show(lines)?;
        self.close();
        Ok(())
    }

    /// The answer came, and it refused the change, but the command goes on.
    pub fn refused(&mut self) {
        self.work.refused();
        self.close();
    }

    /// Whoever was told of the change hears that all is said about it.
    fn close(&mut self) {
        if let Some(number) = self.open.take() {
            self.world.changed(number);
        }
    }

    /// Asks a person. The command's time begins anew once the answer is there.
    /// Everything but a yes ends the command.
    pub fn ask(&mut self, question: &str) -> Result<(), Halt> {
        self.step()?;
        let yes = self.world.ask(sentence(question, Means::Strong)?);
        self.step()?;
        self.begin();
        if yes {
            Ok(())
        } else {
            Err(warned(crate::sentences::NOT_YES))
        }
    }

    /// Today's date and the time, if the node has them.
    pub fn date(&mut self) -> Option<Moment> {
        let until = self.until();
        self.world.date(until)
    }

    /// The rows from here on are entries of this directory, as it was typed.
    pub fn entries_of(&mut self, directory: &'r [u8]) {
        self.out.directory = directory;
    }

    /// Hands a row on.
    pub fn row(&mut self, record: Result<Record, Unfit>) -> Result<(), Halt> {
        let record = record?;
        // Each turn makes room, or ends.
        loop {
            let Some(input) = self.out.chain.input() else {
                return Err(said(MISTAKE));
            };
            match input.put(&record)? {
                Put::Taken => return Ok(()),
                Put::Unread => return Err(Halt(Why::Done)),
                Put::Full => self.flow()?,
            }
        }
    }

    /// Hands on a line of a command that prints no table. It is the command's own
    /// words: what somebody else named or wrote doesn't belong in it.
    pub fn line(&mut self, text: &str) -> Result<(), Halt> {
        self.row(Record::text(text.as_bytes()))
    }

    /// Lets the filters work on what they have, and shows what comes out. A
    /// command does this once for each answer of a server.
    pub fn flow(&mut self) -> Result<(), Halt> {
        // The filters do nothing more once they have taken all that there is.
        loop {
            self.step()?;
            let worked = self.out.chain.step();
            self.drain()?;
            if self.is_unread() {
                return Err(Halt(Why::Done));
            }
            if !worked {
                return Ok(());
            }
        }
    }

    /// Shows what the last command has handed on.
    fn drain(&mut self) -> Result<(), Halt> {
        let mut lines = Vec::new();
        while let Some(output) = self.out.chain.output() {
            let Taken::Record(record) = output.take()? else {
                break;
            };
            if self.is_raw() {
                push(&mut lines, as_in_a_pipe(&record)?)?;
                continue;
            }
            if self.out.screen.is_none() {
                self.out.screen = Some(self.screen(true)?);
            }
            if let Some(screen) = &mut self.out.screen {
                extend(&mut lines, screen.row(&record)?)?;
            }
        }
        self.show(lines)
    }

    /// Whether the pad shows just what a pipe has.
    fn is_raw(&self) -> bool {
        self.out.line.iter().any(|asked| asked.has("tab"))
    }

    fn show(&mut self, lines: Vec<Line>) -> Result<(), Halt> {
        if lines.is_empty() {
            return Ok(());
        }
        self.out.gone |= self.world.show(lines).is_err();
        if self.out.gone {
            return Err(Halt(Why::Stopped));
        }
        Ok(())
    }

    /// The screen for the line's last command. `rows` says whether there are
    /// any: without one, nobody needs the date.
    fn screen(&mut self, rows: bool) -> Result<Screen<'r>, NoMemory> {
        let columns = filter::columns(self.out.line)?;
        let has_times = columns.iter().any(|column| column.holds == Holds::Time);
        let around = Around {
            now: (rows && has_times).then(|| self.date()).flatten(),
            directory: self.out.directory,
        };
        match self.out.line {
            [alone] => Screen::table(alone, around),
            _ => Ok(Screen::lines(columns, around)),
        }
    }

    /// The table ends here, and all its rows came. With `-r` another one may
    /// follow, with widths of its own.
    fn end_table(&mut self, end: End) -> Result<(), Halt> {
        let screen = match self.out.screen.take() {
            Some(screen) => Some(screen),
            None if self.is_raw() => None,
            None => Some(self.screen(false)?),
        };
        match screen {
            Some(mut screen) => {
                let lines = screen.end(end)?;
                self.show(lines)
            }
            None => Ok(()),
        }
    }

    /// Does `round` once, or again and again if there is an `-r`: with that many
    /// seconds between the end of one and the beginning of the next.
    pub fn rounds(
        &mut self,
        mut round: impl FnMut(&mut Self) -> Result<(), Halt>,
    ) -> Result<(), Halt> {
        let Some(seconds) = self.asked.number("r") else {
            return round(self);
        };
        // Until somebody stops it, or an end.
        loop {
            round(self)?;
            self.flow()?;
            self.end_table(End::Complete)?;
            let caller = self.world.caller();
            let long = u64::try_from(seconds).unwrap_or(1);
            let long = long.saturating_mul(caller.timing.hz);
            self.world.pause(caller.kernel.now().saturating_add(long));
            self.step()?;
            self.begin();
        }
    }

    /// Shows finished lines, such as the help.
    pub fn shows(&mut self, lines: Result<Vec<Line>, NoMemory>) -> Result<(), Halt> {
        let lines = lines?;
        self.show(lines)
    }

    /// The command has ended. The filters get to their ends, and the pad says of
    /// each what there is to say.
    fn finish(mut self, why: Why, mut ended: Ended) -> Ended {
        // If nobody reads any more, a command that only reads is through with
        // whatever it would still have looked at.
        if self.is_unread() && why == Why::Done && !self.asked.command.changes {
            for _ in self.through..self.names {
                self.work.did();
            }
        }
        if let Some(input) = self.out.chain.input() {
            input.finish(match why {
                Why::Done => End::Complete,
                _ => End::Cut,
            });
        }
        // What waits is little, but sorting it may take a while. Nobody has to
        // stop a line twice.
        let rest = self.settle(why != Why::Stopped).err();
        let end = self.out.chain.output().and_then(|pipe| pipe.end());
        let end = end.filter(|_| rest.is_none()).unwrap_or(End::Cut);
        // The help is no table, and has nothing to count.
        let is_run = matches!(self.asked.wants, Wants::Run);
        let rest = rest.or(is_run.then(|| self.end_table(end)).and_then(Result::err));

        let Run {
            world,
            work,
            out,
            open,
            request,
            ..
        } = self;
        ended.gone = out.gone;
        let Some((first, filters)) = out.line.split_first() else {
            return ended;
        };
        // What went wrong at the end of the line is the last command's.
        let last = |own: Why| match rest {
            Some(Halt(rest)) if matches!(own, Why::Done | Why::Filter(Stop::Done)) => rest,
            _ => own,
        };
        let why = if filters.is_empty() { last(why) } else { why };
        let report = work.ends(why);
        let is_unknown = report.ending.is_unknown();
        tell(world, &mut ended, report, first, request);
        // Nobody has read that nobody knows how it ended, so whoever was told of
        // the change says it.
        if let Some(number) = open
            && !(ended.gone && is_unknown)
        {
            world.changed(number);
        }
        let count = filters.len();
        let stops = out.chain.stops().map(|(_, stop)| stop);
        for (n, (asked, stop)) in filters.iter().zip(stops).enumerate() {
            // One that has no end yet was stopped, or has nobody to write for.
            let why = stop.map_or(Why::Stopped, Why::Filter);
            let why = if n + 1 == count { last(why) } else { why };
            let work = Work::new(asked.command, &[]);
            tell(world, &mut ended, work.ends(why), asked, None);
        }
        ended
    }

    /// Whether nobody reads any more what the command hands on.
    fn is_unread(&mut self) -> bool {
        self.out.chain.input().is_some_and(|pipe| pipe.is_unread())
    }

    /// Lets the filters work until none has anything more to do.
    fn settle(&mut self, may_stop: bool) -> Result<(), Halt> {
        loop {
            if may_stop {
                self.step()?;
            }
            let worked = self.out.chain.step();
            self.drain()?;
            if !worked {
                return Ok(());
            }
        }
    }
}

/// What a session was asked for that the command's row doesn't name.
const MAY_NOT: Why = Why::Said(Severity::InternalFatal, MISTAKE);

/// The error of a call that somebody canceled.
fn canceled() -> ErrorKey {
    RpcError::Canceled(rpc::errors::detail::Canceled {
        unknown_: Unknown::default(),
    })
    .key()
}

/// The error of the node manager's that says of a change that nobody knows how
/// it went: the server behind it gave no answer.
fn no_answer() -> ErrorKey {
    node::errors::Error::NoAnswer(node::errors::detail::NoAnswer {
        unknown_: Unknown::default(),
    })
    .key()
}

fn push<T>(to: &mut Vec<T>, one: T) -> Result<(), NoMemory> {
    to.try_reserve(1)?;
    to.push(one);
    Ok(())
}

fn extend<T>(to: &mut Vec<T>, more: Vec<T>) -> Result<(), NoMemory> {
    to.try_reserve(more.len())?;
    to.extend(more);
    Ok(())
}
