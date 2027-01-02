// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The pads, and the programs that run in them (ADR 0011, rule 3).
//!
//! A pad is dm's. A program comes, writes into it, takes what a person enters
//! there, and ends. The pad stays, and the next program goes on in it. So all
//! that belongs to one run of a program is in [`Talk`], and begins anew with the
//! next.
//!
//! **A run** is a program with the session that called [`open`](Pads::open)
//! last. A newer session of the same program takes over, and the run before it
//! is dealt with as ended. An older one is refused from then on.
//!
//! **What a program can't do:** write into another's pad, or above what a
//! person entered or dm said, move a cursor, hide the line that is typed, get a system
//! key, make dm's memory grow, or have a pad drawn more often than
//! [`DRAWS`](crate::limits::DRAWS) in a second.
//!
//! **When a run ends** ([`ended`](Pads::ended)), dm says so in the pad, and, if no
//! other shell takes the pad over, in how long at most the next one starts
//! ([`next`](crate::next)). If a
//! change was open, dm says that nobody knows whether it happened (ADR 0065,
//! rule 5). Lines that were typed ahead aren't run by the next program: whoever
//! typed them counted on the one before.
//!
//! Nothing here waits, and nothing asks the time.

use alloc::{string::String, vec::Vec};
use core::fmt;

use aspis_input::{system, usage::Usage};
use aspis_pad::{
    NoMemory, Refused,
    clean::one_line,
    copied::Copied,
    limits as text,
    pad::{Done, Pad},
    taste::Action,
    transcript::{Kind, NotReplaced, Span},
    view::{At, Size, Wraps},
    wiped::Wiped,
};
use zeroize::Zeroizing;

use crate::{
    limits::{CHANGE, DRAW_EVERY, LEAST_LINE, PADS, PAGE, PROGRAMS, TITLE, WRITES},
    next::Shells,
    rate::Meter,
    typed::{Key, Keys, Typed, WrongNumber},
};

/// A program, by the number of its grant's account.
pub type Program = u16;

/// Who calls: a program, by one of its sessions. A newer session has a higher
/// number.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct By {
    pub program: Program,
    pub session: u64,
}

/// Which program a pad is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum For {
    /// The next shell that has no pad.
    Shell,
    /// This one, again and again.
    Program(Program),
    /// None: it is a page of dm's own, such as its help, and only read.
    Nobody,
}

/// Where a person's typing goes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Mode {
    /// Into the input line.
    #[default]
    Line,
    /// To the program, key by key.
    Keys,
}

/// Why a program's call was refused. Nothing changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The session isn't the program's current one.
    NotCurrent,
    /// It has no pad yet.
    NoPad,
    /// Its pad is closed.
    Closed,
    /// It has written what it may. The same call will be taken after so many
    /// nanoseconds.
    HeldBack {
        after: u64,
    },
    NotReplaced(NotReplaced),
    WrongNumber {
        last: u64,
    },
    InputChanged,
    BadCompletion,
    ChangeIsOpen {
        number: u64,
    },
    NoSuchChange,
    NoMemory,
    /// More programs than there may be grants.
    TooManyPrograms,
}

impl From<NoMemory> for Refusal {
    fn from(_: NoMemory) -> Self {
        Refusal::NoMemory
    }
}

impl From<WrongNumber> for Refusal {
    fn from(WrongNumber { last }: WrongNumber) -> Self {
        Refusal::WrongNumber { last }
    }
}

/// Why there is no new pad.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotMade {
    /// There are [`PADS`].
    TooMany,
    NoMemory,
}

/// What a program is told of its pad.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct State {
    pub number: u32,
    pub columns: usize,
    /// With that of the input line, if there is one. An input of more rows takes
    /// them from the transcript, so this stays.
    pub rows: usize,
    pub closed: bool,
    pub mode: Mode,
    pub stops: u64,
    pub tabs: u64,
    pub waiting: usize,
}

/// Something that a program is about to have changed.
struct Change {
    number: u64,
    text: Wiped,
}

/// What a run and its pad have said to each other, but for the keys.
#[derive(Default)]
struct Talk {
    mode: Mode,
    /// How many lines the program was given, and the last one, until it asks
    /// past it.
    lines: u64,
    line: Option<Wiped>,
    change: Option<Change>,
    changes: u64,
    stops: u64,
    /// How many of them the shell has dealt with.
    stopped: u64,
    tabs: u64,
    /// Tab was pressed, and the input line had this number then. The shell may
    /// complete that line, once.
    tab: Option<u64>,
    /// The number of the input line's text and cursor, and what they were then.
    input: u64,
    seen: Option<(u64, usize)>,
}

/// One pad.
pub struct OnePad {
    number: u32,
    client: u32,
    whose: For,
    text: Pad,
    /// It is wiped as well: nobody knows what a program shows there.
    title: Zeroizing<String>,
    talk: Talk,
    /// Belongs to the run as well. The next one has the same room.
    keys: Keys,
    /// The place of the run that has it.
    run: Option<usize>,
    written: Meter,
    /// How often its programs wrote.
    writes: u64,
    /// The picture may be another one than when it was drawn last.
    changed: bool,
    /// When that was.
    drawn: Option<u64>,
}

impl OnePad {
    /// dm's number for it. No other pad gets it.
    pub fn number(&self) -> u32 {
        self.number
    }

    /// Its client number at Display SVG: its own, and neither dm's nor the
    /// console's.
    pub fn client(&self) -> u32 {
        self.client
    }

    /// The transcript, the input line and the view.
    pub fn text(&self) -> &Pad {
        &self.text
    }

    /// The words of its program, for the frame. They are clean, and still a
    /// program's words.
    pub fn title(&self) -> &str {
        &self.title
    }

    pub fn mode(&self) -> Mode {
        self.talk.mode
    }

    /// How often its programs have written into it. What dm says there doesn't
    /// count.
    pub fn writes(&self) -> u64 {
        self.writes
    }

    /// Whether a program runs in it.
    pub fn has_program(&self) -> bool {
        self.run.is_some()
    }

    /// Whether its program has begun a change and not said how it ended.
    pub fn is_changing(&self) -> bool {
        self.talk.change.is_some()
    }

    fn dm(&mut self, text: &str) {
        self.text.from_dm(&[Span::plain(text.as_bytes())]);
        self.changed = true;
    }

    /// Counts what is written, or says how long to wait.
    fn afford(&self, now: u64, octets: u32) -> Result<(), Refusal> {
        match self.written.wait(now, octets, WRITES) {
            0 => Ok(()),
            after => Err(Refusal::HeldBack { after }),
        }
    }

    /// Its program has ended.
    fn leave(&mut self, shell: bool) {
        let who = if shell { "shell" } else { "program" };
        if let Some(change) = self.talk.change.take() {
            // The words are the program's, so the line is too.
            self.text.write(&[
                Span::plain(b"?? "),
                Span {
                    text: change.text.as_bytes(),
                    kind: Kind::Command,
                    names: None,
                },
            ]);
            self.text.from_dm(&[
                Span::plain(b"It may or may not have happened. The "),
                Span::plain(who.as_bytes()),
                Span::plain(b" ended before it said."),
            ]);
        }
        let mut lines = 0;
        while self.text.read().is_some() {
            lines += 1;
        }
        match lines {
            0 => {}
            1 => self.dm("This line was typed ahead, and it wasn't run."),
            _ => self.dm("These lines were typed ahead, and they weren't run."),
        }
        self.text.from_dm(&[
            Span::plain(b"The "),
            Span::plain(who.as_bytes()),
            Span::plain(b" has ended."),
        ]);
        // An empty prompt is never refused.
        let _ = self.text.set_prompt(b"");
        self.title.clear();
        self.talk = Talk::default();
        self.keys.begin();
        self.run = None;
        self.changed = true;
    }

    /// The number of the input line as it is now.
    fn input(&mut self) -> (u64, &str, usize) {
        let edit = self.text.input().map(|i| i.edit());
        let (changes, text, cursor) =
            edit.map_or((0, "", 0), |e| (e.changes(), e.text(), e.cursor()));
        if self.talk.seen != Some((changes, cursor)) {
            self.talk.seen = Some((changes, cursor));
            self.talk.input += 1;
        }
        (self.talk.input, text, cursor)
    }
}

/// Says how much there is, and not what.
impl fmt::Debug for OnePad {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OnePad")
            .field("number", &self.number)
            .field("text", &self.text)
            .field("run", &self.run)
            .finish()
    }
}

/// Where a run is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Has {
    /// It waits for a pad.
    Nothing,
    /// This pad, by its number.
    Pad(u32),
    /// The pad was closed.
    Closed(State),
}

/// A program that has called `open`.
#[derive(Clone, Copy, Debug)]
struct Run {
    by: By,
    shell: bool,
    has: Has,
    /// Which of the runs that wait came first.
    since: u64,
    /// Its eventcount is to be advanced.
    wake: bool,
}

/// See the [module](self).
#[derive(Debug, Default)]
pub struct Pads {
    /// In the order of their numbers.
    pads: Vec<OnePad>,
    /// By place, which is also that of the program's eventcount.
    runs: [Option<Run>; PROGRAMS],
    /// The last numbers that were given.
    number: u32,
    client: u32,
    opened: u64,
    /// The number of the pad that was drawn last.
    drew: u32,
    shells: Shells,
}

/// What a line counts against [`WRITES`].
fn cost(lines: &[&[Span<'_>]]) -> u32 {
    let octets = |span: &Span<'_>| span.text.len() + span.names.map_or(0, <[u8]>::len);
    let all: usize = lines
        .iter()
        .map(|line| line.iter().map(octets).sum::<usize>().max(LEAST_LINE))
        .sum();
    u32::try_from(all.max(LEAST_LINE)).unwrap_or(u32::MAX)
}

impl Pads {
    pub fn new() -> Self {
        Self::default()
    }

    // What dm does.

    /// A new pad, whose first line is the version's name. If a program waits
    /// for one like this, it has it now.
    pub fn create(&mut self, whose: For, size: Size) -> Result<u32, NotMade> {
        if self.pads.len() >= PADS {
            return Err(NotMade::TooMany);
        }
        let make = || -> Result<_, NoMemory> {
            let text = match whose {
                For::Nobody => page(size)?,
                _ => {
                    let input = Some(text::Input::PAD);
                    Pad::new(text::Transcript::PAD, input, size, Wraps::PAD)?
                }
            };
            Ok((text, Keys::new()?))
        };
        let (text, keys) = make().map_err(|_| NotMade::NoMemory)?;
        self.pads.try_reserve(1).map_err(|_| NotMade::NoMemory)?;
        self.number = self.number.wrapping_add(1).max(1);
        let client = self.next_client();
        let mut pad = OnePad {
            number: self.number,
            client,
            whose,
            text,
            title: Zeroizing::new(String::new()),
            talk: Talk::default(),
            keys,
            run: None,
            written: Meter::default(),
            writes: 0,
            changed: true,
            drawn: None,
        };
        pad.dm(aspis_version::NAME);
        self.pads.push(pad);
        self.pair();
        Ok(self.number)
    }

    /// dm says something in a pad.
    pub fn tell(&mut self, number: u32, text: &str) {
        if let Some(pad) = self.get_mut(number) {
            pad.dm(text);
        }
    }

    /// Puts other text into a page of dm's own, and shows its beginning. If
    /// there is no memory, it is as it was.
    pub fn turn_page(
        &mut self,
        number: u32,
        title: &str,
        write: impl FnOnce(&mut Pad),
    ) -> Result<(), NoMemory> {
        let Some(pad) = self.get_mut(number).filter(|p| p.whose == For::Nobody) else {
            return Ok(());
        };
        pad.text = page(pad.text.view().size())?;
        pad.title = one_line(title.as_bytes(), TITLE)?.text.into();
        pad.dm(aspis_version::NAME);
        write(&mut pad.text);
        // Going to the beginning copies nothing and is never refused.
        let _ = pad.text.act(Action::Top, &mut Copied::new());
        Ok(())
    }

    /// 0 is dm's own, and the highest is the console's.
    fn next_client(&mut self) -> u32 {
        loop {
            self.client = match self.client {
                last if last >= u32::MAX - 1 => 1,
                last => last + 1,
            };
            if self.pads.iter().all(|p| p.client != self.client) {
                return self.client;
            }
        }
    }

    /// Closes a pad with all that is in it. Its program is told. If it had
    /// begun a change and not said how that ended, this is what it said of it,
    /// so that dm can say elsewhere that nobody knows.
    pub fn close(&mut self, number: u32) -> Option<Wiped> {
        let at = self.pads.iter().position(|p| p.number == number)?;
        let mut pad = self.pads.remove(at);
        if let Some(run) = pad.run.and_then(|place| self.runs.get_mut(place)?.as_mut()) {
            run.has = Has::Closed(state(&pad, true));
            run.wake = true;
        }
        pad.talk.change.take().map(|change| change.text)
    }

    /// Closes all of them, at the end of a login.
    pub fn close_all(&mut self) {
        while let Some(pad) = self.pads.last() {
            self.close(pad.number);
        }
    }

    /// In the order in which they were made.
    pub fn iter(&self) -> impl ExactSizeIterator<Item = &OnePad> {
        self.pads.iter()
    }

    pub fn get(&self, number: u32) -> Option<&OnePad> {
        self.pads.iter().find(|p| p.number == number)
    }

    fn get_mut(&mut self, number: u32) -> Option<&mut OnePad> {
        self.pads.iter_mut().find(|p| p.number == number)
    }

    fn wake(&mut self, place: Option<usize>) {
        if let Some(run) = place.and_then(|place| self.runs.get_mut(place)?.as_mut()) {
            run.wake = true;
        }
    }

    /// Something with the text of a pad that no program has to hear of, such as
    /// a letter that is typed. For what a key does, see [`act`](Self::act).
    pub fn with<T>(&mut self, number: u32, change: impl FnOnce(&mut Pad) -> T) -> Option<T> {
        let pad = self.get_mut(number)?;
        pad.changed = true;
        Some(change(&mut pad.text))
    }

    /// Another size of the window. The program is told.
    pub fn resize(&mut self, number: u32, size: Size) {
        if let Some(pad) = self.get_mut(number)
            && pad.text.view().size() != size
        {
            pad.text.resize(size);
            pad.changed = true;
            let run = pad.run;
            self.wake(run);
        }
    }

    /// So many cells of the input's rows stay free, for the sign in the corner.
    pub fn leave_free(&mut self, number: u32, columns: usize) {
        if let Some(pad) = self.get_mut(number)
            && pad.text.leave_free(columns)
        {
            pad.changed = true;
        }
    }

    /// What a key or a command does in a pad. The program hears of an entered
    /// line, of STOP and of Tab. None if there is no such pad.
    pub fn act(
        &mut self,
        number: u32,
        action: Action,
        copied: &mut Copied,
    ) -> Option<Result<Done, Refused>> {
        let pad = self.get_mut(number)?;
        let done = pad.text.act(action, copied);
        pad.changed = true;
        let run = pad.run;
        let heard = match done {
            Ok(Done::Entered) => true,
            // Without a program there is nothing to stop or to ask.
            Ok(Done::Stop) if run.is_some() => {
                pad.talk.stops += 1;
                true
            }
            Ok(Done::Complete) if run.is_some() => {
                pad.talk.tabs += 1;
                pad.talk.tab = Some(pad.input().0);
                true
            }
            _ => false,
        };
        if heard {
            self.wake(run);
        }
        Some(done)
    }

    /// A key that isn't a command, for a program that takes keys itself. False
    /// if it isn't the program's: nothing was done with it.
    ///
    /// No program ever gets one of the system's keys, whatever dm does with
    /// them before.
    pub fn key(&mut self, number: u32, key: &Key) -> bool {
        let usage = Usage::new((key.usage >> 16) as u16, key.usage as u16);
        if system::means(usage).is_some() {
            return false;
        }
        let Some(pad) = self.get_mut(number) else {
            return false;
        };
        if pad.talk.mode != Mode::Keys {
            return false;
        }
        pad.keys.key(key);
        let run = pad.run;
        self.wake(run);
        true
    }

    /// The pad has lost the focus, or F12 was pressed. The program hears that
    /// no key is held any more.
    pub fn all_up(&mut self, number: u32) {
        if let Some(pad) = self.get_mut(number)
            && pad.keys.all_up()
        {
            let run = pad.run;
            self.wake(run);
        }
    }

    /// The next pad to draw, in turn, if its time has come. It is taken as
    /// drawn now.
    pub fn draw(&mut self, now: u64) -> Option<u32> {
        let due = |p: &OnePad| p.changed && p.due() <= now;
        let after = self.pads.partition_point(|p| p.number <= self.drew);
        let nth = (after..self.pads.len())
            .chain(0..after)
            .find(|nth| self.pads.get(*nth).is_some_and(due))?;
        let pad = self.pads.get_mut(nth)?;
        pad.changed = false;
        pad.drawn = Some(now);
        self.drew = pad.number;
        Some(pad.number)
    }

    /// When the next pad may be drawn, if one has to be.
    pub fn next_draw(&self) -> Option<u64> {
        let changed = self.pads.iter().filter(|p| p.changed);
        changed.map(OnePad::due).min()
    }

    /// The place of a program that has something to ask for, one after another.
    pub fn next_wake(&mut self) -> Option<usize> {
        let nth = self
            .runs
            .iter()
            .position(|run| run.is_some_and(|run| run.wake))?;
        self.runs.get_mut(nth)?.as_mut()?.wake = false;
        Some(nth)
    }

    /// An answer of a manager's is there for this program.
    pub fn answered(&mut self, program: Program) {
        let place = self.place(program);
        self.wake(place);
    }

    /// How much memory all pads have beside themselves.
    pub fn memory(&self) -> usize {
        let one = |p: &OnePad| {
            p.text.memory()
                + p.title.capacity()
                + p.keys.memory()
                + p.talk.line.as_ref().map_or(0, Wiped::memory)
                + p.talk.change.as_ref().map_or(0, |c| c.text.memory())
        };
        self.pads.iter().map(one).sum()
    }

    // Which program has which pad.

    fn place(&self, program: Program) -> Option<usize> {
        let is = |run: &Option<Run>| run.is_some_and(|run| run.by.program == program);
        self.runs.iter().position(is)
    }

    /// The place of a program that has called `open`.
    pub fn place_of(&self, program: Program) -> Option<usize> {
        self.place(program)
    }

    /// The programs that have called `open` and haven't ended, by place.
    pub fn programs(&self) -> [Option<Program>; PROGRAMS] {
        self.runs.map(|run| Some(run?.by.program))
    }

    /// The programs whose pad was closed and that run on. They have nothing to do
    /// for a person any more.
    pub fn without_window(&self) -> impl Iterator<Item = Program> {
        let closed = |run: &Run| matches!(run.has, Has::Closed(_)).then_some(run.by.program);
        self.runs
            .into_iter()
            .flatten()
            .filter_map(move |r| closed(&r))
    }

    /// Makes this session its program's current one. The place of a new run is
    /// returned, and whatever anybody has of the eventcount there is an earlier
    /// run's.
    pub fn open(&mut self, now: u64, by: By, shell: bool) -> Result<Option<usize>, Refusal> {
        let place = match self.place(by.program) {
            Some(place) => {
                match self.runs.get(place).copied().flatten() {
                    Some(now) if now.by == by => return Ok(None),
                    Some(now) if now.by.session > by.session => return Err(Refusal::NotCurrent),
                    _ => {}
                }
                self.end(now, place);
                place
            }
            None => {
                let free = self.runs.iter().position(Option::is_none);
                free.ok_or(Refusal::TooManyPrograms)?
            }
        };
        if shell {
            self.shells.began(now, by.program);
        }
        self.opened += 1;
        if let Some(run) = self.runs.get_mut(place) {
            *run = Some(Run {
                by,
                shell,
                has: Has::Nothing,
                since: self.opened,
                wake: false,
            });
        }
        self.pair();
        Ok(Some(place))
    }

    /// The program is gone: all its sessions have ended. Its pad stays, and
    /// says so.
    pub fn ended(&mut self, now: u64, program: Program) {
        if let Some(place) = self.place(program) {
            let left = self.end(now, place);
            self.pair();
            if let Some(number) = left
                && let Some(says) = self.next_shell(now, number)
                && let Some(pad) = self.get_mut(number)
            {
                pad.dm(&says);
            }
        }
    }

    /// How many pads are there for a shell, but for those that have one which isn't
    /// one of `these`.
    pub fn for_shells(&self, these: impl Fn(Program) -> bool) -> usize {
        let is_free = |pad: &&OnePad| {
            let run = pad.run.and_then(|place| self.runs.get(place).copied()?);
            pad.whose == For::Shell && run.is_none_or(|run| these(run.by.program))
        };
        self.pads.iter().filter(is_free).count()
    }

    /// The process manager says that this program of its own has ended, and in how
    /// long the next one starts at most. The pad that it leaves says so. If it
    /// never asked for one, the pad that has waited longest does.
    pub fn program_ended(
        &mut self,
        now: u64,
        program: Program,
        first: Option<&str>,
        next: Option<u64>,
    ) {
        let place = self.place(program);
        let mut number = place.and_then(|place| self.end(now, place));
        self.shells.told(now, program, next);
        self.pair();
        if place.is_none() && (first.is_some() || next.is_some()) {
            let mut waits = self.pads.iter();
            let waits = waits.find(|p| p.whose == For::Shell && p.run.is_none());
            number = waits.map(|p| p.number);
        }
        let Some(number) = number else { return };
        let says = self.next_shell(now, number);
        if let Some(pad) = self.get_mut(number) {
            for text in first.into_iter().chain(says.as_deref()) {
                pad.dm(text);
            }
        }
    }

    /// Lets go of a program of an older login. No pad hears of it, and nobody is
    /// told when a next one starts.
    pub fn forget_program(&mut self, now: u64, program: Program) {
        if let Some(place) = self.place(program) {
            self.end(now, place);
            self.pair();
        }
        self.shells.forget(program);
    }

    /// dm's words on when the next shell starts, if it knows, and if that one is for
    /// this pad: the pad that has waited longest gets it.
    pub fn next_shell(&self, now: u64, number: u32) -> Option<String> {
        let mut waits = self.pads.iter();
        let first = waits.find(|p| p.whose == For::Shell && p.run.is_none())?;
        let is_next = first.number == number;
        is_next.then(|| self.shells.says(now)).flatten()
    }

    /// Returns the pad that the run leaves.
    fn end(&mut self, now: u64, place: usize) -> Option<u32> {
        let run = self.runs.get_mut(place).and_then(Option::take)?;
        if run.shell {
            let done = matches!(run.has, Has::Closed(_));
            self.shells.ended(now, run.by.program, done);
        }
        let Has::Pad(number) = run.has else {
            return None;
        };
        self.get_mut(number)?.leave(run.shell);
        Some(number)
    }

    /// Gives each pad without a program to the one that has waited longest for
    /// it, the oldest pad first.
    fn pair(&mut self) {
        for pad in self.pads.iter_mut().filter(|p| p.run.is_none()) {
            let fits = |run: &Run| {
                let whose = match pad.whose {
                    For::Shell => run.shell,
                    For::Program(program) => run.by.program == program,
                    For::Nobody => false,
                };
                whose && run.has == Has::Nothing
            };
            let runs = self.runs.iter_mut().enumerate();
            let waits = runs.filter_map(|(place, run)| Some((place, run.as_mut()?)));
            let next = waits
                .filter(|(_, run)| fits(run))
                .min_by_key(|(_, run)| run.since);
            if let Some((place, run)) = next {
                run.has = Has::Pad(pad.number);
                run.wake = true;
                pad.run = Some(place);
            }
        }
    }

    // What a program does.

    fn run(&self, by: By) -> Result<&Run, Refusal> {
        let mut runs = self.runs.iter().flatten();
        runs.find(|run| run.by == by).ok_or(Refusal::NotCurrent)
    }

    /// Whether this session may ask at all.
    pub fn is_current(&self, by: By) -> Result<(), Refusal> {
        self.run(by).map(|_| ())
    }

    fn pad(&mut self, by: By) -> Result<&mut OnePad, Refusal> {
        match self.run(by)?.has {
            Has::Nothing => Err(Refusal::NoPad),
            Has::Closed(_) => Err(Refusal::Closed),
            Has::Pad(number) => self.get_mut(number).ok_or(Refusal::Closed),
        }
    }

    /// Whether this session has a pad.
    pub fn has_pad(&mut self, by: By) -> Result<(), Refusal> {
        self.pad(by).map(|_| ())
    }

    pub fn state(&self, by: By) -> Result<Option<State>, Refusal> {
        Ok(match self.run(by)?.has {
            Has::Nothing => None,
            Has::Closed(state) => Some(state),
            Has::Pad(number) => self.get(number).map(|pad| state(pad, false)),
        })
    }

    /// Writes lines below all others, and returns the number of the first.
    pub fn write(&mut self, now: u64, by: By, lines: &[&[Span<'_>]]) -> Result<u64, Refusal> {
        let pad = self.pad(by)?;
        let first = pad.text.transcript().end();
        if lines.is_empty() {
            return Ok(first);
        }
        let cost = cost(lines);
        pad.afford(now, cost)?;
        pad.written.count(now, cost, WRITES);
        for line in lines {
            pad.text.write(line);
        }
        pad.writes += 1;
        pad.changed = true;
        Ok(first)
    }

    /// Puts lines in the place of the program's last ones.
    pub fn replace(
        &mut self,
        now: u64,
        by: By,
        first: u64,
        lines: &[&[Span<'_>]],
    ) -> Result<(), Refusal> {
        let pad = self.pad(by)?;
        let cost = cost(lines);
        pad.afford(now, cost)?;
        pad.text
            .replace(first, lines)
            .map_err(Refusal::NotReplaced)?;
        pad.written.count(now, cost, WRITES);
        pad.writes += 1;
        pad.changed = true;
        Ok(())
    }

    /// Cleans the prompt, and cuts it.
    pub fn set_prompt(&mut self, by: By, prompt: &[u8]) -> Result<(), Refusal> {
        let pad = self.pad(by)?;
        let line = Zeroizing::new(one_line(prompt, text::PROMPT)?.text);
        // Clean and short enough, so all that can fail is the memory.
        let set = pad.text.set_prompt(line.as_bytes());
        set.map_err(|_| Refusal::NoMemory)?;
        pad.changed = true;
        Ok(())
    }

    /// Cleans the title, and cuts it.
    pub fn set_title(&mut self, by: By, title: &[u8]) -> Result<(), Refusal> {
        let pad = self.pad(by)?;
        pad.title = one_line(title, TITLE)?.text.into();
        pad.changed = true;
        Ok(())
    }

    /// The line after the first `after`, and its number.
    pub fn read(&mut self, by: By, after: u64) -> Result<(u64, Option<&str>), Refusal> {
        let pad = self.pad(by)?;
        let talk = &mut pad.talk;
        if after == talk.lines {
            talk.line = pad.text.read();
            if talk.line.is_some() {
                talk.lines += 1;
                pad.changed = true;
            }
        } else if talk.line.is_none() || after.checked_add(1) != Some(talk.lines) {
            return Err(Refusal::WrongNumber { last: talk.lines });
        }
        Ok((talk.lines, talk.line.as_deref()))
    }

    pub fn set_mode(&mut self, by: By, mode: Mode) -> Result<(), Refusal> {
        let pad = self.pad(by)?;
        if pad.talk.mode != mode {
            pad.talk.mode = mode;
            pad.keys.clear();
            pad.changed = true;
        }
        Ok(())
    }

    /// The keys after the first `after`, and how many there were with them.
    pub fn keys(
        &mut self,
        by: By,
        after: u64,
    ) -> Result<(u64, impl Iterator<Item = &Typed>), Refusal> {
        Ok(self.pad(by)?.keys.next(after)?)
    }

    /// The shell has dealt with the first `stops`. dm says so in the pad.
    pub fn stopped(&mut self, by: By, stops: u64) -> Result<(), Refusal> {
        let pad = self.pad(by)?;
        if stops > pad.talk.stops {
            return Err(Refusal::WrongNumber {
                last: pad.talk.stops,
            });
        }
        if stops > pad.talk.stopped {
            pad.talk.stopped = stops;
            pad.dm("Stopped.");
        }
        Ok(())
    }

    /// A change begins.
    pub fn changing(&mut self, by: By, text: &[u8]) -> Result<u64, Refusal> {
        let talk = &mut self.pad(by)?.talk;
        if let Some(change) = &talk.change {
            return Err(Refusal::ChangeIsOpen {
                number: change.number,
            });
        }
        let text = one_line(text, CHANGE)?.text.into();
        talk.changes += 1;
        let number = talk.changes;
        talk.change = Some(Change { number, text });
        Ok(number)
    }

    /// The shell knows how it ended, and has written it.
    pub fn changed(&mut self, by: By, number: u64) -> Result<(), Refusal> {
        let talk = &mut self.pad(by)?.talk;
        match &talk.change {
            Some(change) if change.number == number => talk.change = None,
            // The last one, once more.
            None if number == talk.changes && number > 0 => {}
            _ => return Err(Refusal::NoSuchChange),
        }
        Ok(())
    }

    /// The input line: its number, its text and its cursor.
    pub fn input(&mut self, by: By) -> Result<(u64, &str, usize), Refusal> {
        Ok(self.pad(by)?.input())
    }

    /// Puts a completion into the input line that had this number. Only the line
    /// in which somebody pressed Tab can have one, and only one.
    pub fn complete(
        &mut self,
        by: By,
        number: u64,
        range: core::ops::Range<usize>,
        text: &str,
        cursor: usize,
    ) -> Result<(), Refusal> {
        let pad = self.pad(by)?;
        let reads = matches!(pad.text.view().at(), At::Transcript(_));
        // A number that was never given says nothing either.
        if pad.input().0 != number || pad.talk.tab != Some(number) || reads {
            return Err(Refusal::InputChanged);
        }
        match pad.text.complete(range, text, cursor) {
            Ok(true) => {
                pad.changed = true;
                pad.talk.tab = None;
                Ok(())
            }
            Ok(false) => Err(Refusal::BadCompletion),
            Err(Refused::NoMemory) => Err(Refusal::NoMemory),
            Err(_) => Err(Refusal::BadCompletion),
        }
    }
}

impl OnePad {
    fn due(&self) -> u64 {
        self.drawn.map_or(0, |at| at.saturating_add(DRAW_EVERY))
    }
}

/// Text to read. Its long lines go on in the next row, since nobody compares
/// columns there.
fn page(size: Size) -> Result<Pad, NoMemory> {
    let wraps = Wraps {
        transcript: true,
        ..Wraps::PAD
    };
    Pad::new(PAGE, None, size, wraps)
}

fn state(pad: &OnePad, closed: bool) -> State {
    let (size, input) = (pad.text.view().size(), pad.text.input());
    State {
        number: pad.number,
        columns: size.columns,
        rows: size.rows + usize::from(input.is_some()),
        closed,
        mode: pad.talk.mode,
        stops: pad.talk.stops,
        tabs: pad.talk.tabs,
        waiting: input.map_or(0, |i| i.waiting().len()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// After the last number comes 1 again, unless a pad still has it.
    #[test]
    fn a_client_number_is_neither_dms_nor_the_consoles() {
        let size = Size {
            columns: 9,
            rows: 9,
        };
        let mut pads = Pads::new();
        pads.create(For::Shell, size).unwrap();
        pads.client = u32::MAX - 2;
        for _ in 0..3 {
            pads.create(For::Shell, size).unwrap();
        }
        let clients: Vec<_> = pads.iter().map(OnePad::client).collect();
        assert_eq!(clients, [1, u32::MAX - 1, 2, 3]);
    }
}
