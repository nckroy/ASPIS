// SPDX-FileCopyrightText: 2026 Timothy Middelkoop
// SPDX-License-Identifier: MPL-2.0

//! A console with a focus, on any serial line: the server's side of
//! `aspis.console` without its calls, so that the host tests it.
//!
//! - **One program has the focus,** or nobody. It alone gets what is typed, and
//!   its text alone goes out.
//! - **[`ATTENTION`] takes the focus from any program,** and none ever sees it.
//!   The console then lists the programs, and a digit chooses one.
//! - **A program that comes when nobody is there has the focus.** One that comes
//!   later is said to be there, and waits to be chosen.
//! - **What a program showed last is kept,** and is shown again when it gets the
//!   focus or when somebody opens the line. So whoever opens it late sees the
//!   question.
//! - **What was typed for a program goes when the focus does,** and is cleared.
//!
//! **What a program shows isn't trusted.** Of its text only printable ASCII,
//! line ends, Backspace and a tab go out: a program can't move the cursor over
//! what the console said, or have the terminal send something.

use zeroize::Zeroize;

/// The roles of the console's clients: what the boot manifest gives with their
/// grants, and what the console calls them.
pub const UNLOCK: u32 = 1;

/// What a program of this role is called.
pub fn name_of(role: Option<u32>) -> &'static str {
    match role {
        Some(UNLOCK) => "unlock",
        _ => UNKNOWN,
    }
}

/// Control-], as telnet has it.
pub const ATTENTION: u8 = 0x1d;
/// The most programs at once: each has a digit.
pub const PROGRAMS: usize = 4;
/// How much of a program's text is kept.
pub const KEPT: usize = 2_048;
/// How much of what was typed waits for a program.
pub const WAITS: usize = 256;
/// How long a program may be silent before it counts as gone, in milliseconds. One
/// that derives a key from a passphrase takes some seconds, on a slow board more.
pub const GONE_MS: u64 = 60_000;
/// What a program of a role that nobody knows is called.
const UNKNOWN: &str = "a program";
/// The console's own words.
const WORDS: usize = 512;

/// There is no room for another program.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TooMany;

/// The end of a text that grows, with the place that has gone out.
#[derive(Debug)]
struct Text<const N: usize> {
    octets: [u8; N],
    /// How many octets there ever were, and how many of them went out.
    end: usize,
    out: usize,
}

impl<const N: usize> Text<N> {
    const NEW: Self = Text {
        octets: [0; N],
        end: 0,
        out: 0,
    };

    fn first(&self) -> usize {
        self.end.saturating_sub(N)
    }

    fn push(&mut self, octet: u8) {
        if let Some(to) = self.octets.get_mut(self.end % N) {
            *to = octet;
            self.end += 1;
        }
        self.out = self.out.max(self.first());
    }

    /// What is still to go out, up to where the memory begins again.
    fn left(&self) -> &[u8] {
        let from = self.out % N;
        let len = (self.end - self.out).min(N - from);
        self.octets.get(from..from + len).unwrap_or(&[])
    }

    fn again(&mut self) {
        self.out = self.first();
    }
}

/// A program at the console.
#[derive(Debug)]
struct Program {
    /// Its session, and the name that its role gives it.
    session: u64,
    name: &'static str,
    /// When it called last.
    at: u64,
    text: Text<KEPT>,
    typed: [u8; WAITS],
    len: usize,
    lost: bool,
}

impl Program {
    fn forget(&mut self) {
        self.typed.zeroize();
        (self.len, self.lost) = (0, false);
    }
}

/// What a program was typed.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Typed {
    /// How many octets it got.
    pub len: usize,
    /// It has the focus, and somebody has the line open.
    pub here: bool,
    pub lost: bool,
}

/// The console.
#[derive(Debug)]
pub struct Console {
    programs: [Option<Program>; PROGRAMS],
    /// The place of the program with the focus.
    focus: Option<usize>,
    /// Somebody has the line open.
    open: bool,
    /// A digit chooses a program. Not right after the one with the focus has gone:
    /// the person may still be typing for that.
    chooses: bool,
    words: Text<WORDS>,
}

impl Default for Console {
    fn default() -> Self {
        Console::new()
    }
}

impl Console {
    pub const fn new() -> Console {
        Console {
            programs: [const { None }; PROGRAMS],
            focus: None,
            open: false,
            chooses: true,
            words: Text::NEW,
        }
    }

    fn words(&mut self, parts: &[&str]) {
        for octet in parts.iter().flat_map(|p| p.bytes()) {
            self.words.push(octet);
        }
    }

    /// The place of the program with this session, which is there from now on.
    fn program(&mut self, session: u64, name: &'static str, now: u64) -> Result<usize, TooMany> {
        self.look(now);
        let of = |p: &Option<Program>| p.as_ref().is_some_and(|p| p.session == session);
        if let Some(place) = self.programs.iter().position(of) {
            if let Some(Some(p)) = self.programs.get_mut(place) {
                p.at = now;
            }
            return Ok(place);
        }
        // A program of a known role is one entry of the manifest's, which runs once
        // at a time: this is its next run, or its next session. It takes the old
        // one's place, and the focus with it.
        let same = |p: &Option<Program>| p.as_ref().is_some_and(|p| p.name == name);
        let old = self
            .programs
            .iter()
            .position(same)
            .filter(|_| name != UNKNOWN);
        if let Some(place) = old
            && let Some(Some(p)) = self.programs.get_mut(place)
        {
            p.forget();
            p.text = Text::NEW;
            (p.session, p.at) = (session, now);
            return Ok(place);
        }
        let alone = self.programs.iter().all(Option::is_none);
        let mut free = self.programs.iter_mut().enumerate();
        let (place, slot) = free.find(|(_, p)| p.is_none()).ok_or(TooMany)?;
        *slot = Some(Program {
            session,
            name,
            at: now,
            text: Text::NEW,
            typed: [0; WAITS],
            len: 0,
            lost: false,
        });
        if alone {
            self.give(place);
        } else {
            self.words(&[
                "\r\n[",
                name,
                " is at the console too: Control-] to choose]\r\n",
            ]);
        }
        Ok(place)
    }

    /// The program at `place` has the focus.
    fn give(&mut self, place: usize) {
        let Some(Some(p)) = self.programs.get_mut(place) else {
            return;
        };
        p.text.again();
        let name = p.name;
        self.focus = Some(place);
        self.chooses = false;
        self.words(&["\r\n[", name, "]\r\n"]);
    }

    /// Nobody has it, and the person chooses.
    fn choose(&mut self) {
        if let Some(Some(p)) = self.focus.take().and_then(|i| self.programs.get_mut(i)) {
            p.forget();
        }
        self.chooses = true;
        self.words(&["\r\n[console]\r\n"]);
        const DIGITS: [&str; PROGRAMS] = ["1", "2", "3", "4"];
        let mut any = false;
        for (place, digit) in DIGITS.iter().enumerate() {
            if let Some(Some(name)) = self.programs.get(place).map(|p| p.as_ref().map(|p| p.name)) {
                self.words(&[digit, " ", name, "\r\n"]);
                any = true;
            }
        }
        self.words(&[if any {
            "Type a number: "
        } else {
            "No program is here.\r\n"
        }]);
    }

    /// Lets go of the programs that are gone.
    pub fn look(&mut self, now: u64) {
        for place in 0..PROGRAMS {
            let gone = |p: &mut Program| now.saturating_sub(p.at) > GONE_MS;
            if let Some(Some(mut p)) = self.programs.get_mut(place).map(|p| p.take_if(gone)) {
                p.forget();
                let had_it = self.focus == Some(place);
                self.words(&["\r\n[", p.name, " is gone]\r\n"]);
                if had_it {
                    self.focus = None;
                    self.chooses = false;
                    self.words(&["Press Enter to choose another.\r\n"]);
                }
            }
        }
    }

    /// `aspis.console.show`.
    pub fn show(
        &mut self,
        session: u64,
        name: &'static str,
        text: &str,
        now: u64,
    ) -> Result<(), TooMany> {
        let place = self.program(session, name, now)?;
        if let Some(Some(p)) = self.programs.get_mut(place) {
            for octet in text.bytes() {
                p.text.push(match octet {
                    b' '..=b'~' | b'\r' | b'\n' | 0x08 | b'\t' => octet,
                    _ => b'?',
                });
            }
        }
        Ok(())
    }

    /// `aspis.console.typed`: moves what was typed for the program into `into`.
    pub fn typed(
        &mut self,
        session: u64,
        name: &'static str,
        into: &mut [u8],
        now: u64,
    ) -> Result<Typed, TooMany> {
        let place = self.program(session, name, now)?;
        let here = self.open && self.focus == Some(place);
        let Some(Some(p)) = self.programs.get_mut(place) else {
            return Ok(Typed::default());
        };
        let len = p.len.min(into.len());
        for (to, from) in into.iter_mut().zip(p.typed.iter().take(len)) {
            *to = *from;
        }
        let lost = p.lost && len == p.len;
        p.typed.copy_within(len..p.len, 0);
        if let Some(rest) = p.typed.get_mut(p.len - len..p.len) {
            rest.zeroize();
        }
        p.len -= len;
        p.lost &= !lost;
        Ok(Typed { len, here, lost })
    }

    /// Somebody typed on the line.
    pub fn keys(&mut self, octets: &[u8], now: u64) {
        self.look(now);
        for &octet in octets {
            if octet == ATTENTION {
                self.choose();
                continue;
            }
            match self.focus.and_then(|i| self.programs.get_mut(i)) {
                Some(Some(p)) => match p.typed.get_mut(p.len) {
                    Some(to) => {
                        *to = octet;
                        p.len += 1;
                    }
                    None => p.lost = true,
                },
                _ if !self.chooses => {
                    if octet == b'\r' {
                        self.choose();
                    }
                }
                _ => {
                    let place = usize::from(octet.wrapping_sub(b'1'));
                    if self.programs.get(place).is_some_and(Option::is_some) {
                        self.give(place);
                    }
                }
            }
        }
    }

    /// Somebody opened the line, or closed it. What was typed and not yet taken
    /// goes with whoever typed it.
    pub fn opened(&mut self, open: bool) {
        self.open = open;
        match self.focus.and_then(|i| self.programs.get_mut(i)) {
            Some(Some(p)) => {
                p.forget();
                if open {
                    p.text.again();
                }
            }
            _ if open => self.choose(),
            _ => {}
        }
    }

    /// What goes out next: the console's own words before a program's text.
    pub fn left(&self) -> &[u8] {
        let own = self.words.left();
        if !own.is_empty() {
            return own;
        }
        match self.focus.and_then(|i| self.programs.get(i)) {
            Some(Some(p)) => p.text.left(),
            _ => &[],
        }
    }

    /// `n` octets of [`Console::left`] have gone.
    pub fn went(&mut self, n: usize) {
        let n = n.min(self.left().len());
        if !self.words.left().is_empty() {
            self.words.out += n;
        } else if let Some(Some(p)) = self.focus.and_then(|i| self.programs.get_mut(i)) {
            p.text.out += n;
        }
    }
}
