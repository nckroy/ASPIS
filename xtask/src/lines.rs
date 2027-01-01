// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a run of QEMU is judged by, and driven by: the text that its UART
//! has shown so far (`qemu::Options`). A text is found anywhere, inside a
//! line or across two.

use std::time::Duration;

use crate::keys::{Size, Typed};
use crate::took::{TOOK, Took};

/// The first of `texts` that `seen` has.
pub fn any_of<'t>(seen: &str, texts: &'t [String]) -> Option<&'t str> {
    let mut texts = texts.iter().map(String::as_str);
    texts.find(|t| seen.contains(t))
}

/// Whether `text` comes in `seen`, after `first` came if that is given.
pub fn comes_after(seen: &str, text: &str, first: Option<&str>) -> bool {
    let from = first.map_or(Some(0), |f| seen.find(f));
    from.is_some_and(|at| seen[at..].contains(text))
}

/// Why `seen` isn't all that a run must show, if it isn't: each of
/// `require`, and both of each pair of `order`, whose first text must be
/// there before the second is there for the first time.
pub fn missing(seen: &str, require: &[String], order: &[(String, String)]) -> Option<String> {
    if let Some(r) = require.iter().find(|r| !seen.contains(r.as_str())) {
        return Some(format!("no \"{r}\""));
    }
    order.iter().find_map(
        |(a, b)| match (seen.find(a.as_str()), seen.find(b.as_str())) {
            (None, _) => Some(format!("no \"{a}\"")),
            (_, None) => Some(format!("no \"{b}\"")),
            (Some(x), Some(y)) if x >= y => Some(format!("\"{b}\" before \"{a}\"")),
            _ => None,
        },
    )
}

/// Why what `seen` says of each of `steady` changed, if it did. Every line
/// that has one of these texts must go on in the same way after it, up to
/// the text `until`, and there must be two such lines at least.
pub fn changed(seen: &str, steady: &[&str], until: &str) -> Option<String> {
    steady.iter().find_map(|&of| {
        let mut says = seen.lines().filter_map(|l| {
            let (_, rest) = l.split_once(of)?;
            Some(rest.split(until).next().unwrap_or(rest).trim_end())
        });
        let first = says.next();
        let mut later = says.peekable();
        match (first, later.peek()) {
            (Some(first), Some(_)) => {
                let other = later.find(|l| *l != first)?;
                Some(format!("\"{of}{first}\", and later \"{other}\""))
            }
            _ => Some(format!("not two of \"{of}\"")),
        }
    })
}

/// Why `seen` doesn't have each text as often as `times` says, if it doesn't.
pub fn counted(seen: &str, times: &[(&str, usize)]) -> Option<String> {
    times.iter().find_map(|&(text, times)| {
        let n = seen.matches(text).count();
        (n != times).then(|| format!("\"{text}\" {n} times, not {times}"))
    })
}

/// The kernel's last line when somebody has pressed the power key once.
pub const KEY_OFF: &str = "power: off, reason 2";

/// Whether a node turned itself off after its power key was pressed: the last
/// line is the kernel's [`KEY_OFF`], and each of `before` came before it.
pub fn off_by_key(seen: &str, before: &[&str]) -> Result<(), String> {
    let last = seen.lines().map(str::trim_end).rfind(|l| !l.is_empty());
    let last = last.unwrap_or_default();
    if !last.ends_with(KEY_OFF) {
        return Err(format!("the last line is \"{last}\", not \"{KEY_OFF}\""));
    }
    match before.iter().find(|t| !seen.contains(**t)) {
        Some(t) => Err(format!("no \"{t}\"")),
        None => Ok(()),
    }
}

/// Why the last line with one of `of` doesn't go on as `text` says anywhere
/// after it, if one doesn't: what a thing was at first doesn't matter.
pub fn last(seen: &str, of: &[&str], text: &str) -> Option<String> {
    of.iter().find_map(|&of| match seen.rfind(of) {
        None => Some(format!("no \"{of}\"")),
        Some(at) => {
            let line = seen[at..].lines().next().unwrap_or_default();
            (!line.contains(text)).then(|| format!("\"{line}\" at the end, not \"{text}\""))
        }
    })
}

/// The first line that says that one of the entries `names` ended by itself:
/// it panicked, its run ended by anything but a stop, or its start was given
/// up. What `seen` has from
/// the text `from` until the text `to` after it doesn't count, nor what it
/// has after `from` if `to` never comes.
pub fn fell<'s>(seen: &'s str, names: &[&str], from: &str, to: &str) -> Option<&'s str> {
    let begin = seen.find(from).unwrap_or(seen.len());
    let (before, rest) = seen.split_at(begin);
    let after = rest.find(to).map_or("", |at| &rest[at..]);
    by_itself(before.lines().chain(after.lines()), names)
}

/// The first of these lines that says so.
pub fn by_itself<'s>(mut lines: impl Iterator<Item = &'s str>, names: &[&str]) -> Option<&'s str> {
    let of_one = |line: &str, name: &str| {
        let end = line.split_once(&format!("ended {name} run "));
        let how = end.and_then(|(_, run)| run.split_once(": "));
        let stopped = how.is_none_or(|(_, how)| how.trim_end() == "stopped");
        line.contains(&format!("{name} panicked"))
            || line.contains(&format!("not started {name}: "))
            || !stopped
    };
    lines.find(|l| names.iter().any(|n| of_one(l, n)))
}

/// Why a start of the entry `name` that was given up, for want of `manager`,
/// didn't come back by itself. `asked` is what somebody says who asks for
/// one, before the name. None if each did come back: the root server says
/// that it will, and then the entry starts and is ready, and nobody asked for
/// it in between.
pub fn lost_for_good(seen: &str, name: &str, manager: &str, asked: &[&str]) -> Option<String> {
    let lost = lost_start(name, manager);
    seen.match_indices(&lost).find_map(|(at, _)| {
        let mut rest = &seen[at..];
        for what in [
            format!("{name} starts once {manager} is ready"),
            format!("started {name} run "),
        ] {
            let Some(next) = rest.find(&what) else {
                return Some(format!("no \"{what}\" after \"{lost}\""));
            };
            let before = rest[..next].lines();
            let mut asks =
                before.filter(|l| asked.iter().any(|a| l.ends_with(&format!("{a}{name}"))));
            if let Some(l) = asks.next() {
                return Some(format!(
                    "\"{l}\" after \"{lost}\", which comes back by itself"
                ));
            }
            rest = &rest[next + what.len()..];
        }
        let ready = format!("ready {name} run ");
        (!rest.contains(&ready)).then(|| format!("no \"{ready}\" after \"{lost}\""))
    })
}

/// The first line that says that a program ended badly, and that none of `named`
/// has: it panicked, it faulted, it ended with a status that isn't 0, it said
/// that it failed, or it took too much memory. `named` is what a run itself waits
/// for. One that didn't answer in time isn't meant, since a slow machine can do
/// that to it.
pub fn crashed<'s>(seen: &'s str, named: &[String]) -> Option<&'s str> {
    // Such a text has to be about an end itself. A run that waits for "ready x"
    // didn't ask for whatever else has that in its line.
    let ends = |text: &str| text.contains("panic") || text.contains("ended ");
    let named = |line: &str| {
        let mut texts = named.iter().map(String::as_str);
        texts.any(|t| ends(t) && line.contains(t))
    };
    let mut lines = seen.lines().map(str::trim_end);
    lines.find(|l| is_a_crash(l) && !named(l))
}

/// Whether a line says so.
fn is_a_crash(line: &str) -> bool {
    if line.contains(" panicked: ") || line.contains("a thread panics: ") {
        return true;
    }
    let run = line
        .split_once("ended ")
        .and_then(|(_, l)| l.split_once(" run "));
    let how = run.and_then(|(_, l)| l.split_once(": "));
    how.is_some_and(|(_, how)| {
        let bad = [
            "fault ",
            "exit status ",
            "it reported that it failed",
            CUT_OFF,
        ];
        how != "exit status 0" && bad.iter().any(|b| how.starts_with(b))
    })
}

/// How a program ended that took too much memory.
const CUT_OFF: &str = "the memory server cut it off";

/// What the root server says of a start of `name` that lost `manager`.
pub fn lost_start(name: &str, manager: &str) -> String {
    format!("not started {name}: it needs {manager}")
}

/// What a step of a script sends.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Send {
    /// A line for the UART, with its end.
    Line(String),
    /// A command for QEMU itself, over QMP (QEMU Machine Protocol): its name,
    /// and after a space its arguments, as a JSON object, if it has some. The
    /// guest runs on meanwhile.
    Qemu(String),
    /// A passphrase for the UART, with its end.
    Phrase(Phrase),
    /// The run's disk, as it is, goes into a file of this name in the run's
    /// directory. The guest must be stopped.
    Disk(String),
    /// The name of a scene for the link peer to play (`link_peer`). A line of
    /// its own says when that is done.
    Peer(String),
    /// Keys and clicks, through QEMU's own monitor.
    Keys(Typed),
    /// A command for QEMU, asked again and again until its answer has the text
    /// `for_text`. Then a line of its own says so.
    Asks { for_text: String, command: String },
    /// Nothing is sent. The script goes on once QEMU's trace of the virtio GPU has
    /// this text, after the one that it was looked at for last.
    Traced(String),
    /// What `cargo xtask fonts` is asked, for the run's own font disk, while the node
    /// runs.
    Fonts(Vec<String>),
    /// Keys whose way to the screen is measured. A line of its own says what came
    /// of it.
    Took(Took),
}

/// Something that is typed and never shown: its `Debug` leaves it out, and
/// so does the log.
#[derive(Clone, PartialEq, Eq)]
pub struct Phrase(pub String);

impl std::fmt::Debug for Phrase {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a passphrase")
    }
}

impl Send {
    /// What a step says to send: a line, whose end is added, after [`QEMU`] a
    /// command for QEMU, after [`DISK`] the name of a file for the disk, after
    /// [`TYPE`] one of `phrases`, after [`PEER`] a scene's name, after
    /// [`KEYS`], [`LINE`], [`UNSAID`], [`TYPE_KEYS`] or [`TYPE_LETTERS`] what is typed
    /// on the machine's keyboard, after [`ASKS`] what QEMU is asked, after [`TRACED`] what
    /// its trace must have, after [`FONTS`] what `cargo xtask fonts` is asked, or after
    /// [`TOOK`] what is measured.
    fn of(what: &str, phrases: &[Phrase], screen: Option<Size>) -> Send {
        if let Some(command) = what.strip_prefix(QEMU) {
            return Send::Qemu(command.into());
        }
        if let Some(file) = what.strip_prefix(DISK) {
            return Send::Disk(file.into());
        }
        if let Some(scene) = what.strip_prefix(PEER) {
            return Send::Peer(scene.into());
        }
        if let Some(keys) = what.strip_prefix(KEYS) {
            return Send::Keys(Typed::on(keys, screen).unwrap_or_else(|e| panic!("{e}")));
        }
        if let Some(line) = what.strip_prefix(LINE) {
            return Send::Keys(Typed::line(line).unwrap_or_else(|e| panic!("{e}")));
        }
        if let Some(line) = what.strip_prefix(UNSAID) {
            return Send::Keys(Typed::unsaid(line).unwrap_or_else(|e| panic!("{e}")));
        }
        if let Some(asks) = what.strip_prefix(ASKS) {
            let (for_text, command) = asks.split_once('|').expect("a text and a command");
            return Send::Asks {
                for_text: for_text.into(),
                command: command.into(),
            };
        }
        if let Some(text) = what.strip_prefix(TRACED) {
            return Send::Traced(text.into());
        }
        if let Some(asks) = what.strip_prefix(FONTS) {
            return Send::Fonts(asks.split(' ').map(String::from).collect());
        }
        if let Some(took) = what.strip_prefix(TOOK) {
            return Send::Took(Took::parse(took).unwrap_or_else(|e| panic!("{e}")));
        }
        let phrase = |which: &str| {
            let phrase = which.parse().ok().and_then(|n: usize| phrases.get(n));
            phrase.unwrap_or_else(|| panic!("no passphrase {which}"))
        };
        if let Some(which) = what.strip_prefix(TYPE_KEYS) {
            return Send::Keys(Typed::phrase(&phrase(which).0));
        }
        if let Some(which) = what.strip_prefix(TYPE_LETTERS) {
            return Send::Keys(Typed::letters(&phrase(which).0));
        }
        let Some(which) = what.strip_prefix(TYPE) else {
            return Send::Line(format!("{what}\n"));
        };
        let Phrase(phrase) = phrase(which);
        // What the Enter key gives, on a keyboard and on a serial line.
        Send::Phrase(Phrase(format!("{phrase}\r")))
    }
}

/// What a step begins with that sends a command to QEMU.
pub const QEMU: &str = "qemu:";

/// What a step begins with that copies the run's disk: the file's name
/// follows.
pub const DISK: &str = "disk:";

/// What a step begins with that types one of the script's passphrases
/// ([`Script::typing`]): its number follows.
pub const TYPE: &str = "type:";

/// What a step begins with that types on the machine's keyboard, or clicks:
/// the pause after each event follows, and what is typed ([`Typed::on`]).
pub const KEYS: &str = "keys:";

/// What a step begins with that types a line of text on the machine's keyboard,
/// and Enter: the text follows ([`Typed::line`]).
pub const LINE: &str = "line:";

/// The same for a line that xtask doesn't say either: what it says is in the row's
/// log, and that is searched for secrets.
pub const UNSAID: &str = "unsaid:";

/// What a step begins with that asks QEMU until it gives an answer with a text:
/// that text follows, and after a `|` the command. The line [`ANSWERED`] with
/// the text says that it came.
pub const ASKS: &str = "asks:";
pub const ANSWERED: &str = "qemu says: ";

/// What a step begins with that waits for a text in the trace of the virtio GPU
/// ([`crate::qemu::GPU_TRACE`]): so the next step comes once the device was told that,
/// however slow the host is.
pub const TRACED: &str = "traced:";

/// Where `text` ends in `trace`, if it comes after the first `from` octets.
pub fn traced(trace: &str, from: usize, text: &str) -> Option<usize> {
    let at = trace.get(from..)?.find(text)?;
    Some(from + at + text.len())
}

/// What a step begins with that does what `cargo xtask fonts` does, on the font disk
/// of the run: the command and its names follow. A file of [`crate::font_text::MADE`]
/// is made for it.
pub const FONTS: &str = "fonts:";

/// What a step begins with that types one of the passphrases on the machine's
/// keyboard: its number follows.
pub const TYPE_KEYS: &str = "type-keys:";

/// The same without the Enter key.
pub const TYPE_LETTERS: &str = "type-letters:";

/// What a step's text begins with that is a prompt: the text must be at the
/// end of a line that has no end yet, since whoever wrote it waits there. No
/// other text is looked for in such a line.
pub const PROMPT: &str = "prompt:";

/// What a step begins with that asks the link peer for a scene.
pub const PEER: &str = "peer:";

/// What a step's text begins with that may have come before the step's turn,
/// while the script was at another.
pub const EVER: &str = "ever:";

/// What a step's text is that waits for nothing but time: so many seconds after the
/// step before it.
pub const RESTS: &str = "rests:";

/// What a step's text begins with that waits for the screen instead of the UART:
/// texts that dm's windows must show, with ` && ` between them, all in one
/// picture, or after a `!` must not ([`is_on`]). Some of them say where a window is
/// (`dm_screens::Shown::shows`). The next picture must be the
/// same, so that nothing is still being drawn. [`SHOWN`] and the step's text then
/// come as a line of their own. A line in the letters of a test's own font begins
/// with that one's mark ([`crate::font_text::lines_of_tests`]).
pub const SCREEN: &str = "screen:";
pub const SHOWN: &str = "the screen shows: ";

/// The same for the first picture that has the texts, whether or not something is
/// still being drawn: beside a program that floods its window, something always
/// is. [`AFTER`], the milliseconds since the last key of the step before went down
/// or the last console line was sent, and the step's text come as a line of their own,
/// before the other one.
pub const SOON: &str = "soon:";
pub const AFTER: &str = "the screen shows after ";

/// How long the screen may take for one of those: what is typed is answered in a
/// second or two, also by a server that hasn't seen the person before.
const SCREEN_WITHIN: Duration = Duration::from_secs(30);

/// What a step waits for on the screen, and whether it begins with [`SOON`].
fn on_screen(when: &str) -> Option<(&str, bool)> {
    let still = when.strip_prefix(SCREEN).map(|text| (text, false));
    still.or_else(|| Some((when.strip_prefix(SOON)?, true)))
}

/// Whether a screen is what a step after [`SCREEN`] waits for. `shows` says it of one
/// text.
pub fn is_on(shows: impl Fn(&str) -> bool, want: &str) -> bool {
    want.split(" && ").all(|text| match text.strip_prefix('!') {
        Some(text) => !shows(text),
        None => shows(text),
    })
}

/// "Whenever this appears, send that", so many times at most, whatever step
/// the script is at.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Rule {
    when: String,
    send: String,
    left: usize,
    from: usize,
}

/// "When this appears, send that", one after the other.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Script {
    steps: Vec<(String, String)>,
    /// The next step, and where in what was seen its text may begin: after
    /// the step before it found its own. So two steps may wait for the same
    /// text, and the second then waits for it to come again.
    next: usize,
    from: usize,
    /// The longest that a step may wait for its text, and since when the
    /// next one waits, as [`Script::due`] was told the time.
    within: Duration,
    since: Duration,
    /// Texts that must come sooner than that.
    soon: Vec<(String, Duration)>,
    rules: Vec<Rule>,
    phrases: Vec<Phrase>,
    /// How large the screen is on which the steps point at pixels.
    screen: Option<Size>,
    /// How much had been seen when a prompt was answered last. The same
    /// prompt counts again only once more has come.
    answered: Option<usize>,
}

impl Script {
    /// Each step's text to wait for, and what to send then ([`Send::of`]), or
    /// nothing, for a step that only waits.
    /// Each text must come `within` that long of the one before, so a run
    /// that waits in vain says for what, and soon. After [`EVER`], a text
    /// counts that came at any time.
    pub fn new(steps: Vec<(String, String)>, within: Duration) -> Script {
        Script {
            steps,
            within,
            ..Script::default()
        }
    }

    /// The steps' texts that must come within a shorter time of the step
    /// before.
    pub fn soon(self, soon: Vec<(String, Duration)>) -> Script {
        Script { soon, ..self }
    }

    /// What to send, besides the steps, whenever a text appears, and how
    /// often at most. The first text that has come is answered first.
    pub fn whenever(self, rules: Vec<(String, String, usize)>) -> Script {
        let rules = rules.into_iter().map(|(when, send, left)| Rule {
            when,
            send,
            left,
            from: 0,
        });
        Script {
            rules: rules.collect(),
            ..self
        }
    }

    /// The passphrases that the steps and the rules type, by number.
    pub fn typing(self, phrases: Vec<Phrase>) -> Script {
        Script { phrases, ..self }
    }

    /// The size of the screen on which the steps point at pixels.
    pub fn on_screen(self, size: Option<Size>) -> Script {
        Script {
            screen: size,
            ..self
        }
    }

    pub fn is_empty(&self) -> bool {
        self.steps.is_empty() && self.rules.is_empty()
    }

    /// What to send now, if the next step's text has come. `seen` is all the
    /// whole lines so far, and only ever grows, and `rest` is what there is of
    /// the next one. `at` is the time, from the start of the run.
    pub fn due(&mut self, seen: &str, rest: &str, at: Duration) -> Option<Send> {
        let answered = self.answered;
        let asks = |when: &str| {
            when.strip_prefix(PROMPT)
                .is_some_and(|text| rest.ends_with(text) && answered.is_none_or(|n| seen.len() > n))
        };
        let come = self
            .rules
            .iter_mut()
            .filter(|r| r.left > 0)
            .filter_map(|r| {
                if asks(&r.when) {
                    return Some((seen.len(), r));
                }
                let found = seen.get(r.from..)?.find(r.when.as_str())?;
                Some((r.from + found, r))
            });
        if let Some((found, r)) = come.min_by_key(|(found, _)| *found) {
            r.left -= 1;
            if r.when.starts_with(PROMPT) {
                self.answered = Some(seen.len());
            } else {
                r.from = found + r.when.len();
            }
            return Some(Send::of(&r.send, &self.phrases, self.screen));
        }
        let (when, send) = self.steps.get(self.next)?;
        if when.starts_with(PROMPT) {
            if !asks(when) {
                return None;
            }
            self.answered = Some(seen.len());
            self.from = seen.len();
        } else if let Some(when) = when.strip_prefix(EVER) {
            seen.find(when)?;
        } else if let Some(seconds) = when.strip_prefix(RESTS) {
            let seconds = seconds.parse().unwrap_or_else(|e| panic!("{when}: {e}"));
            if at.saturating_sub(self.since) < Duration::from_secs(seconds) {
                return None;
            }
        } else if let Some((when, _)) = on_screen(when) {
            let line = format!("{SHOWN}{when}\n");
            let found = seen.get(self.from..)?.find(&line)?;
            self.from += found + line.len();
        } else {
            let found = seen.get(self.from..)?.find(when.as_str())?;
            self.from += found + when.len();
        }
        self.next += 1;
        self.since = at;
        if send.is_empty() {
            return self.due(seen, rest, at);
        }
        Some(Send::of(send, &self.phrases, self.screen))
    }

    /// The text that the next step has waited for too long at the time `at`,
    /// if it has.
    pub fn overdue(&self, at: Duration) -> Option<&str> {
        let waited = at.saturating_sub(self.since);
        self.waits_for().filter(|when| {
            let soon = self.soon.iter().find(|(text, _)| text == when);
            let within = match on_screen(when) {
                Some(_) => SCREEN_WITHIN.min(self.within),
                None => self.within,
            };
            waited > soon.map_or(within, |(_, within)| *within)
        })
    }

    /// What the screen must show for the next step, if that waits for one, and
    /// whether the first picture with it will do.
    pub fn looks_for(&self) -> Option<(&str, bool)> {
        on_screen(self.waits_for()?)
    }

    /// The text that the script still waits for, so nothing after it was
    /// sent.
    pub fn waits_for(&self) -> Option<&str> {
        self.steps.get(self.next).map(|(when, _)| when.as_str())
    }
}

/// How much of the root server's share of the log is used up, worked out from
/// its lines on the UART as the kernel does it (`klog::limit`): 32 KiB at once,
/// then 1 KiB a second.
///
/// On the hypervisor a node does what a script asks for so soon that the next
/// step would come while there is no room for the lines about it. The kernel
/// drops them then, and what a row looks for is missing. So a script's next
/// line waits until most of the room is back. An emulated node is slower than
/// that by itself.
#[derive(Debug, Default)]
pub struct Room {
    /// How much of the text was read.
    from: usize,
    /// When all the room is back, from the run's start.
    full_at: Duration,
}

impl Room {
    /// The root server's own lines.
    const TAG: &str = "user:1";
    /// The most that it can write at once.
    const WHOLE: u64 = klog::limit::burst(klog::limit::ROOT_SERVER);
    /// What it must be able to write after a step: starting the bus and all
    /// its drivers again takes some 9 KiB.
    const NEEDS: u64 = 12 * 1024;

    /// Whether there is room at the time `at`, after the UART showed `seen`.
    pub fn is_there(&mut self, seen: &str, at: Duration) -> bool {
        let new = seen.get(self.from..).unwrap_or_default();
        let whole = new.rfind('\n').map_or(0, |end| end + 1);
        for line in new[..whole].lines() {
            let text = line
                .strip_prefix(Self::TAG)
                .and_then(|l| l.strip_prefix(": "));
            if let Some(text) = text {
                let octets = klog::record_octets(Self::TAG.len(), text.trim_end().len());
                let took = Duration::from_secs(octets) / klog::limit::RATE as u32;
                self.full_at = self.full_at.max(at) + took;
            }
        }
        self.from += whole;
        let may_lack = (Self::WHOLE - Self::NEEDS) as u32;
        self.full_at <= at + Duration::from_secs(may_lack.into()) / klog::limit::RATE as u32
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Room is used up by the root server's own whole lines alone, and comes
    /// back at the kernel's rate.
    #[test]
    fn room_in_the_log_comes_back() {
        let s = Duration::from_secs;
        let mut room = Room::default();
        assert!(room.is_there("user:1: half a line", s(0)));
        // 104 octets and their head and tag take 144.
        let line = |who: &str| format!("{who}: {}\r\n", "x".repeat(104));
        let mut seen = line("user:10").repeat(500) + &line("kernel").repeat(500);
        assert!(room.is_there(&seen, s(1)));
        // 142 of these are 20,448 octets, and leave 12 KiB. One more doesn't.
        seen += &line("user:1").repeat(142);
        assert!(room.is_there(&seen, s(2)));
        seen += &line("user:1").repeat(1 + 64);
        // Nine KiB more, and a bit: it takes as many seconds, and one.
        assert!(!room.is_there(&seen, s(2)));
        assert!(!room.is_there(&seen, s(11)));
        assert!(room.is_there(&seen, s(12)));
    }

    /// A program's bad end is seen, unless the run waits for it.
    #[test]
    fn a_program_that_ends_badly_is_seen() {
        let of = |seen: &str, named: &[&str]| -> Option<String> {
            let named: Vec<String> = named.iter().map(|t| t.to_string()).collect();
            crashed(seen, &named).map(String::from)
        };
        // As the root server and `test-entry` write them.
        let bad = [
            "user:1: client-b panicked: programs/test-entry/src/client_b.rs:20: a race",
            "user:12: a thread panics: programs/test-entry/src/store.rs:9: a race",
            "user:1: ended store run 1: fault 2 at 0x4c1000, syndrome 0x92000046",
            "user:1: ended store run 12: exit status 101",
            "user:1: ended store run 1: exit status 7",
            "user:1: ended store run 1: it reported that it failed, detail 7",
            "user:1: ended store run 1: the memory server cut it off",
        ];
        for line in bad {
            let seen = format!("user:1: started x run 1\r\n{line}\r\nuser:1: ready x run 1\r\n");
            assert_eq!(of(&seen, &[]).as_deref(), Some(line));
            // What the run waits for beside it says nothing of this one.
            for named in ["ready x run 1", "store", "user:1: ", "ended store run 2: "] {
                assert_eq!(of(&seen, &[named]).as_deref(), Some(line), "{named}");
            }
        }
        for line in [
            "user:1: ended store run 1: stopped",
            "user:1: ended store run 1: exit status 0",
            // A slow machine does these.
            "user:1: ended store run 1: it didn't answer in time",
            "user:1: not started between: it needs one, which isn't ready",
        ] {
            assert_eq!(of(line, &[]), None, "{line}");
        }
        // One that the run asks for is no fault, and hides no other.
        let both = format!("{}\n{}\n", bad[2], bad[0]);
        assert_eq!(
            of(&both, &["ended store run 1: fault 2 at"]).as_deref(),
            Some(bad[0])
        );
        assert_eq!(
            of(&both, &["ended store run 1: ", "client-b panicked: "]),
            None
        );
    }

    impl Script {
        /// [`Script::due`] when every line has its end.
        fn next_due(&mut self, seen: &str, at: Duration) -> Option<Send> {
            self.due(seen, "", at)
        }
    }

    const WITHIN: Duration = Duration::from_secs(10);

    fn list(texts: &[&str]) -> Vec<String> {
        texts.iter().map(|t| t.to_string()).collect()
    }

    fn pairs(texts: &[(&str, &str)]) -> Vec<(String, String)> {
        texts
            .iter()
            .map(|(a, b)| (a.to_string(), b.to_string()))
            .collect()
    }

    #[test]
    fn any_text_of_a_list() {
        let rejects = list(&["PANIC", "past its limit"]);
        assert_eq!(any_of("all\nis well\n", &rejects), None);
        assert_eq!(
            any_of("x: past its limit\n", &rejects),
            Some("past its limit")
        );
        assert_eq!(any_of("a PANIC\npast its limit", &rejects), Some("PANIC"));
        assert_eq!(any_of("anything", &[]), None);
    }

    /// The same text twice is found twice, and no more often.
    #[test]
    fn a_text_in_the_trace() {
        let trace = "x 1, y 2, res 0x3\nx 0, y 0, res 0x0\nx 1, y 2, res 0x3\n";
        let first = traced(trace, 0, "x 1, y 2,").unwrap();
        let hidden = traced(trace, first, "res 0x0").unwrap();
        let second = traced(trace, hidden, "x 1, y 2,").unwrap();
        assert_eq!(&trace[..second], &trace[..trace.len() - 9]);
        assert_eq!(traced(trace, second, "x 1, y 2,"), None);
        assert_eq!(traced(trace, trace.len() + 1, "x"), None);
    }

    #[test]
    fn a_node_that_its_key_turned_off() {
        let before = ["asked for by power-key", "0 unfinished"];
        let seen = "shutdown: asked for by power-key\nshutdown: 0 unfinished\r\n\
                    power: off, reason 2\r\n\n";
        assert_eq!(off_by_key(seen, &before), Ok(()));
        for bad in [
            seen.replace("reason 2", "reason 7"),
            seen.replace("power: off", "power: reset"),
            seen.replace("0 unfinished", "1 unfinished"),
            format!("{seen}more\n"),
            String::new(),
        ] {
            assert!(off_by_key(&bad, &before).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_text_after_another() {
        let seen = "booted\nreset\nbooted\n";
        assert!(comes_after(seen, "booted", None));
        assert!(comes_after(seen, "booted", Some("reset")));
        assert!(!comes_after("booted\nreset\n", "booted", Some("reset")));
        assert!(!comes_after("booted\n", "booted", Some("reset")));
    }

    #[test]
    fn what_is_missing_or_out_of_order() {
        let seen = "one\ntwo\none\nthree\n";
        let check =
            |require: &[&str], order: &[(&str, &str)]| missing(seen, &list(require), &pairs(order));
        assert_eq!(check(&["one", "three"], &[("one", "two")]), None);
        assert_eq!(check(&["four"], &[]), Some("no \"four\"".into()));
        // Both must be there.
        assert_eq!(check(&[], &[("one", "four")]), Some("no \"four\"".into()));
        assert_eq!(check(&[], &[("four", "one")]), Some("no \"four\"".into()));
        // The first of each counts: `one` comes again after `two`.
        assert_eq!(
            check(&[], &[("two", "one")]),
            Some("\"one\" before \"two\"".into())
        );
        assert!(check(&[], &[("one", "one")]).is_some(), "not after itself");
    }

    #[test]
    fn what_must_stay_the_same() {
        let seen = "x: jobs of a: 5 free; its run's: 3\r\nx: jobs of b: 7\r\n\
                    x: jobs of a: 5 free; its run's: 4\r\nx: jobs of b: 8\r\n";
        let changed = |of: &[&str]| changed(seen, of, "; its run's");
        assert_eq!(changed(&["jobs of a: "]), None);
        assert_eq!(
            changed(&["jobs of a: ", "jobs of b: "]),
            Some("\"jobs of b: 7\", and later \"8\"".into())
        );
        // One line, or none, shows nothing.
        assert!(super::changed("jobs of a: 5\n", &["jobs of a: "], ";").is_some());
        assert!(changed(&["jobs of c: "]).is_some());
    }

    #[test]
    fn how_often_a_text_comes() {
        let seen = "a key was pressed\na key was pressed\n";
        assert_eq!(counted(seen, &[("pressed", 2), ("released", 0)]), None);
        for n in [0, 1, 3] {
            let why = counted(seen, &[("pressed", n)]).unwrap();
            assert_eq!(why, format!("\"pressed\" 2 times, not {n}"));
        }
    }

    #[test]
    fn what_a_thing_was_last() {
        let seen = "entry a: run 1, ended\r\nentry a: run 2, ready\r\nentry b: run 1, ready\n\
                    entry b: run 2, starting\nready\n";
        assert_eq!(last(seen, &["entry a: "], "ready"), None);
        assert_eq!(
            last(seen, &["entry a: ", "entry b: "], "ready"),
            Some("\"entry b: run 2, starting\" at the end, not \"ready\"".into())
        );
        assert!(last(seen, &["entry c: "], "ready").is_some());
    }

    #[test]
    fn a_start_that_was_lost_comes_back_by_itself() {
        let why = |seen: &str| lost_for_good(seen, "disk", "bus", &["asking for start "]);
        let lost = "not started disk: it needs bus, which isn't ready\r\n";
        let says = "disk starts once bus is ready\r\n";
        let back = "started disk run 3 spawn 9\r\nready disk run 3\r\n";
        let asked = "asking for start disk\r\n";
        assert_eq!(why("started disk run 1\n"), None);
        assert_eq!(why(&[lost, says, back].concat()), None);
        // Asked for before, or for another.
        let other = "asking for start disk-1\r\n";
        assert_eq!(why(&[asked, lost, other, says, other, back].concat()), None);
        for seen in [
            [lost, says].concat(),
            [lost, back].concat(),
            [says, back, lost].concat(),
            [lost, says, "started disk run 3\n"].concat(),
            [lost, asked, says, back].concat(),
            [lost, says, asked, back].concat(),
            // The first comes back, and the second doesn't.
            [lost, says, back, lost].concat(),
            [lost, says, back, lost, says].concat(),
        ] {
            assert!(why(&seen).is_some(), "{seen}");
        }
    }

    #[test]
    fn who_ended_by_itself() {
        let names = ["disk", "disk-1"];
        let fell = |seen: &'static str| fell(seen, &names, "restart bus", "ready bus run 2");
        // The monitor stops them, and others end as they like.
        let fine = "ended disk run 1: stopped\r\nended client run 1: fault 2 at 0x0\n\
                    my-client panicked: no\nended disk-1 run 12: stopped\n";
        assert_eq!(fell(fine), None);
        for line in [
            "disk panicked: a bug",
            "x: ended disk run 1: exit status 101",
            "ended disk-1 run 2: fault 2 at 0x41ce7c",
            "ended disk run 3: exit status 0",
            "ended disk run 3: stopped, or not",
        ] {
            let at = |before: &str, after: &str| {
                let seen = format!("{before}\n{line}\n{after}\n");
                super::fell(&seen, &names, "restart bus", "ready bus run 2").map(String::from)
            };
            let found = Some(line.to_string());
            assert_eq!(at("", ""), found);
            assert_eq!(at("", "restart bus\nready bus run 2"), found);
            assert_eq!(at("restart bus\nready bus run 2", ""), found);
            // The bus was there again before.
            assert_eq!(at("ready bus run 2\nrestart bus", ""), None);
            assert_eq!(at("restart bus", "ready bus run 2"), None);
        }
    }

    /// The line that a step sends.
    fn line(s: Option<Send>) -> Option<String> {
        s.map(|s| match s {
            Send::Line(l) => l,
            other => panic!("{other:?} is no line"),
        })
    }

    #[test]
    fn a_step_may_be_for_qemu() {
        let steps = pairs(&[("ready", "qemu:system_powerdown"), ("pressed", "jobs")]);
        let mut s = Script::new(steps, WITHIN);
        assert_eq!(
            Send::of("disk:a.img", &[], None),
            Send::Disk("a.img".into())
        );
        let to_qemu = Some(Send::Qemu("system_powerdown".into()));
        assert_eq!(s.next_due("ready", Duration::ZERO), to_qemu);
        let seen = "ready pressed";
        assert_eq!(
            s.next_due(seen, Duration::ZERO),
            Some(Send::Line("jobs\n".into()))
        );
    }

    #[test]
    fn a_step_may_wait_for_the_screen() {
        let steps = pairs(&[
            ("ready", ""),
            ("screen:$ ld && !gone", "line:ls"),
            ("x", ""),
        ]);
        let mut s = Script::new(steps, WITHIN);
        assert_eq!(s.looks_for(), None);
        assert_eq!(s.next_due("ready\n", WITHIN), None);
        let (want, soon) = s.looks_for().unwrap();
        let want = want.to_string();
        assert!(!soon);
        let is_on = |lines: &[&str]| is_on(|t| lines.iter().any(|l| l.contains(t)), &want);
        assert!(is_on(&["1 $ ld", "2"]));
        assert!(!is_on(&["1 $ ld", "it is gone"]));
        assert!(!is_on(&["1 $ l"]));
        // The UART says nothing for it.
        let seen = "ready\n$ ld && !gone\n";
        assert_eq!(s.next_due(seen, WITHIN), None);
        let seen = format!("{seen}{SHOWN}{want}\n");
        let sent = s.next_due(&seen, WITHIN);
        assert_eq!(sent, Some(Send::Keys(Typed::line("ls").unwrap())));
        assert_eq!((s.looks_for(), s.waits_for()), (None, Some("x")));
        let s = Script::new(pairs(&[("soon:b", "")]), WITHIN);
        assert_eq!(s.looks_for(), Some(("b", true)));
        // It may not take as long as another step.
        let mut s = Script::new(pairs(&[("a", ""), ("screen:b", "")]), SCREEN_WITHIN * 9);
        assert_eq!(s.overdue(SCREEN_WITHIN * 2), None);
        s.next_due("a\n", SCREEN_WITHIN);
        assert_eq!(s.overdue(SCREEN_WITHIN * 2), None);
        assert_eq!(s.overdue(SCREEN_WITHIN * 3), Some("screen:b"));
    }

    /// A step may wait for time alone, which counts from the step before it.
    #[test]
    fn a_step_may_rest() {
        let s = Duration::from_secs;
        let steps = [("a", ""), ("rests:12", ""), ("b", "c")];
        let mut script = Script::new(pairs(&steps), s(60));
        assert_eq!(script.next_due("a\nb\n", s(100)), None);
        assert_eq!(script.next_due("a\nb\n", s(111)), None);
        assert_eq!(script.waits_for(), Some("rests:12"));
        assert_eq!((script.looks_for(), script.overdue(s(111))), (None, None));
        assert_eq!(
            script.next_due("a\nb\n", s(112)),
            Some(Send::Line("c\n".into()))
        );
    }

    /// A prompt is answered once, where it waits, and never by a line that is
    /// whole. The same one is answered again once more has come. What is typed
    /// is in no `Debug`.
    /// A text that is empty has come at once, so the first scene is asked for
    /// before the guest runs. The peer's own line then counts like any other.
    #[test]
    fn a_step_may_be_for_the_link_peer() {
        let steps = pairs(&[
            ("", "peer:alone"),
            ("link-peer: alone done", ""),
            ("group", ""),
            ("group", "peer:taken"),
        ]);
        let mut s = Script::new(steps, WITHIN);
        let mut due = |seen: &str| s.due(seen, "", Duration::ZERO);
        assert_eq!(due(""), Some(Send::Peer("alone".into())));
        // One group from before the scene, and one after it.
        assert_eq!(due("group 1\nlink-peer: alone done\ngroup 2\n"), None);
        let seen = "group 1\nlink-peer: alone done\ngroup 2\ngroup 3\n";
        assert_eq!(due(seen), Some(Send::Peer("taken".into())));
    }

    #[test]
    fn a_prompt_is_answered_where_it_waits() {
        let steps = pairs(&[
            ("prompt:Passphrase: ", "type:1"),
            ("prompt:Passphrase: ", "type:0"),
            ("open", "jobs"),
        ]);
        let phrases = ["right", "wrong"].map(|p| Phrase(p.into()));
        let typed = |p: &str| Some(Send::Phrase(Phrase(format!("{p}\r"))));
        let mut s = Script::new(steps, WITHIN).typing(phrases.into());
        assert!(!format!("{s:?} {:?}", typed("right")).contains("right"));
        assert_eq!(s.due("Passphrase: \nopen\n", "", WITHIN), None);
        assert_eq!(s.due("a\n", "Passphrase", WITHIN), None);
        assert_eq!(s.due("a\n", "Passphrase: ", WITHIN), typed("wrong"));
        // Nothing was echoed yet, and then a star.
        assert_eq!(s.due("a\n", "Passphrase: ", WITHIN), None);
        assert_eq!(s.due("a\n", "Passphrase: *", WITHIN), None);
        let mut seen = String::from("a\nPassphrase: *****\nWrong.\n");
        assert_eq!(s.due(&seen, "Passphrase: ", WITHIN), typed("right"));
        seen.push_str("Passphrase: *****\nopen\n");
        assert_eq!(line(s.due(&seen, "", WITHIN)).as_deref(), Some("jobs\n"));
        assert_eq!(s.waits_for(), None);
    }

    /// A rule may be a prompt, and answers each one as often as it may.
    #[test]
    fn a_rule_may_answer_a_prompt() {
        let rules = vec![("prompt:more: ".into(), "type:0".into(), 2)];
        let mut s = Script::default()
            .typing(vec![Phrase("p".into())])
            .whenever(rules);
        let typed = Some(Send::Phrase(Phrase("p\r".into())));
        assert_eq!(s.due("", "more: ", WITHIN), typed);
        assert_eq!(s.due("", "more: ", WITHIN), None);
        assert_eq!(s.due("more: *\n", "more: ", WITHIN), typed);
        assert_eq!(s.due("more: *\nmore: *\n", "more: ", WITHIN), None);
    }

    /// A rule answers at any step, as often as it may, and a step may be met
    /// by a text that came before its turn.
    #[test]
    fn a_rule_answers_whenever_its_text_comes() {
        let steps = pairs(&[("one", "x"), ("ever:late", "y"), ("two", "z")]);
        let rules = vec![
            ("late".into(), "start a".into(), 2),
            ("waits".into(), "qemu:slow {\"by\": 3}".into(), 1),
        ];
        let mut s = Script::new(steps, WITHIN).whenever(rules);
        let mut due = |seen: &str| s.next_due(seen, Duration::ZERO);
        let mut seen = String::from("it waits, and is late. ");
        // In the order of the texts, not of the rules.
        let slow = Some(Send::Qemu("slow {\"by\": 3}".into()));
        assert_eq!(due(&seen), slow);
        assert_eq!(line(due(&seen)).as_deref(), Some("start a\n"));
        assert_eq!(due(&seen), None);
        seen.push_str("one, it waits. ");
        assert_eq!(line(due(&seen)).as_deref(), Some("x\n"));
        assert_eq!(line(due(&seen)).as_deref(), Some("y\n"));
        seen.push_str("two late late");
        assert_eq!(line(due(&seen)).as_deref(), Some("start a\n"));
        assert_eq!(line(due(&seen)).as_deref(), Some("z\n"));
        assert_eq!(due(&seen), None);
        let alone = Script::default().whenever(vec![("a".into(), "b".into(), 1)]);
        assert!(!alone.is_empty());
    }

    #[test]
    fn a_text_may_have_to_come_sooner() {
        let at = Duration::from_secs;
        let steps = pairs(&[("one", "x"), ("two", "y"), ("three", "z")]);
        let mut s = Script::new(steps, WITHIN).soon(vec![("two".into(), at(3))]);
        assert_eq!(s.overdue(at(10)), None);
        assert!(s.next_due("one", at(10)).is_some());
        assert_eq!(s.overdue(at(13)), None);
        assert_eq!(s.overdue(at(14)), Some("two"));
        assert!(s.next_due("one two", at(13)).is_some());
        assert_eq!(s.overdue(at(23)), None);
    }

    #[test]
    fn a_script_goes_one_step_at_a_time() {
        let steps = pairs(&[("> ", "jobs"), ("> ", "stop a"), ("ended", "jobs")]);
        let mut s = Script::new(steps, WITHIN);
        let mut seen = String::from("booting\n");
        assert_eq!(s.next_due(&seen, Duration::ZERO), None);
        seen.push_str("> ");
        assert_eq!(
            line(s.next_due(&seen, Duration::ZERO)).as_deref(),
            Some("jobs\n")
        );
        // The same prompt doesn't count twice.
        assert_eq!(s.next_due(&seen, Duration::ZERO), None);
        assert_eq!(s.waits_for(), Some("> "));
        // Two at once are taken one by one, in order.
        seen.push_str("jobs: 3\n> a ended\n");
        assert_eq!(
            line(s.next_due(&seen, Duration::ZERO)).as_deref(),
            Some("stop a\n")
        );
        assert_eq!(
            line(s.next_due(&seen, Duration::ZERO)).as_deref(),
            Some("jobs\n")
        );
        assert_eq!(
            (s.next_due(&seen, Duration::ZERO), s.waits_for()),
            (None, None)
        );
    }

    #[test]
    fn a_step_may_only_wait() {
        let steps = pairs(&[("one", ""), ("two", ""), ("three", "x")]);
        let mut s = Script::new(steps, WITHIN);
        assert_eq!(s.next_due("one", Duration::from_secs(4)), None);
        assert_eq!(s.waits_for(), Some("two"));
        assert_eq!(s.overdue(Duration::from_secs(14)), None);
        let all = s.next_due("one two three", Duration::from_secs(5));
        assert_eq!(line(all).as_deref(), Some("x\n"));
    }

    /// A text that came before its step's turn isn't waited for in vain: it
    /// must come again, so a script names what follows its own line.
    #[test]
    fn a_script_doesnt_look_back() {
        let mut s = Script::new(pairs(&[("second", "x"), ("first", "y")]), WITHIN);
        let seen = "first\nsecond\n";
        assert_eq!(
            line(s.next_due(seen, Duration::ZERO)).as_deref(),
            Some("x\n")
        );
        assert_eq!(s.next_due(seen, Duration::ZERO), None);
        assert_eq!(s.waits_for(), Some("first"));
        assert!(Script::default().is_empty() && !s.is_empty());
    }

    /// Each step has its time from the one before it, however long the
    /// script is.
    #[test]
    fn each_step_of_a_script_has_its_own_time() {
        let at = Duration::from_secs;
        let mut s = Script::new(pairs(&[("one", "x"), ("two", "y")]), WITHIN);
        assert_eq!(s.overdue(at(10)), None);
        assert_eq!(s.overdue(at(11)), Some("one"));
        assert!(s.next_due("one", at(9)).is_some());
        assert_eq!(s.overdue(at(19)), None);
        assert_eq!(s.overdue(at(20)), Some("two"));
        assert!(s.next_due("one two", at(19)).is_some());
        // Nothing waits any more.
        assert_eq!(s.overdue(at(1_000)), None);
        assert_eq!(Script::default().overdue(at(1_000)), None);
    }
}
