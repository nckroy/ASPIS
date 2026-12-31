// SPDX-FileCopyrightText: 2026 Timothy Middelkoop
// SPDX-License-Identifier: MPL-2.0

//! The screen of a serial console, judged by a small terminal: what is on it, and
//! which lines were entered.

use aspis_boot::command::MAX_LINE;
use aspis_driver::typing::Screen;

/// A terminal that knows carriage return, line feed, bell and "clear to the end".
#[derive(Default)]
struct Terminal {
    lines: Vec<String>,
    last: Vec<u8>,
    at: usize,
    bells: usize,
    /// The start of a sequence, whose rest is in the next packet.
    cut: Vec<u8>,
}

impl Terminal {
    fn takes(&mut self, packet: &[u8]) {
        let all = [std::mem::take(&mut self.cut), packet.to_vec()].concat();
        let mut octets = &all[..];
        while let [first, rest @ ..] = octets {
            octets = rest;
            match first {
                b'\r' => self.at = 0,
                b'\n' => {
                    let line = std::mem::take(&mut self.last);
                    self.lines.push(String::from_utf8(line).unwrap());
                }
                7 => self.bells += 1,
                0x1b if b"[K".starts_with(octets) && octets.len() < 2 => {
                    self.cut = [&[0x1b], octets].concat();
                    return;
                }
                0x1b => {
                    octets = octets.strip_prefix(b"[K").expect("another sequence");
                    self.last.truncate(self.at);
                }
                &c => {
                    self.last.truncate(self.at);
                    self.last.push(c);
                    self.at += 1;
                }
            }
        }
    }

    fn last(&self) -> &str {
        std::str::from_utf8(&self.last).unwrap()
    }
}

#[derive(Default)]
struct Bench {
    screen: Screen,
    terminal: Terminal,
    log: Vec<String>,
    entered: Vec<String>,
}

impl Bench {
    fn types(&mut self, octets: &[u8]) {
        let entered = &mut self.entered;
        self.screen.typed(octets, |line| {
            entered.push(String::from_utf8(line.to_vec()).unwrap());
        });
    }

    fn says(&mut self, text: &str) {
        self.log.push(text.into());
    }

    /// Sends `most` packets of `packet` octets.
    fn send(&mut self, packet: usize, most: usize) {
        for _ in 0..most {
            let log = &mut self.log;
            let more = self.screen.more(|line| {
                if log.is_empty() {
                    return false;
                }
                line.record(false, "t", &log.remove(0));
                true
            });
            if !more {
                break;
            }
            let left = self.screen.left();
            let n = left.len().min(packet);
            self.terminal.takes(&left[..n]);
            self.screen.went(n);
        }
    }

    fn all(&mut self) {
        self.send(63, usize::MAX);
    }
}

#[test]
fn a_line_is_shown_and_entered() {
    let mut b = Bench::default();
    b.all();
    assert_eq!(b.terminal.last(), "");
    b.types(b"hel");
    b.all();
    assert_eq!((b.terminal.last(), b.entered.len()), ("> hel", 0));
    b.types(b"p\r");
    b.all();
    assert_eq!(b.terminal.lines, ["> help"]);
    assert_eq!(
        (b.terminal.last(), &b.entered[..]),
        ("", &["help".into()][..])
    );
}

#[test]
fn every_kind_of_line_end_counts_once() {
    let mut b = Bench::default();
    b.types(b"a\rb\nc\r\nd\r");
    b.types(b"\ne\n\n");
    assert_eq!(b.entered, ["a", "b", "c", "d", "e", ""]);
    b.all();
    assert_eq!(b.terminal.lines, ["> a", "> b", "> c", "> d", "> e", "> "]);
}

#[test]
fn what_is_typed_can_be_changed() {
    let mut b = Bench::default();
    b.types(b"\x7f\x08helo\x7f\x08lp");
    b.all();
    assert_eq!(b.terminal.last(), "> help");
    b.types(b"\x15");
    b.all();
    assert_eq!(b.terminal.last(), "> ");
    // Arrows, a function key and Alt with a letter, one of them in two packets.
    b.types(b"lo\x1b[Ag\x1bOP \x1b[15~\x1bx1\x1b");
    b.types(b"[1;5C6\t\xc3\xa9\r");
    assert_eq!(b.entered, ["log 16"]);
    // Enter counts after a key that was cut off.
    b.types(b"jobs\x1b[\r");
    assert_eq!(b.entered[1], "jobs");
}

#[test]
fn a_line_that_is_too_long_rings() {
    let mut b = Bench::default();
    b.types(&[b'x'; MAX_LINE + 3]);
    b.types(b"\r");
    b.all();
    assert_eq!(b.terminal.bells, 3);
    assert_eq!(b.entered, ["x".repeat(MAX_LINE)]);
}

#[test]
fn the_log_goes_above_the_line() {
    let mut b = Bench::default();
    b.says("one");
    b.all();
    b.types(b"hel");
    b.all();
    for text in ["two", "three"] {
        b.says(text);
    }
    b.all();
    assert_eq!(b.terminal.lines, ["t: one", "t: two", "t: three"]);
    assert_eq!(b.terminal.last(), "> hel");
    // Without a line, the log goes out as it is.
    b.types(b"p\r");
    b.all();
    b.says("four");
    assert!(b.screen.more(|line| {
        line.record(false, "t", "four");
        true
    }));
    assert_eq!(b.screen.left(), b"t: four\r\n");
}

#[test]
fn a_port_that_closes_forgets_the_line() {
    let mut b = Bench::default();
    b.types(b"reb");
    b.all();
    b.screen.closed();
    b.types(b"help\r");
    assert_eq!(b.entered, ["help"]);
}

/// Keys, records and packets by chance: every record is there once, whole and in
/// order, every line is entered as a simple reader has it, and at the end the
/// screen shows the line.
#[test]
fn anything_at_any_time() {
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let mut chance = |below: u64| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state >> 11) % below
    };
    for _ in 0..300 {
        let mut b = Bench::default();
        let (mut said, mut line, mut entered) = (Vec::new(), String::new(), Vec::new());
        for n in 0..200 {
            match chance(4) {
                0 => {
                    let text = format!("{n}{}", "y".repeat(chance(200) as usize));
                    said.push(format!("t: {text}"));
                    b.says(&text);
                }
                1 => {
                    let packet: Vec<u8> = (0..chance(20))
                        .map(|_| b"abc\x7f\r"[chance(5) as usize])
                        .collect();
                    for c in &packet {
                        match c {
                            b'\r' => entered.push(std::mem::take(&mut line)),
                            0x7f => drop(line.pop()),
                            _ if line.len() < MAX_LINE => line.push(char::from(*c)),
                            _ => {}
                        }
                    }
                    b.types(&packet);
                }
                _ => b.send(1 + chance(63) as usize, chance(6) as usize),
            }
        }
        b.all();
        assert_eq!(b.entered, entered);
        let (typed, log): (Vec<_>, Vec<_>) =
            b.terminal.lines.iter().partition(|l| l.starts_with("> "));
        assert_eq!(log, said.iter().collect::<Vec<_>>());
        // The echo of some may be lost, if the computer didn't read.
        assert!(typed.len() <= entered.len());
        if !line.is_empty() {
            assert_eq!(b.terminal.last(), format!("> {line}"));
        }
    }
}

/// A computer that types and never reads loses what is shown, and no line.
#[test]
fn nobody_reads() {
    let mut b = Bench::default();
    for _ in 0..1_000 {
        b.types(&[b'\r'; 64]);
    }
    assert_eq!(b.entered.len(), 64_000);
}
