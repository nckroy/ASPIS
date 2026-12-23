// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a person types: a passphrase or a recovery key, which isn't shown, and
//! a word.
//!
//! Standard input is read one octet at a time and without a buffer, so such a
//! secret is nowhere but in its [`Phrase`], which clears itself.
//!
//! **Nothing of a secret may be left in the terminal when the program
//! ends.** The next to read it is the shell, which shows it and keeps it in its
//! history. So a wrong key doesn't end the line, and what is still there after
//! the line, or after Control-C, is thrown away before the terminal shows
//! again what is typed.

use std::fs::File;
use std::io::{self, IsTerminal, Read};
use std::os::fd::AsFd;
use std::process::{Command, Stdio};

use aspis_seal::Phrase;

/// The most octets of a line that isn't a passphrase.
const LINE: usize = 256;
/// The most octets that are thrown away behind a secret. Who sends more
/// isn't typing or pasting.
const REST: usize = 1 << 20;

fn input() -> Result<File, String> {
    let input = io::stdin().as_fd().try_clone_to_owned();
    input.map(File::from).map_err(|e| format!("input: {e}"))
}

/// The next octet, or None at the end.
fn octet(input: &mut File) -> Result<Option<u8>, String> {
    let mut octet = [0];
    let n = input.read(&mut octet).map_err(|e| format!("input: {e}"))?;
    let read = (n != 0).then_some(octet[0]);
    octet = [0];
    std::hint::black_box(&octet);
    Ok(read)
}

/// Says `which` secret is asked for, and takes it. If standard input is no
/// terminal, it is the next line there. `not_ascii` is the error for a line
/// with other characters than ASCII's.
pub fn hidden(which: &str, not_ascii: &str) -> Result<Phrase, String> {
    let mut input = input()?;
    if !input.is_terminal() {
        eprintln!("{which}");
        return typed(|| octet(&mut input), false, not_ascii);
    }
    // Nobody is asked for anything before the terminal is quiet: a paste, or a
    // password manager, comes with the first word.
    let quiet = Quiet::new()?;
    eprintln!("{which}\nType it, which isn't shown, then Enter:");
    let phrase = typed(|| octet(&mut input), true, not_ascii);
    let thrown_away = quiet.throw_away_the_rest(&mut input);
    drop(quiet);
    let phrase = phrase?;
    thrown_away?;
    Ok(phrase)
}

/// Takes octets up to a line's end. On a terminal the keys that change a line
/// come through too, and after a wrong one the rest of the line is read all the
/// same: it may be most of a secret.
fn typed(
    mut next: impl FnMut() -> Result<Option<u8>, String>,
    terminal: bool,
    not_ascii: &str,
) -> Result<Phrase, String> {
    let mut phrase = Phrase::new();
    let mut wrong = false;
    let done = |phrase, wrong| {
        if wrong {
            Err(not_ascii.into())
        } else {
            Ok(phrase)
        }
    };
    loop {
        match next()? {
            None | Some(b'\n') => return done(phrase, wrong),
            Some(b'\r') if terminal => return done(phrase, wrong),
            // A file with the line ends of Windows.
            Some(b'\r') => {}
            // Backspace, and Control and U, C, and D.
            Some(8 | 127) if terminal => {
                phrase.pop();
            }
            Some(21) if terminal => while phrase.pop() {},
            Some(3 | 4) if terminal => return Err("canceled".into()),
            Some(octet) => {
                wrong |= !phrase.push(char::from(octet));
                if wrong && !terminal {
                    return Err(not_ascii.into());
                }
            }
        }
    }
}

/// A line, as the answer to a question.
pub fn line() -> Result<String, String> {
    let mut input = input()?;
    let mut line = Vec::new();
    while let Some(octet) = octet(&mut input)? {
        if octet == b'\n' || line.len() == LINE {
            break;
        }
        line.push(octet);
    }
    String::from_utf8(line).map_err(|_| "the answer isn't UTF-8".into())
}

/// A terminal that shows nothing of what is typed, until this is dropped. Each
/// key comes through at once, and Control and C as a key, so that the program
/// is always there to put the terminal back.
struct Quiet(String);

impl Quiet {
    fn new() -> Result<Self, String> {
        let before = stty(&["-g"])?;
        let quiet = Self(before.trim().into());
        stty(&["-echo", "-icanon", "-isig", "min", "1", "time", "0"])?;
        Ok(quiet)
    }

    /// Reads what is in the terminal, or still on its way there, until nothing
    /// comes for a tenth of a second.
    fn throw_away_the_rest(&self, input: &mut File) -> Result<(), String> {
        // A read ends without an octet if none comes in that time.
        stty(&["min", "0", "time", "1"])?;
        for _ in 0..REST {
            if octet(input)?.is_none() {
                break;
            }
        }
        Ok(())
    }
}

impl Drop for Quiet {
    fn drop(&mut self) {
        if let Err(e) = stty(&[&self.0]) {
            eprintln!("{e}: type `stty sane`");
        }
        eprintln!();
    }
}

/// Runs `stty`, which every system with a terminal has, on standard input. To
/// ask the system itself takes `unsafe`, or one more dependency.
fn stty(args: &[&str]) -> Result<String, String> {
    let fails = |why: &str| format!("the terminal can't be set to hide what is typed ({why})");
    let done = Command::new("stty")
        .args(args)
        .stdin(Stdio::inherit())
        .output()
        .map_err(|e| fails(&format!("stty: {e}")))?;
    if !done.status.success() {
        return Err(fails(String::from_utf8_lossy(&done.stderr).trim()));
    }
    Ok(String::from_utf8_lossy(&done.stdout).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOT_ASCII: &str = "not ASCII";

    fn of(octets: &[u8], terminal: bool) -> Result<Vec<u8>, String> {
        let mut octets = octets.iter().copied();
        let phrase = typed(|| Ok(octets.next()), terminal, NOT_ASCII)?;
        Ok(phrase.as_bytes().unwrap_or_default().to_vec())
    }

    #[test]
    fn a_typed_line() {
        let phrase = b"correct horse battery".to_vec();
        for (input, terminal) in [
            (&b"correct horse battery\nmore"[..], false),
            (b"correct horse battery\r\n", false),
            (b"correct horse battery", false),
            (b"correct horse battery\r", true),
            (b"wrong\x15correct horse batx\x7ftery\n", true),
            (b"\x7f\x08correct horse battery\n", true),
        ] {
            assert_eq!(of(input, terminal), Ok(phrase.clone()));
        }
        assert_eq!(of(b"correct horse\x03", true), Err("canceled".into()));
        assert!(of(b"correct horse\x7f", false).is_err());
        assert!(of("correct hörse battery".as_bytes(), false).is_err());
        // Too short is told apart by who asks.
        assert_eq!(of(b"short\n", true), Ok(vec![]));
    }

    /// An arrow key, Tab or an accented letter is an error, but only once the
    /// line is read to its end.
    #[test]
    fn a_wrong_key_on_a_terminal() {
        for (line, end, says) in [
            ("corr\x1b[Dect horse battery", "\n", NOT_ASCII),
            ("correct\thorse battery", "\r", NOT_ASCII),
            ("corréct horse battery", "\r", NOT_ASCII),
            ("é", "", NOT_ASCII),
            // Taking the wrong key back isn't enough: nobody sees what an
            // arrow key sent.
            ("é\x7f\x7f\x7f\x15correct horse battery", "\n", NOT_ASCII),
            ("é and more", "\x03", "canceled"),
        ] {
            let typed_in = format!("{line}{end}");
            let mut octets = typed_in.bytes().chain(*b"next");
            let done = typed(|| Ok(octets.by_ref().next()), true, NOT_ASCII);
            assert_eq!(done.err().as_deref(), Some(says), "{line:?}");
            let rest: Vec<u8> = octets.collect();
            let want: &[u8] = if end.is_empty() { b"" } else { b"next" };
            assert_eq!(rest, want, "{line:?}");
        }
    }
}
