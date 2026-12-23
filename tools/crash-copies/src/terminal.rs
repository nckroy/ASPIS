// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a person types: a passphrase, which isn't shown, and a word.
//!
//! Standard input is read one octet at a time and without a buffer, so a
//! passphrase is nowhere but in its [`Phrase`], which clears itself.

use std::fs::File;
use std::io::{self, IsTerminal, Read};
use std::os::fd::AsFd;
use std::process::{Command, Stdio};

use aspis_seal::Phrase;

/// The most octets of a line that isn't a passphrase.
const LINE: usize = 256;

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

/// Asks for a passphrase. If standard input is no terminal, it is the next
/// line there.
pub fn passphrase() -> Result<Phrase, String> {
    let mut input = input()?;
    if !input.is_terminal() {
        return typed(|| octet(&mut input), false);
    }
    eprintln!("Type it, which isn't shown, then Enter:");
    let quiet = Quiet::new()?;
    let phrase = typed(|| octet(&mut input), true);
    drop(quiet);
    phrase
}

/// Takes octets up to a line's end. On a terminal the keys that change a line
/// come through too.
fn typed(
    mut next: impl FnMut() -> Result<Option<u8>, String>,
    terminal: bool,
) -> Result<Phrase, String> {
    let mut phrase = Phrase::new();
    loop {
        match next()? {
            None | Some(b'\n') => return Ok(phrase),
            Some(b'\r') if terminal => return Ok(phrase),
            // A file with the line ends of Windows.
            Some(b'\r') => {}
            // Backspace, and Control and U, C, and D.
            Some(8 | 127) if terminal => {
                phrase.pop();
            }
            Some(21) if terminal => while phrase.pop() {},
            Some(3 | 4) if terminal => return Err("canceled".into()),
            Some(octet) => {
                if !phrase.push(char::from(octet)) {
                    return Err(
                        "a node's passphrase has only the letters, digits and signs of ASCII"
                            .into(),
                    );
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

    fn of(octets: &[u8], terminal: bool) -> Result<Vec<u8>, String> {
        let mut octets = octets.iter().copied();
        let phrase = typed(|| Ok(octets.next()), terminal)?;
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
}
