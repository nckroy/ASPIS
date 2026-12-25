// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a script types and clicks, through QEMU's own monitor (C86): each
//! event is one `input-send-event` of QMP (QEMU Machine Protocol), and never
//! goes through the screen of whoever runs this.
//!
//! **One event for each command.** QEMU makes one group of all events of a
//! command, with one `SYN` at its end, as no real keyboard does, and a group
//! that is too long can't be read. A place of the pointer is the one
//! exception: its two axes are a group.

use std::time::Duration;

/// One command's events.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Act {
    /// A key by QEMU's name for it, such as `a`, `shift` or `f12`.
    Key { name: String, down: bool },
    /// A button of the pointer, such as `left`.
    Button { name: String, down: bool },
    /// Where the pointer goes, each axis from 0 to 32767.
    Place { x: u16, y: u16 },
}

/// The largest place on an axis: `INPUT_EVENT_ABS_MAX` of QEMU's.
const PLACE_MAX: u16 = 0x7fff;

/// What is typed, and the pause after each event.
#[derive(Clone, PartialEq, Eq)]
pub struct Typed {
    acts: Vec<Act>,
    pub pause: Duration,
    /// What a log may say of it.
    says: String,
}

/// Its `Debug` has no key of a passphrase.
impl std::fmt::Debug for Typed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.says)
    }
}

impl std::fmt::Display for Typed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.says)
    }
}

/// The pause after each event of a passphrase, for the firmware's driver of
/// the USB keyboard: QEMU keeps some 16 events for it, and the firmware asks
/// for them from a timer.
const FOR_FIRMWARE: Duration = Duration::from_millis(40);

impl Typed {
    /// The pause in milliseconds, and then what is typed, each after a space:
    /// `a` presses a key and lifts it, `+a` presses it, `-a` lifts it, and
    /// `a*3` does the first three times. `button:left` is the same for a
    /// button, `+button:left` and `-button:left` too. `place:100,200` moves the
    /// pointer.
    pub fn parse(text: &str) -> Result<Typed, String> {
        let mut words = text.split_whitespace();
        let pause = words.next().and_then(|p| p.parse().ok());
        let pause = pause.ok_or(format!("no pause in \"{text}\""))?;
        let mut acts = Vec::new();
        for word in words {
            let (word, times) = match word.split_once('*') {
                Some((word, n)) => (
                    word,
                    n.parse().map_err(|_| format!("bad count {word}*{n}"))?,
                ),
                None => (word, 1),
            };
            let one = one(word)?;
            (0..times).for_each(|_| acts.extend(one.iter().cloned()));
        }
        if acts.is_empty() {
            return Err(format!("nothing to type in \"{text}\""));
        }
        Ok(Typed {
            acts,
            pause: Duration::from_millis(pause),
            says: text.into(),
        })
    }

    /// A passphrase of small letters, digits and spaces, with the Enter key.
    pub fn phrase(phrase: &str) -> Typed {
        let name = |c: char| match c {
            ' ' => "spc".to_string(),
            'a'..='z' | '0'..='9' => c.to_string(),
            // It isn't said which: it is a passphrase's.
            _ => panic!("a character of the passphrase has no key here"),
        };
        let names = phrase.chars().map(name).chain(["ret".into()]);
        let press = |name: String| {
            [true, false].map(|down| Act::Key {
                name: name.clone(),
                down,
            })
        };
        Typed {
            acts: names.flat_map(press).collect(),
            pause: FOR_FIRMWARE,
            says: "a passphrase".into(),
        }
    }

    /// Each command, as [`crate::lines::Send::Qemu`] has one.
    pub fn commands(&self) -> impl Iterator<Item = String> {
        self.acts.iter().map(Act::command)
    }
}

/// One word's events.
fn one(word: &str) -> Result<Vec<Act>, String> {
    if let Some(place) = word.strip_prefix("place:") {
        let axis = |s: &str| s.parse().ok().filter(|v| *v <= PLACE_MAX);
        let place = place
            .split_once(',')
            .and_then(|(x, y)| Some((axis(x)?, axis(y)?)));
        let (x, y) = place.ok_or(format!("bad place {word}"))?;
        return Ok(vec![Act::Place { x, y }]);
    }
    let (downs, name): (&[bool], &str) = match word.split_at_checked(1) {
        Some(("+", name)) => (&[true], name),
        Some(("-", name)) => (&[false], name),
        _ => (&[true, false], word),
    };
    let (button, name) = match name.strip_prefix("button:") {
        Some(name) => (true, name),
        None => (false, name),
    };
    let goes = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '-');
    if name.is_empty() || !name.chars().all(goes) {
        return Err(format!("bad key {word}"));
    }
    let name = name.to_string();
    let act = |&down: &bool| match button {
        true => Act::Button {
            name: name.clone(),
            down,
        },
        false => Act::Key {
            name: name.clone(),
            down,
        },
    };
    Ok(downs.iter().map(act).collect())
}

impl Act {
    fn command(&self) -> String {
        let event =
            |kind: &str, data: String| format!(r#"{{"type": "{kind}", "data": {{{data}}}}}"#);
        let axis =
            |axis: &str, value: u16| event("abs", format!(r#""axis": "{axis}", "value": {value}"#));
        let events = match self {
            Act::Key { name, down } => {
                let key = format!(r#"{{"type": "qcode", "data": "{name}"}}"#);
                event("key", format!(r#""down": {down}, "key": {key}"#))
            }
            Act::Button { name, down } => {
                event("btn", format!(r#""down": {down}, "button": "{name}""#))
            }
            Act::Place { x, y } => [axis("x", *x), axis("y", *y)].join(", "),
        };
        format!(r#"input-send-event {{"events": [{events}]}}"#)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn typed(text: &str) -> Vec<Act> {
        Typed::parse(text).unwrap().acts
    }

    fn key(name: &str, down: bool) -> Act {
        Act::Key {
            name: name.into(),
            down,
        }
    }

    #[test]
    fn words_are_events_one_after_the_other() {
        let expect = [
            key("shift", true),
            key("a", true),
            key("a", false),
            key("shift", false),
        ];
        assert_eq!(typed("5 +shift a -shift"), expect);
        assert_eq!(typed("0 f12*2")[2..], [key("f12", true), key("f12", false)]);
        let left = |down| Act::Button {
            name: "left".into(),
            down,
        };
        let at = Act::Place { x: 1, y: 32767 };
        assert_eq!(
            typed("0 place:1,32767 button:left"),
            [at, left(true), left(false)]
        );
        assert_eq!(typed("0 +button:left"), [left(true)]);
        assert_eq!(Typed::parse("7 a").unwrap().pause, Duration::from_millis(7));
        for bad in [
            "",
            "a",
            "5",
            "5 +",
            "5 A",
            "5 a\"",
            "5 place:1",
            "5 place:1,32768",
            "5 a*x",
            "5 button:",
        ] {
            assert!(Typed::parse(bad).is_err(), "{bad}");
        }
    }

    /// QEMU's schema has them so (`qapi/ui.json`).
    #[test]
    fn each_event_is_a_command_of_qemus() {
        let commands: Vec<String> = Typed::parse("0 -a +button:left place:3,4")
            .unwrap()
            .commands()
            .collect();
        assert_eq!(
            commands,
            [
                r#"input-send-event {"events": [{"type": "key", "data": {"down": false, "key": {"type": "qcode", "data": "a"}}}]}"#,
                r#"input-send-event {"events": [{"type": "btn", "data": {"down": true, "button": "left"}}]}"#,
                r#"input-send-event {"events": [{"type": "abs", "data": {"axis": "x", "value": 3}}, {"type": "abs", "data": {"axis": "y", "value": 4}}]}"#,
            ]
        );
    }

    #[test]
    fn a_passphrase_is_typed_and_not_said() {
        let t = Typed::phrase("ab 1");
        let names = ["a", "b", "spc", "1", "ret"];
        let expect = names.iter().flat_map(|n| [key(n, true), key(n, false)]);
        assert_eq!(t.acts, expect.collect::<Vec<_>>());
        assert_eq!(format!("{t} {t:?}"), "a passphrase a passphrase");
        assert!(!t.pause.is_zero());
    }
}
