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
pub enum Act {
    /// A key by QEMU's name for it, such as `a`, `shift` or `f12`.
    Key { name: String, down: bool },
    /// A button of the pointer, such as `left`.
    Button { name: String, down: bool },
    /// Where the pointer goes, each axis from 0 to 32767.
    Place { x: u16, y: u16 },
    /// Nothing, so that there is a pause after the last event too.
    Rest,
}

/// The largest place on an axis: `INPUT_EVENT_ABS_MAX` of QEMU's.
const PLACE_MAX: u16 = 0x7fff;

/// How wide and how high a screen is, in pixels.
pub type Size = (usize, usize);

/// QEMU's number for a pixel on an axis with so many. `aspis-input` makes the same
/// pixel of it again, by taking the nearest.
fn place_of(pixel: usize, all: usize) -> Option<u16> {
    let last = all.checked_sub(1).filter(|last| pixel <= *last)?.max(1);
    u16::try_from((pixel * usize::from(PLACE_MAX) + last / 2) / last).ok()
}

/// What is typed, and the pause between two events.
#[derive(Clone, PartialEq, Eq)]
pub struct Typed {
    pub acts: Vec<Act>,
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

/// The same for ASPIS's driver, which has room for more.
const FOR_ASPIS: Duration = Duration::from_millis(10);

impl Typed {
    /// The pause in milliseconds, and then what is typed, each after a space:
    /// `a` presses a key and lifts it, `+a` presses it, `-a` lifts it, and
    /// `a*3` does the first three times. `button:left` is the same for a
    /// button, `+button:left` and `-button:left` too. `place:100,200` moves the
    /// pointer, by QEMU's numbers. `rest` at the end has the next step wait for one
    /// more pause.
    pub fn parse(text: &str) -> Result<Typed, String> {
        Typed::on(text, None)
    }

    /// The same for a screen of this size, on which `at:100,200` moves the pointer to
    /// that pixel.
    pub fn on(text: &str, screen: Option<Size>) -> Result<Typed, String> {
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
            let one = one(word, screen)?;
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

    /// A line of text, with the Enter key, as somebody types it on a keyboard of
    /// the United States: Shift goes down and up with each character that needs it.
    pub fn line(text: &str) -> Result<Typed, String> {
        let mut acts = Vec::new();
        for c in text.chars() {
            let (name, shift) = key_of(c).ok_or(format!("no key for {c:?} in \"{text}\""))?;
            let key = |name: &str, down| Act::Key {
                name: name.into(),
                down,
            };
            acts.extend(shift.then(|| key("shift", true)));
            acts.extend([true, false].map(|down| key(&name, down)));
            acts.extend(shift.then(|| key("shift", false)));
        }
        acts.extend(one("ret", None)?);
        Ok(Typed {
            acts,
            pause: FOR_ASPIS,
            says: format!("the line \"{text}\""),
        })
    }

    /// The same of a line that no log may have.
    pub fn unsaid(text: &str) -> Result<Typed, String> {
        let typed = Typed::line(text).map_err(|_| "a secret line has no such key")?;
        Ok(Typed {
            says: "a line that no log may have".into(),
            ..typed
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

    /// The same without the Enter key, for ASPIS's own driver.
    pub fn letters(phrase: &str) -> Typed {
        let mut typed = Typed::phrase(phrase);
        typed.acts.truncate(typed.acts.len() - 2);
        typed.pause = FOR_ASPIS;
        typed
    }

    /// Each command, as [`crate::lines::Send::Qemu`] has one.
    pub fn commands(&self) -> impl Iterator<Item = String> {
        self.acts.iter().map(Act::command)
    }
}

/// The key that gives a character, by QEMU's name, and whether with Shift.
fn key_of(c: char) -> Option<(String, bool)> {
    const NAMED: [(char, char, &str); 12] = [
        (' ', ' ', "spc"),
        ('-', '_', "minus"),
        ('=', '+', "equal"),
        ('[', '{', "bracket_left"),
        (']', '}', "bracket_right"),
        ('\\', '|', "backslash"),
        (';', ':', "semicolon"),
        ('\'', '"', "apostrophe"),
        ('`', '~', "grave_accent"),
        (',', '<', "comma"),
        ('.', '>', "dot"),
        ('/', '?', "slash"),
    ];
    const OVER_DIGITS: &str = ")!@#$%^&*(";
    if c.is_ascii_alphanumeric() {
        return Some((c.to_ascii_lowercase().into(), c.is_ascii_uppercase()));
    }
    if let Some(digit) = OVER_DIGITS.find(c) {
        return Some((digit.to_string(), true));
    }
    let (plain, _, name) = NAMED.iter().find(|(a, b, _)| [*a, *b].contains(&c))?;
    Some(((*name).into(), c != *plain))
}

/// One word's events.
fn one(word: &str, screen: Option<Size>) -> Result<Vec<Act>, String> {
    if word == "rest" {
        return Ok(vec![Act::Rest]);
    }
    if let Some(place) = word.strip_prefix("place:") {
        let axis = |s: &str| s.parse().ok().filter(|v| *v <= PLACE_MAX);
        let place = place
            .split_once(',')
            .and_then(|(x, y)| Some((axis(x)?, axis(y)?)));
        let (x, y) = place.ok_or(format!("bad place {word}"))?;
        return Ok(vec![Act::Place { x, y }]);
    }
    if let Some(pixel) = word.strip_prefix("at:") {
        let (wide, high) = screen.ok_or(format!("{word} on a screen of no known size"))?;
        let place = pixel
            .split_once(',')
            .and_then(|(x, y)| Some((x.parse().ok()?, y.parse().ok()?)))
            .and_then(|(x, y)| Some((place_of(x, wide)?, place_of(y, high)?)));
        let (x, y) = place.ok_or(format!("{word} isn't on a screen of {wide}x{high}"))?;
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
    pub fn command(&self) -> String {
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
            // A question, which changes nothing.
            Act::Rest => return "query-status".into(),
        };
        format!(r#"input-send-event {{"events": [{events}]}}"#)
    }
}

/// Whether a command of [`Act::command`]'s presses a key or a button.
pub fn is_down(command: &str) -> bool {
    command.contains(r#""down": true"#)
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
    fn a_secret_line_is_typed_and_not_said() {
        let (line, unsaid) = (Typed::line("AB-1").unwrap(), Typed::unsaid("AB-1").unwrap());
        assert_eq!((unsaid.acts, unsaid.pause), (line.acts, line.pause));
        assert!(!format!("{} {:?}", unsaid.says, Typed::unsaid("\u{e4}AB")).contains("AB"));
    }

    /// By this the time after a key begins when it goes down, and not when it, or
    /// Shift, is let go.
    #[test]
    fn a_time_begins_with_the_last_press() {
        let down = |text: &str| -> Vec<bool> {
            let typed = Typed::parse(text).unwrap();
            typed.commands().map(|c| is_down(&c)).collect()
        };
        assert_eq!(down("20 +shift f8 -shift"), [true, true, false, false]);
        assert_eq!(down("20 f12"), [true, false]);
        assert_eq!(
            down("5 rest place:1,2 button:left"),
            [false, false, true, false]
        );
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
        let rest = Typed::parse("300 a rest").unwrap();
        assert_eq!(rest.commands().last().unwrap(), "query-status");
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

    /// The pointer is at the pixel that a script names, by the sum that `aspis-input`
    /// does (`Range::pixel`), on each screen that a row has.
    #[test]
    fn a_pixel_is_where_the_pointer_goes() {
        for size in [(800, 600), (1024, 768), (1280, 1024), (1920, 1200)] {
            let mut pointer = aspis_input::pointer::Pointer::new(size.0 as u32, size.1 as u32);
            let range = aspis_input::pointer::Range::new(0, PLACE_MAX.into()).unwrap();
            let moves = aspis_input::pointer::Moves::Absolute { x: range, y: range };
            for n in 0..size.0.max(size.1) {
                let (x, y) = (n.min(size.0 - 1), n.min(size.1 - 1));
                let text = format!("0 at:{x},{y}");
                let [Act::Place { x: right, y: down }] =
                    Typed::on(&text, Some(size)).unwrap().acts[..]
                else {
                    panic!("{text}");
                };
                pointer.x(moves, right.into());
                pointer.y(moves, down.into());
                assert_eq!(pointer.at(), (x as u32, y as u32), "{size:?}");
            }
            for bad in ["at:5", "at:-1,0", "at:0,9999", &format!("at:{},0", size.0)] {
                assert!(Typed::on(&format!("0 {bad}"), Some(size)).is_err(), "{bad}");
            }
        }
        assert!(Typed::parse("0 at:5,5").is_err());
        let drag = Typed::on("20 at:0,0 +button:left at:1279,1023", Some((1280, 1024)));
        assert_eq!(
            drag.unwrap().acts[2],
            Act::Place {
                x: PLACE_MAX,
                y: PLACE_MAX
            }
        );
    }

    #[test]
    fn a_line_is_typed_with_shift_where_it_needs_it() {
        let line = Typed::line("a/B?").unwrap();
        let expect = typed("0 a slash +shift b -shift +shift slash -shift ret");
        assert_eq!(line.acts, expect);
        assert_eq!(line.to_string(), "the line \"a/B?\"");
        assert_eq!(key_of('7'), Some(("7".into(), false)));
        assert_eq!(key_of('&'), Some(("7".into(), true)));
        for c in ' '..='~' {
            assert!(key_of(c).is_some(), "{c}");
        }
        assert!(Typed::line("\u{e4}").is_err());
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
        let letters = Typed::letters("ab 1");
        assert_eq!(letters.acts, t.acts[..8]);
        assert_eq!(
            format!("{letters} {letters:?}"),
            "a passphrase a passphrase"
        );
    }
}
