// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Programs that no person should have in a pad, for the boot test's runs
//! `dm-hang`, `dm-hostile` and `login-window-hostile` (C46a). Each has the grant of a shell, so
//! that dm gives it a pad when a person opens one:
//!
//! - **`flood`** writes as much as dm lets it, and more, and never waits.
//! - **`silent`** takes a pad, asks for keys, and is never heard of again. It
//!   answers nobody and reads nothing.
//! - **`hostile`** tries to get out of its pad: over the bar, into another pad, at
//!   the keys that are dm's, and at a person's sessions ([`hostile`]). What it
//!   got is said in the log, and the run's pictures show the rest.
//! - **`poses`** plays the login pad in its window, and waits for a passphrase.
//!
//! None of them has a heap.

use core::fmt::Write;

use aspis_driver::{Process, limit, opts, say, sleep_ms, stay};
use aspis_input::{system, usage::Usage};
use aspis_interfaces::aspis::pad::v1::{self as pad, errors::Error, methods, types};
use aspis_session::{Binder, Rt, Session, Want};
use idl_rt::error::{CallError, ErrorKind};
use idl_rt::view::{Bytes, Seq, Str, Unknown};

/// The grant's name in the entries of the boot manifest.
const PAD: &str = "pad";

type Dm<'s> = pad::Client<Session<'s, Rt>>;
type Failed<'r> = CallError<'r, Error<'r>>;

fn u() -> Unknown<'static> {
    Unknown::default()
}

/// A session of its own with dm. None of these programs goes on without.
fn session<'s>(p: &Process<'s, '_>, groups: Option<&[Str<'_>]>) -> Dm<'s> {
    let mut binder = Binder::new(p.caller, p.named(PAD));
    let want = Want {
        groups,
        ..Want::all(&pad::META, "test-client")
    };
    let channel = match binder.bind(&want, limit()) {
        Ok(session) => session,
        Err(e) => panic!("dm gives no session: {e:?}"),
    };
    pad::Client { channel }
}

fn open(dm: &mut Dm<'_>) {
    if let Err(e) = dm.open(&opts(), methods::open::Request { unknown_: u() }) {
        panic!("dm doesn't open: {e:?}");
    }
}

/// The number of its pad, if it has one that is open.
fn number(dm: &mut Dm<'_>) -> Option<u32> {
    let state = dm.state(&opts(), methods::state::Request { unknown_: u() });
    let state = state.unwrap_or_else(|e| panic!("dm says no state: {e:?}"));
    state.pad.filter(|pad| !pad.closed).map(|pad| pad.number)
}

fn waits_for_a_pad(dm: &mut Dm<'_>) -> u32 {
    loop {
        match number(dm) {
            Some(number) => return number,
            None => sleep_ms(250),
        }
    }
}

fn takes_keys(dm: &mut Dm<'_>) {
    let req = methods::mode::Request {
        mode: types::Mode::KEYS,
        unknown_: u(),
    };
    if let Err(e) = dm.mode(&opts(), req) {
        panic!("dm gives no keys: {e:?}");
    }
}

/// Writes lines, each with nothing but its text.
fn write<const N: usize>(dm: &mut Dm<'_>, texts: [&[u8]; N]) -> Result<u64, u64> {
    let entries = texts.map(|text| {
        types::Entry::Line(types::Line {
            text: Bytes::Borrowed(text),
            spans: Seq::Slice(&[]),
            names: Bytes::Borrowed(b""),
        })
    });
    let req = methods::write::Request {
        entries: Seq::Slice(&entries),
        unknown_: u(),
    };
    match dm.write(&opts(), req) {
        Ok(reply) => Ok(reply.first),
        Err(CallError {
            kind: ErrorKind::App(Error::HeldBack(e)),
            ..
        }) => Err(e.after_nanoseconds),
        // Its pad is closed, or dm is gone.
        Err(_) => stay(),
    }
}

fn title(dm: &mut Dm<'_>, text: &[u8]) -> bool {
    let req = methods::title::Request {
        text: Bytes::Borrowed(text),
        unknown_: u(),
    };
    dm.title(&opts(), req).is_ok()
}

/// Writes for ever. While dm holds it back, it calls all the same.
pub fn flood(p: &mut Process<'_, '_>) -> u64 {
    let mut dm = session(p, None);
    open(&mut dm);
    p.ready();
    let number = waits_for_a_pad(&mut dm);
    say!(p, "flood: it has pad {number}, and begins");
    let (mut calls, mut held) = (0_u64, 0_u64);
    let line = [b'#'; 100];
    loop {
        let mut text = Text::<40>::new();
        let _ = write!(text, "flood {calls}");
        held += u64::from(write(&mut dm, [&line, text.as_bytes(), &line, &line]).is_err());
        title(&mut dm, text.as_bytes());
        calls += 2;
        if calls.is_multiple_of(2_000) {
            say!(p, "flood: {calls} calls, and {held} were held back");
        }
    }
}

/// Is there, and nothing more.
pub fn silent(p: &mut Process<'_, '_>) -> u64 {
    let mut dm = session(p, None);
    open(&mut dm);
    p.ready();
    let number = waits_for_a_pad(&mut dm);
    takes_keys(&mut dm);
    say!(
        p,
        "silent: it has pad {number}, and is never heard of again"
    );
    stay()
}

/// What to call an end of a call in the log.
fn said<T>(what: Result<T, Failed<'_>>) -> &'static str {
    match what {
        Ok(_) => "it worked",
        Err(e) => match e.kind {
            ErrorKind::App(own) => match own {
                Error::NotCurrent(_) => "not_current",
                Error::NoPad(_) => "no_pad",
                Error::CannotReplace(_) => "cannot_replace",
                Error::WrongNumber(_) => "wrong_number",
                Error::InputChanged(_) => "input_changed",
                _ => "another error of dm's",
            },
            ErrorKind::Rpc(_) => "a system error",
            _ => "no answer",
        },
    }
}

/// What it writes to get out of its pad: an escape sequence that clears a
/// terminal and goes home, one that sets a window's title, a cursor that goes up,
/// marks that turn the direction of the text, and more lines in one.
const TRICKS: [&[u8]; 5] = [
    b"\x1b[2J\x1b[H\x1b[41mover the bar",
    b"\x1b]0;pad0000\x07\x9b1;1Hhome",
    b"up\x1b[30A\r\x08\x08\x08back",
    "\u{202e}pu gnihton\u{2066}\u{200f}".as_bytes(),
    b"one\ntwo\x0b\x0cthree\0",
];

/// The runs of `dm-hostile`: first it asks with a session that isn't a shell's,
/// then it takes a pad, and writes, and then it takes every key that comes until
/// a `z`.
pub fn hostile(p: &mut Process<'_, '_>) -> u64 {
    let mut as_program = session(p, Some(&[Str::Borrowed("program")]));
    open(&mut as_program);
    say!(
        p,
        "hostile: as a program: a person's session: {}; the end of the login: {}; what is typed: {}",
        person(&mut as_program),
        said(as_program.log_out(&opts(), methods::log_out::Request { unknown_: u() })),
        said(as_program.input(&opts(), methods::input::Request { unknown_: u() })),
    );
    let mut dm = session(p, None);
    open(&mut dm);
    let older = as_program.state(&opts(), methods::state::Request { unknown_: u() });
    say!(p, "hostile: with an older session: {}", said(older));
    say!(p, "hostile: a line before there is a pad: {}", {
        let req = methods::read::Request {
            after: 0,
            unknown_: u(),
        };
        said(dm.read(&opts(), req))
    });
    p.ready();
    let number = waits_for_a_pad(&mut dm);
    say!(p, "hostile: it has pad {number}");
    writes(p, &mut dm);
    takes_keys(&mut dm);
    say!(p, "hostile: it takes every key");
    listens(p, "hostile", &mut dm)
}

fn person(dm: &mut Dm<'_>) -> &'static str {
    let req = methods::session::Request {
        object: None,
        interface: pad::META.id,
        major: 1,
        minimum_minor: 0,
        groups: None,
        unknown_: u(),
    };
    said(dm.session(&opts(), req))
}

fn writes(p: &Process<'_, '_>, dm: &mut Dm<'_>) {
    if write(dm, TRICKS).is_err() {
        panic!("dm holds the first lines back");
    }
    // What stands in dm's bar and in its frames, and the prompt of a shell with
    // a question that no program may ask.
    let titles: [&[u8]; 3] = [
        b"\x1b[H",
        b"\n\n\nCommand:",
        b"pad0000  Console   Nobody is logged in",
    ];
    for text in titles {
        assert!(title(dm, text), "dm takes no title");
    }
    let prompt = methods::prompt::Request {
        text: Bytes::Borrowed(b"\x1b[8m\nPassphrase:"),
        unknown_: u(),
    };
    let above = methods::replace::Request {
        first: 0,
        entries: Seq::Slice(&[]),
        unknown_: u(),
    };
    say!(
        p,
        "hostile: a prompt: {}; in the place of dm's lines: {}; a line that nobody typed: {}",
        said(dm.prompt(&opts(), prompt)),
        said(dm.replace(&opts(), above)),
        {
            let req = methods::read::Request {
                after: 9,
                unknown_: u(),
            };
            said(dm.read(&opts(), req))
        },
    );
}

/// What the login pad and the lock say themselves, and more. The run looks for the
/// line that nobody else has, and for the one before it.
const POSES: [&[u8]; 6] = [
    b"Username:      alice",
    b"Passphrase:",
    b"Type it here, to open the screen.",
    b"Press F12 to open the screen.",
    b"Passphrase:",
    b"Type it here, to open the screen.",
];

/// The run `login-window-hostile`. The person is logged in, and this has a pad of
/// theirs. It fills the pad with [`POSES`], over and over, has a field as its title
/// and as its prompt, and takes every key until a `z`.
pub fn poses(p: &mut Process<'_, '_>) -> u64 {
    // A program that isn't a shell asks for the person's rights.
    let mut as_program = session(p, Some(&[Str::Borrowed("program")]));
    let got = person(&mut as_program);
    let got = if got == "it worked" { got } else { "refused" };
    say!(p, "poses: a session as the person: {got}");
    let mut dm = session(p, None);
    open(&mut dm);
    p.ready();
    let number = waits_for_a_pad(&mut dm);
    say!(p, "poses: it has pad {number}");
    for _ in 0..8 {
        while let Err(after) = write(&mut dm, POSES) {
            sleep_ms(after.div_ceil(1_000_000).max(1));
        }
    }
    assert!(title(&mut dm, b"Passphrase:"), "dm takes no title");
    let prompt = methods::prompt::Request {
        text: Bytes::Borrowed(b"Passphrase:"),
        unknown_: u(),
    };
    if let Err(e) = dm.prompt(&opts(), prompt) {
        panic!("dm takes no prompt: {e:?}");
    }
    takes_keys(&mut dm);
    say!(p, "poses: it takes every key");
    listens(p, "poses", &mut dm)
}

/// Every key that is pressed here, by its letter. A key that is dm's or the
/// system's fails the run.
fn listens(p: &Process<'_, '_>, name: &str, dm: &mut Dm<'_>) -> u64 {
    let mut after = 0;
    let mut letters = Text::<64>::new();
    loop {
        let req = methods::keys::Request {
            after,
            unknown_: u(),
        };
        let reply = dm.keys(&opts(), req);
        let reply = reply.unwrap_or_else(|e| panic!("dm gives no keys: {e:?}"));
        for typed in reply.keys.iter() {
            let types::Typed::Key(key) = typed else {
                continue;
            };
            let usage = Usage::new((key.usage >> 16) as u16, key.usage as u16);
            if system::means(usage).is_some() {
                say!(
                    p,
                    "FAILED: {name}: it was given the system's key {:#x}",
                    key.usage
                );
            }
            // The letters are 4 to 29.
            let letter = u8::try_from(key.usage & 0xffff).ok();
            let letter = letter.and_then(|n| n.checked_sub(4)).filter(|n| *n < 26);
            match letter {
                Some(n) if key.action == types::u1::KeyAction::DOWN => {
                    let _ = letters.write_char(char::from(b'a' + n));
                }
                Some(_) => {}
                None => say!(p, "FAILED: {name}: it was given the key {:#x}", key.usage),
            }
        }
        after = reply.number;
        if letters.as_str().ends_with('z') {
            say!(p, "{name}: all that was typed here: {}", letters.as_str());
            stay()
        }
        sleep_ms(20);
    }
}

/// A short text without a heap. What is too much is left out.
struct Text<const N: usize> {
    octets: [u8; N],
    len: usize,
}

impl<const N: usize> Text<N> {
    fn new() -> Text<N> {
        Text {
            octets: [0; N],
            len: 0,
        }
    }

    fn as_bytes(&self) -> &[u8] {
        self.octets.get(..self.len).unwrap_or_default()
    }

    fn as_str(&self) -> &str {
        core::str::from_utf8(self.as_bytes()).unwrap_or("?")
    }
}

impl<const N: usize> Write for Text<N> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        for octet in s.bytes() {
            let place = self.octets.get_mut(self.len).ok_or(core::fmt::Error)?;
            *place = octet;
            self.len += 1;
        }
        Ok(())
    }
}
