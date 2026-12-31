// SPDX-FileCopyrightText: 2026 Timothy Middelkoop
// SPDX-License-Identifier: MPL-2.0

//! The console with a focus: who gets what is typed, whose text goes out, and what
//! a person sees.

use aspis_driver::console::*;

const A: (u64, &str) = (7, "unlock");
const B: (u64, &str) = (9, "other");

#[derive(Default)]
struct Bench {
    c: Console,
    now: u64,
}

impl Bench {
    fn open() -> Bench {
        let mut b = Bench::default();
        b.c.opened(true);
        b.out();
        b
    }

    fn shows(&mut self, who: (u64, &'static str), text: &str) {
        self.c.show(who.0, who.1, text, self.now).unwrap();
    }

    /// All that goes out now.
    fn out(&mut self) -> String {
        let mut all = Vec::new();
        while !self.c.left().is_empty() {
            let n = self.c.left().len().min(63);
            all.extend(&self.c.left()[..n]);
            self.c.went(n);
        }
        String::from_utf8(all).unwrap()
    }

    fn gets(&mut self, who: (u64, &'static str)) -> String {
        let mut into = [0; 64];
        let t = self.c.typed(who.0, who.1, &mut into, self.now).unwrap();
        String::from_utf8(into[..t.len].to_vec()).unwrap()
    }

    fn here(&mut self, who: (u64, &'static str)) -> bool {
        let t = self.c.typed(who.0, who.1, &mut [], self.now).unwrap();
        t.here
    }
}

#[test]
fn one_program_alone_has_the_focus() {
    let mut b = Bench::default();
    b.shows(A, "Passphrase: ");
    assert!(!b.here(A), "nobody has the line open");
    b.c.opened(true);
    assert!(b.here(A));
    assert_eq!(b.out(), "\r\n[unlock]\r\nPassphrase: ");
    b.c.keys(b"secret\r", b.now);
    assert_eq!(b.gets(A), "secret\r");
    assert_eq!(b.gets(A), "");
    // Nothing of it is shown but by the program.
    assert_eq!(b.out(), "");
    b.shows(A, "**");
    assert_eq!(b.out(), "**");
}

/// Whoever opens the line late, or again, sees the question.
#[test]
fn a_question_is_shown_again() {
    let mut b = Bench::open();
    b.shows(A, "Passphrase: ");
    b.out();
    b.c.keys(b"half", b.now);
    b.c.opened(false);
    assert!(!b.here(A));
    b.c.opened(true);
    assert_eq!(b.out(), "Passphrase: ");
    assert_eq!(b.gets(A), "", "what somebody else typed");
}

#[test]
fn a_second_program_waits_to_be_chosen() {
    let mut b = Bench::open();
    b.shows(A, "first\r\n");
    b.shows(B, "second\r\n");
    let out = b.out();
    assert!(out.contains("other is at the console too"), "{out}");
    assert!(!out.contains("second"));
    b.c.keys(b"for a", b.now);
    assert_eq!((b.gets(B), b.gets(A)), (String::new(), "for a".into()));

    b.c.keys(b"left over\x1d", b.now);
    assert!(!b.here(A) && !b.here(B));
    let out = b.out();
    assert!(
        out.ends_with("[console]\r\n1 unlock\r\n2 other\r\nType a number: "),
        "{out}"
    );
    // A digit that is nobody's, and other keys, do nothing.
    b.c.keys(b"3x\r", b.now);
    assert_eq!(b.out(), "");
    b.c.keys(b"2hello", b.now);
    assert_eq!(b.out(), "\r\n[other]\r\nsecond\r\n");
    assert_eq!((b.gets(A), b.gets(B)), (String::new(), "hello".into()));
}

#[test]
fn a_program_that_is_gone() {
    let mut b = Bench::open();
    b.shows(A, "a");
    b.shows(B, "b");
    b.out();
    b.now = GONE_MS;
    b.shows(B, "b");
    b.now += 1;
    // Somebody is typing for it, with a digit that is another's.
    b.c.keys(b"horse 2 battery", b.now);
    let out = b.out();
    assert!(
        out.ends_with("[unlock is gone]\r\nPress Enter to choose another.\r\n"),
        "{out}"
    );
    assert!(!b.here(B));
    assert_eq!(b.gets(B), "");
    b.c.keys(b"\r2", b.now);
    assert!(b.here(B));
    // When all are gone, the next one that comes has the focus.
    b.now += GONE_MS + 1;
    b.shows((10, "unlock"), "new");
    assert!(b.here((10, "unlock")));
}

/// Its next run, or its next session, takes its place at once.
#[test]
fn a_program_that_starts_again() {
    let mut b = Bench::open();
    b.shows(A, "Passphrase: ");
    b.shows(B, "b");
    b.out();
    b.c.keys(b"half", b.now);
    let again = (A.0 + 100, A.1);
    b.shows(again, "Passphrase: ");
    assert!(b.here(again) && !b.here(B));
    assert_eq!(b.gets(again), "", "what was typed for the last run");
    assert_eq!(b.out(), "Passphrase: ");
    // Without the focus it doesn't get it so.
    b.c.keys(b"\x1d2", b.now);
    b.shows((A.0 + 200, A.1), "again");
    assert!(b.here(B));
    // Programs that nobody knows are each their own.
    let mut b = Bench::open();
    for n in 0..PROGRAMS as u64 {
        b.shows((n, name_of(None)), "x");
    }
    assert_eq!(b.c.show(99, name_of(None), "x", 0), Err(TooMany));
}

#[test]
fn there_is_room_for_so_many() {
    let mut b = Bench::open();
    for (n, name) in ["a", "b", "c", "d"].into_iter().enumerate() {
        b.shows((n as u64, name), "x");
    }
    assert_eq!(b.c.show(99, "x", "x", 0), Err(TooMany));
    assert_eq!(b.c.typed(99, "x", &mut [], 0), Err(TooMany));
}

/// A program can't move the cursor, answer for the person or ring.
#[test]
fn a_text_that_would_do_something() {
    let mut b = Bench::open();
    b.shows(A, "a\x1b[2J\x07\u{9b}2J\x7f\tb\x08\r\n");
    let out = b.out();
    assert!(out.ends_with("a?[2J???2J?\tb\x08\r\n"), "{out:?}");
}

#[test]
fn too_much() {
    let mut b = Bench::open();
    b.shows(A, "");
    b.out();
    for n in 0..1_000 {
        b.shows(A, &format!("{n:03}."));
    }
    // The last of it, and once.
    let out = b.out();
    assert_eq!(out.len(), KEPT);
    assert!(out.ends_with("998.999."));

    b.c.keys(&[b'x'; WAITS + 1], b.now);
    let mut into = [0; 64];
    let mut got = 0;
    loop {
        let t = b.c.typed(A.0, A.1, &mut into, 0).unwrap();
        got += t.len;
        assert_eq!(t.lost, got == WAITS);
        if t.lost {
            break;
        }
    }
    let t = b.c.typed(A.0, A.1, &mut into, 0).unwrap();
    assert_eq!((t.len, t.lost), (0, false));
}

/// Anything at any time: no program gets a key that was typed for another, or the
/// attention key, and after it nobody gets any until somebody was chosen.
#[test]
fn keys_go_to_whom_they_were_typed_for() {
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let mut chance = |below: u64| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state >> 11) % below
    };
    const WHO: [(u64, &str); 3] = [(1, "a"), (2, "b"), (3, "c")];
    for _ in 0..500 {
        let mut b = Bench::default();
        for n in 0..200_u64 {
            b.now += chance(20_000);
            match chance(8) {
                0 => b.shows(WHO[chance(3) as usize], "text\r\n"),
                1 => b.c.opened(chance(2) == 0),
                2 => b.c.keys(&[ATTENTION], b.now),
                3 => b.c.keys(&[b'1' + chance(5) as u8], b.now),
                4 => drop(b.out()),
                5 => b.c.look(b.now),
                _ => {
                    // Who is there now gets this key, and nobody else.
                    let had: Vec<bool> = WHO.map(|w| b.here(w)).into();
                    assert!(had.iter().filter(|h| **h).count() <= 1);
                    for w in WHO {
                        while !b.gets(w).is_empty() {}
                    }
                    let key = b'A' + (n % 26) as u8;
                    b.c.keys(&[key], b.now);
                    for (w, had) in WHO.into_iter().zip(had) {
                        let got = b.gets(w);
                        if had {
                            assert_eq!(got.as_bytes(), [key]);
                        }
                        assert!(!got.contains(char::from(ATTENTION)));
                    }
                }
            }
        }
    }
}
