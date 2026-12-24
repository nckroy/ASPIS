// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The prompt's conversation, over a scripted console with a fake try.
//!
//! The script is the bound of every test: once its keys are used up, the
//! console fails, which ends the prompt. What it may show and draw is bounded
//! too, so that a prompt that is broken fails and doesn't hang.

mod common;

use std::collections::VecDeque;

use aspis_seal::Salt;
use aspis_seal::prompt::{
    ConsoleError, Key, Machine, New, Start, Stop, Stored, Tried, first_start, start, unlock,
};
use common::{Random, salt, step};

const RIGHT: &str = "the right words are these";
const OTHER: &str = "some new words: 1, 2, 3";

struct Fake {
    keys: VecDeque<Key>,
    /// Keys from before the prompt showed.
    early: usize,
    random: VecDeque<Option<[u8; 16]>>,
    memory: bool,
    /// Whether old keys can be dropped.
    drops: bool,
    /// How many calls of `show` work.
    shows: usize,
    shown: String,
    tried: Vec<Vec<u8>>,
    made: Vec<(Vec<u8>, Salt)>,
}

impl Fake {
    fn new(typed: &str) -> Self {
        Self {
            keys: typed.chars().map(Key::Char).collect(),
            early: 0,
            random: [Some([1; 16]), Some([2; 16])].into(),
            memory: true,
            drops: true,
            shows: 100_000,
            shown: String::new(),
            tried: Vec::new(),
            made: Vec::new(),
        }
    }

    fn random(mut self, values: &[Option<[u8; 16]>]) -> Self {
        self.random = values.iter().copied().collect();
        self
    }
}

impl Machine for Fake {
    type Opened = &'static str;
    type Made = usize;

    fn drop_keys(&mut self) -> Result<(), ConsoleError> {
        assert!(
            self.shown.is_empty(),
            "keys are dropped before anything shows"
        );
        self.keys.drain(..self.early);
        self.drops.then_some(()).ok_or(ConsoleError)
    }

    fn key(&mut self) -> Result<Key, ConsoleError> {
        self.keys.pop_front().ok_or(ConsoleError)
    }

    fn show(&mut self, text: &str) -> Result<(), ConsoleError> {
        self.shows = self.shows.checked_sub(1).ok_or(ConsoleError)?;
        self.shown.push_str(text);
        Ok(())
    }

    fn random(&mut self) -> Option<[u8; 16]> {
        self.random
            .pop_front()
            .expect("more random numbers than the test allows")
    }

    fn open(&mut self, passphrase: &[u8]) -> Tried<&'static str> {
        self.tried.push(passphrase.to_vec());
        match (self.memory, passphrase == RIGHT.as_bytes()) {
            (false, _) => Tried::OutOfMemory,
            (true, true) => Tried::Right("opened"),
            (true, false) => Tried::Wrong,
        }
    }

    fn make(&mut self, passphrase: &[u8], salt: &Salt) -> Option<usize> {
        self.made.push((passphrase.to_vec(), *salt));
        self.memory.then_some(self.made.len())
    }
}

fn stored() -> Stored {
    Stored {
        salt: salt(8),
        step: step(9),
    }
}

fn new_values(made: usize) -> New<usize> {
    New {
        made,
        salt: salt(1),
        step: step(2),
    }
}

fn stars(text: &str) -> String {
    "*".repeat(text.len())
}

const FIRST: &str =
    "This disk is new. A passphrase will lock it, and everything the node stores.\r\n";
const CHOOSE: &str = "Choose one of 15 to 128 characters. Five or more random words are good.\r\nLetters and spaces are safest: the keyboard may be read as an American one.\r\nYou need it at every start. IF IT IS FORGOTTEN, EVERYTHING ON THIS DISK IS\r\nLOST. NOBODY CAN RESET IT.\r\n";
const OLD_ONE: &str = "If somebody else knows the old passphrase, a new one may not keep them out of\r\nthis disk. Erase the disk instead.\r\n";
const TYPE: &str = "Type this node's passphrase to start it, or the word change to replace it.\r\n";
const NO_STAR: &str =
    "If no * shows when you type, attach a keyboard or a serial line, and start again.\r\n";
const CHECKING: &str = "Checking. This takes some seconds.\r\n";

/// Runs a first start and gives how it ended, with what it showed after its
/// opening lines.
fn first(fake: &mut Fake) -> (Result<New<usize>, Stop>, String) {
    let end = first_start(fake);
    let rest = fake
        .shown
        .strip_prefix(&format!("{FIRST}{CHOOSE}{NO_STAR}"));
    (end, rest.unwrap().into())
}

#[test]
fn a_first_start() {
    let mut fake = Fake::new(&format!("{OTHER}\r{OTHER}\r"));
    let (end, shown) = first(&mut fake);
    assert_eq!(end, Ok(new_values(1)));
    assert_eq!(fake.made, [(OTHER.as_bytes().to_vec(), salt(1))]);
    let stars = stars(OTHER);
    assert_eq!(
        shown,
        format!(
            "New passphrase: {stars}\r\nOnce more: {stars}\r\nSetting it up. This takes some seconds.\r\n"
        )
    );
}

#[test]
fn two_that_differ_are_asked_for_again() {
    let mut fake = Fake::new(&format!("{OTHER}\r{RIGHT}\r{OTHER}\r{OTHER}\r"));
    let (end, shown) = first(&mut fake);
    assert_eq!(end, Ok(new_values(1)));
    assert_eq!(fake.made.len(), 1);
    assert_eq!(
        shown.matches("The two differ. Choose again.\r\n").count(),
        1
    );
}

#[test]
fn each_reason_against_a_new_passphrase() {
    let ok = "15 letters okay";
    let long = format!("{}{}", "long words ".repeat(12), "x".repeat(10));
    let (max, over) = (&long[..128], &long[..129]);
    for (typed, reason) in [
        ("", "fewer than 15 characters"),
        ("14 characters!", "fewer than 15 characters"),
        ("change", "fewer than 15 characters"),
        (over, "more than 128 characters"),
        (
            "aaaaaaaaaaaaaaaaaaaa",
            "fewer than five different characters",
        ),
        (
            "correct horse battery staple",
            "the first that a thief tries",
        ),
    ] {
        let mut fake = Fake::new(&format!("{typed}\r{ok}\r{ok}\r"));
        let (end, shown) = first(&mut fake);
        assert_eq!(end, Ok(new_values(1)), "{typed}");
        assert_eq!(shown.matches(reason).count(), 1, "{typed}");
        assert_eq!(shown.matches("New passphrase: ").count(), 2, "{typed}");
        assert_eq!(fake.made[0].0, ok.as_bytes());
    }
    assert_eq!((ok.len(), max.len(), over.len()), (15, 128, 129));
    for typed in [ok, max] {
        let mut fake = Fake::new(&format!("{typed}\r{typed}\r"));
        assert_eq!(first_start(&mut fake), Ok(new_values(1)));
        assert_eq!(fake.made[0].0, typed.as_bytes());
    }
}

/// Return, line feed, and the two together each end a line once.
#[test]
fn each_line_end() {
    for end in ["\r", "\n", "\r\n"] {
        let mut fake = Fake::new(&format!("{OTHER}{end}{OTHER}{end}"));
        assert_eq!(first_start(&mut fake), Ok(new_values(1)), "{end:?}");
        assert!(!fake.shown.contains("fewer"), "{end:?}");
    }
    // A line feed that follows something else is one of its own, also after
    // a pair, and so are two returns.
    for ends in ["\n\n", "\r\n\n", "\r\r", "\n\r"] {
        let mut fake = Fake::new(&format!("{OTHER}{ends}{OTHER}\r{OTHER}\r{OTHER}\r"));
        assert_eq!(first_start(&mut fake), Ok(new_values(1)), "{ends:?}");
        assert_eq!(fake.shown.matches("differ").count(), 1, "{ends:?}");
    }
}

#[test]
fn both_keys_take_back_one_character() {
    for back in ['\u{8}', '\u{7f}'] {
        // At the start of a line there is nothing to take back.
        let typed = format!("{back}{back}{RIGHT}xy{back}{back}\r");
        let mut fake = Fake::new(&typed).random(&[]);
        let end = start(&mut fake, &stored());
        assert_eq!(end, Ok(Start::Opened("opened")));
        assert_eq!(fake.tried, [RIGHT.as_bytes()]);
        let line = format!("Passphrase: {}**\u{8} \u{8}\u{8} \u{8}\r\n", stars(RIGHT));
        assert_eq!(fake.shown, format!("{TYPE}{NO_STAR}{line}{CHECKING}"));
    }
}

/// A character that a passphrase can't have is refused as it is typed, and
/// the line goes on as it was. A key without a character does nothing.
#[test]
fn a_character_that_is_not_allowed() {
    let (one, two) = RIGHT.split_at(4);
    for bad in ['\u{e9}', '\t', '\u{1b}', '\0', '\u{20ac}'] {
        let mut fake = Fake::new(&format!("{one}{bad}{two}\r")).random(&[]);
        fake.keys.insert(2, Key::Other);
        let end = start(&mut fake, &stored());
        assert_eq!(end, Ok(Start::Opened("opened")));
        let refused = "\r\nThat key can't be used. Only the letters, digits and signs of an American keyboard can.\r\n";
        let line = format!("Passphrase: ****{refused}Passphrase: {}\r\n", stars(RIGHT));
        assert_eq!(fake.shown, format!("{TYPE}{NO_STAR}{line}{CHECKING}"));
    }
}

/// With a disk and no slot: `change` isn't offered, and is a line like any
/// other that is too short. No random number is drawn.
#[test]
fn a_disk_alone() {
    let wrong = "not the right words\r";
    let typed = format!("junkchange\r{}{RIGHT}\r", wrong.repeat(3));
    let mut fake = Fake::new(&typed).random(&[]);
    fake.early = 4;
    assert_eq!(unlock(&mut fake), Ok("opened"));
    assert_eq!(fake.tried.len(), 4);
    let line = "Type this node's passphrase to start it.\r\n";
    let ask = format!("{line}Passphrase: ");
    let mut expected =
        format!("{line}{NO_STAR}Passphrase: ******\r\nA passphrase has 15 to 128 characters.\r\n");
    for n in 1..=3 {
        let stars = stars(wrong.trim_end());
        expected += &format!(
            "{ask}{stars}\r\n{CHECKING}That isn't it (try {n}). You can try as often as you like.\r\n"
        );
    }
    expected += "If it is lost, see \"A forgotten passphrase\" in the documentation.\r\n";
    expected += &format!("{ask}{}\r\n{CHECKING}", stars(RIGHT));
    assert_eq!(fake.shown, expected);

    let mut fake = Fake::new(&format!("{RIGHT}\r"));
    fake.memory = false;
    assert_eq!(unlock(&mut fake), Err(Stop::OutOfMemory));
    assert_eq!(unlock(&mut Fake::new("")), Err(Stop::Console));
}

#[test]
fn wrong_ones_are_counted_and_never_end_it() {
    let wrong = "not the right words\r";
    let mut fake = Fake::new(&format!("{}{RIGHT}\r", wrong.repeat(4))).random(&[]);
    let end = start(&mut fake, &stored());
    assert_eq!(end, Ok(Start::Opened("opened")));
    assert_eq!(fake.tried.len(), 5);
    let mut expected = String::new();
    for n in 1..=4 {
        let stars = stars(wrong.trim_end());
        let hint = if n == 1 { NO_STAR } else { "" };
        expected += &format!(
            "{TYPE}{hint}Passphrase: {stars}\r\n{CHECKING}That isn't it (try {n}). You can try as often as you like.\r\n"
        );
        if n >= 3 {
            expected += "If it is lost, see \"A forgotten passphrase\" in the documentation.\r\n";
        }
    }
    expected += &format!("{TYPE}Passphrase: {}\r\n{CHECKING}", stars(RIGHT));
    assert_eq!(fake.shown, expected);
}

/// One that can't be a passphrase takes no derivation and counts as no try.
#[test]
fn a_wrong_length_is_not_tried() {
    for typed in ["", "14 characters!", "Change", "change ", &"x".repeat(129)] {
        let mut fake = Fake::new(&format!("{typed}\r{RIGHT}\r")).random(&[]);
        let end = start(&mut fake, &stored());
        assert_eq!(end, Ok(Start::Opened("opened")), "{typed}");
        assert_eq!(fake.tried, [RIGHT.as_bytes()], "{typed}");
        let said = "A passphrase has 15 to 128 characters.\r\n";
        assert_eq!(fake.shown.matches(said).count(), 1, "{typed}");
        assert!(!fake.shown.contains("isn't it"));
    }
}

#[test]
fn keys_from_before_the_prompt_are_dropped() {
    let mut fake = Fake::new(&format!("junk\r{RIGHT}\r")).random(&[]);
    fake.early = 5;
    assert!(start(&mut fake, &stored()).is_ok());
    assert_eq!(fake.tried, [RIGHT.as_bytes()]);

    let mut fake = Fake::new(&format!("junk\r{OTHER}\r{OTHER}\r"));
    fake.early = 5;
    assert_eq!(first_start(&mut fake), Ok(new_values(1)));
}

#[test]
fn a_change() {
    // With a wrong present one first, and two new ones that differ.
    let typed = format!("change\r{OTHER}\r{RIGHT}\r{OTHER}\r{RIGHT}\r{OTHER}\r{OTHER}\r");
    let mut fake = Fake::new(&typed);
    let end = start(&mut fake, &stored());
    assert_eq!(end, Ok(Start::Changed("opened", new_values(1))));
    assert_eq!(fake.tried, [OTHER.as_bytes(), RIGHT.as_bytes()]);
    assert_eq!(fake.made, [(OTHER.as_bytes().to_vec(), salt(1))]);
    let (old, new) = (stars(RIGHT), stars(OTHER));
    let expected = format!(
        "{TYPE}{NO_STAR}Passphrase: ******\r\n\
         Present passphrase: {new}\r\n{CHECKING}\
         That isn't it (try 1). You can try as often as you like.\r\n\
         Present passphrase: {old}\r\n{CHECKING}{OLD_ONE}{CHOOSE}\
         New passphrase: {new}\r\nOnce more: {old}\r\nThe two differ. Choose again.\r\n\
         New passphrase: {new}\r\nOnce more: {new}\r\n\
         Setting it up. This takes some seconds.\r\n\
         The old one counts until the node has started and says that it was changed.\r\n"
    );
    assert_eq!(fake.shown, expected);
}

/// What counts as no random numbers when a salt and a step are needed: none,
/// zeros, the stored values, and one value twice.
fn useless() -> Vec<Vec<Option<[u8; 16]>>> {
    vec![
        vec![None],
        vec![Some([0; 16])],
        vec![Some([1; 16]), None],
        vec![Some([1; 16]), Some([0; 16])],
        vec![Some([1; 16]), Some([1; 16])],
    ]
}

#[test]
fn a_first_start_without_random_numbers() {
    for random in useless() {
        let mut fake = Fake::new(&format!("{OTHER}\r{OTHER}\r")).random(&random);
        assert_eq!(first_start(&mut fake), Err(Stop::NoRandom), "{random:?}");
        // Nothing was asked.
        assert!(fake.made.is_empty());
        assert_eq!(
            fake.shown,
            "The firmware gives no random numbers, so no passphrase can be set. The node can't start.\r\n"
        );
    }
}

#[test]
fn a_change_without_random_numbers() {
    let equal = vec![Some([8; 16]), Some([2; 16])];
    let equal_step = vec![Some([1; 16]), Some([9; 16])];
    for random in useless().into_iter().chain([equal, equal_step]) {
        let mut fake = Fake::new(&format!("change\r{RIGHT}\r")).random(&random);
        let end = start(&mut fake, &stored());
        assert_eq!(end, Ok(Start::Opened("opened")), "{random:?}");
        assert!(fake.made.is_empty());
        let said =
            "The firmware gives no random numbers, so the passphrase can't be changed now.\r\n";
        let rest = format!("{TYPE}Passphrase: {}\r\n{CHECKING}", stars(RIGHT));
        assert_eq!(
            fake.shown,
            format!("{TYPE}{NO_STAR}Passphrase: ******\r\n{said}{rest}")
        );
    }
}

/// An ordinary start changes nothing, so it needs no random numbers. It asks
/// for none, and says nothing of them.
#[test]
fn an_ordinary_start_without_random_numbers() {
    for random in [None, Some([0; 16]), Some([9; 16]), Some([3; 16])] {
        let mut fake = Fake::new(&format!("{RIGHT}\r")).random(&[random]);
        let end = start(&mut fake, &stored());
        assert_eq!(end, Ok(Start::Opened("opened")), "{random:?}");
        assert_eq!(fake.random, [random], "it was drawn");
        let line = format!("Passphrase: {}\r\n", stars(RIGHT));
        assert_eq!(fake.shown, format!("{TYPE}{NO_STAR}{line}{CHECKING}"));
    }
}

#[test]
fn no_memory_ends_it_with_a_word() {
    let said =
        "This machine doesn't have the memory that the passphrase needs. The node can't start.\r\n";
    let mut fake = Fake::new(&format!("{RIGHT}\r"));
    fake.memory = false;
    assert_eq!(start(&mut fake, &stored()), Err(Stop::OutOfMemory));
    assert!(fake.shown.ends_with(said));
    let mut fake = Fake::new(&format!("{OTHER}\r{OTHER}\r"));
    fake.memory = false;
    assert_eq!(first_start(&mut fake), Err(Stop::OutOfMemory));
    assert!(fake.shown.ends_with(said));
}

/// What a terminal shows of `output`, line by line.
fn screen(output: &str) -> Vec<String> {
    let mut lines = vec![Vec::new()];
    let mut at = 0usize;
    for c in output.chars() {
        let line = lines.last_mut().unwrap();
        match c {
            '\r' => at = 0,
            '\n' => lines.push(Vec::new()),
            '\u{8}' => at = at.checked_sub(1).expect("within the line"),
            c => {
                if at == line.len() {
                    line.push(c);
                } else {
                    line[at] = c;
                }
                at += 1;
            }
        }
    }
    let text = |l: Vec<char>| l.iter().collect::<String>().trim_end().to_string();
    lines.into_iter().map(text).collect()
}

/// A key that is stuck, or a serial line that floods: what is shown for each
/// key stays bounded, however long the line is, and the line isn't cut.
#[test]
fn a_flood_of_characters_shows_little() {
    let flood = 100_000;
    let refused = 20;
    let typed = format!(
        "{}{}\r{RIGHT}\r",
        "x".repeat(flood),
        "\u{e9}".repeat(refused)
    );
    let mut fake = Fake::new(&typed).random(&[]);
    let before = fake.shows;
    assert!(start(&mut fake, &stored()).is_ok());
    let calls = before - fake.shows;
    // A line and its new showings have at most 129 stars and 3 texts each.
    assert!(calls <= (refused + 2) * 132 + 10, "{calls}");
    assert_eq!(fake.shown.matches("has 15 to 128 characters").count(), 1);
    assert_eq!(fake.tried, [RIGHT.as_bytes()]);
}

/// Each character of a line that is too long is counted, though it shows
/// nothing: it takes as many keys back to be rid of them, and the terminal
/// shows the stars of what is left.
#[test]
fn a_line_that_is_too_long_can_be_taken_back() {
    let beyond = 300;
    for (back, stars) in [(171, 129), (172, 128), (173, 127), (beyond, 0)] {
        for refused in ["", "\u{e9}"] {
            let typed = format!("{}{refused}{}", "x".repeat(beyond), "\u{8}".repeat(back));
            let mut fake = Fake::new(&typed);
            assert_eq!(start(&mut fake, &stored()), Err(Stop::Console));
            let line = format!("Passphrase: {}", "*".repeat(stars));
            let shown = screen(&fake.shown).pop().unwrap();
            assert_eq!(shown, line.trim_end(), "{back} back, {refused:?}");
        }
    }
    // With all of them taken back, nothing of them is left.
    let typed = format!("{}{}{RIGHT}\r", "x".repeat(300), "\u{7f}".repeat(300));
    let mut fake = Fake::new(&typed).random(&[]);
    assert!(start(&mut fake, &stored()).is_ok());
    assert_eq!(fake.tried, [RIGHT.as_bytes()]);
    // One too few taken back leaves 129, which is refused and never cut.
    let typed = format!("{}{}\r", "x".repeat(300), "\u{8}".repeat(171));
    let mut fake = Fake::new(&typed);
    assert_eq!(start(&mut fake, &stored()), Err(Stop::Console));
    assert!(fake.tried.is_empty());
}

/// Keys from before the prompt that can't be dropped would be taken for the
/// start of the passphrase.
#[test]
fn a_console_that_keeps_old_keys_ends_it() {
    let fake = |typed: &str| {
        let mut fake = Fake::new(typed);
        fake.drops = false;
        fake
    };
    let mut on = fake(&format!("{RIGHT}\r"));
    assert_eq!(start(&mut on, &stored()), Err(Stop::Console));
    let mut first = fake(&format!("{OTHER}\r{OTHER}\r"));
    assert_eq!(first_start(&mut first), Err(Stop::Console));
    for fake in [on, first] {
        assert_eq!(fake.shown, "");
        assert_eq!(fake.random.len(), 2);
        assert!(fake.tried.is_empty() && fake.made.is_empty());
    }
}

/// A console that fails ends the prompt wherever it is: at each key and at
/// each text. The test above has the third way to fail.
#[test]
fn a_console_that_fails_ends_it() {
    let typed = format!("change\r{RIGHT}\r{OTHER}\r{OTHER}\r");
    let keys = typed.chars().count();
    let mut whole = Fake::new(&typed);
    let before = whole.shows;
    assert!(start(&mut whole, &stored()).is_ok());
    let shows = before - whole.shows;
    for n in 0..keys {
        let mut fake = Fake::new(&typed);
        fake.keys.truncate(n);
        assert_eq!(start(&mut fake, &stored()), Err(Stop::Console), "{n} keys");
    }
    for n in 0..shows {
        let mut fake = Fake::new(&typed);
        fake.shows = n;
        assert_eq!(start(&mut fake, &stored()), Err(Stop::Console), "{n} texts");
        let mut fake = Fake::new(&format!("{OTHER}\r{OTHER}\r"));
        fake.shows = n.min(10);
        assert_eq!(first_start(&mut fake), Err(Stop::Console), "{n} texts");
    }
}

/// 1,000 runs of random keys. What shows depends on the kinds of keys alone:
/// the same run with every character replaced by another shows the same. So
/// no character that was typed is in the output.
#[test]
fn no_typed_character_ever_shows() {
    let mut ended = [0; 3];
    for seed in 0..1000 {
        let mut random = Random(seed);
        let mut keys = Vec::new();
        for _ in 0..random.below(12) + 1 {
            match random.below(12) {
                0..=2 => keys.extend("the right words are these\r".chars()),
                3 => keys.extend("change\r".chars()),
                _ => {
                    // Often long enough, and often the same twice.
                    let n = random.below(60);
                    let line: Vec<char> = (0..n)
                        .map(|_| match random.below(40) {
                            0 => '\u{8}',
                            1 => '\u{7f}',
                            2 => '\u{e9}',
                            _ => char::from(b' ' + random.below(95) as u8),
                        })
                        .collect();
                    let end = ["\r", "\n", "\r\n"][random.below(3)];
                    for _ in 0..random.below(2) + 1 {
                        keys.extend(line.iter().copied().chain(end.chars()));
                    }
                }
            }
        }
        let is_first = random.below(3) == 0;
        let run = |keys: &[char], right: &str| {
            let mut fake = Recast {
                fake: Fake::new(&keys.iter().collect::<String>()),
                right: right.as_bytes().to_vec(),
            };
            fake.fake.random = [Some([1; 16]), Some([2; 16]), Some([3; 16])].into();
            let end = if is_first {
                first_start(&mut fake).map(|_| ())
            } else {
                start(&mut fake, &stored()).map(|_| ())
            };
            (end, fake.fake.shown)
        };
        let (end, shown) = run(&keys, RIGHT);

        // Each printable character but those of the one word that the prompt
        // knows moves on, among those that aren't in the word.
        let recast: Vec<char> = recast(&keys);
        let right: String = RIGHT.chars().map(other).collect();
        assert_ne!(right, RIGHT);
        let (other_end, other_shown) = run(&recast, &right);
        assert_eq!((end, &shown), (other_end, &other_shown), "seed {seed}");
        // And what no text of the prompt holds never shows.
        assert!(!shown.contains(['~', '^', '{', '}', '|', '#', '@', '=', '\u{e9}']));
        ended[match end {
            Ok(()) => 0,
            Err(Stop::Console) => 1,
            Err(_) => 2,
        }] += 1;
    }
    // Both ends were met often, and no other.
    assert!(
        ended[0] > 200 && ended[1] > 200 && ended[2] == 0,
        "{ended:?}"
    );
}

/// Another character for each but the letters of `change`.
fn other(c: char) -> char {
    let moved: Vec<char> = (' '..='~').filter(|c| !"change".contains(*c)).collect();
    match moved.iter().position(|m| *m == c) {
        Some(at) => moved[(at + 1) % moved.len()],
        None => c,
    }
}

fn recast(keys: &[char]) -> Vec<char> {
    keys.iter().map(|c| other(*c)).collect()
}

/// A [`Fake`] with a right passphrase of its own.
struct Recast {
    fake: Fake,
    right: Vec<u8>,
}

impl Machine for Recast {
    type Opened = ();
    type Made = ();

    fn drop_keys(&mut self) -> Result<(), ConsoleError> {
        self.fake.drop_keys()
    }
    fn key(&mut self) -> Result<Key, ConsoleError> {
        self.fake.key()
    }
    fn show(&mut self, text: &str) -> Result<(), ConsoleError> {
        self.fake.show(text)
    }
    fn random(&mut self) -> Option<[u8; 16]> {
        Machine::random(&mut self.fake)
    }
    fn open(&mut self, passphrase: &[u8]) -> Tried<()> {
        if passphrase == self.right {
            Tried::Right(())
        } else {
            Tried::Wrong
        }
    }
    fn make(&mut self, _: &[u8], _: &Salt) -> Option<()> {
        Some(())
    }
}

/// A change is what has a new step: the one that was drawn for it, never the
/// stored one, and with a new salt.
#[test]
fn the_step_of_a_change_is_new() {
    let typed = format!("change\r{RIGHT}\r{OTHER}\r{OTHER}\r");
    let mut fake = Fake::new(&typed).random(&[Some([4; 16]), Some([5; 16])]);
    let new = New {
        made: 1,
        salt: salt(4),
        step: step(5),
    };
    assert_ne!((new.salt, new.step), (stored().salt, stored().step));
    let end = start(&mut fake, &stored());
    assert_eq!(end, Ok(Start::Changed("opened", new)));
    assert!(fake.random.is_empty());
}
