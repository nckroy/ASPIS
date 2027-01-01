// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the boot test's runs with a keyboard and a tablet must show (C86):
//! every event in its order, nothing that is typed in the driver's own lines,
//! and nothing of it in the machine's memory.

use std::{
    collections::BTreeSet,
    fs,
    io::{Read, Seek, SeekFrom},
    path::{Path, PathBuf},
};

use crate::build_dir;
use crate::phrase::Secrets;
use crate::ppm::Ppm;
use crate::screen_text::Reader;

/// What `programs/test-input` says before each of its lines.
const SERVER: &str = "test-input: ";
/// And `programs/virtio-input`.
const DRIVER: &str = "virtio-input: ";

/// All that the driver ever says.
const DRIVER_SAYS: [&str; 8] = [
    "ready: a keyboard",
    "ready: a pointer",
    "ready: a keyboard with a pointer",
    "ready: no device for this driver",
    "the input server has the device",
    "the input server is gone",
    "the input server refused the device",
    "no more lines about the input server",
];

/// What the server says of its sessions, in an order that two drivers race
/// for, and of itself.
const NO_EVENT: [&str; 2] = ["ready: ", "a session of "];

/// What the picture's program says, `programs/test-screen`.
const SCREEN: &str = "test-screen: ";

/// The log of `screen-typing`: each function key reached the window manager, in
/// the order in which it was pressed, alone and with Shift, Control and Alt. The
/// letter that was held repeated in the window that it was pressed in. The driver
/// says nothing of a key, and nobody says anything of the passphrase.
pub fn keys_and_letters(seen: &str, phrase: &str) -> Result<(), String> {
    driver_says_little(seen)?;
    is_said_nowhere(seen, phrase)?;
    let own = lines(seen, SCREEN).filter(|l| l.contains(" is its own, "));
    let own: Vec<&str> = own.collect();
    let want: Vec<String> = [0, 1, 2, 4]
        .into_iter()
        .flat_map(|held| {
            (1..=11).map(move |n| {
                // Num Lock is on.
                let held = held | 32;
                format!("F{n} is its own, with the modifiers {held}")
            })
        })
        .collect();
    if own != want {
        return Err(format!("the window manager's keys: {own:#?}"));
    }
    let of_held = "the second window: 7 down, 7 up, 0 lost, # repeated";
    let repeats = lines(seen, SCREEN).find_map(|l| numbers(l, of_held));
    match repeats.as_deref() {
        Some([n]) if *n > 0 => Ok(()),
        other => Err(format!("the held letter repeated: {other:?}")),
    }
}

/// What a program says in each of its lines, `user:<number>: <of><words>`.
fn lines<'s>(seen: &'s str, of: &'s str) -> impl Iterator<Item = &'s str> {
    let after = move |l: &'s str| {
        let (_, says) = l.strip_prefix("user:")?.split_once(": ")?;
        says.strip_prefix(of).map(str::trim_end)
    };
    seen.lines().filter_map(after)
}

/// Whether the driver said nothing but fixed words: no key, and no count of
/// keys.
pub fn driver_says_little(seen: &str) -> Result<(), String> {
    let mut said = 0;
    for line in lines(seen, DRIVER) {
        if !DRIVER_SAYS.contains(&line) {
            return Err(format!("the driver says \"{line}\""));
        }
        said += 1;
    }
    match said {
        0 => Err("the driver says nothing".into()),
        _ => Ok(()),
    }
}

/// Whether the server's events are `expect`, all of them and in this order.
pub fn in_order(seen: &str, expect: &[&str]) -> Result<(), String> {
    driver_says_little(seen)?;
    let is_event = |l: &&str| !NO_EVENT.iter().any(|n| l.starts_with(n));
    let mut said = lines(seen, SERVER).filter(is_event);
    for (n, want) in expect.iter().enumerate() {
        match said.next() {
            Some(is) if is == *want => {}
            is => return Err(format!("event {n} is {is:?}, not \"{want}\"")),
        }
    }
    match said.next() {
        Some(more) => Err(format!("\"{more}\" after the last event")),
        None => Ok(()),
    }
}

/// The numbers of a line that is like `pattern`, in which `#` stands for one.
fn numbers(line: &str, pattern: &str) -> Option<Vec<u64>> {
    let mut parts = pattern.split('#');
    let mut rest = line.strip_prefix(parts.next()?)?;
    let mut numbers = Vec::new();
    for part in parts {
        let end = rest.find(|c: char| !c.is_ascii_digit());
        let (number, after) = rest.split_at(end.unwrap_or(rest.len()));
        numbers.push(number.parse().ok()?);
        rest = after.strip_prefix(part)?;
    }
    rest.is_empty().then_some(numbers)
}

/// Whether the server showed `expect`, all of it and in this order: the lines
/// of `show`, in which `#` stands for a time. A slow host makes a time longer,
/// so none is looked at, but that the average is between the two others.
pub fn shown(seen: &str, expect: &[&str]) -> Result<(), String> {
    driver_says_little(seen)?;
    let own = [
        "ready: ",
        "a session of ",
        "all that is pressed is shown and logged",
        // Said of a key that is typed quickly, on a host that stood still.
        "slow: a repeat of A ",
    ];
    let is_event = |l: &&str| !own.iter().any(|n| l.starts_with(n));
    let said: Vec<&str> = lines(seen, SERVER).filter(is_event).collect();
    for (n, want) in expect.iter().enumerate() {
        let is = said.get(n);
        let numbers = is.and_then(|is| numbers(is, want));
        match numbers.as_deref() {
            Some([_, shortest, longest, average])
                if !(shortest..=longest).contains(&average) || *longest == 0 =>
            {
                return Err(format!("the times of {is:?}"));
            }
            Some(_) => {}
            None => return Err(format!("line {n} is {is:?}, not \"{want}\"")),
        }
    }
    match said.get(expect.len()) {
        Some(more) => Err(format!("\"{more}\" after the last line")),
        None => Ok(()),
    }
}

/// Whether a passphrase that was typed is nowhere in what a run showed: not as
/// text in any case, none of its longer words, and no four of its keys in a row
/// by the numbers that USB HID or a device gives them.
pub fn is_said_nowhere(seen: &str, phrase: &str) -> Result<(), String> {
    let small = seen.to_lowercase();
    if phrase
        .split(' ')
        .any(|word| word.len() > 4 && small.contains(word))
    {
        return Err("a word of the passphrase is in the log".into());
    }
    let usage = |c: char| match c {
        ' ' => 0x2c,
        'a'..='z' => c as u64 - 'a' as u64 + 4,
        _ => panic!("a character of the passphrase has no number here"),
    };
    let keys: Vec<u64> = phrase.chars().map(usage).collect();
    // What a program says, without its own name and number.
    let says = seen
        .lines()
        .filter_map(|l| Some(l.strip_prefix("user:")?.split_once(": ")?.1));
    let words: Vec<&str> = says
        .flat_map(|l| l.split(|c: char| !c.is_ascii_alphanumeric()))
        .collect();
    // One letter is a word, such as "a".
    let hex = |w: &str| match w.len() {
        ..2 => None,
        _ => u64::from_str_radix(w.strip_prefix("0x").unwrap_or(w), 16).ok(),
    };
    let decimal = |w: &str| w.parse().ok();
    for read in [&hex as &dyn Fn(&str) -> Option<u64>, &decimal] {
        // Without a usage's page.
        let numbers = words.iter().filter_map(|w| read(w)).map(|n| n & 0xffff);
        let numbers: Vec<u64> = numbers.collect();
        let is_there = |part| numbers.windows(4).any(|n| n == part);
        if keys.windows(4).any(is_there) {
            return Err("keys of the passphrase are in the log".into());
        }
    }
    Ok(())
}

/// The ground that `programs/test-input` draws on, the kernel console's.
const GROUND: [u8; 3] = [0x14, 0x18, 0x1f];
/// What it has at the top.
const HEAD: &str = "All that is pressed is shown and logged: type no passphrase.";

/// Whether the screen shows the warning, and `expect` below it in this order,
/// with an empty row after the last. A line may need more than one row.
pub fn on_the_screen(p: &Ppm, expect: &[&str]) -> Result<(), String> {
    let path = build_dir().join("atlas/atlas-24.bin");
    let file = fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let rows = Reader::new(&file)?.rows(p, GROUND, 0);
    in_rows(&rows, expect)
}

fn in_rows(rows: &[String], expect: &[&str]) -> Result<(), String> {
    let wrong = |what: &str| Err(format!("{what} on the screen: {rows:#?}"));
    if !rows.iter().any(|r| r == HEAD) {
        return wrong("no warning");
    }
    // The rows go round, over the oldest.
    let (_, list) = rows.split_at(rows.len().min(5));
    let last = expect.last().copied().unwrap_or_default();
    let Some(newest) = list.iter().position(|r| r == last) else {
        return wrong("no last line");
    };
    let (newer, older) = list.split_at(newest + 1);
    if older
        .first()
        .or(list.first())
        .is_some_and(|r| !r.is_empty())
    {
        return wrong("no empty row after the last");
    }
    let text = [older, newer].concat().join("\n");
    let mut rest = text.as_str();
    for want in expect {
        // Up to its first number.
        let want = want.split('#').next().unwrap_or(want);
        match rest.split_once(want) {
            Some((_, after)) => rest = after,
            None => return wrong(&format!("no \"{want}\" in its place")),
        }
    }
    Ok(())
}

/// One key, as evdev's code and as HID's usage.
struct Key(u8, u8);

/// Two keys that nobody types, in `programs/test-input`'s `PLANTED`: they show
/// that the search finds what is there.
const PLANTED: Key = Key(0xbf, 0x70);

/// The modifiers of all that a run types while it holds none: Num Lock is on.
const NUM_LOCK: u8 = 32;

/// Each form that one press of a key has on its way: virtio's, that of a call's
/// message, and what a program has it as, whose fields the compiler orders.
///
/// The others are Display SVG's: how `aspis-input` has a press, how the desk has
/// it, the place in a surface's queue, which begins like the event in a client,
/// and that event in a message, with the length of its text. The tests of
/// `aspis-input` and `aspis-display-svg` hold those that the compiler orders to
/// these.
fn forms(key: &Key) -> [Vec<u8>; 8] {
    let Key(code, usage) = *key;
    [
        vec![1, 0, code, 0, 1, 0, 0, 0],
        vec![0, 7, 0, usage, 0, 0, 0, 1],
        vec![1, 0, 0, 0, 7, 0, usage, 0],
        vec![7, 0, usage, 0, 1, 0, 0, 0],
        vec![7, 0, usage, 0, 0, NUM_LOCK],
        vec![usage, 0, 7, 0, NUM_LOCK, 1, 0],
        vec![usage, 0, 7, 0, 1, NUM_LOCK],
        vec![0, 7, 0, usage, 1, NUM_LOCK, 0, 0, 0, 1],
    ]
}

const IN_A_PROGRAM: &str = "a key in a program's";
const FORMS: [&str; 8] = [
    "a key in the device's form",
    "a key in a message's",
    IN_A_PROGRAM,
    "a key in a program's other",
    "a press of aspis-input's",
    "a key of the desk's",
    "a key in a surface's queue",
    "a key in a surface's message",
];

/// The letters in a row, in octets and as Rust's `char`.
fn rows(letters: &str) -> [Vec<u8>; 2] {
    let wide = letters.chars().flat_map(|c| (c as u32).to_le_bytes());
    [letters.as_bytes().to_vec(), wide.collect()]
}

const ROWS: [&str; 2] = ["the letters in a row", "the letters in a row, as char"];

/// Letters that nobody types, in the programs beside [`PLANTED`].
const PLANTED_ROW: &str = "7@planted";

/// What was found, each with its place.
type Places = BTreeSet<(&'static str, u64)>;

/// Where a memory has the presses of these keys, and how often the planted one.
fn find(memory: &Path, keys: &[Key], row: &str) -> Result<(Places, usize), String> {
    let of = |e: std::io::Error| format!("{}: {e}", memory.display());
    let look = |keys: &[Key], row: &str| {
        let mut secrets = Secrets::new();
        for key in keys {
            for (what, octets) in FORMS.into_iter().zip(forms(key)) {
                secrets.whole(what, octets);
            }
        }
        for (what, octets) in ROWS.into_iter().zip(rows(row)) {
            secrets.whole(what, octets);
        }
        secrets.find(fs::File::open(memory)?)
    };
    let planted = look(&[PLANTED], PLANTED_ROW).map_err(of)?;
    let kinds: BTreeSet<&str> = planted.iter().map(|(what, _)| *what).collect();
    if kinds.len() != FORMS.len() + ROWS.len() {
        return Err(format!(
            "only {kinds:?} of the planted key is in {}, so the search is no good",
            memory.display()
        ));
    }
    let found = look(keys, row).map_err(of)?;
    Ok((found.into_iter().collect(), planted.len()))
}

/// What the keys of [`TYPED`] type.
const TYPED_ROW: &str = "aspen4*";

/// The keys of `aspen`, `4` and `kp_multiply`, which the rows type. `i` isn't
/// among them: its code is 0x17, and the driver's table of its requests has that
/// in its padding between two ones, whatever is typed.
const TYPED: [Key; 7] = [
    Key(0x1e, 0x04),
    Key(0x1f, 0x16),
    Key(0x19, 0x13),
    Key(0x12, 0x08),
    Key(0x31, 0x11),
    Key(0x05, 0x21),
    Key(0x37, 0x55),
];

/// Whether none of the memories `after` has a press of the keys, or all their
/// letters in a row, that the memory
/// `before`, from before they were typed, didn't have at the same place. All
/// the files are removed.
pub fn not_in_memory(before: &Path, after: &[PathBuf]) -> Result<(), String> {
    let compared: Vec<_> = after.iter().map(|a| compare(before, a)).collect();
    for file in after.iter().map(PathBuf::as_path).chain([before]) {
        let _ = fs::remove_file(file);
    }
    compared.into_iter().collect()
}

/// The octets of a memory around a place, for whoever looks for what left them.
fn around(memory: &Path, at: u64) -> std::io::Result<String> {
    let mut file = fs::File::open(memory)?;
    file.seek(SeekFrom::Start(at.saturating_sub(64)))?;
    let mut octets = [0; 136];
    let n = file.read(&mut octets)?;
    let words = octets[..n].chunks(8);
    let hex = |w: &[u8]| w.iter().map(|o| format!("{o:02x}")).collect::<String>();
    Ok(words.map(hex).collect::<Vec<_>>().join(" "))
}

/// Where [`IN_A_PROGRAM`]'s octets begin in the header of a record of the kernel's log
/// (`aspis_klog`), and that header's length.
const IN_A_RECORD: u64 = 20;
const RECORD: usize = 32;

/// Whether these octets are a whole record of the kernel's log with a line of a
/// program's. **Its header can look like a key in a program's form:** the count's
/// upper half is 1 for a minute, `user:92` has 7 octets like the page of the
/// keyboard's usages, and a line of 33 octets has the usage of `4`. So the lengths
/// have to be those of the text behind them, and all of that text can be read.
fn is_record(octets: &[u8]) -> bool {
    let word = |at| Some(u32::from_le_bytes(*octets.get(at..)?.first_chunk()?));
    let (Some(len), Some(lens), Some(0)) = (word(0), word(24), word(28)) else {
        return false;
    };
    let tag = (lens & 0xff) as usize;
    let text = tag + (lens >> 16) as usize;
    let Some(text) = octets.get(RECORD..RECORD + text) else {
        return false;
    };
    len as usize == (RECORD + text.len()).next_multiple_of(8)
        && text.starts_with(b"user:")
        && text[5..tag].iter().all(u8::is_ascii_hexdigit)
        && text.iter().all(|o| (b' '..=b'~').contains(o))
}

/// Whether these octets run over a page's end and can't be an event of the device's.
/// Those stand in the driver's rings, each at a multiple of 8. **Two pages that are
/// beside each other in the machine's memory are seldom so in a program:** a page of dm's
/// once ended within its table of interface numbers, with the one for `0x0005`, and the
/// page of something else behind it began with a 1. Together that is the key `4`.
fn is_over_a_pages_end((what, at): (&str, u64)) -> bool {
    what == FORMS[0] && !at.is_multiple_of(8) && at % 4096 > 4096 - 8
}

/// Whether what was found is the header of such a record.
fn is_in_a_record(memory: &Path, (what, at): (&str, u64)) -> std::io::Result<bool> {
    if what != IN_A_PROGRAM || at < IN_A_RECORD {
        return Ok(false);
    }
    let mut file = fs::File::open(memory)?;
    file.seek(SeekFrom::Start(at - IN_A_RECORD))?;
    let mut octets = Vec::new();
    file.take(512).read_to_end(&mut octets)?;
    Ok(is_record(&octets))
}

fn compare(before: &Path, after: &Path) -> Result<(), String> {
    let (was, _) = find(before, &TYPED, TYPED_ROW)?;
    let (is, planted) = find(after, &TYPED, TYPED_ROW)?;
    eprintln!(
        "xtask: {}: the planted key {planted} times, and {} places that look like one of the \
         typed keys, {} of them from before",
        after.display(),
        is.len(),
        is.intersection(&was).count(),
    );
    let mut new = Vec::new();
    for place in is.difference(&was) {
        let of = |e| format!("{}: {e}", after.display());
        if is_in_a_record(after, *place).map_err(of)? {
            eprintln!("xtask: at {:#x} is a line of the log, and no key", place.1);
        } else if is_over_a_pages_end(*place) {
            eprintln!(
                "xtask: at {:#x} two pages meet, and that is no key",
                place.1
            );
        } else {
            new.push(place);
        }
    }
    match new.is_empty() {
        true => Ok(()),
        false => {
            for (what, at) in &new {
                let octets = around(after, *at).unwrap_or_else(|e| e.to_string());
                eprintln!("xtask: {what} at {at:#x}, in {octets}");
            }
            let at = new.iter().map(|(what, at)| format!("{what} at {at:#x}"));
            Err(format!(
                "in {}: {}",
                after.display(),
                at.collect::<Vec<_>>().join(", ")
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEEN: &str = "user:4: virtio-input: ready: a keyboard\r\n\
                        user:5: test-input: ready: order\r\n\
                        user:1: checked virtio-input: 9 KiB in 4 ms\r\n\
                        user:5: test-input: a session of a keyboard; 0 held\r\n\
                        user:5: test-input: down A (0x04)\r\n\
                        user:5: test-input: up A (0x04)\r\n";

    /// What the boot test `dm-restart` once took for the key `4`. At every other place
    /// it is one, and so is every other form of a key there.
    #[test]
    fn where_two_pages_meet_is_no_event() {
        let [device, .., message] = FORMS;
        assert!(is_over_a_pages_end((device, 0x3af_affc)));
        for at in [0x3af_aff8, 0x3af_b000, 0x3af_b004, 0x3af_aff4] {
            assert!(!is_over_a_pages_end((device, at)), "{at:#x}");
        }
        assert!(!is_over_a_pages_end((message, 0x3af_affc)));
    }

    /// A line that the boot test `login-window-memory` once took for the key `4`. Only
    /// the whole record is one.
    #[test]
    fn a_line_of_the_log_is_no_key() {
        let mut record = Vec::new();
        for word in [72_u32, 0x2_0101, 459, 0, 0x2422_9dc7, 1, 33 << 16 | 7, 0] {
            record.extend(word.to_le_bytes());
        }
        record.extend(b"user:92dm: measured: the tokens: 2128 ms");
        let four = &forms(&Key(0x05, 0x21))[2];
        assert_eq!(record[IN_A_RECORD as usize..][..8], four[..]);
        assert!(is_record(&record));
        assert!(!is_record(&record[..71]) && !is_record(&[]));
        for (at, octet) in [(0, 80), (26, 24), (28, 1), (32, b'x'), (38, b'g'), (71, 0)] {
            let mut other = record.clone();
            other[at] = octet;
            assert!(!is_record(&other), "{at}");
        }
        // And in a file, each place for itself.
        let file = std::env::temp_dir().join(format!("aspis-record-{}", std::process::id()));
        let mut memory = record.clone();
        memory.extend(four);
        memory.extend([0; 64]);
        fs::write(&file, &memory).unwrap();
        let is = |what, at| is_in_a_record(&file, (what, at)).unwrap();
        assert!(is(IN_A_PROGRAM, 20));
        assert!(!is(IN_A_PROGRAM, 72) && !is(FORMS[3], 20));
        fs::remove_file(&file).unwrap();
    }

    #[test]
    fn events_are_compared_one_by_one() {
        let [down, up] = ["down A (0x04)", "up A (0x04)"];
        assert_eq!(in_order(SEEN, &[down, up]), Ok(()));
        for bad in [&[up, down][..], &[down], &[down, up, up], &[]] {
            assert!(in_order(SEEN, bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_shown_line_has_its_numbers() {
        let of = |line, pattern| numbers(line, pattern);
        assert_eq!(of("A up", "A up"), Some(vec![]));
        assert_eq!(of("took 12 ms, 3", "took # ms, #"), Some(vec![12, 3]));
        for (line, pattern) in [
            ("A up ", "A up"),
            ("A", "A up"),
            ("took  ms", "took # ms"),
            ("took 1 s", "took # ms"),
        ] {
            assert_eq!(of(line, pattern), None, "{line}");
        }
        let a = "A up, 2 repeats: after 5 ms, then 3 to 9 ms, 4 on average";
        let pattern = "A up, 2 repeats: after # ms, then # to # ms, # on average";
        let seen = |line: &str| {
            format!("u\nuser:4: virtio-input: ready: a keyboard\nuser:5: test-input: {line}\n")
        };
        assert_eq!(shown(&seen(a), &[pattern]), Ok(()));
        assert!(shown(&seen(a), &[]).is_err());
        assert!(shown(&seen(a), &[pattern, "B up"]).is_err());
        let bad = a.replace("4 on", "10 on");
        assert!(shown(&seen(&bad), &[pattern]).is_err());
    }

    #[test]
    fn the_rows_of_the_screen_go_round() {
        let rows = |list: &[&str]| -> Vec<String> {
            let head = ["ASPIS", HEAD, "", "", ""];
            head.iter().chain(list).map(|r| r.to_string()).collect()
        };
        let expect = ["b up, # ms", "c"];
        for good in [
            &["a", "b up, 7 ms", "c", ""][..],
            &["b up, 12", "ms", "c", ""],
            &["c", "", "a", "b up, 7 ms"],
            &["", "a", "b up, 7 ms", "c"],
        ] {
            assert_eq!(in_rows(&rows(good), &expect), Ok(()));
        }
        for bad in [
            &["a", "b up, 7 ms", "c", "a"][..],
            &["c", "", "a", "a"],
            &["a", "b up, 7 ms", "", ""],
            &[],
        ] {
            assert!(in_rows(&rows(bad), &expect).is_err(), "{bad:?}");
        }
        assert!(in_rows(&["c".into(), String::new()], &["c"]).is_err());
        // The program has the same words at the top.
        let source = include_str!("../../programs/test-input/src/paper.rs");
        assert!(source.contains(&format!("\"{HEAD}\"")));
    }

    #[test]
    fn a_driver_that_says_more_is_found() {
        assert_eq!(driver_says_little(SEEN), Ok(()));
        for bad in ["the key 4", "ready: a keyboard, 3 keys", "read: a keyboard"] {
            let seen = format!("{SEEN}user:4: virtio-input: {bad}\n");
            assert!(driver_says_little(&seen).is_err(), "{bad}");
        }
        assert!(driver_says_little("").is_err());
        // Its own source has each of them.
        let source = include_str!("../../programs/virtio-input/src/main.rs");
        for says in DRIVER_SAYS {
            assert!(source.contains(&format!("\"{says}\"")), "{says}");
        }
    }

    #[test]
    fn a_passphrase_in_the_log_is_found() {
        let phrase = "quince harbor otter";
        let good = "user:4: a: the pad had 19 letters\nboot 20 24 12 17\n";
        assert_eq!(is_said_nowhere(good, phrase), Ok(()));
        for bad in [
            "user:4: a: quince",
            "x HARBOR",
            "user:4: a: 20 24 12 17",
            "user:4: a: 0x14, 0x18, 0x0c, 0x11",
            "user:4: a: 14 18 0c 11",
            "user:4: a: down 0x00070014\nuser:4: a: down 0x00070018\n\
             user:4: a: down 0x0007000c\nuser:4: a: down 0x00070011",
        ] {
            assert!(is_said_nowhere(bad, phrase).is_err(), "{bad}");
        }
    }

    /// The programs have the planted key and letters in each form that is
    /// looked for.
    #[test]
    fn what_is_planted_is_the_programs() {
        for source in [
            include_str!("../../programs/test-input/src/main.rs"),
            include_str!("../../programs/test-screen/src/ears.rs"),
            include_str!("../../programs/dm/src/planted.rs"),
        ] {
            for form in forms(&PLANTED) {
                let octets: Vec<String> = form.iter().map(|o| format!("{o:#04x}")).collect();
                let octets = octets.join(", ");
                assert!(source.contains(&octets), "{octets}");
            }
            assert!(source.contains(&format!("b\"{PLANTED_ROW}\"")));
            let chars: Vec<String> = PLANTED_ROW.chars().map(|c| format!("'{c}'")).collect();
            assert!(source.contains(&chars.join(", ")));
        }
    }

    #[test]
    fn a_typed_key_in_the_memory_is_found() {
        let dir = std::env::temp_dir().join(format!("aspis-typed-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let [before, after] = ["before", "after"].map(|n| dir.join(n));
        let planted = || [forms(&PLANTED).concat(), rows(PLANTED_ROW).concat()].concat();
        let check = |was: &[u8], is: &[u8]| {
            let write = |f: &Path, more: &[u8]| {
                let octets = [vec![0; 100], planted(), more.to_vec(), vec![0; 9]].concat();
                fs::write(f, octets).unwrap();
            };
            write(&before, was);
            write(&after, is);
            not_in_memory(&before, std::slice::from_ref(&after))
        };
        assert_eq!(check(&[], &[]), Ok(()));
        for form in TYPED.iter().flat_map(forms).chain(rows(TYPED_ROW)) {
            assert!(check(&[], &form).is_err(), "{form:?}");
            // What was there before is something else.
            assert_eq!(check(&form, &form), Ok(()));
        }
        // Without the planted key nothing was searched.
        fs::write(&before, [0; 64]).unwrap();
        fs::write(&after, [0; 64]).unwrap();
        assert!(not_in_memory(&before, std::slice::from_ref(&after)).is_err());
        assert!(!before.exists() && !after.exists());
        fs::remove_dir_all(dir).unwrap();
    }
}
