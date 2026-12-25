// SPDX-FileCopyrightText: 2026 Nicole Roy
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

/// Each form that one event of a key has on its way: virtio's, that of a call's
/// message, and what a program has it as, whose fields the compiler orders.
fn forms(key: &Key) -> [Vec<u8>; 4] {
    let Key(code, usage) = *key;
    [
        vec![1, 0, code, 0, 1, 0, 0, 0],
        vec![0, 7, 0, usage, 0, 0, 0, 1],
        vec![1, 0, 0, 0, 7, 0, usage, 0],
        vec![7, 0, usage, 0, 1, 0, 0, 0],
    ]
}

const FORMS: [&str; 4] = [
    "a key in the device's form",
    "a key in a message's",
    "a key in a program's",
    "a key in a program's other",
];

/// What was found, each with its place.
type Places = BTreeSet<(&'static str, u64)>;

/// Where a memory has the presses of these keys, and how often the planted one.
fn find(memory: &Path, keys: &[Key]) -> Result<(Places, usize), String> {
    let of = |e: std::io::Error| format!("{}: {e}", memory.display());
    let look = |keys: &[Key]| {
        let mut secrets = Secrets::new();
        for key in keys {
            for (what, octets) in FORMS.into_iter().zip(forms(key)) {
                secrets.whole(what, octets);
            }
        }
        secrets.find(fs::File::open(memory)?)
    };
    let planted = look(&[PLANTED]).map_err(of)?;
    let kinds: BTreeSet<&str> = planted.iter().map(|(what, _)| *what).collect();
    if kinds.len() != FORMS.len() {
        return Err(format!(
            "only {kinds:?} of the planted key is in {}, so the search is no good",
            memory.display()
        ));
    }
    let found = look(keys).map_err(of)?;
    Ok((found.into_iter().collect(), planted.len()))
}

/// The keys of `aspen`, `4` and `kp_multiply`, which the row types. `i` isn't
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

/// Whether none of the memories `after` has a press of the keys that the memory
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

fn compare(before: &Path, after: &Path) -> Result<(), String> {
    let (was, _) = find(before, &TYPED)?;
    let (is, planted) = find(after, &TYPED)?;
    eprintln!(
        "xtask: {}: the planted key {planted} times, and {} places that look like one of the \
         typed keys, {} of them from before",
        after.display(),
        is.len(),
        is.intersection(&was).count(),
    );
    let new: Vec<_> = is.difference(&was).collect();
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

    /// The program has the planted key in each form that is looked for.
    #[test]
    fn the_planted_key_is_the_programs() {
        let source = include_str!("../../programs/test-input/src/main.rs");
        for form in forms(&PLANTED) {
            let octets: Vec<String> = form.iter().map(|o| format!("{o:#04x}")).collect();
            let octets = octets.join(", ");
            assert!(source.contains(&octets), "{octets}");
        }
    }

    #[test]
    fn a_typed_key_in_the_memory_is_found() {
        let dir = std::env::temp_dir().join(format!("aspis-typed-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let [before, after] = ["before", "after"].map(|n| dir.join(n));
        let planted = || forms(&PLANTED).concat();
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
        for form in TYPED.iter().flat_map(forms) {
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
