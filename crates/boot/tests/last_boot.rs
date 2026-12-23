// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the root server says of the boot before. `tests/reboots.rs` has the
//! counts.

use std::cell::RefCell;
use std::fmt;
use std::rc::Rc;

use aspis_boot::last_boot::*;
use aspis_boot::reboots::Reboots;
use aspis_panic_record::{
    Buffer, Counts, Memory, Owner, REGION_BYTES, Writer, counts, read, set_counts,
};

/// What happened, in order.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Did {
    Said(String),
    Stored(usize),
}
type Order = Rc<RefCell<Vec<Did>>>;

/// The region, which notes every store.
struct Region<'a>(Buffer<'a>, Order);

impl Memory for Region<'_> {
    fn load(&self, at: usize) -> u64 {
        self.0.load(at)
    }
    fn store(&mut self, at: usize, word: u64) {
        self.1.borrow_mut().push(Did::Stored(at));
        self.0.store(at, word);
    }
    fn order(&mut self) {}
}

/// A ring that takes a line every `every`th try, and a clock that has `waits`
/// waits.
struct Slow {
    every: u32,
    tries: u32,
    waits: u32,
    order: Order,
}

impl Ring for Slow {
    fn write(&mut self, line: fmt::Arguments<'_>) -> bool {
        self.tries += 1;
        let takes = self.tries.is_multiple_of(self.every);
        if takes {
            self.order.borrow_mut().push(Did::Said(line.to_string()));
        }
        takes
    }
    fn wait(&mut self) -> bool {
        self.waits = self.waits.saturating_sub(1);
        self.waits > 0
    }
}

const REPORT: [&str; 4] = [
    "KERNEL PANIC: a fault",
    "kernel build 0011",
    "backtrace, as offsets from the kernel's start:",
    "  #0  +0x0001a2c4 kernel_main+0x44",
];

fn leave(ram: &mut [u8], owner: Owner, lines: &[&str]) {
    let mut w = Writer::begin(Buffer(ram), owner);
    for l in lines {
        w.line(&[l]);
    }
    w.commit();
}

/// One boot's part, as the root server does it: what became of the report,
/// how many boots before didn't settle, what it said, and all it did.
fn boot(ram: &mut [u8], every: u32, waits: u32) -> (Told, u16, Vec<String>, Vec<Did>) {
    let order = Order::default();
    let mut ring = Slow {
        every,
        tries: 0,
        waits,
        order: order.clone(),
    };
    let mut region = Region(Buffer(ram), order.clone());
    let found = Reboots::begin(Some(&mut region), 0).found();
    let told = tell(&mut region, &mut ring, found != Counts::default());
    let did = order.borrow().clone();
    let said = |d: &Did| match d {
        Did::Said(l) => Some(l.clone()),
        Did::Stored(_) => None,
    };
    let said = did.iter().filter_map(said).collect();
    (told, found.failed, said, did)
}

fn all(lines: &[&str]) -> Vec<String> {
    lines.iter().map(|l| format!("last boot: {l}")).collect()
}

/// So many boots in a row, of either kind.
fn both(n: u16) -> Counts {
    Counts {
        failed: n,
        short: n,
    }
}

#[test]
fn a_boot_after_a_power_cut_says_nothing_and_counts_itself() {
    // Whatever the RAM holds.
    for octet in [0, 0xa5, 0xff] {
        let mut ram = vec![octet; REGION_BYTES];
        let (told, failed, said, _) = boot(&mut ram, 1, 9);
        let nothing = Told {
            report: Text::None,
            why: Text::None,
        };
        assert_eq!((told, failed, said.len()), (nothing, 0, 0));
        assert_eq!(counts(&Buffer(&mut ram)), Some(both(1)));
    }
}

/// The report is in the log exactly once, in order, however often the ring
/// refuses a line, and it is taken away after its last line, not before. The
/// boot is counted before its first.
#[test]
fn a_report_is_said_once_and_then_taken_away() {
    for every in [1, 2, 7] {
        let mut ram = vec![0; REGION_BYTES];
        leave(&mut ram, Owner::Kernel, &REPORT);
        let (told, _, said, did) = boot(&mut ram, every, 100);
        assert_eq!((told.report, told.why), (Text::Said, Text::None));
        assert_eq!(said, all(&REPORT));
        assert_eq!(did[0], Did::Stored(24));
        let first = did[1..].iter().position(|d| matches!(d, Did::Stored(_)));
        let last = did[1..].iter().rposition(|d| matches!(d, Did::Said(_)));
        assert!(first > last, "taken away before it was said: {did:?}");
        assert!(read(&Buffer(&mut ram), Owner::Kernel).is_err());

        // The next boot has nothing of it to say. Only that this one, which
        // nobody ended in order, is gone.
        let (told, failed, said, _) = boot(&mut ram, every, 100);
        assert_eq!((told.report, failed), (Text::None, 1));
        assert_eq!(said, ["last boot: ended without a word"]);
    }
}

/// A ring that doesn't take all of it in time: the report stays, and the next
/// boot says it from its first line.
#[test]
fn a_report_that_the_ring_refuses_is_kept() {
    let mut ram = vec![0; REGION_BYTES];
    leave(&mut ram, Owner::Kernel, &REPORT);
    // A ring that takes nothing, and one that takes the first two lines.
    for (every, waits, lines) in [(u32::MAX, 5, 0), (3, 5, 2)] {
        let (told, _, said, did) = boot(&mut ram, every, waits);
        assert_eq!(told.report, Text::Kept);
        assert_eq!(said, all(&REPORT[..lines]));
        // The counts are the only thing that changed.
        let stored: Vec<_> = did.iter().filter(|d| matches!(d, Did::Stored(_))).collect();
        assert_eq!(stored, [&Did::Stored(24)]);
        assert!(read(&Buffer(&mut ram), Owner::Kernel).is_ok());
    }
    let (told, failed, said, _) = boot(&mut ram, 1, 9);
    assert_eq!((told.report, failed), (Text::Said, 2));
    assert_eq!(said, all(&REPORT));
}

#[test]
fn the_root_servers_own_words_are_said_too() {
    let why = ["rebooted, storage ended 4 times in 60 s"];
    let mut ram = vec![0; REGION_BYTES];
    leave(&mut ram, Owner::RootServer, &why);
    set_counts(&mut Buffer(&mut ram), both(2));
    let (told, failed, said, _) = boot(&mut ram, 1, 9);
    let expected = Told {
        report: Text::None,
        why: Text::Said,
    };
    assert_eq!((told, failed, said), (expected, 2, all(&why)));
    assert_eq!(counts(&Buffer(&mut ram)), Some(both(3)));
    assert!(read(&Buffer(&mut ram), Owner::RootServer).is_err());

    // Both, the kernel's first.
    leave(&mut ram, Owner::RootServer, &why);
    leave(&mut ram, Owner::Kernel, &REPORT[..1]);
    let (_, _, said, _) = boot(&mut ram, 1, 9);
    assert_eq!(said, all(&[REPORT[0], why[0]]));
}

/// Any boot before that didn't end in order is one that ended without a word.
#[test]
fn a_boot_that_left_no_word_is_said_to_have_left_none() {
    let mut ram = vec![0; REGION_BYTES];
    for n in 0..5 {
        let (_, failed, said, _) = boot(&mut ram, 1, 9);
        assert_eq!((failed, said.len()), (n, usize::from(n > 0)));
    }
    // One that settled and was reset within a day, and one in order.
    let settled = Counts {
        failed: 0,
        short: 1,
    };
    for (before, said) in [(settled, 1), (both(0), 0)] {
        set_counts(&mut Buffer(&mut ram), before);
        assert_eq!(boot(&mut ram, 1, 9).2.len(), said);
    }
}

/// The longest report there can be takes no more tries than its lines and the
/// refusals between them: the wait is what bounds it.
#[test]
fn the_time_bounds_the_longest_report() {
    let mut ram = vec![0; REGION_BYTES];
    leave(&mut ram, Owner::Kernel, &["x"; 6_000]);
    let (told, _, said, _) = boot(&mut ram, 2, 50);
    assert_eq!((told.report, said.len()), (Text::Kept, 49));
    let (told, _, said, _) = boot(&mut ram, 2, u32::MAX);
    assert_eq!(told.report, Text::Said);
    assert!(said.len() > 6_000 - 50, "{}", said.len());
}
