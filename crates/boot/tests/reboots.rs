// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A node never restarts itself for ever (ADR 0082, rules 7 and 8): the
//! counts in the panic region, what limits a boot, and a model of many boots
//! over one region, which uses what the root server uses.

mod common;

use std::collections::BTreeMap;

use aspis_boot::last_boot::{Ring, tell};
use aspis_boot::plan::Line;
use aspis_boot::reboots::*;
use aspis_boot::settled::{SETTLES_MS, Settling};
use aspis_boot::shutdown::Reason;
use aspis_panic_record::{
    Buffer, Counts, Memory, Owner, REGION_BYTES, Writer, counts, read, set_counts,
};
use common::*;

/// The region, as the machine has it.
struct Ram {
    octets: Vec<u8>,
    /// It takes so many more stores, and then none: the machine stops in the
    /// middle, or its RAM is broken.
    stores: usize,
}

impl Ram {
    fn new(octet: u8) -> Ram {
        Ram {
            octets: vec![octet; REGION_BYTES],
            stores: usize::MAX,
        }
    }

    fn with(failed: u16, short: u16) -> Ram {
        let mut ram = Ram::new(0);
        set_counts(&mut ram, Counts { failed, short });
        ram
    }

    fn counts(&self) -> Option<(u16, u16)> {
        counts(self).map(|c| (c.failed, c.short))
    }

    /// What the root server left for the next boot to say.
    fn why(&self) -> Option<String> {
        let r = read(self, Owner::RootServer).ok()?;
        r.lines(self).next().map(|l| l.as_str().to_string())
    }
}

impl Memory for Ram {
    fn load(&self, at: usize) -> u64 {
        u64::from_le_bytes(self.octets[at..at + 8].try_into().unwrap())
    }
    fn store(&mut self, at: usize, word: u64) {
        if self.stores > 0 {
            self.stores -= 1;
            Buffer(&mut self.octets).store(at, word);
        }
    }
    fn order(&mut self) {}
}

const NONE: Option<&mut Ram> = None;

#[test]
fn a_count_at_its_limit_limits_the_boot() {
    for (failed, short, limit) in [
        (0, 0, None),
        (2, 9, None),
        (3, 3, Some(Limit::Failed(3))),
        (3, 10, Some(Limit::Failed(3))),
        (2, 10, Some(Limit::Short(10))),
        (0, 11, Some(Limit::Short(11))),
        (u16::MAX, u16::MAX, Some(Limit::Failed(u16::MAX))),
    ] {
        let mut ram = Ram::with(failed, short);
        let r = Reboots::begin(Some(&mut ram), 0);
        assert_eq!(r.limit(), limit, "{failed}, {short}");
        // Such a boot is counted too, so a person's reset doesn't free it.
        let more = |n: u16| n.saturating_add(1);
        assert_eq!(ram.counts(), Some((more(failed), more(short))));
    }
}

#[test]
fn a_node_that_can_not_count_is_limited() {
    assert_eq!(Reboots::begin(NONE, 0).limit(), Some(Limit::NoRegion));
    // RAM that takes no store, whatever it holds.
    for octet in [0, 0x5a, 0xff] {
        let mut ram = Ram::new(octet);
        ram.stores = 0;
        let mut r = Reboots::begin(Some(&mut ram), 0);
        assert_eq!(r.limit(), Some(Limit::NotKept));
        // For the whole boot.
        r.settled(Some(&mut ram));
        assert_eq!(r.due(DAY_MS, Some(&mut ram)), Some(Due::Day));
        assert_eq!(r.limit(), Some(Limit::NotKept));
    }
    // And RAM that stops taking them later.
    let mut ram = Ram::new(0);
    let mut r = Reboots::begin(Some(&mut ram), 0);
    assert_eq!(r.limit(), None);
    ram.stores = 0;
    r.settled(Some(&mut ram));
    assert_eq!(r.limit(), Some(Limit::NotKept));
}

/// Settling forgets one count, a day the other, and each frees a boot that
/// this count limits.
#[test]
fn a_limited_boot_that_goes_well_is_free_again() {
    let mut ram = Ram::with(3, 5);
    let mut r = Reboots::begin(Some(&mut ram), 7);
    assert_eq!(r.row(), Row::Failed(4));
    r.settled(Some(&mut ram));
    assert_eq!((r.limit(), ram.counts()), (None, Some((0, 6))));
    assert_eq!(r.row(), Row::Short(6));

    let mut ram = Ram::with(3, 10);
    let mut r = Reboots::begin(Some(&mut ram), 7);
    r.settled(Some(&mut ram));
    assert_eq!(
        (r.limit(), ram.counts()),
        (Some(Limit::Short(10)), Some((0, 11)))
    );
    assert_eq!(r.at(), Some(7 + DAY_MS));
    assert_eq!(r.due(6 + DAY_MS, Some(&mut ram)), None);
    assert_eq!(r.due(7 + DAY_MS, Some(&mut ram)), Some(Due::Day));
    assert_eq!((r.limit(), ram.counts()), (None, Some((0, 0))));
    assert_eq!((r.row(), r.at()), (Row::None, None));
    assert_eq!(r.due(9 + DAY_MS, Some(&mut ram)), None);
    // The next boot could not tell from the counts how this one ended.
    assert_eq!(ram.why().as_deref(), Some(SILENT));
}

/// One that would have rebooted stays limited, whatever comes, and says so
/// again and again.
#[test]
fn a_limited_boot_that_would_reboot_waits_for_a_person() {
    let mut ram = Ram::with(1, 10);
    let mut r = Reboots::begin(Some(&mut ram), 0);
    r.settled(Some(&mut ram));
    assert!(!r.waits());
    assert_eq!(r.reboot(1_000), Some(Limit::Short(10)));
    assert!(r.waits());
    let mut said = 0;
    let mut now = 1_000;
    while now < 2 * DAY_MS {
        now = r.at().unwrap();
        while let Some(due) = r.due(now, Some(&mut ram)) {
            assert_eq!(due, Due::Waits);
            said += 1;
        }
    }
    assert_eq!(said, 2 * DAY_MS / AGAIN_MS);
    assert_eq!(
        (r.limit(), ram.counts()),
        (Some(Limit::Short(10)), Some((0, 11)))
    );
    // Settling doesn't free it either.
    let mut ram = Ram::with(3, 0);
    let mut r = Reboots::begin(Some(&mut ram), 0);
    assert_eq!(r.reboot(5), Some(Limit::Failed(3)));
    r.settled(Some(&mut ram));
    assert_eq!(
        (r.limit(), ram.counts()),
        (Some(Limit::Failed(3)), Some((4, 1)))
    );
}

#[test]
fn a_shutdown_forgets_what_its_reason_says() {
    let left = "it left this";
    for (reason, counts, clears) in [
        (Reason::OPERATOR, (0, 0), true),
        (Reason::POWER_KEY, (0, 0), true),
        (Reason::UPDATE, (0, 9), true),
        (Reason::MACHINE_COPIED, (0, 9), true),
        (Reason::TEST, (0, 9), true),
        (Reason(200), (0, 9), true),
        (Reason::FAILURE, (2, 9), false),
    ] {
        let mut ram = Ram::with(2, 9);
        why(&mut ram, format_args!("{left}"));
        ends(&mut ram, reason);
        assert_eq!(ram.counts(), Some(counts), "{reason:?}");
        assert_eq!(ram.why().is_none(), clears, "{reason:?}");
    }
}

#[test]
fn the_lines_say_which_boot_of_a_row_it_is() {
    let mut ram = Ram::with(1, 1);
    let mut r = Reboots::begin(Some(&mut ram), 0);
    let row = r.row().to_string();
    assert_eq!(row, "this is boot 2 of 3 in a row that didn't settle");
    r.settled(Some(&mut ram));
    let row = r.row().to_string();
    assert_eq!(row, "this is boot 2 of 10 in a row that didn't last a day");
    let says = [
        Limit::NoRegion,
        Limit::NotKept,
        Limit::Failed(3),
        Limit::Short(10),
    ];
    assert_eq!(
        says.map(|l| l.to_string()),
        [
            "this node has no memory that keeps a count of its boots",
            "the count of this node's boots can't be kept",
            "3 boots in a row didn't settle",
            "10 boots in a row didn't last a day",
        ]
    );
}

// Many boots.

const SEEDS: u64 = 2_000;
const BOOTS: usize = 60;
const MINUTE: u64 = 60_000;

/// SplitMix64, which takes any seed.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let z = (self.0 ^ (self.0 >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        let z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

/// What goes wrong in a boot, or who ends it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Trouble {
    /// A critical entry can't be kept running: the plan wants a reboot.
    Fails,
    /// The root server or the kernel hangs.
    Hangs,
    /// The kernel panics.
    Panics,
    /// A person asks for a shutdown, for a reason.
    Asks(u8),
    /// Somebody else asks for one.
    Updates,
    /// A person resets the machine, or cuts the power for so short a time that
    /// the RAM keeps what it has.
    Resets,
    /// A power cut.
    Cut,
}

/// How a boot ended, for the model.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum End {
    /// The node restarted itself.
    Itself,
    Person,
}

/// A log that takes everything.
struct Log;

impl Ring for Log {
    fn write(&mut self, _: std::fmt::Arguments<'_>) -> bool {
        true
    }
    fn wait(&mut self) -> bool {
        unreachable!("it takes everything")
    }
}

/// One boot over the region: what the root server does, as `boot.rs` has it,
/// until it ends. `None` for the region of a machine that has none.
/// Returns how it ended, whether it was limited at its start, whether it had
/// settled, and how long it was up.
fn boot(ram: &mut Option<Ram>, rng: &mut Rng, trouble: Trouble, at: u64) -> (End, bool, bool, u64) {
    let m = manifest_of(vec![entry("a")]);
    let mut r = Reboots::begin(ram.as_mut(), 0);
    if let Some(ram) = ram {
        tell(ram, &mut Log, r.found() != Counts::default());
    }
    let limited = r.limit().is_some();
    let mut settling = Settling::new(&m, 1, 0);
    settling.line(0, &Line::Complete { entries: 1 });
    let mut settled = false;
    // The driver is up after some seconds.
    let arms_at = rng.below(20_000);
    let mut trouble = Some(trouble);
    let mut now = 0;
    loop {
        let next = [settling.at(), r.at(), trouble.map(|_| at)];
        now = next.into_iter().flatten().min().unwrap_or(now + DAY_MS);
        assert!(now < 40 * DAY_MS, "nothing ends it");
        if trouble.is_some() && now == at {
            let armed = now >= arms_at && r.limit().is_none();
            match trouble.take().unwrap() {
                Trouble::Fails => {
                    settling.line(now, &Line::Halted { entry: 0 });
                    if r.reboot(now).is_none() {
                        let ram = ram.as_mut().expect("a node without a region is limited");
                        // The reset may come in the middle of it: the thread
                        // that shuts down hung, and the watchdog did it.
                        if rng.below(4) == 0 {
                            ram.stores = rng.below(8) as usize;
                        }
                        why(ram, format_args!("rebooting: {}", r.row()));
                        ends(ram, Reason::FAILURE);
                        ram.stores = usize::MAX;
                        return (End::Itself, limited, settled, now);
                    }
                }
                Trouble::Panics => {
                    if let Some(ram) = ram {
                        let mut w = Writer::begin(&mut *ram, Owner::Kernel);
                        w.line(&["KERNEL PANIC: a fault"]);
                        w.commit();
                    }
                    let end = if armed { End::Itself } else { End::Person };
                    return (end, limited, settled, now);
                }
                Trouble::Hangs => {
                    let end = if armed { End::Itself } else { End::Person };
                    return (end, limited, settled, now);
                }
                Trouble::Asks(n) => {
                    let reasons = [Reason::OPERATOR, Reason::POWER_KEY];
                    if let Some(ram) = ram {
                        ends(ram, reasons[usize::from(n)]);
                    }
                    return (End::Person, limited, settled, now);
                }
                Trouble::Updates => {
                    if let Some(ram) = ram {
                        ends(ram, Reason::UPDATE);
                    }
                    return (End::Itself, limited, settled, now);
                }
                Trouble::Resets => return (End::Person, limited, settled, now),
                Trouble::Cut => {
                    if let Some(ram) = ram {
                        ram.octets.fill(rng.next() as u8);
                    }
                    return (End::Person, limited, settled, now);
                }
            }
            // It waits for a person, who comes some time.
            assert!(r.waits());
            let long = now + rng.below(3 * DAY_MS);
            while let Some(next) = r.at().filter(|&at| at <= long) {
                now = next;
                while r.due(now, ram.as_mut()).is_some() {}
                assert!(r.limit().is_some(), "it is free with the cause still there");
            }
            if let (Some(ram), true) = (ram, rng.below(2) == 0) {
                ends(ram, Reason::OPERATOR);
            }
            return (End::Person, limited, settled, long);
        }
        if settling.settles(now) {
            settled = true;
            r.settled(ram.as_mut());
        }
        while r.due(now, ram.as_mut()).is_some() {}
    }
}

/// However boots go wrong, the node restarts itself 3 times in a row at the
/// most without having settled, and 10 times without having been up for a day,
/// before a boot that doesn't: unless a person or a day comes between. An
/// `update`, which somebody with the right to ask for asks for, only counts as
/// a boot that didn't last a day.
#[test]
fn a_node_never_restarts_itself_for_ever() {
    let mut kinds: BTreeMap<String, u64> = BTreeMap::new();
    let mut count = |what: String| *kinds.entry(what).or_default() += 1;
    for seed in 0..SEEDS {
        let mut rng = Rng(seed);
        let mut ram = match rng.below(20) {
            0 => None,
            1 => Some(Ram {
                stores: 0,
                ..Ram::new(0)
            }),
            _ => Some(Ram::new(rng.next() as u8)),
        };
        let counts = ram.as_ref().is_some_and(|r| r.stores > 0);
        // What this node suffers from, and how long its boots last, mostly.
        let ills = [Trouble::Fails, Trouble::Hangs, Trouble::Panics];
        let ill = ills[rng.below(3) as usize];
        let longest = [MINUTE, 20 * MINUTE, DAY_MS, 3 * DAY_MS][rng.below(4) as usize];
        let mostly = 60 + rng.below(41);
        // The boots in a row that ended by the node's own doing.
        let (mut unsettled, mut short) = (0, 0);
        for _ in 0..BOOTS {
            let trouble = match rng.below(100) {
                n if n < mostly => ill,
                n => match n % 8 {
                    0 => Trouble::Fails,
                    1 => Trouble::Hangs,
                    2 => Trouble::Panics,
                    3 | 4 => Trouble::Asks((n % 2) as u8),
                    5 => Trouble::Updates,
                    6 => Trouble::Resets,
                    _ => Trouble::Cut,
                },
            };
            let at = 1 + rng.below(longest);
            let (end, limited, settled, up) = boot(&mut ram, &mut rng, trouble, at);
            if !limited {
                assert!(
                    counts && unsettled < MOST_FAILED && short < MOST_SHORT,
                    "seed {seed}: a boot may restart the node after {unsettled} that didn't \
                     settle and {short} of under a day"
                );
            } else if unsettled < MOST_FAILED && short < MOST_SHORT && counts {
                count("limited after a person's reset".into());
            }
            let by_itself = end == End::Itself;
            // A limited boot that went well may restart the node again.
            assert!(
                !(by_itself && limited && trouble != Trouble::Updates) || settled || up >= DAY_MS
            );
            count(format!("{trouble:?}, limited {limited}, {end:?}"));
            if !by_itself {
                (unsettled, short) = (0, 0);
                continue;
            }
            unsettled = if settled || trouble == Trouble::Updates {
                0
            } else {
                unsettled + 1
            };
            short = if up >= DAY_MS { 0 } else { short + 1 };
            assert!(
                unsettled <= MOST_FAILED && (short <= MOST_SHORT || trouble == Trouble::Updates)
            );
            if unsettled == MOST_FAILED {
                count("three that didn't settle".into());
            }
            if short == MOST_SHORT && settled {
                count("ten of under a day".into());
            }
        }
    }
    println!("{kinds:#?}");
    for what in [
        "three that didn't settle",
        "ten of under a day",
        "limited after a person's reset",
        "Fails, limited true, Person",
        "Hangs, limited true, Person",
        "Panics, limited true, Person",
        "Fails, limited true, Itself",
        "Hangs, limited false, Itself",
        "Panics, limited false, Itself",
        "Fails, limited false, Itself",
    ] {
        assert!(kinds.get(what).is_some_and(|&n| n > 15), "too few: {what}");
    }
}

/// A node that a person restarts every hour, and one that is well, are never
/// limited.
#[test]
fn a_node_that_is_well_is_never_limited() {
    for reason in [Reason::OPERATOR, Reason::POWER_KEY] {
        let mut ram = Ram::new(0);
        for _ in 0..50 {
            let r = Reboots::begin(Some(&mut ram), 0);
            assert_eq!(r.limit(), None);
            ends(&mut ram, reason);
        }
    }
    // It fails once in more than a day: it restarts each time.
    let mut ram = Ram::new(0);
    for _ in 0..50 {
        let mut r = Reboots::begin(Some(&mut ram), 0);
        assert_eq!(r.limit(), None);
        r.settled(Some(&mut ram));
        assert_eq!(r.due(DAY_MS, Some(&mut ram)), Some(Due::Day));
        assert_eq!(r.reboot(DAY_MS + 1), None);
    }
    const { assert!(SETTLES_MS < DAY_MS) }
}
