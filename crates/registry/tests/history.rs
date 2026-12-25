// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The memory of a node's keys (ADR 0095, rule 11): every order of six
//! requests by two machines against a second table, written from the record's
//! text, and the cases that the text names, by hand.

use aspis_registry::{
    history::{Asked, History, KeyHash, MAX_KEYS, ResumeError, Suspension, Verdict, Warning},
    request::Address,
};
use aspis_x509::UnixTime;

/// 2027-01-01, midnight.
const NOW: i64 = 1_798_761_600;
const HOUR: i64 = 3_600;
const DAY: i64 = 24 * HOUR;
/// How long a key that was left counts as one.
const LEFT: i64 = 14 * DAY;

const FIRST: Verdict = Verdict::Issue { aside: None };

fn time(seconds: i64) -> UnixTime {
    UnixTime::new(seconds).unwrap()
}

fn key(n: u8) -> KeyHash {
    [n; 32]
}

fn aside(n: u8) -> Verdict {
    Verdict::Issue {
        aside: Some(key(n)),
    }
}

/// A request for the key `new`, `after` seconds after the start.
fn asked(new: u8, proved: Option<u8>, after: i64) -> Asked {
    Asked {
        new: key(new),
        proved: proved.map(key),
        boots: 5,
        address: Some(Address {
            ip: [new; 16],
            port: 1,
        }),
        now: time(NOW + after),
        in_force: true,
        known: true,
    }
}

/// A history, and what each request got.
struct Node(History);

impl Node {
    /// One that joined with the key 0.
    fn joined() -> Self {
        let mut node = Self(History::default());
        let join = Asked {
            known: false,
            in_force: false,
            ..asked(0, None, 0)
        };
        assert_eq!(node.ask(join), FIRST);
        assert_eq!((node.0.warning, node.0.returns), (Warning::default(), 0));
        node
    }

    /// One that renewed in order until `newest` was its newest key, an hour
    /// apart.
    fn renewed(newest: u8) -> Self {
        let mut node = Self::joined();
        for n in 1..=newest {
            let renewal = asked(n, Some(n - 1), i64::from(n) * HOUR);
            assert_eq!(node.ask(renewal), FIRST, "the renewal {n}");
        }
        node
    }

    fn ask(&mut self, asked: Asked) -> Verdict {
        let before = self.0.clone();
        let (next, verdict) = self.0.ask(&asked);
        assert_eq!(self.0, before);
        assert!(next.is_sound(), "{next:?}");
        self.0 = next;
        verdict
    }

    /// The keys that are remembered, and which of them were left.
    fn keys(&self) -> Vec<(u8, bool)> {
        let keys = self.0.keys.iter();
        keys.map(|known| (known.key[0], known.left.is_some()))
            .collect()
    }

    fn others(&self) -> Vec<u8> {
        self.0.others.iter().map(|other| other.key[0]).collect()
    }
}

// ---- Every order ---------------------------------------------------------------

/// What a machine does when it asks. The two start with one disk, on which is
/// the key 0.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Way {
    /// The real node proves the key that it has.
    RealHolds,
    /// Its disk was just restored, to what the copy was made from.
    RealRestored,
    /// The copy proves the key that it got last.
    CopyHolds,
    /// The one that was on the disk.
    CopyDisk,
    /// None.
    CopyNone,
    /// It names the newest one, which it saw, and can't prove it. The proofs
    /// of a request don't let that through, so it asks again without.
    CopyClaims,
}

const WAYS: [Way; 6] = [
    Way::RealHolds,
    Way::RealRestored,
    Way::CopyHolds,
    Way::CopyDisk,
    Way::CopyNone,
    Way::CopyClaims,
];

impl Way {
    fn is_real(self) -> bool {
        matches!(self, Self::RealHolds | Self::RealRestored)
    }
}

/// The table of the record's text, with every key that ever was. It forgets
/// none, since whether an old key is remembered makes no difference to it.
struct Text {
    newest: u8,
    /// The keys that were pushed aside, and when.
    left: Vec<(u8, i64)>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Says {
    Ordinary,
    Warned { left: u8 },
    BothRun,
    SixthLeft,
}

impl Text {
    fn ask(&mut self, new: u8, proved: Option<u8>, now: i64) -> Says {
        // "These for 14 days."
        self.left.retain(|(_, when)| now - when < 14 * DAY);
        // "The newest: ordinary."
        if proved == Some(self.newest) {
            self.newest = new;
            return Says::Ordinary;
        }
        // "One that was left: both are alive."
        if let Some(proved) = proved
            && self.left.iter().any(|(left, _)| *left == proved)
        {
            return Says::BothRun;
        }
        // "A sixth left key within 14 days suspends too."
        if self.left.len() == 5 {
            return Says::SixthLeft;
        }
        // "Any other: renewed, and a warning. The newest key until then is
        // remembered as left."
        let left = self.newest;
        self.left.push((left, now));
        self.newest = new;
        Says::Warned { left }
    }
}

/// Runs one order, with `gap` seconds between two requests. Says whether the
/// node was suspended.
fn run(order: &[Way], gap: i64) -> bool {
    let mut node = Node::joined();
    let mut text = Text {
        newest: 0,
        left: Vec::new(),
    };
    let (mut real, mut copy) = (0, 0);
    for (n, way) in (1u8..).zip(order) {
        let proved = match way {
            Way::RealHolds => Some(real),
            Way::CopyHolds => Some(copy),
            Way::RealRestored | Way::CopyDisk => Some(0),
            Way::CopyNone | Way::CopyClaims => None,
        };
        let after = i64::from(n) * gap;
        let boots = node.0.boots;
        let got = node.ask(asked(n, proved, after));
        let says = text.ask(n, proved, NOW + after);
        let odd = match proved {
            Some(_) => Warning::OTHER_KEY,
            None => Warning::NO_KEY,
        };
        let at = || format!("{order:?}, the request {n}");
        let (want, warned) = match says {
            Says::Ordinary => (FIRST, None),
            Says::Warned { left } => (aside(left), Some(odd)),
            Says::BothRun => (Verdict::Suspend(Suspension::TWO_MACHINES), Some(odd)),
            Says::SixthLeft => (Verdict::Suspend(Suspension::TOO_OFTEN), Some(odd)),
        };
        assert_eq!(got, want, "{}", at());
        let is_new = node.0.warned == Some(time(NOW + after));
        assert_eq!(is_new, warned.is_some(), "{}", at());
        assert!(warned.is_none_or(|odd| odd == node.0.warning), "{}", at());
        assert_eq!((node.0.boots, node.0.returns), (boots, 0));
        // What was left is remembered, whatever came since, and the newest.
        let keys = node.keys();
        let left = keys.iter().filter(|(_, left)| *left).map(|(key, _)| *key);
        assert!(left.eq(text.left.iter().map(|(key, _)| *key)), "{}", at());
        assert_eq!(keys.last(), Some(&(text.newest, false)), "{}", at());
        if let Verdict::Suspend(why) = got {
            assert_eq!(node.0.suspended, Some(why));
            // Neither gets anything from now on.
            for proved in [None, Some(real), Some(copy), Some(text.newest)] {
                let again = asked(100, proved, after + 1);
                assert_eq!(node.ask(again), Verdict::Suspended, "{}", at());
            }
            return true;
        }
        match way.is_real() {
            true => real = n,
            false => copy = n,
        }
    }
    false
}

/// All 46,656 orders of six requests.
fn orders() -> impl Iterator<Item = [Way; 6]> {
    (0..WAYS.len().pow(6)).map(|mut n| {
        [(); 6].map(|()| {
            let way = WAYS[n % WAYS.len()];
            n /= WAYS.len();
            way
        })
    })
}

/// **No order ends with both accepted** once the real node, which wasn't
/// restored in between, asked twice after the copy.
#[test]
fn every_order_of_six_requests() {
    let (mut all, mut both_went_on) = (0, 0);
    for order in orders() {
        let suspended = run(&order, HOUR);
        let after_the_copy = |two: &&[Way]| !two[0].is_real() && two[1].is_real();
        let times = order.windows(2).filter(after_the_copy).count();
        let was_restored = order.contains(&Way::RealRestored);
        if times >= 2 && !was_restored {
            assert!(suspended, "{order:?}");
        }
        all += 1;
        both_went_on += usize::from(!suspended && times > 0);
    }
    assert_eq!(all, 46_656);
    // The rest of them aren't all suspended, so the claim says something.
    assert!(both_went_on > 1_000, "{both_went_on}");
}

/// The same table while keys that were left are forgotten: the last request is
/// 24 days after the first one.
#[test]
fn every_order_over_weeks() {
    let suspended = orders().filter(|order| run(order, 4 * DAY)).count();
    assert!((1_000..45_000).contains(&suspended), "{suspended}");
}

/// Two machines that are restored all the time prove no key that was left. The
/// sixth one ends it.
#[test]
fn restored_again_and_again() {
    for ways in [
        [Way::RealRestored, Way::CopyDisk],
        [Way::RealRestored, Way::CopyNone],
    ] {
        let mut order = Vec::new();
        while !run(&order, HOUR) {
            order.push(ways[order.len() % 2]);
            assert!(order.len() <= 7, "{ways:?} never end");
        }
        assert_eq!(order.len(), 7, "{ways:?}");
    }
}

// ---- By hand -------------------------------------------------------------------

/// A backup of any age: the node comes back, and the machine that had the
/// newest key shows that it runs too.
#[test]
fn an_earlier_key_from_long_before() {
    for back in [1, 2, 3, 5] {
        let mut node = Node::renewed(5);
        assert_eq!(node.keys().len(), MAX_KEYS);
        let restored = asked(6, Some(5 - back), 6 * HOUR);
        assert_eq!(node.ask(restored), aside(5), "{back} renewals back");
        assert_eq!(node.0.warning, Warning::OTHER_KEY);
        assert_eq!(node.keys()[4..], [(5, true), (6, false)]);
        let mut alone = Node(node.0.clone());
        assert_eq!(alone.ask(asked(7, Some(6), 7 * HOUR)), FIRST);
        let both = Verdict::Suspend(Suspension::TWO_MACHINES);
        assert_eq!(node.ask(asked(7, Some(5), 7 * HOUR)), both);
        // Both keys are there for a person to see, and who asked last.
        let last = |n: usize| node.0.keys[n].asked;
        assert_eq!(last(4), time(NOW + 7 * HOUR));
        assert_eq!(last(5), time(NOW + 6 * HOUR));
        assert_eq!(node.0.keys[4].address.unwrap().ip, [7; 16]);
        assert!(node.others().is_empty());
    }
}

/// The seventh key back is forgotten. It counts as any other that isn't the
/// newest.
#[test]
fn a_key_that_fell_out() {
    let mut node = Node::renewed(6);
    assert_eq!(node.keys().first(), Some(&(1, false)));
    assert!(!node.0.knows(&key(0)));
    assert_eq!(node.ask(asked(7, Some(0), DAY)), aside(6));
    assert_eq!(node.0.warning, Warning::OTHER_KEY);
}

/// Whoever asks often pushes out no key that was left, and can't go on.
#[test]
fn a_sixth_key_that_was_left() {
    let mut node = Node::joined();
    for n in 1..=5 {
        let lost = asked(n, None, i64::from(n) * HOUR);
        assert_eq!(node.ask(lost), aside(n - 1));
        assert_eq!(node.0.warning, Warning::NO_KEY);
    }
    let left = [(0, true), (1, true), (2, true), (3, true), (4, true)];
    assert_eq!(node.keys()[..5], left);
    // Ordinary renewals don't push them out either.
    let mut on = Node(node.0.clone());
    for n in 6..20 {
        assert_eq!(on.ask(asked(n, Some(n - 1), 6 * HOUR)), FIRST);
        assert_eq!(on.keys()[..5], left);
    }
    // One that asks after the first was left for 14 days goes on.
    let first = HOUR;
    let mut late = Node(node.0.clone());
    assert_eq!(late.ask(asked(6, None, first + LEFT)), aside(5));
    let mut early = Node(node.0.clone());
    let often = Verdict::Suspend(Suspension::TOO_OFTEN);
    assert_eq!(early.ask(asked(6, None, first + LEFT - 1)), often);

    assert_eq!(node.ask(asked(6, None, DAY)), often);
    assert_eq!((node.keys().len(), node.others()), (6, vec![6]));
    // The machine still has the key that it wanted, so a person can choose it.
    node.0 = node.0.resume(&key(6)).unwrap();
    assert_eq!(
        (node.keys().last(), node.others()),
        (Some(&(6, false)), vec![])
    );
    let ended = |asked| Asked {
        in_force: false,
        ..asked
    };
    assert_eq!(node.ask(ended(asked(6, None, DAY))), FIRST);
    assert_eq!(node.ask(asked(7, Some(6), DAY)), FIRST);
}

/// A key counts as left for 14 days, and then as any other. If the clock goes
/// back it stays left.
#[test]
fn how_long_a_key_is_left() {
    let mut node = Node::joined();
    assert_eq!(node.ask(asked(1, None, 0)), aside(0));
    let both = Verdict::Suspend(Suspension::TWO_MACHINES);
    for (after, want) in [
        (LEFT - 1, both),
        (LEFT, aside(1)),
        (LEFT * 9, aside(1)),
        (-9 * LEFT, both),
    ] {
        let mut node = Node(node.0.clone());
        assert_eq!(node.ask(asked(2, Some(0), after)), want, "{after}");
    }
}

/// Two machines, with the keys 1 (left) and 2 (the newest).
fn two_machines() -> Node {
    let mut node = Node::renewed(1);
    assert_eq!(node.ask(asked(2, Some(0), DAY)), aside(1));
    let both = Verdict::Suspend(Suspension::TWO_MACHINES);
    assert_eq!(node.ask(asked(3, Some(1), DAY)), both);
    node
}

/// After `resume` only the newest key counts, for good.
#[test]
fn a_person_chooses() {
    for (chosen, lost) in [(1, 2), (2, 1)] {
        let mut node = two_machines();
        node.0 = node.0.resume(&key(chosen)).unwrap();
        assert!(node.0.is_sound());
        assert_eq!((node.0.bound, node.0.suspended), (true, None));
        assert_eq!(node.keys().last(), Some(&(chosen, false)));
        assert_eq!(node.keys().len(), 3);
        // The last two that aren't remembered as the node's.
        let mut others = Vec::new();
        for (what, proved, odd) in [
            ("none", None, Warning::NO_KEY),
            ("the other one", Some(lost), Warning::OTHER_KEY),
            ("an old one", Some(0), Warning::OTHER_KEY),
            ("one that nobody knows", Some(99), Warning::OTHER_KEY),
        ] {
            let before = node.keys();
            // Not even after any time.
            for (new, after) in [(50, 2 * DAY), (51, 90 * DAY)] {
                let got = node.ask(asked(new, proved, after));
                assert_eq!(got, Verdict::Refused, "{what}");
                assert_eq!(node.0.warning, Warning(odd.0 | Warning::REFUSED.0));
                assert_eq!(node.0.warned, Some(time(NOW + after)));
                // The key itself says who asked.
                match proved {
                    None => others.push(new),
                    // The one that asked longest ago went.
                    Some(99) => others = vec![51, 99],
                    Some(_) => {}
                }
                assert_eq!(
                    (node.keys(), node.others()),
                    (before.clone(), others.clone())
                );
            }
        }
        // The chosen one goes on, again and again.
        assert_eq!(node.ask(asked(60, Some(chosen), 91 * DAY)), FIRST);
        assert_eq!(node.ask(asked(61, Some(60), 94 * DAY)), FIRST);
        let refused = node.ask(asked(62, Some(60), 95 * DAY));
        assert_eq!((refused, node.0.bound), (Verdict::Refused, true));
        // It was restored after that. A person chooses the key that it has.
        node.0 = node.0.resume(&key(60)).unwrap();
        assert_eq!(node.ask(asked(62, Some(60), 95 * DAY)), FIRST);
        // One that nobody knew is a choice too.
        assert_eq!(node.ask(asked(63, Some(88), 96 * DAY)), Verdict::Refused);
        node.0 = node.0.resume(&key(88)).unwrap();
        assert!(node.0.is_sound());
        assert_eq!(node.ask(asked(63, Some(88), 96 * DAY)), FIRST);
    }
}

#[test]
fn a_choice_that_is_refused() {
    let node = Node::renewed(3);
    let not = Err(ResumeError::NotSuspended);
    assert_eq!(node.0.resume(&key(3)), not);
    let unknown = Err(ResumeError::UnknownKey);
    // The key 3 never had a certificate, and the machine proved another one.
    for n in [3, 99] {
        assert_eq!(two_machines().0.resume(&key(n)), unknown);
    }
}

/// An answer was lost, or the request that was kept is sent again.
#[test]
fn the_same_request_again() {
    let mut node = Node::renewed(3);
    let before = node.0.clone();
    let again = asked(3, Some(2), 3 * HOUR);
    assert_eq!(node.ask(again), Verdict::Same);
    assert_eq!(node.0, before);
    // Whatever it proves: the key is the newest one.
    for proved in [None, Some(0), Some(99)] {
        assert_eq!(node.ask(asked(3, proved, 4 * HOUR)), Verdict::Same);
    }
    assert_eq!(node.keys(), [0, 1, 2, 3].map(|n| (n, false)));
    assert_eq!(node.0.warned, None);
    // One for a key that the node had before gets nothing, and changes
    // nothing.
    let before = node.0.clone();
    for (new, proved) in [(2, Some(1)), (0, None), (1, Some(3))] {
        assert_eq!(node.ask(asked(new, proved, DAY)), Verdict::UsedKey);
        assert_eq!(node.0, before);
    }
    // Also if the node is bound to one, and the newest one's is there.
    let mut node = two_machines();
    node.0 = node.0.resume(&key(2)).unwrap();
    assert_eq!(node.ask(asked(1, None, DAY)), Verdict::UsedKey);
    assert_eq!(node.ask(asked(2, None, DAY)), Verdict::Same);
}

/// A certificate that ended, or was deleted from the tree, or whose CA was
/// replaced: the node comes back, and that is counted.
#[test]
fn a_node_that_comes_back() {
    let gone = |asked| Asked {
        in_force: false,
        ..asked
    };
    let mut node = Node::renewed(2);
    assert_eq!((node.0.returns, node.0.returned), (0, None));
    // With a new key, and with the one that it has.
    for (count, new, proved) in [(1, 3, Some(2)), (2, 3, Some(2)), (3, 3, None)] {
        let after = i64::from(count) * 30 * DAY;
        assert_eq!(node.ask(gone(asked(new, proved, after))), FIRST);
        let returned = Some(time(NOW + after));
        assert_eq!((node.0.returns, node.0.returned), (count, returned));
        assert_eq!(node.0.warned, None);
        assert_eq!(node.keys().len(), 4);
    }
    // One that was pushed aside, whose certificate is deleted.
    assert_eq!(node.ask(gone(asked(4, Some(0), 100 * DAY))), aside(3));
    assert_eq!((node.0.returns, node.0.warning), (4, Warning::OTHER_KEY));
}

/// A count of starts that went back is a warning alone.
#[test]
fn fewer_starts() {
    let mut node = Node::renewed(1);
    let boots = |asked, boots| Asked { boots, ..asked };
    assert_eq!(node.ask(boots(asked(2, Some(1), DAY), 9)), FIRST);
    assert_eq!((node.0.boots, node.0.warned), (9, None));
    assert_eq!(node.ask(boots(asked(3, Some(2), DAY), 8)), FIRST);
    assert_eq!((node.0.boots, node.0.warning), (8, Warning::FEWER_STARTS));
    assert_eq!(node.keys(), [0, 1, 2, 3].map(|n| (n, false)));
    // Once, and beside what else is odd.
    let later = |n| i64::from(n) * DAY;
    assert_eq!(node.ask(boots(asked(4, Some(3), later(4)), 8)), FIRST);
    assert_eq!(node.0.warned, Some(time(NOW + DAY)));
    assert_eq!(node.ask(boots(asked(5, None, later(5)), 2)), aside(4));
    let all = Warning(Warning::NO_KEY.0 | Warning::FEWER_STARTS.0);
    assert_eq!(node.0.warning, all);
}

/// What is worth storing of a machine that gets nothing: its own key says when
/// it was last heard. Two machines have a place each, whoever asks more.
#[test]
fn who_is_heard() {
    let mut node = two_machines();
    let at = |proved: u8, seconds: i64| asked(80, Some(proved), DAY + seconds);
    let mut heard = |proved, seconds| {
        let asked = at(proved, seconds);
        let is_news = node.0.is_news(&asked, Verdict::Suspended);
        if is_news {
            assert_eq!(node.ask(asked), Verdict::Suspended);
        }
        (is_news, node.others())
    };
    // The key 1 suspended the node a moment ago.
    assert_eq!(heard(1, 29), (false, vec![]));
    assert_eq!(heard(1, 30), (true, vec![]));
    // Two that nobody knew are heard at once, and each has 30 s.
    assert_eq!(heard(70, 31), (true, vec![70]));
    assert_eq!(heard(71, 32), (true, vec![70, 71]));
    assert_eq!(heard(70, 60), (false, vec![70, 71]));
    assert_eq!(heard(70, 61), (true, vec![70, 71]));
    // A third one waits for a place, and takes that of the longest silence.
    assert_eq!(heard(72, 61), (false, vec![70, 71]));
    assert_eq!(heard(72, 62), (true, vec![70, 72]));
    // The clock went back.
    assert_eq!(heard(70, -100), (true, vec![70, 72]));
    // The same certificate again: the new key counts, and not the one before.
    let node = Node::renewed(1);
    let again = |seconds| asked(1, Some(0), HOUR + seconds);
    assert!(!node.0.is_news(&again(29), Verdict::Same));
    assert!(node.0.is_news(&again(30), Verdict::Same));
}

/// The registry lost its store. The history begins anew, with a warning.
#[test]
fn a_history_that_was_lost() {
    for (proved, known, odd) in [
        (None, false, Warning::default()),
        (Some(8), true, Warning::OTHER_KEY),
        (None, true, Warning::NO_KEY),
        // The tree says that it never had one, and it proves one.
        (Some(8), false, Warning::OTHER_KEY),
    ] {
        let mut node = Node(History::default());
        let first = Asked {
            known,
            ..asked(9, proved, 0)
        };
        assert_eq!(node.ask(first), FIRST);
        assert_eq!(node.0.warning, odd, "{proved:?}, {known}");
        assert_eq!(node.keys(), [(9, false)]);
    }
    // A suspension is in the tree too, and stays. Whoever asks can be chosen.
    let mut node = Node(History {
        suspended: Some(Suspension::TWO_MACHINES),
        ..History::default()
    });
    assert!(node.0.is_sound());
    assert_eq!(node.ask(asked(9, Some(8), 0)), Verdict::Suspended);
    assert_eq!((node.keys(), node.others()), (vec![], vec![8]));
    node.0 = node.0.resume(&key(8)).unwrap();
    assert_eq!((node.keys(), node.others()), (vec![(8, false)], vec![]));
    assert_eq!(node.ask(asked(9, Some(8), 0)), FIRST);
    // The founding node's first certificate wasn't the registry's.
    let mut founding = Node(History::begun(key(0), time(NOW)));
    assert!(founding.0.is_sound());
    assert_eq!(founding.ask(asked(1, Some(0), 1)), FIRST);
    assert_eq!(founding.0.warned, None);
}
