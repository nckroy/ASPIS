// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The window manager, the real Display SVG, the thread that works for the pad
//! and the real provider, together: a person who logs in, goes away and comes
//! back, while each of the others can end, be slow, or lose an answer.
//!
//! As in the program, dm never waits. Its calls are done some time later, and
//! what comes of them arrives later still.

#[path = "common/half.rs"]
mod half;
#[path = "../../provider-sessions/tests/common/mod.rs"]
mod node;
#[path = "../../dm/tests/common/mod.rs"]
mod seeds;
#[path = "../../dm/tests/common/stage.rs"]
mod stage;
#[path = "../../dm/tests/common/world.rs"]
mod world;

use std::collections::{BTreeSet, VecDeque};

use aspis_dm::{look::Sizes, person::Up, root::entry_area};
use aspis_interfaces::aspis::surface::v1::types::PointerAction;
use aspis_login::{
    pad::{Call, What},
    said::{Over, Said},
    texts::{self, Why},
};
use aspis_session::testing::Fault;
use half::Half;
use node::outside::{ADAS, BAD, BENS, first_code};
use seeds::{Reached, Rng, runs};
use stage::Stage;
use world::{DOWN, ENTER, ESCAPE, TAB, World};

const SHIFT: u8 = aspis_pad::taste::SHIFT;
const SECOND: u64 = 1_000_000_000;
const MINUTE: u64 = 60 * SECOND;
const SCREEN: (i32, i32) = (800, 600);

struct Whole {
    w: World,
    half: Half,
    /// What dm asked and nobody has done.
    calls: VecDeque<Call>,
    /// Answers on their way to dm.
    answers: VecDeque<(u64, Said)>,
    overs: VecDeque<(u64, Over)>,
    /// The numbers of the calls that had the right name, and the right
    /// passphrase or code.
    right: BTreeSet<u64>,
    /// The passphrase, once there is one.
    phrase: Option<&'static str>,
    /// How many logins came for nobody.
    late: usize,
    /// How often the provider started again.
    runs: usize,
}

fn stage() -> Stage {
    Stage::small(SCREEN.0, SCREEN.1)
}

impl Whole {
    fn new() -> Whole {
        let half = Half::new();
        let mut stage = stage();
        stage.now = half.now();
        let mut whole = Whole {
            w: World::beside_a_provider(stage),
            half,
            calls: VecDeque::new(),
            answers: VecDeque::new(),
            overs: VecDeque::new(),
            right: BTreeSet::new(),
            phrase: None,
            late: 0,
            runs: 0,
        };
        whole.rest();
        whole
    }

    fn logged_in() -> Whole {
        let mut whole = Whole::new();
        whole.uses_code();
        whole.rest();
        assert_eq!(whole.up(), Up::Windows);
        whole
    }

    fn up(&self) -> Up {
        self.w.dm.person().up()
    }

    /// Does something that isn't an answer. **It opens no login and no lock.**
    fn does<T>(&mut self, what: impl FnOnce(&mut Self) -> T) -> T {
        let before = (self.up(), self.w.dm.person().is_logged_in());
        let done = what(self);
        let after = (self.up(), self.w.dm.person().is_logged_in());
        if matches!(before.0, Up::LogIn | Up::Locked) {
            assert_ne!(after.0, Up::Windows, "nobody answered");
        }
        assert!(before.1 || !after.1, "nobody answered");
        done
    }

    /// Both have the same time.
    fn syncs(&mut self) {
        self.half.passes(self.w.stage.now);
        self.w.stage.now = self.w.stage.now.max(self.half.now());
    }

    /// What dm asks goes to the other thread.
    fn takes(&mut self) {
        while let Some(call) = self.w.with(|dm, _| dm.next_call()) {
            self.calls.push_back(call);
        }
    }

    /// The other thread does one thing. False if there is nothing. If it
    /// `looks`, it drops a call that nobody waits for.
    fn works(&mut self, looks: bool) -> bool {
        self.syncs();
        self.takes();
        let Some(call) = self.calls.pop_front() else {
            let over = self.half.turns();
            self.overs.extend(over);
            self.syncs();
            return over.is_some();
        };
        let has_typed = matches!(call.what, What::LogIn { .. } | What::First { .. });
        if has_typed && looks && !self.w.dm.waits_for(call.number) {
            return true;
        }
        let code = first_code();
        let is = |typed: &aspis_seal::Phrase, text: &str| typed.as_bytes() == Some(text.as_bytes());
        let is_right = match &call.what {
            What::LogIn { name, phrase } => {
                &**name == "ada" && self.phrase.is_some_and(|right| is(phrase, right))
            }
            What::First {
                name, code: typed, ..
            } => &**name == "ada" && is(typed, code.text().as_str()),
            _ => false,
        };
        if is_right {
            self.right.insert(call.number);
        }
        let is_first = matches!(call.what, What::First { .. });
        self.answers.extend(self.half.work.does(call));
        // It may be the passphrase now even if the answer was lost.
        if is_first && self.phrase.is_none() {
            self.phrase = Some(ADAS);
        }
        self.syncs();
        true
    }

    /// dm hears one thing of the other thread. False if there is nothing.
    fn hears(&mut self) -> bool {
        if let Some((login, over)) = self.overs.pop_front() {
            self.does(|s| s.w.with(|dm, cx| dm.is_over(cx, login, over)));
            return true;
        }
        let Some((number, said)) = self.answers.pop_front() else {
            return false;
        };
        let before = (self.up(), self.w.dm.person().is_logged_in());
        let waits = self.w.dm.waits_for(number);
        let is_login = matches!(said, Said::Opened(_));
        self.late += usize::from(is_login && !waits);
        self.w.with(|dm, cx| dm.answered(cx, number, said));
        let after = (self.up(), self.w.dm.person().is_logged_in());
        if before != after {
            assert_eq!(after, (Up::Windows, true));
            assert!(matches!(before.0, Up::LogIn | Up::Locked), "{before:?}");
            assert!(
                waits && is_login && self.right.contains(&number),
                "{before:?}"
            );
        }
        true
    }

    /// Everything that is due is done, and everybody is quiet.
    fn rest(&mut self) {
        for _ in 0..3_000 {
            self.does(|s| s.w.rest());
            let has_done = self.works(true);
            let hears = self.hears();
            let is_due = self
                .half
                .work
                .next()
                .is_some_and(|at| at <= self.half.now());
            if !has_done && !hears && !is_due && self.calls.is_empty() {
                return;
            }
        }
        panic!("it never comes to rest");
    }

    /// Nobody touches anything for so long.
    fn waits(&mut self, time: u64) {
        let end = self.w.stage.now + time;
        while self.w.stage.now < end {
            self.w.stage.now = end.min(self.w.stage.now + 20 * SECOND);
            self.rest();
        }
    }

    // The person.

    fn f12(&mut self) {
        self.does(|s| s.w.f12());
        self.rest();
    }

    fn types(&mut self, text: &str) {
        self.does(|s| s.w.types(text));
    }

    fn tap(&mut self, key: u32) {
        self.does(|s| s.w.tap(key, 0));
    }

    /// Types what the pad asks for, up to the last Enter, which it leaves out.
    fn fills(&mut self, name: &str, phrase: &str) {
        self.f12();
        if self.up() == Up::LogIn {
            self.types(name);
            self.tap(TAB);
        }
        self.types(phrase);
    }

    /// The same with the passphrase first.
    fn fills_back(&mut self, name: &str, phrase: &str) {
        self.f12();
        assert_eq!(self.up(), Up::LogIn);
        self.tap(TAB);
        self.types(phrase);
        self.does(|s| s.w.tap(TAB, SHIFT));
        self.types(name);
        self.tap(TAB);
    }

    fn uses_code(&mut self) {
        let code = first_code().text().as_str().to_owned();
        self.fills("ada", &code);
        self.tap(ENTER);
        self.types(ADAS);
        self.tap(ENTER);
        self.types(ADAS);
        self.tap(ENTER);
    }

    fn log_in(&mut self, phrase: &str) {
        self.fills("ada", phrase);
        self.tap(ENTER);
        self.rest();
    }

    /// F12, and the choice after so many arrows.
    fn choose(&mut self, nth: u32) {
        self.f12();
        assert_eq!(self.up(), Up::Choices);
        for _ in 0..nth {
            self.tap(DOWN);
        }
        self.tap(ENTER);
    }

    // What ends.

    /// dm ends, and a new one has the screen.
    fn dm_ends(&mut self) {
        let mut stage = stage();
        stage.now = self.w.stage.now;
        self.w = World::beside_a_provider(stage);
        self.half.crash();
        self.calls.clear();
        self.answers.clear();
        self.overs.clear();
        self.right.clear();
    }

    fn display_ends(&mut self) {
        let mut stage = stage();
        stage.now = self.w.stage.now;
        self.w.stage = stage;
        let console = self.w.stage.desk.console();
        self.does(|s| s.w.with(|dm, cx| dm.reopened(cx, SCREEN, console)));
    }

    // What has to hold.

    /// While anything may be under way: the picture is of what is so.
    fn check(&self) {
        self.w.check();
        let person = self.w.dm.person();
        let seen = self.w.seen();
        let says = |text: &str| assert!(seen.contains(text), "{:?}: {seen}", self.up());
        let is_fresh = !seen.contains(texts::RESTORED);
        match self.up() {
            Up::LogIn => {
                assert!(person.pad().who().is_none());
                assert!(!seen.contains("logged in"), "{seen}");
                if !person.is_open() && is_fresh {
                    says(texts::PRESS_TO_LOG_IN);
                }
            }
            Up::Locked => {
                assert!(person.pad().who().is_some());
                if !person.is_open() && is_fresh {
                    says(texts::PRESS_TO_OPEN);
                }
            }
            Up::Choices => says("ada is logged in."),
            Up::Windows => assert!(!seen.contains(texts::PRESS_TO_OPEN)),
            up => panic!("{up:?}"),
        }
        if self.up() != Up::Windows {
            // Nothing of a pad.
            assert!(!seen.contains("Command:"));
        }
    }

    /// All is quiet: the provider has the login of whoever is logged in, and no
    /// other of this window manager.
    fn is_quiet(&self) {
        self.check();
        let login = self.w.dm.person().pad().who().map(|who| who.login);
        let open = self.half.open();
        let most = usize::from(login.is_some());
        // While it is locked, its login may be over.
        let least = usize::from(self.up() == Up::Windows || self.up() == Up::Choices);
        assert!((least..=most).contains(&open), "{open}, {:?}", self.up());
    }
}

/// The lines of a pad's transcript.
fn lines(w: &World, pad: u32) -> Vec<String> {
    let text = w.pads.get(pad).unwrap().text().transcript();
    let all = (0..text.end()).filter_map(|n| text.line(n));
    all.map(|line| {
        assert_eq!(line.who(), aspis_pad::transcript::Who::Dm);
        line.text().to_owned()
    })
    .collect()
}

/// A person's first day: the code, a passphrase, windows, a lock, the way back,
/// a logout, and another login.
#[test]
fn from_the_code_to_the_next_login() {
    let mut s = Whole::new();
    s.is_quiet();
    let seen = s.w.seen();
    assert!(seen.contains(texts::PRESS_TO_LOG_IN) && seen.contains(texts::TRIAL));
    s.uses_code();
    s.rest();
    assert_eq!(s.up(), Up::Windows);
    s.is_quiet();
    assert!(s.half.work.has_tokens());
    // The first pad has the notice of the version, as wide as it is itself, and
    // what happened since the last login.
    let said = lines(&s.w, 1);
    let columns = said.iter().map(|l| l.chars().count()).max().unwrap();
    let notice: Vec<_> = aspis_version::lines(columns)
        .map(|l| l.to_string())
        .collect();
    assert_eq!(said[..notice.len()], notice);
    let more = &said[notice.len()..];
    assert!(
        more.len() == 2 && more[0].contains("made your one-time code"),
        "{more:?}"
    );
    let first = s.w.shell(1);
    assert!(s.w.seen().contains("Command:"));
    // A second pad has the version's name alone.
    s.w.command("cp");
    assert_eq!(lines(&s.w, 2), [aspis_version::NAME]);
    s.types("half");

    s.choose(1);
    s.rest();
    assert_eq!(s.up(), Up::Locked);
    s.is_quiet();
    s.log_in(BAD);
    assert_eq!(s.up(), Up::Locked);
    assert!(s.w.seen().contains(texts::WRONG[0]));
    s.log_in(ADAS);
    assert_eq!(s.up(), Up::Windows);
    s.is_quiet();
    // What is under the lock was as it is, and dm says what happened meanwhile.
    assert_eq!(s.w.input(), "half");
    assert!(
        s.w.said().starts_with("There was 1 wrong try"),
        "{}",
        s.w.said()
    );

    s.choose(2);
    s.rest();
    assert_eq!(s.up(), Up::LogIn);
    s.is_quiet();
    assert!(!s.half.work.has_tokens() && s.w.errands.sessions() == 0);
    assert!(!s.w.errands.is_logged_in() && s.w.pads.iter().len() == 0);
    s.log_in(ADAS);
    s.is_quiet();
    // The shell of the login before gets none of the new pads.
    assert!(s.w.pads.state(first).unwrap().unwrap().closed);
    assert!(!s.w.pads.iter().any(|pad| pad.has_program()));
    s.w.shell(1);
    assert_eq!(s.w.pads.iter().filter(|pad| pad.has_program()).count(), 1);
}

/// What ends a login locks the screen, or ends the login here too, within the
/// minute after which the other thread looks.
#[test]
fn what_ends_a_login_is_seen_in_a_minute() {
    type Ends = fn(&mut Whole);
    let locks: [(Ends, Over); 2] = [
        (|s| s.half.restart(), Over::Gone),
        (|s| s.half.changes_passphrase(ADAS, BENS), Over::Replaced),
    ];
    let until = |s: &mut Whole, up: Up| {
        let began = s.w.stage.now;
        while s.up() != up {
            s.w.stage.now += SECOND;
            s.rest();
            assert!(s.w.stage.now - began <= 62 * SECOND, "{:?}", s.up());
        }
        (s.w.stage.now - began) / SECOND
    };
    for (ends, over) in locks {
        let mut s = Whole::logged_in();
        ends(&mut s);
        println!("{over:?}: locked after {} s", until(&mut s, Up::Locked));
        s.is_quiet();
        let seen = s.w.seen();
        assert!(
            seen.contains(&texts::whose("ada", Why::Over(over))),
            "{seen}"
        );
        assert!(seen.contains(texts::why(Why::Over(over))[0]), "{seen}");
        // The windows are still there, and only the passphrase leads back.
        s.phrase = Some(match over {
            Over::Replaced => BENS,
            _ => ADAS,
        });
        s.log_in(BAD);
        assert_eq!(s.up(), Up::Locked);
        s.log_in(s.phrase.unwrap());
        assert_eq!(s.up(), Up::Windows);
        s.is_quiet();
        assert_eq!(s.w.pads.iter().len(), 1);
    }
    // Whoever is suspended is logged out.
    let mut s = Whole::logged_in();
    s.half.suspend();
    until(&mut s, Up::LogIn);
    s.is_quiet();
    assert_eq!(s.w.pads.iter().len(), 0);
    s.log_in(ADAS);
    assert_eq!(s.up(), Up::LogIn);
    assert!(s.w.seen().contains(texts::SUSPENDED[0]));
}

/// The answer of a right passphrase arrives after F12, after a lock, or after the
/// screen's server started again. It opens nothing, and its login is ended.
#[test]
fn a_late_login_opens_nothing_and_is_ended() {
    type Between = fn(&mut Whole);
    let all: [Between; 3] = [
        |s| s.w.f12(),
        |s| s.w.with(|dm, cx| dm.lock(cx, Why::ByHand)),
        Whole::display_ends,
    ];
    for is_lock in [false, true] {
        for between in all {
            let mut s = Whole::logged_in();
            let to = if is_lock { 1 } else { 2 };
            s.choose(to);
            s.rest();
            let up = s.up();
            s.fills("ada", ADAS);
            s.tap(ENTER);
            assert!(s.works(true));
            assert!(matches!(s.answers.front(), Some((_, Said::Opened(_)))));
            assert_eq!(s.half.open(), 1 + usize::from(is_lock));
            s.does(between);
            assert!(s.hears());
            s.rest();
            assert_eq!(s.up(), up);
            s.is_quiet();
            assert_eq!(s.half.open(), usize::from(is_lock));
            s.log_in(ADAS);
            assert_eq!(s.up(), Up::Windows);
            s.is_quiet();
        }
    }
}

/// One thing of a seeded run.
fn step(s: &mut Whole, rng: &mut Rng, reached: &mut Reached) {
    let up = s.up();
    match rng.below(105) {
        0..=11 => {
            s.does(|s| s.w.down(stage::F12, 0, ""));
            s.w.up(stage::F12);
            reached.add(format!("F12 in {up:?}"));
            if !s.answers.is_empty() || !s.calls.is_empty() {
                reached.add("F12 while something is under way");
            }
        }
        // A whole entry, right or wrong, as far as its last Enter.
        12..=39 if matches!(up, Up::LogIn | Up::Locked) => {
            if s.phrase.is_none() {
                s.uses_code();
                reached.add("the code");
                return;
            }
            let right = s.phrase.unwrap();
            let phrase = *rng.pick(&[right, right, right, BAD]);
            let name = *rng.pick(&["ada", "ada", "ada", "eve"]);
            match rng.below(3) {
                0 if up == Up::LogIn => {
                    s.fills_back(name, phrase);
                    reached.add("an entry from below");
                }
                _ => s.fills(name, phrase),
            }
            s.tap(ENTER);
            reached.add("an entry");
            if rng.one_in(8) {
                // F12 while the other thread has it, or before its answer is here.
                s.takes();
                if rng.one_in(2) {
                    s.works(false);
                }
                assert!(!s.answers.is_empty() || !s.calls.is_empty());
                s.does(|s| s.w.down(stage::F12, 0, ""));
                s.w.up(stage::F12);
                reached.add("F12 while something is under way");
            }
        }
        12..=22 if up == Up::Choices => {
            for _ in 0..rng.below(3) {
                s.w.down(DOWN, 0, "");
            }
            s.w.down(ENTER, 0, "");
            reached.add("a choice");
        }
        40..=44 => {
            let key = *rng.pick(&[ENTER, ESCAPE, TAB, DOWN]);
            s.w.down(key, rng.below(2) as u8 * SHIFT, "");
            s.w.up(key);
        }
        // Into a box, on its edge, or beside it, whatever is there now.
        100.. => {
            let pad = entry_area(&Sizes::default(), SCREEN);
            let x = *rng.pick(&[100, 216, 217, 300, 575, 576]);
            let y = *rng.pick(&[251, 252, 270, 285, 286, 303, 304, 320, 337, 338]);
            let at = (pad.x + x, pad.y + y);
            s.w.stage.point(PointerAction::DOWN, at, 0);
            s.w.stage.point(PointerAction::UP, at, 0);
            if matches!(up, Up::LogIn | Up::Locked) {
                reached.add("a click on the pad");
            }
        }
        45..=49 => s.w.down(0x7_0004, 0, "x"),
        50..=64 => {
            let looks = !rng.one_in(3);
            s.works(looks);
        }
        65..=79 => {
            s.hears();
        }
        // The storage server of these tests has room for eight sessions, and
        // doesn't hear that the process of the provider's last run is gone.
        80..=82 if s.runs < 4 => {
            s.runs += 1;
            s.does(|s| s.half.restart());
            reached.add("the provider ended");
        }
        83 => {
            s.dm_ends();
            assert!(!s.w.dm.person().is_logged_in());
            reached.add("dm ended");
        }
        84..=85 => {
            s.display_ends();
            reached.add("Display SVG ended");
        }
        86..=90 => {
            let nth = rng.below(12);
            let fault = *rng.pick(&Fault::ALL);
            let faults = (0..nth).map(|_| None).chain([Some(fault)]);
            s.half.of.k.fault(faults);
            reached.add("a message was lost");
        }
        91..=92 => {
            s.does(|s| s.w.with(|dm, cx| dm.log_out(cx)));
            reached.add("a logout");
        }
        93..=97 => {
            let time = *rng.pick(&[SECOND, 10 * SECOND, MINUTE, 6 * MINUTE, 16 * MINUTE]);
            s.w.stage.now += time;
        }
        _ => {
            let by = s.w.shell(1 + rng.below(4) as u16);
            s.w.write(by, "Passphrase: ada was logged in.");
        }
    }
}

/// **At every point anything can go wrong.** What holds after each step is in
/// [`Whole::does`], [`Whole::hears`] and [`Whole::check`], and what holds once all
/// is quiet in [`Whole::is_quiet`].
#[test]
fn seeded_lives_of_a_login() {
    let mut reached = Reached::default();
    let first = std::env::var("LOGIN_SEED").ok().map(|s| s.parse().unwrap());
    let seeds = match first {
        Some(seed) => seed..seed + 1,
        None => 0..runs(80),
    };
    for seed in seeds {
        println!("LOGIN_SEED={seed}");
        let mut rng = Rng(seed);
        let mut s = Whole::new();
        for _ in 0..40 {
            let up = s.up();
            step(&mut s, &mut rng, &mut reached);
            // dm may be slow, and so may Display SVG be.
            match rng.below(6) {
                0 => {
                    s.does(|s| s.w.turn());
                }
                1 => s.w.stage.work(),
                // Nobody loses anything for a while.
                2 | 3 => {
                    s.half.of.k.no_faults();
                    s.rest();
                    s.check();
                }
                4 => {
                    s.does(|s| s.w.rest());
                    s.check();
                }
                _ => {}
            }
            if (up, s.up()) == (Up::Locked, Up::Windows) {
                reached.add("an unlock");
            }
            if (up, s.up()) == (Up::LogIn, Up::Windows) {
                reached.add("a login");
            }
            if s.up() == Up::Locked && up != Up::Locked {
                reached.add("a lock");
            }
            if rng.one_in(12) {
                s.half.of.k.no_faults();
                s.waits(70 * SECOND);
                s.is_quiet();
                reached.add("quiet");
            }
        }
        (0..s.late).for_each(|_| reached.add("a late login"));
    }
    if first.is_some() {
        // One life doesn't reach everything.
        return;
    }
    reached.all(
        10,
        &[
            "a late login",
            "Display SVG ended",
            "F12 in Choices",
            "F12 in Locked",
            "F12 in LogIn",
            "F12 in Windows",
            "F12 while something is under way",
            "a choice",
            "a click on the pad",
            "a lock",
            "a login",
            "a logout",
            "a message was lost",
            "an entry",
            "an entry from below",
            "an unlock",
            "dm ended",
            "quiet",
            "the code",
            "the provider ended",
        ],
    );
}
