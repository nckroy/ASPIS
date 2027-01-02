// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Seeded runs of a person, their programs and a Display SVG that refuses and
//! forgets. After each thing that happens all has to hold that
//! [`World::check`](world::World::check) looks at: every window is inside the
//! screen and below the bar, exactly one has the focus, and each document is
//! what a full redraw gives.
//!
//! One run has the model of the half that draws, for speed. A shorter one has
//! the real half, with its pictures.

mod common;
#[path = "common/font.rs"]
mod font;
#[path = "common/hand.rs"]
mod hand;
#[path = "common/stage.rs"]
mod stage;
#[path = "common/world.rs"]
mod world;

use aspis_display_svg::{Action, Mode as Keys, Size};
use aspis_dm::{
    limits::{PADS, WINDOWS},
    pads::{By, Mode},
    person::Up,
    windows::Holds,
};
use aspis_interfaces::aspis::surface::v1::types::PointerAction;
use common::{Reached, Rng, runs};
use hand::handles;
use stage::Stage;
use world::{DOWN, ENTER, ESCAPE, LEFT, PHRASE, RIGHT, TAB, UP, World, f};

const COMMANDS: &[&str] = &[
    "cp",
    "tn",
    "tlw",
    "wp",
    "wp -b",
    "wp -t",
    "wi",
    "wi -w",
    "wi -i",
    "wi -w pad0001",
    "wi -w console",
    "wi -w p",
    "wfull",
    "wh",
    "wh -on",
    "wh -off",
    "wc",
    "wc -q",
    "dq",
    "dr",
    "xc",
    "xd",
    "xp",
    "undo",
    "ag",
    "pp -1",
    "pp 1",
    "pv -3",
    "ph 5",
    "ph -5",
    "pt",
    "pb",
    "aa",
    "ap",
    "kd",
    "kd f5s wfull",
    "kd f12 wc",
    "kd f1 wc",
    "kd f14 'wi -w'",
    "help",
    "help wp",
    "help keys",
    "wge",
    "wme",
    "/a/",
    "\\a\\",
    "/nothing like it/",
    "nonsense",
    "tn;tn;wp",
];

const PLAIN: &[u32] = &[
    ENTER, ESCAPE, TAB, UP, DOWN, LEFT, RIGHT, 0x7_002a, 0x7_004a, 0x7_004b, 0x7_004d, 0x7_004e,
];

const TEXTS: &[&str] = &[
    "a",
    "e\u{301}\u{302}\u{303}",
    "x",
    " ",
    "漢",
    "é",
    "/",
    "~",
    "0",
];

struct Run {
    w: World,
    rng: Rng,
    programs: Vec<By>,
    sessions: u64,
    reached: Reached,
}

impl Run {
    fn size(&mut self) -> (i32, i32) {
        *self.rng.pick(&[
            (1024, 768),
            (640, 400),
            (800, 600),
            (1280, 720),
            (1280, 1024),
            (1920, 1200),
            (2560, 1440),
        ])
    }

    /// Any place on the screen, or just beside it, but mostly where a window
    /// has something.
    fn place(&mut self) -> (i32, i32) {
        let (wide, high) = self.w.dm.screen();
        let areas: Vec<_> = self.w.dm.windows().shown().map(|w| w.area).collect();
        if areas.is_empty() || self.rng.one_in(3) {
            let x = self.rng.below(wide as usize) as i32;
            return (x, self.rng.below(high as usize) as i32);
        }
        let area = *self.rng.pick(&areas);
        if self.rng.one_in(2) {
            return self.rng.pick(&handles(&area)).1;
        }
        let x = area.x + self.rng.below(area.wide as usize) as i32;
        (x, area.y + self.rng.below(area.high as usize) as i32)
    }

    fn modifiers(&mut self) -> u8 {
        match self.rng.below(4) {
            0 => self.rng.next() as u8,
            1 => 1,
            _ => 0,
        }
    }

    /// One thing. It may be one of several before dm has a turn.
    fn step(&mut self, real: bool) {
        let what = self.rng.below(100);
        let up = self.w.dm.person().up();
        match what {
            0..=19 => {
                let key = f(1 + self.rng.below(11) as u32);
                let modifiers = self.modifiers();
                self.w.down(key, modifiers, "");
                for _ in 0..self.rng.below(3) {
                    self.w.stage.key(key, Action::Repeat, modifiers, "");
                }
                if !self.rng.one_in(10) {
                    self.w.up(key);
                }
                self.reached.add("a function key");
            }
            20..=34 => {
                let text = *self.rng.pick(TEXTS);
                let modifiers = self.modifiers();
                self.w.down(0x7_0004, modifiers, text);
                self.w.up(0x7_0004);
                self.reached.add("a letter");
            }
            35..=44 => {
                let key = *self.rng.pick(PLAIN);
                let modifiers = self.modifiers();
                self.w.down(key, modifiers, "");
                self.w.up(key);
            }
            45..=59 => {
                let place = self.place();
                let action = *self.rng.pick(&[
                    PointerAction::DOWN,
                    PointerAction::DOWN,
                    PointerAction::UP,
                    PointerAction::MOVED,
                    PointerAction::WHEEL,
                ]);
                let wheel = match action {
                    PointerAction::WHEEL => self.rng.below(5) as i32 - 2,
                    _ => 0,
                };
                let button = match action {
                    PointerAction::DOWN | PointerAction::UP => {
                        *self.rng.pick(&[1, 1, 1, 1, 1, 2, 3])
                    }
                    _ => 0,
                };
                self.w.stage.button(action, place, button, wheel);
                self.reached.add("the pointer");
            }
            // From a press to its release, with other things in between now and
            // then.
            60..=64 if up == Up::Windows => {
                let place = self.place();
                self.w.stage.point(PointerAction::DOWN, place, 0);
                for _ in 0..1 + self.rng.below(4) {
                    if self.rng.one_in(2) {
                        self.w.rest();
                    }
                    let place = self.place();
                    self.w.stage.point(PointerAction::MOVED, place, 0);
                }
                self.w.rest();
                if self.w.dm.windows().hollow().is_some_and(|h| h.is_mouses()) {
                    self.reached.add("the mouse has a window");
                }
                if !self.rng.one_in(5) {
                    let place = self.place();
                    self.w.stage.point(PointerAction::UP, place, 0);
                }
            }
            65..=74 if up == Up::Windows => {
                let command = *self.rng.pick(COMMANDS);
                self.w.rest();
                self.w.tap(f(1), 0);
                if self.w.dm.is_in_line() {
                    self.w.types(command);
                    self.w.tap(ENTER, 0);
                    self.reached.add("a command");
                }
            }
            75..=84 => self.program(),
            85..=87 => {
                self.w.down(stage::F12, 0, "");
                self.w.up(stage::F12);
                self.reached.add(format!("F12 in {up:?}"));
            }
            88..=91 => {
                if self.w.answer(true) {
                    self.reached.add("the passphrase was right");
                }
            }
            92 => {
                self.w.answer(false);
            }
            93 => {
                self.w.lock();
                self.reached.add("lock");
            }
            94 if self.rng.one_in(6) => {
                self.w.log_out();
                self.reached.add("logout");
                // Those of the process manager are of that login, and go with it.
                let now = self.w.stage.now;
                for by in self
                    .programs
                    .extract_if(.., |by| by.program.is_multiple_of(2))
                {
                    self.w.pads.forget_program(now, by.program);
                }
            }
            95 if !real || self.rng.one_in(4) => {
                let (wide, high) = self.size();
                self.w.stage.desk.set_screen(Size {
                    width: wide as u32,
                    height: high as u32,
                });
                self.reached.add("another screen");
            }
            94 if self.rng.one_in(2) => {
                // Fonts come, change and go, and with them the cells.
                let which = self.rng.below(5);
                self.w.stage.fonts(font::set(which));
                self.reached.add("other fonts");
            }
            96 => {
                self.w.stage.refuse = 1 + self.rng.below(6) as u32;
                self.reached.add("refused");
            }
            97 => {
                let all: Vec<u64> = self.w.stage.desk.surfaces().collect();
                let surface = *self.rng.pick(&all);
                if self.w.stage.desk.console() != Some(surface) {
                    self.w.stage.desk.close(stage::DM, surface).unwrap();
                    self.w.hear(stage::Heard::Ended(surface));
                    self.reached.add("a surface ended");
                }
            }
            98 => self.w.hear(stage::Heard::Lost(None)),
            _ => self.w.stage.now += self.rng.below(2_000_000_000) as u64,
        }
    }

    fn program(&mut self) {
        let now = self.w.stage.now;
        if self.programs.is_empty() || self.rng.one_in(4) {
            self.sessions += 1;
            let program = 1 + self.rng.below(PADS) as u16;
            let by = By {
                program,
                session: self.sessions,
            };
            self.programs.retain(|p| p.program != program);
            self.w.pads.open(now, by, true).unwrap();
            if self.rng.one_in(3) {
                // Refused if no pad is free.
                let _ = self.w.pads.set_mode(by, Mode::Keys);
            }
            self.programs.push(by);
            return;
        }
        let by = *self.rng.pick(&self.programs);
        let title = *self
            .rng
            .pick(&["", "a title", "Passphrase:", "漢字 and more"]);
        match self.rng.below(8) {
            0 => {
                let _ = self.w.pads.set_title(by, title.as_bytes());
            }
            1 => {
                let _ = self.w.pads.set_prompt(by, title.as_bytes());
            }
            2 => {
                let mode = *self.rng.pick(&[Mode::Keys, Mode::Line]);
                let _ = self.w.pads.set_mode(by, mode);
            }
            3 => {
                // One of the root server's, or one of the process manager's.
                if by.program.is_multiple_of(2) {
                    let next = self.rng.one_in(2).then(|| self.rng.next() % 9_000_000_000);
                    self.w.pads.program_ended(now, by.program, None, next);
                    self.reached.add("the process manager said an end");
                } else {
                    self.w.pads.ended(now, by.program);
                }
                self.programs.retain(|p| *p != by);
            }
            4 => {
                for nth in 0..self.rng.below(200) {
                    self.w.write(by, &format!("{nth} of many"));
                }
            }
            // Each letter has more marks than anybody needs.
            5 => self
                .w
                .write(by, &"e\u{301}\u{302}\u{303}\u{304}".repeat(400)),
            _ => self.w.write(by, title),
        }
        assert_eq!(self.w.stage.now, now);
    }

    /// The keys that programs were given.
    fn read(&mut self) {
        for by in &self.programs {
            let mut after = 0;
            // A refusal says how far it is.
            if let Err(aspis_dm::pads::Refusal::WrongNumber { last }) =
                self.w.pads.keys(*by, u64::MAX)
            {
                after = last;
            }
            let Ok((_, keys)) = self.w.pads.keys(*by, after) else {
                continue;
            };
            for typed in keys {
                if let aspis_dm::typed::Typed::Key(key) = typed {
                    let id = key.usage & 0xffff;
                    assert_eq!(key.usage >> 16, 7);
                    let is_function = (0x3a..=0x45).contains(&id) || (0x68..=0x73).contains(&id);
                    assert!(!is_function, "a program got {id:#x}");
                    self.reached.add("a program read a key");
                }
            }
        }
    }

    fn check(&mut self) {
        self.w.check();
        self.read();
        let windows = self.w.dm.windows();
        assert!(windows.iter().len() <= WINDOWS);
        // Each pad has its window, and each window its pad.
        let mut pads: Vec<u32> = self.w.pads.iter().map(|p| p.number()).collect();
        let mut held: Vec<u32> = windows
            .iter()
            .filter_map(|w| match w.holds {
                Holds::Pad(pad) => Some(pad),
                Holds::Console => None,
            })
            .collect();
        pads.sort_unstable();
        held.sort_unstable();
        assert_eq!(pads, held);
        // No program's word is on a pad for passphrases.
        if self.w.dm.person().up() != Up::Windows {
            let seen = self.w.seen();
            assert!(!seen.contains("Passphrase:漢") && !seen.contains("of many"));
            assert!(seen.matches("Passphrase:").count() <= 1);
        }
        let hidden = windows.hidden().len();
        if windows.focus().is_none() && hidden > 0 {
            self.reached.add("all are hidden");
        }
        if windows.iter().len() == WINDOWS {
            self.reached.add("sixteen windows");
        }
        if self.w.dm.alarm().is_some() {
            self.reached.add("the alarm");
        }
        if windows.hollow().is_some() {
            self.reached.add("a hollow window");
        }
        if self.w.dm.asks() {
            self.reached.add("a question");
        }
        if self.w.dm.copied().text().len() > 1 {
            self.reached.add("something copied");
        }
        if matches!(self.w.stage.mode(), Keys::Entry { .. }) {
            self.reached.add("a pad for passphrases");
        }
    }
}

fn run(seed: u64, stage: Stage, steps: usize) -> Reached {
    let real = matches!(stage.half, stage::Half::Real(_));
    let mut world = World::new(stage);
    world.logs = seed.is_multiple_of(2);
    world.log_in();
    let mut run = Run {
        w: world,
        rng: Rng(seed),
        programs: Vec::new(),
        sessions: 1_000,
        reached: Reached::default(),
    };
    // Some begin with as many windows as there may be.
    while seed.is_multiple_of(4) && run.w.dm.windows().iter().len() < WINDOWS {
        run.w.tap(f(1), 1);
        run.check();
    }
    for _ in 0..steps {
        for _ in 0..1 + run.rng.below(3) {
            run.step(real);
            // dm may be slow, and Display SVG too.
            match run.rng.below(4) {
                0 => {
                    run.w.turn();
                }
                1 => run.w.stage.work(),
                _ => {}
            }
        }
        run.w.rest();
        run.check();
        // Somebody who wants to work on.
        if run.w.dm.person().up() != Up::Windows && run.rng.one_in(3) {
            run.w.f12();
            match run.w.dm.person().up() {
                Up::Choices => run.w.tap(ESCAPE, 0),
                up => {
                    if up == Up::LogIn {
                        run.w.types("ada");
                        run.w.tap(ENTER, 0);
                    }
                    run.w.types(PHRASE);
                    run.w.tap(ENTER, 0);
                    if run.w.answer(true) {
                        run.reached.add("the passphrase was right");
                    }
                }
            }
            run.check();
        }
    }
    run.reached
}

const ALL: &[&str] = &[
    "F12 in Choices",
    "F12 in Windows",
    "a command",
    "a function key",
    "a hollow window",
    "a letter",
    "a pad for passphrases",
    "a program read a key",
    "a question",
    "a surface ended",
    "all are hidden",
    "another screen",
    "lock",
    "logout",
    "other fonts",
    "refused",
    "sixteen windows",
    "something copied",
    "the alarm",
    "the mouse has a window",
    "the passphrase was right",
    "the pointer",
    "the process manager said an end",
];

/// With the model.
#[test]
fn all_holds_after_each_thing() {
    let mut reached = Reached::default();
    for seed in 0..runs(60) {
        reached.join(run(seed, Stage::small(1024, 768), 100));
    }
    reached.all(10, ALL);
}

/// With the real half that draws, whose pictures take most of the time.
#[test]
fn all_holds_with_the_real_display_svg() {
    let mut reached = Reached::default();
    for seed in 1_000..1_000 + runs(12) {
        reached.join(run(seed, Stage::real(640, 400), 60));
    }
    reached.all(
        1,
        &[
            "a command",
            "a surface ended",
            "the alarm",
            "F12 in Windows",
        ],
    );
}
