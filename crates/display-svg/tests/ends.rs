// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A client, or the window manager, ends after every step of a script in turn:
//! between two calls, two keys, or two messages of the halves. Neither a
//! surface, nor the focus, nor memory is left, nor a letter that waited. What
//! the others have goes on.

mod common;

use aspis_display_svg::{
    Kind, MANAGER, Mode, Point, ToDesk, ToStudio, Whose,
    limits::{EVENTS, MADE},
};
use aspis_interfaces::aspis::surface::v1::types::PointerAction;
use common::{DM, F12, NONE, Op, PIXEL, Reader, SMALL, World, rect, shows};

/// One thing that happens. A script is a list of them, and after each the
/// halves' messages go one step on.
#[derive(Clone, Copy, Debug)]
enum Step {
    Make(Kind),
    /// The root document shows all there is.
    Show,
    Press,
    FocusPad,
    FocusWindow,
    Lock,
    /// A key goes down and stays down.
    Down(u32),
    Up(u32),
    /// More than a queue takes.
    Flood,
    Click,
    Change,
    /// One that takes many frames to draw.
    Slow,
    Measure,
    Resize,
    Listen,
    Read,
    /// Until both halves have nothing left to do.
    Rest,
}

use Step::*;

const WHOLE: &[Step] = &[
    Make(Kind::Root),
    Make(Kind::Window),
    Make(Kind::Window),
    Listen,
    Change,
    Make(Kind::Pad),
    Show,
    Press,
    FocusPad,
    Down(1),
    Read,
    Down(2),
    Up(1),
    FocusWindow,
    Down(3),
    Click,
    Change,
    Read,
    Flood,
    Measure,
    Click,
    Resize,
    Listen,
    Down(4),
    Press,
    Down(5),
    Slow,
    FocusPad,
    Down(6),
];

const SLOW: &[Step] = &[
    Make(Kind::Pad),
    Make(Kind::Window),
    Listen,
    Slow,
    Measure,
    Make(Kind::Root),
    Show,
    Press,
    FocusPad,
    Lock,
    Press,
    FocusPad,
    Rest,
    FocusWindow,
    Slow,
    Resize,
    Click,
    Down(1),
    FocusPad,
    Read,
    Lock,
];

/// Who ends.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Who {
    /// The holder of the first window.
    Client,
    /// The first window, by the window manager.
    Closed,
    Pad,
    Root,
    Manager,
    /// A newer session takes over.
    Restart,
}

struct Stage {
    w: World,
    root: Option<u64>,
    windows: Vec<u64>,
    pad: Option<u64>,
    readers: Vec<Reader>,
    now: u64,
}

impl Stage {
    /// What isn't possible at some point is refused, and nothing happens.
    fn step(&mut self, s: Step) {
        self.now += 1_000_000_000;
        let first = self.windows.first().copied();
        let badge = DM.badge;
        let w = &mut self.w;
        match s {
            Make(kind) => {
                let client = if kind == Kind::Window { 1 } else { MANAGER };
                let made = w.desk.create(badge, client, Some(kind), SMALL).ok();
                match kind {
                    Kind::Root => self.root = made,
                    Kind::Pad => self.pad = made,
                    _ => self.windows.extend(made),
                }
            }
            Show => {
                let all = self.windows.iter().chain(&self.pad).enumerate();
                let ops: Vec<_> = all
                    .map(|(i, s)| Op::Create(i as u32, shows(*s, 100 * i as i32, 0)))
                    .collect();
                self.change(self.root, &ops);
            }
            Press => {
                w.down(F12, "");
                w.types("secret");
                w.up(F12);
            }
            FocusPad => {
                let _ = w.desk.focus(badge, self.pad);
            }
            FocusWindow => {
                let _ = w.desk.focus(badge, first);
            }
            Lock => {
                let _ = w.desk.lock(badge);
            }
            Down(n) => w.down(n, "k"),
            Up(n) => w.up(n),
            Flood => w.types(&"f".repeat(EVENTS)),
            Click => w.desk.point(Point {
                action: PointerAction::DOWN,
                x: 5 * PIXEL,
                y: PIXEL,
                button: 1,
                wheel: 0,
                modifiers: NONE,
            }),
            Change => self.change(first, &[Op::Create(self.now as u32, rect(5, 100))]),
            Slow => {
                let slow = [Op::Create(self.now as u32, rect(5, 30_000))];
                self.change(first, &slow);
                self.change(self.pad, &slow);
            }
            Measure => {
                if let Some(s) = first {
                    let _ = w.desk.measure(self.now, s, 1, 0, "text", None);
                }
            }
            Resize => {
                let size = aspis_display_svg::Size {
                    width: 90,
                    height: 1 + (self.now % 999) as u32,
                };
                for s in [first, self.pad, self.root].into_iter().flatten() {
                    let _ = w.desk.resize(badge, s, size);
                }
            }
            Rest => w.rest(),
            Listen => {
                let all = self.windows.iter().chain(&self.pad);
                let all: Vec<_> = all.copied().collect();
                let open = |s| Reader::open(&mut w.desk, Whose::Surface(s), None);
                self.readers.extend(all.into_iter().filter_map(open));
            }
            Read => {
                for r in &mut self.readers {
                    r.pull(&mut w.desk, 3);
                }
            }
        }
    }

    fn change(&mut self, surface: Option<u64>, ops: &[Op]) {
        if let Some(s) = surface
            && let Ok(d) = self.w.desk.describe(s)
        {
            let octets = common::batch(ops);
            let _ = self.w.desk.change(self.now, s, d.last_change + 1, &octets);
        }
    }

    /// One message goes each way, and the studio does one piece of work.
    fn carry(&mut self, kind: usize) {
        let w = &mut self.w;
        match kind {
            0 => {
                if let Some(m) = w.desk.next_message() {
                    w.studio.take(m, &mut w.pictures);
                }
            }
            1 => {
                w.studio.turn(&mut w.pictures);
                w.studio.presented();
            }
            _ => {
                if let Some(m) = w.studio.next_message() {
                    w.desk.take(m);
                }
            }
        }
    }

    /// Runs so many small steps of a script. False once it is over.
    fn run(script: &[Step], small: usize) -> (Stage, bool) {
        let mut s = Stage {
            w: World::locked(),
            root: None,
            windows: vec![],
            pad: None,
            readers: vec![],
            now: 0,
        };
        for i in 0..small {
            let Some(step) = script.get(i / GRAIN) else {
                return (s, false);
            };
            match i % GRAIN {
                0 => s.step(*step),
                k => s.carry((k - 1) % 3),
            }
        }
        (s, true)
    }

    /// Ends it, and returns which surfaces went.
    fn end(&mut self, who: Who) -> Vec<u64> {
        let first = self.windows.first().copied();
        let desk = &mut self.w.desk;
        let before: Vec<_> = desk.surfaces().collect();
        let one = match who {
            Who::Client | Who::Closed => first,
            Who::Pad => self.pad,
            Who::Root => self.root,
            Who::Manager | Who::Restart => None,
        };
        match who {
            Who::Client | Who::Pad | Who::Root => desk.settle(|_| true, |s| Some(s) != one),
            Who::Closed => {
                if let Some(s) = one {
                    desk.close(DM.badge, s).unwrap();
                }
            }
            Who::Manager => desk.settle(|_| false, |_| true),
            Who::Restart => {
                let (badge, session) = (DM.badge + 1, DM.session + 1);
                let newer = aspis_display_svg::Owner {
                    badge,
                    session,
                    ..DM
                };
                desk.open(newer).unwrap();
            }
        }
        match who {
            Who::Manager | Who::Restart => before,
            _ => one.into_iter().collect(),
        }
    }
}

/// The small steps for each of a script: itself, and what goes on between the
/// halves meanwhile, twice.
const GRAIN: usize = 7;

fn after_every_step(script: &[Step], who: Who) {
    // How often it ended in each mode, so that none is left out.
    let mut modes = [0; 5];
    for small in 0.. {
        let (mut s, more) = Stage::run(script, small);
        if !more {
            break;
        }
        let was = s.w.desk.mode();
        modes[match was {
            Mode::Locked => 0,
            Mode::Pressed => 1,
            Mode::Waiting { .. } => 2,
            Mode::Entry { .. } => 3,
            Mode::Open => 4,
        }] += 1;
        let target = s.w.desk.target();
        let gone = s.end(who);
        let at = format!("{who:?} after {small}, {was:?}");

        // At once: no surface, no focus, no letter.
        let there: Vec<_> = s.w.desk.surfaces().collect();
        assert!(gone.iter().all(|g| !there.contains(g)), "{at}");
        let now = s.w.desk.target();
        assert!(now.is_none_or(|t| there.contains(&t)), "{at}");
        // Whoever else had the focus still has it.
        if target.is_some_and(|t| there.contains(&t)) {
            assert_eq!(now, target, "{at}");
        }
        let left = s.w.desk.remains();
        assert!(
            left.iter().all(|(n, ..)| *n == 0 || there.contains(n)),
            "{at}"
        );
        if matches!(who, Who::Manager | Who::Restart) {
            assert_eq!((s.w.desk.mode(), there.len()), (Mode::Locked, 0), "{at}");
            assert_eq!(left, [], "{at}");
        }
        if who == Who::Pad && gone.iter().any(|g| Some(*g) == target) {
            assert_eq!(s.w.desk.mode(), Mode::Locked, "{at}");
        }

        // What the studio still says of it changes nothing.
        for surface in gone.iter().copied() {
            for epoch in 0..60 {
                s.w.desk.take(ToDesk::PadShown { surface, epoch });
            }
            s.w.desk.take(ToDesk::Placed {
                surface,
                placed: true,
            });
        }
        assert_eq!(s.w.desk.target(), now, "{at}");

        // The rest of the script goes on without it.
        for step in script.iter().skip(small / GRAIN + 1) {
            s.step(*step);
            for k in 0..GRAIN - 1 {
                s.carry(k % 3);
            }
        }
        for r in &mut s.readers {
            r.read(&mut s.w.desk);
        }
        for r in &s.readers {
            s.w.desk.ended(r.cookie);
        }
        drain(&mut s.w);
        s.w.rest();
        for g in &gone {
            assert!(s.w.studio.document(*g).is_none(), "{at}");
        }

        // In the end nothing is left of anything, and every place is free.
        let newest = aspis_display_svg::Owner {
            badge: 99,
            session: 99,
            ..DM
        };
        s.w.desk.open(newest).unwrap();
        drain(&mut s.w);
        s.w.rest();
        assert_eq!(s.w.studio.octets(), 0, "{at}");
        assert_eq!(s.w.desk.remains(), [], "{at}");
        for _ in 0..MADE {
            let made = s.w.desk.create(99, 1, Some(Kind::Window), SMALL);
            assert!(made.is_ok(), "{at}");
        }
    }
    println!("{who:?}: {modes:?}");
    assert!(modes.iter().all(|n| *n > 0), "{who:?}: {modes:?}");
}

/// What the program does after a message, until both halves are quiet.
fn drain(w: &mut World) {
    while w.desk.next_ended().is_some() {}
    while let Some(m) = w.desk.next_message() {
        let last = matches!(m, ToStudio::Close { .. });
        w.studio.take(m, &mut w.pictures);
        if last {
            while let Some(m) = w.studio.next_message() {
                w.desk.take(m);
            }
        }
    }
    while let Some(m) = w.studio.next_message() {
        w.desk.take(m);
    }
}

#[test]
fn a_client_ends_after_every_step() {
    after_every_step(WHOLE, Who::Client);
    after_every_step(SLOW, Who::Client);
}

#[test]
fn a_window_is_closed_after_every_step() {
    after_every_step(WHOLE, Who::Closed);
    after_every_step(SLOW, Who::Closed);
}

#[test]
fn the_pad_ends_after_every_step() {
    after_every_step(WHOLE, Who::Pad);
    after_every_step(SLOW, Who::Pad);
}

#[test]
fn the_root_ends_after_every_step() {
    after_every_step(WHOLE, Who::Root);
    after_every_step(SLOW, Who::Root);
}

#[test]
fn the_window_manager_ends_after_every_step() {
    after_every_step(WHOLE, Who::Manager);
    after_every_step(SLOW, Who::Manager);
}

#[test]
fn a_newer_window_manager_takes_over_after_every_step() {
    after_every_step(WHOLE, Who::Restart);
    after_every_step(SLOW, Who::Restart);
}
