// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Who gets the keys: the focus, the reserved keys, and the attention key with
//! its pad, in every mode.

mod common;

use Told::{Attention, Down, Focus, Lost, Pointer, Reserved, Shown, Up, Visible};
use aspis_display_svg::{
    Action, Cursor, Desk, Key, Kind, Mode, NotDone, Point, Refusal, Size, ToDesk, ToStudio, Turn,
    Under,
    limits::{CHORDS, HELD, SECOND},
};
use aspis_interfaces::aspis::{
    screen::v1::types::{Chord, Layout, u1::Modifiers as Beside},
    surface::v1::types::{Modifiers, PointerAction},
};
use common::{DM, F1, F12, NONE, Op, PIXEL, Reader, Told, World, batch, rect, shows};

const A: u32 = 'a' as u32;
const B: u32 = 'b' as u32;

fn chord(modifiers: Modifiers, usage: u32) -> Chord {
    Chord {
        modifiers: Beside(modifiers.0),
        usage,
    }
}

fn with(usage: u32, action: Action, modifiers: Modifiers) -> Key {
    Key::new(usage, action, modifiers, "").unwrap()
}

/// The keys alone.
fn keys(all: Vec<Told>) -> Vec<Told> {
    let key = |t: &Told| matches!(t, Told::Down(..) | Told::Repeat(..) | Up(..) | Lost(_));
    all.into_iter().filter(key).collect()
}

/// Two windows and a pad on the screen, all with readers.
struct Scene {
    w: World,
    a: u64,
    b: u64,
    pad: u64,
    root: u64,
    at_a: Reader,
    at_b: Reader,
    at_pad: Reader,
}

impl Scene {
    /// Locked, as it starts.
    fn locked() -> Scene {
        let mut w = World::locked();
        let (a, b) = (w.window(1), w.window(2));
        let (root, pad) = w.with_pad(&[a, b]);
        w.rest();
        let [at_a, at_b, at_pad] = [a, b, pad].map(|s| w.reads(s));
        let mut s = Scene {
            w,
            a,
            b,
            pad,
            root,
            at_a,
            at_b,
            at_pad,
        };
        s.read();
        s.w.heard();
        s
    }

    /// Open, with the focus at the first window.
    fn open() -> Scene {
        let mut s = Scene::locked();
        s.w.enter(s.pad, s.a);
        s.read();
        s.w.heard();
        s
    }

    fn read(&mut self) -> [Vec<Told>; 3] {
        let desk = &mut self.w.desk;
        [&mut self.at_a, &mut self.at_b, &mut self.at_pad].map(|r| r.read(desk))
    }

    fn focus(&mut self, to: Option<u64>) -> Result<(), NotDone> {
        self.w.desk.focus(DM.badge, to)
    }

    /// Presses the attention key and gives the pad the focus.
    fn press(&mut self) {
        self.w.down(F12, "");
        self.w.up(F12);
        self.focus(Some(self.pad)).unwrap();
    }

    fn mode(&self) -> Mode {
        self.w.desk.mode()
    }
}

fn a_down() -> Told {
    Down(A, 0, "a".into())
}

fn b_down() -> Told {
    Down(B, 0, "b".into())
}

#[test]
fn held_keys_go_up_with_the_focus() {
    let mut s = Scene::open();
    s.w.down(A, "a");
    s.focus(Some(s.b)).unwrap();
    // The new one never hears of the key that was held.
    s.w.repeat(A, "a");
    s.w.up(A);
    s.w.types("b");
    let [a, b, _] = s.read();
    assert_eq!(a, [a_down(), Up(A, 0), Focus(false)]);
    assert_eq!(b, [Focus(true), b_down(), Up(B, 0)]);
    // To the one that has it: nothing happens.
    s.w.down(A, "a");
    s.focus(Some(s.b)).unwrap();
    assert_eq!(s.read()[1], [a_down()]);
    s.focus(None).unwrap();
    s.w.up(A);
    s.w.types("b");
    assert_eq!(s.read(), [vec![], vec![Up(A, 0), Focus(false)], vec![]]);
    assert_eq!(s.w.desk.target(), None);
}

/// A key whose up was lost, or a keyboard that says a down twice.
#[test]
fn a_down_is_always_after_an_up() {
    let mut s = Scene::open();
    s.w.down(A, "a");
    s.w.down(A, "a");
    s.w.up(A);
    s.w.up(A);
    s.w.repeat(A, "a");
    let want = [a_down(), Up(A, 0), a_down(), Up(A, 0)];
    assert_eq!(s.read()[0], want);
    // The one held longest goes when there are too many.
    for i in 0..=HELD as u32 {
        s.w.down(100 + i, "");
    }
    s.w.up(100);
    let got = s.read()[0].clone();
    assert_eq!(got.len(), HELD + 2);
    assert_eq!(got.iter().filter(|t| **t == Up(100, 0)).count(), 1);
}

#[test]
fn a_surface_that_ends_takes_the_focus_with_it() {
    let mut s = Scene::open();
    s.w.down(A, "a");
    s.w.desk.close(DM.badge, s.a).unwrap();
    assert_eq!((s.mode(), s.w.desk.target()), (Mode::Open, None));
    s.w.up(A);
    s.w.types("b");
    s.focus(Some(s.b)).unwrap();
    s.w.types("a");
    assert_eq!(s.read()[1], [Focus(true), a_down(), Up(A, 0)]);
}

#[test]
fn only_the_window_manager_moves_it() {
    let mut s = Scene::open();
    let desk = &mut s.w.desk;
    let other = DM.badge + 1;
    let no = Err(NotDone::NotTheWindowManager);
    assert_eq!(desk.focus(other, Some(s.b)), no);
    assert_eq!(desk.focus(other, None), no);
    assert_eq!(desk.lock(other), no);
    assert_eq!(desk.reserve(other, []), no);
    assert_eq!(desk.set_layout(other, Layout::US), no);
    assert_eq!(desk.target(), Some(s.a));
    let gone = Err(NotDone::NoSuchSurface);
    assert_eq!(desk.focus(DM.badge, Some(999)), gone);
    let layout = desk.set_layout(DM.badge, Layout(77));
    assert_eq!(layout, Err(NotDone::NoSuchLayout));
    assert_eq!(desk.set_layout(DM.badge, Layout::US), Ok(()));
    assert_eq!(desk.target(), Some(s.a));
}

#[test]
fn reserved_keys_go_to_the_window_manager_alone() {
    let mut s = Scene::open();
    let (alt, caps) = (Modifiers::ALT, Modifiers::CAPS_LOCK);
    let ours = [chord(NONE, F1), chord(alt, A)];
    s.w.desk.reserve(DM.badge, ours).unwrap();
    s.w.down(F1, "");
    s.w.repeat(F1, "");
    // Its up, whatever is held by then. And locks don't count.
    s.w.desk.key(&with(F1, Action::Up, alt));
    s.w.desk
        .key(&with(A, Action::Down, Modifiers(alt.0 | caps.0)));
    s.w.up(A);
    // Without what belongs to it, it is a key like others.
    s.w.types("a");
    assert_eq!(s.read()[0], [a_down(), Up(A, 0)]);
    let (held, both) = (alt.0, alt.0 | caps.0);
    let want = [
        Reserved(F1, 0, true),
        Reserved(F1, 0, true),
        Reserved(F1, held, false),
        Reserved(A, both, true),
        Reserved(A, 0, false),
    ];
    assert_eq!(s.w.heard(), want);

    // All or none, and what was there before stays.
    let bad = Err(NotDone::BadChords);
    let many = (0..=CHORDS as u32).map(|i| chord(NONE, i));
    assert_eq!(s.w.desk.reserve(DM.badge, many.clone()), bad);
    let twice = [chord(alt, B), chord(Modifiers(both), B)];
    assert_eq!(s.w.desk.reserve(DM.badge, twice), bad);
    let attention = [chord(NONE, B), chord(alt, F12)];
    assert_eq!(s.w.desk.reserve(DM.badge, attention), bad);
    s.w.down(F1, "");
    assert_eq!(s.w.heard(), [Reserved(F1, 0, true)]);
    // One that is down stays with whoever was told.
    s.w.desk.reserve(DM.badge, many.take(CHORDS)).unwrap();
    s.w.up(F1);
    assert_eq!(s.w.heard(), [Reserved(F1, 0, false)]);
    s.w.down(F1, "");
    assert_eq!(s.read()[0], [Down(F1, 0, "".into())]);
}

/// What each mode does with each thing that the window manager may ask for.
#[test]
fn the_modes() {
    let first = Err(NotDone::AttentionFirst);
    // To the pad, to a window, to the root, to nobody, and a lock.
    type Row = [(Result<(), NotDone>, u8); 5];
    let table: [(u8, Row); 5] = [
        // Locked.
        (
            0,
            [(first, 0), (first, 0), (first, 0), (Ok(()), 0), (Ok(()), 0)],
        ),
        // Pressed.
        (
            1,
            [
                (Ok(()), 2),
                (first, 1),
                (first, 1),
                (Ok(()), 1),
                (Ok(()), 0),
            ],
        ),
        // Waiting.
        (
            2,
            [
                (Ok(()), 2),
                (first, 2),
                (first, 2),
                (Ok(()), 1),
                (Ok(()), 0),
            ],
        ),
        // Entry.
        (
            3,
            [
                (Ok(()), 3),
                (Ok(()), 4),
                (Ok(()), 4),
                (Ok(()), 0),
                (Ok(()), 0),
            ],
        ),
        // Open.
        (
            4,
            [
                (first, 4),
                (Ok(()), 4),
                (Ok(()), 4),
                (Ok(()), 4),
                (Ok(()), 0),
            ],
        ),
    ];
    let name = |m| match m {
        Mode::Locked => 0,
        Mode::Pressed => 1,
        Mode::Waiting { .. } => 2,
        Mode::Entry { .. } => 3,
        Mode::Open => 4,
    };
    for (from, row) in table {
        for (what, (answer, to)) in row.into_iter().enumerate() {
            let mut s = into(from);
            assert_eq!(name(s.mode()), from);
            let got = match what {
                0 => s.focus(Some(s.pad)),
                1 => s.focus(Some(s.b)),
                2 => s.focus(Some(s.root)),
                3 => s.focus(None),
                _ => s.w.desk.lock(DM.badge),
            };
            assert_eq!((got, name(s.mode())), (answer, to), "{from} {what}");
        }
        // From each a press leads to the same place, and says so.
        let mut s = into(from);
        s.w.heard();
        s.w.down(F12, "");
        assert_eq!(name(s.mode()), 1);
        assert!(matches!(s.w.heard()[..], [Attention(_)]));
        // And from each the end of all that is open, too.
        let mut s = into(from);
        s.w.desk.settle(|_| false, |_| true);
        assert_eq!((name(s.mode()), s.w.desk.target()), (0, None));
    }
}

fn into(mode: u8) -> Scene {
    if mode == 4 {
        return Scene::open();
    }
    let mut s = Scene::locked();
    if mode > 0 {
        s.w.down(F12, "");
        s.w.up(F12);
    }
    if mode > 1 {
        s.focus(Some(s.pad)).unwrap();
    }
    if mode > 2 {
        s.w.rest();
    }
    s
}

/// A pad that ends before anybody typed leaves the press as it was.
#[test]
fn the_pad_ends() {
    let mut s = into(2);
    s.w.desk.close(DM.badge, s.pad).unwrap();
    assert_eq!(s.mode(), Mode::Pressed);
    let mut s = into(3);
    s.w.desk.close(DM.badge, s.pad).unwrap();
    assert_eq!(s.mode(), Mode::Locked);
    let mut s = into(4);
    s.w.desk.close(DM.badge, s.pad).unwrap();
    assert_eq!(s.w.desk.target(), Some(s.a));
}

/// A press does it all in the call that brings the key.
#[test]
fn a_press_takes_the_keys_from_everybody() {
    let mut s = Scene::open();
    s.w.desk.reserve(DM.badge, [chord(NONE, F1)]).unwrap();
    s.w.down(F1, "");
    s.w.down(A, "a");
    while s.w.desk.next_message().is_some() {}
    s.w.down(F12, "");
    assert_eq!((s.mode(), s.w.desk.target()), (Mode::Pressed, None));
    // The studio is told to hide them, in the same step.
    let hide = s.w.desk.next_message();
    assert!(matches!(hide, Some(ToStudio::Show { clients: false, .. })));
    // The letters behind it are nobody's, nor are the ups.
    s.w.repeat(F12, "");
    s.w.up(F12);
    s.w.up(A);
    s.w.up(F1);
    s.w.types("secret");
    s.w.down(F1, "");
    let [a, b, pad] = s.read();
    let want = [a_down(), Up(A, 0), Focus(false), Visible(false)];
    assert_eq!(a, want);
    assert_eq!(b, [Visible(false)]);
    assert_eq!(pad, []);
    let up = [Reserved(F1, 0, true), Reserved(F1, 0, false), Attention(2)];
    assert_eq!(s.w.heard(), up);
}

/// Any modifier may be held beside it, and nobody hears of it.
#[test]
fn the_attention_key_is_nobodys() {
    for held in [0, 1, 255] {
        let mut s = Scene::open();
        for action in [Action::Down, Action::Repeat, Action::Up] {
            s.w.desk.key(&with(F12, action, Modifiers(held)));
        }
        assert_eq!(s.mode(), Mode::Pressed);
        assert_eq!(keys(s.read().concat()), []);
        assert_eq!(s.w.heard(), [Attention(2)]);
    }
    // One that was held already isn't a press, nor is a second word of its up.
    let mut s = Scene::open();
    s.w.desk.key(&with(F12, Action::Repeat, NONE));
    s.w.desk.key(&with(F12, Action::Up, NONE));
    assert_eq!(s.mode(), Mode::Open);
}

/// Twenty letters right behind the attention key, before each step of the
/// halves in turn. Whatever comes before the pad's frame is nobody's.
#[test]
fn letters_behind_the_attention_key() {
    const LETTERS: &str = "abcdefghijklmnopqrst";
    const STEPS: usize = 40;
    let mut entries = 0;
    for step in 0..STEPS {
        let mut s = Scene::open();
        // The pad takes a few frames to draw.
        let slow = [Op::Create(1, rect(5, 20_000))];
        s.w.change(s.pad, &slow).unwrap();
        s.w.rest();
        s.w.down(F12, "");
        s.w.up(F12);
        let mut open_at = None;
        for i in 0..STEPS {
            if i == step {
                s.w.types(LETTERS);
            }
            if i == 2 {
                let size = aspis_display_svg::Size {
                    width: 90,
                    height: 40,
                };
                s.w.desk.resize(DM.badge, s.pad, size).unwrap();
                s.focus(Some(s.pad)).unwrap();
            }
            if matches!(s.mode(), Mode::Entry { .. }) {
                open_at.get_or_insert(i);
            }
            s.w.turn();
        }
        let open_at = open_at.unwrap();
        assert!((6..STEPS - 6).contains(&open_at), "{open_at}");
        let [a, b, pad] = s.read().map(keys);
        assert_eq!((a, b), (vec![], vec![]), "{step}");
        if step < open_at {
            assert_eq!(pad, [], "{step}");
        } else {
            assert_eq!(pad.len(), 40);
            entries += 1;
        }
        assert_eq!(s.w.desk.remains(), []);
    }
    assert!(entries > 5);
}

/// A frame from before the press, or from before the pad got the focus, opens
/// nothing, however late the word of it comes.
#[test]
fn a_stale_frame_opens_nothing() {
    let mut s = Scene::open();
    let mut old = vec![];
    // The epochs of all that was before.
    for epoch in 0..40 {
        old.push(ToDesk::PadShown {
            surface: s.pad,
            epoch,
        });
    }
    let epoch = |s: &mut Scene| {
        let mut last = None;
        while let Some(m) = s.w.desk.next_message() {
            if let ToStudio::Show { epoch, .. } = m {
                last = Some(epoch);
            }
            s.w.studio.take(m, &mut s.w.pictures);
        }
        last.unwrap()
    };
    s.w.down(F12, "");
    let pressed = epoch(&mut s);
    s.focus(Some(s.pad)).unwrap();
    let now = epoch(&mut s);
    assert_eq!(now, pressed + 1);
    for m in &old {
        if !matches!(m, ToDesk::PadShown { epoch, .. } if *epoch == now) {
            s.w.desk.take(*m);
        }
    }
    // Nor does another surface's.
    s.w.desk.take(ToDesk::PadShown {
        surface: s.a,
        epoch: now,
    });
    assert_eq!(s.mode(), Mode::Waiting { pad: s.pad });
    s.w.types("abc");
    assert_eq!(keys(s.read().concat()), []);
    s.w.desk.take(ToDesk::PadShown {
        surface: s.pad,
        epoch: now,
    });
    assert_eq!(s.mode(), Mode::Entry { pad: s.pad });
    // Its own word again, after the entry, changes nothing.
    s.focus(None).unwrap();
    s.w.desk.take(ToDesk::PadShown {
        surface: s.pad,
        epoch: now,
    });
    assert_eq!(s.mode(), Mode::Locked);
}

/// The pad's frame has the pad and the root as they were when the focus was
/// given, or newer: also if nothing changed.
#[test]
fn the_frame_is_made_even_if_nothing_changed() {
    let mut s = Scene::open();
    s.w.rest();
    assert_eq!(s.w.studio.turn(&mut s.w.pictures), Turn::Idle);
    s.press();
    s.w.rest();
    assert_eq!(s.mode(), Mode::Entry { pad: s.pad });
    // While the pad's picture is behind its document, there are no keys.
    s.press();
    s.w.change(s.pad, &[Op::Create(5, rect(3, 9))]).unwrap();
    s.w.rest();
    assert_eq!(s.mode(), Mode::Entry { pad: s.pad });
    // A pad that the root doesn't show gets none.
    s.press();
    s.w.change(s.root, &[Op::Remove(2)]).unwrap();
    s.w.rest();
    let was = s.mode();
    s.press();
    s.w.rest();
    assert_eq!(s.mode(), Mode::Waiting { pad: s.pad }, "{was:?}");
    s.w.types("abc");
    s.w.change(s.root, &[Op::Create(2, shows(s.pad, 200, 0))])
        .unwrap();
    s.w.rest();
    assert_eq!(s.mode(), Mode::Entry { pad: s.pad });
    assert_eq!(keys(s.read().concat()), []);
}

/// What was typed and not read is wiped with the entry's end, however it ends.
#[test]
fn an_entry_leaves_nothing() {
    for end in 0..6 {
        let mut s = into(3);
        s.read();
        s.w.types("secret");
        s.w.down(A, "a");
        assert_eq!(s.w.desk.remains().len(), 13);
        match end {
            0 => s.focus(None).unwrap(),
            1 => s.focus(Some(s.a)).unwrap(),
            2 => s.w.desk.lock(DM.badge).unwrap(),
            3 => s.w.down(F12, ""),
            4 => s.w.desk.close(DM.badge, s.pad).unwrap(),
            _ => s.w.desk.settle(|_| false, |_| true),
        }
        assert_eq!(s.w.desk.remains(), [], "{end}");
        s.w.up(A);
        if end < 4 {
            // One entry for all of it, the key that was held with it.
            assert_eq!(s.read()[2], [Lost(14), Focus(false)]);
        }
    }
}

/// While a passphrase is typed, no client's surface is drawn, shown or told
/// that it was.
#[test]
fn clients_are_not_drawn_beside_the_pad() {
    let mut s = Scene::open();
    // Its drawing takes many frames, and is half done.
    s.w.change(s.a, &[Op::Create(1, rect(5, 90_000))]).unwrap();
    for _ in 0..6 {
        s.w.turn();
    }
    let half = s.w.work(s.a);
    assert!(half > 0 && s.w.drawn(s.a).is_none_or(|d| d.elements.is_empty()));
    s.press();
    s.w.change(s.b, &[Op::Create(1, rect(5, 1))]).unwrap();
    s.w.rest();
    assert_eq!(s.mode(), Mode::Entry { pad: s.pad });
    assert_eq!(s.w.work(s.a), half);
    assert_eq!(s.w.studio.shown().collect::<Vec<_>>(), [s.pad]);
    let [a, b, _] = s.read();
    let shown = |t: &Told| matches!(t, Shown(_));
    assert!(!a.iter().chain(&b).any(shown));
    // Both come after the entry.
    s.focus(Some(s.a)).unwrap();
    s.w.rest();
    assert_eq!(s.w.studio.shown().collect::<Vec<_>>(), [s.a, s.b, s.pad]);
    let [a, b, _] = s.read();
    assert!(a.iter().any(shown) && b.iter().any(shown));
    assert!(s.w.work(s.a) >= half + 90_000, "it is drawn from the start");
}

/// A click from before the press, or for a surface that is hidden or gone, is
/// nobody's.
#[test]
fn a_click_on_what_is_hidden() {
    let click = Point {
        action: PointerAction::DOWN,
        x: 5 * PIXEL,
        y: PIXEL,
        button: 1,
        wheel: 0,
        modifiers: NONE,
    };
    let pointer = |all: &[Told]| all.iter().any(|t| matches!(t, Pointer(..)));
    for case in 0..5 {
        let mut s = Scene::open();
        s.w.desk.point(click);
        s.w.desk.point(click);
        let answer = |s: &mut Scene| {
            while let Some(m) = s.w.desk.next_message() {
                s.w.studio.take(m, &mut s.w.pictures);
            }
            s.w.studio.turn(&mut s.w.pictures);
            let mut all = vec![];
            while let Some(m) = s.w.studio.next_message() {
                all.push(m);
            }
            all
        };
        let mut late = answer(&mut s);
        assert!(late.iter().any(|m| matches!(m, ToDesk::Hit { .. })));
        match case {
            0 => {}
            1 => s.w.down(F12, ""),
            2 => s.w.desk.close(DM.badge, s.a).unwrap(),
            3 => s.w.desk.lock(DM.badge).unwrap(),
            _ => {
                // Hidden and shown again meanwhile.
                s.press();
                late.extend(answer(&mut s));
                s.w.desk.take(late.pop().unwrap());
            }
        }
        for m in late {
            s.w.desk.take(m);
        }
        s.w.rest();
        let got = s.read();
        assert_eq!(pointer(&got[0]), case == 0, "{case}");
        assert!(!pointer(&got[1]) && !pointer(&got[2]));
        // The next one is asked about all the same.
        if case == 1 {
            s.focus(Some(s.pad)).unwrap();
            s.w.rest();
            s.w.desk.point(Point {
                x: 250 * PIXEL,
                ..click
            });
            s.w.rest();
            assert!(pointer(&s.read()[2]));
        }
    }
}

/// A new session of the window manager's starts with a locked screen, and none
/// of what the one before had set.
#[test]
fn the_next_window_manager_starts_anew() {
    let mut s = Scene::open();
    s.w.desk.reserve(DM.badge, [chord(NONE, A)]).unwrap();
    s.w.down(A, "a");
    s.w.desk.settle(|_| false, |_| true);
    s.w.types("abc");
    assert_eq!(s.mode(), Mode::Locked);
    assert_eq!(s.w.desk.remains(), []);
    s.w.desk.open(DM).unwrap();
    let mut screen = Reader::open(
        &mut s.w.desk,
        aspis_display_svg::Whose::Manager(DM.badge),
        None,
    )
    .unwrap();
    assert_eq!(screen.read(&mut s.w.desk), []);
    while s.w.desk.next_ended().is_some() {}
    s.w.rest();
    let win = s.w.window(1);
    let (_, pad) = s.w.with_pad(&[win]);
    s.w.down(F12, "");
    s.focus(Some(pad)).unwrap();
    s.w.rest();
    let mut r = s.w.reads(pad);
    s.w.types("a");
    assert_eq!(keys(r.read(&mut s.w.desk)), [a_down(), Up(A, 0)]);
    let mut empty: Desk<u8> = Desk::new();
    empty.key(&with(A, Action::Down, NONE));
    assert_eq!((empty.mode(), empty.remains()), (Mode::Locked, vec![]));
}

/// Keys flow only once the picture has every change of the pad and of the root
/// that the window manager made before: also one that takes many frames to
/// draw, or that waits behind other clients' to be checked. One that is refused
/// or changes nothing holds nobody up.
#[test]
fn no_key_before_a_change_is_seen() {
    const NEW: u32 = 50;
    let new = |cost| vec![Op::Create(NEW, rect(3, cost))];
    for of_root in [false, true] {
        for ops in [new(30_000), new(1), vec![], vec![Op::Remove(77)]] {
            let mut s = Scene::open();
            let of = if of_root { s.root } else { s.pad };
            s.w.down(F12, "");
            let others: Vec<_> = (0..25).map(|i| s.w.window(100 + i)).collect();
            let now = s.w.now + 2 * SECOND;
            let batch_of = |s: &mut Scene, surface, ops: &[Op]| {
                let (number, ops) = (s.w.next(surface), batch(ops));
                let sent = s.w.desk.change(now, surface, number, &ops);
                assert_eq!(sent, Err(Refusal::Checking));
            };
            for other in others {
                batch_of(&mut s, other, &[Op::Create(1, rect(1, 1))]);
            }
            batch_of(&mut s, of, &ops);
            s.focus(Some(s.pad)).unwrap();
            let mut turns = 0;
            let got = loop {
                s.w.types("x");
                let got = keys(s.read().concat());
                if !got.is_empty() {
                    break got;
                }
                s.w.turn();
                turns += 1;
                assert!(turns < 200, "the pad never gets the keys");
            };
            assert_eq!(got[0], Down('x' as u32, 0, "x".into()));
            let its = &s.w.drawn(of).unwrap().elements;
            let there = its.iter().any(|(n, _)| *n == NEW);
            let wanted = matches!(ops.first(), Some(Op::Create(..)));
            assert_eq!(there, wanted, "after {turns} turns");
            assert_eq!(s.w.desk.describe(of).unwrap().shown, {
                let last = s.w.next(of) - 1;
                if ops == [Op::Remove(77)] {
                    last - 1
                } else {
                    last
                }
            });
        }
    }
}

/// Where the attention key hid a window, a person sees the root document. So
/// that has the click.
#[test]
fn a_click_where_a_window_was() {
    let mut s = Scene::open();
    let mut at_root = s.w.reads(s.root);
    s.w.down(F12, "");
    s.w.rest();
    at_root.read(&mut s.w.desk);
    let (x, y) = (5 * PIXEL, PIXEL);
    s.w.desk.point(Point {
        action: PointerAction::DOWN,
        x,
        y,
        button: 1,
        wheel: 0,
        modifiers: NONE,
    });
    s.w.rest();
    // The element that shows the window.
    let told = Pointer(PointerAction::DOWN.0, [x, y], 1, 0, 0, Some(0));
    assert_eq!(at_root.read(&mut s.w.desk), [told]);
    assert!(!s.read().concat().iter().any(|t| matches!(t, Pointer(..))));
}

/// A click gives a window the focus only through the window manager, whoever
/// holds the window. So that hears of it, and of no other click.
#[test]
fn a_click_asks_for_the_focus() {
    let click = |s: &mut Scene, x: i32, action| {
        s.w.desk.point(Point {
            action,
            x: x * PIXEL,
            y: PIXEL,
            button: u16::from(action != PointerAction::MOVED),
            wheel: 0,
            modifiers: NONE,
        });
        s.w.rest();
    };
    const DOWN: PointerAction = PointerAction::DOWN;
    let mut s = Scene::open();
    // The first window has the focus, and its clicks are its own.
    click(&mut s, 5, DOWN);
    assert_eq!(s.w.heard(), []);
    for action in [PointerAction::MOVED, PointerAction::UP] {
        click(&mut s, 105, action);
        assert_eq!(s.w.heard(), []);
    }
    click(&mut s, 105, DOWN);
    assert_eq!(s.w.heard(), [Told::Clicked(s.b)]);
    // Its holder has the click as well, with the place.
    let got = s.read();
    assert!(matches!(
        got[1].last(),
        Some(Pointer(2, [20_480, 4_096], ..))
    ));
    // Again until it has the focus.
    click(&mut s, 105, DOWN);
    assert_eq!(s.w.heard(), [Told::Clicked(s.b)]);
    s.focus(Some(s.b)).unwrap();
    click(&mut s, 105, DOWN);
    // Neither the pad nor the root document is a window.
    click(&mut s, 205, DOWN);
    click(&mut s, 305, DOWN);
    assert_eq!(s.w.heard(), []);

    // Only the newest waits, and none for a window that is gone, or once the
    // screen has gone dark. The window manager doesn't read in between.
    let mut late = Reader::open(
        &mut s.w.desk,
        aspis_display_svg::Whose::Manager(DM.badge),
        None,
    )
    .unwrap();
    let hit = |s: &mut Scene, surface| {
        s.w.desk.point(Point {
            action: DOWN,
            x: 0,
            y: 0,
            button: 1,
            wheel: 0,
            modifiers: NONE,
        });
        let Some(ToStudio::Hit { ticket, .. }) = s.w.desk.next_message() else {
            panic!();
        };
        let under = Some(Under {
            surface,
            x: 0,
            y: 0,
            element: None,
        });
        s.w.desk.take(ToDesk::Hit { ticket, under });
    };
    s.focus(None).unwrap();
    let (a, b) = (s.a, s.b);
    hit(&mut s, a);
    hit(&mut s, b);
    assert_eq!(late.read(&mut s.w.desk), [Told::Clicked(b)]);
    hit(&mut s, b);
    s.w.desk.close(DM.badge, a).unwrap();
    assert_eq!(late.peek(&mut s.w.desk, 9)[0].1, Told::Clicked(b));
    s.w.desk.close(DM.badge, b).unwrap();
    assert_eq!(late.read(&mut s.w.desk), []);
    let c = s.w.window(1);
    while s.w.desk.next_message().is_some() {}
    hit(&mut s, c);
    s.w.down(F12, "");
    assert_eq!(late.read(&mut s.w.desk), [Attention(2)]);
}

/// Only whoever gets the keys has a text cursor, and a pad not before they
/// flow.
#[test]
fn the_text_cursor_is_where_keys_go() {
    let block = |x| Cursor {
        x,
        y: 0,
        width: 7 * PIXEL as u32,
        height: 16 * PIXEL as u32,
    };
    let mut s = Scene::open();
    assert_eq!(s.w.studio.cursor(), None);
    let set = |s: &mut Scene, to: u64, cursor| {
        s.w.desk.set_cursor(0, to, cursor).unwrap();
        s.w.talk();
        s.w.studio.cursor()
    };
    let (a, b, pad, root) = (s.a, s.b, s.pad, s.root);
    let frames = s.w.frames;
    for (i, of) in [b, pad, root].into_iter().enumerate() {
        assert_eq!(set(&mut s, of, Some(block(i as i32))), None);
    }
    for x in [7, 8] {
        assert_eq!(set(&mut s, a, Some(block(x))), Some((a, block(x))));
    }
    s.w.rest();
    assert_eq!(s.w.frames, frames, "it takes none until it is on");
    let moved = |s: &mut Scene, to| {
        s.focus(to).unwrap();
        s.w.talk();
        s.w.studio.cursor()
    };
    assert_eq!(moved(&mut s, Some(b)), Some((b, block(0))));
    assert_eq!(moved(&mut s, None), None);
    assert_eq!(moved(&mut s, Some(root)), Some((root, block(2))));
    // A new size doesn't change it.
    let small = Size {
        width: 9,
        height: 9,
    };
    s.w.desk.resize(DM.badge, a, small).unwrap();
    assert_eq!(moved(&mut s, Some(a)), Some((a, block(8))));

    s.w.down(F12, "");
    s.w.talk();
    assert_eq!(s.w.studio.cursor(), None);
    assert_eq!(moved(&mut s, Some(pad)), None);
    for _ in 0..200 {
        if s.mode() == (Mode::Entry { pad }) {
            break;
        }
        assert_eq!(s.w.studio.cursor(), None, "before letters go there");
        s.w.turn();
    }
    s.w.talk();
    assert_eq!(s.w.studio.cursor(), Some((pad, block(1))));
    assert_eq!(moved(&mut s, Some(b)), Some((b, block(0))));
    assert_eq!(set(&mut s, b, None), None);
    set(&mut s, b, Some(block(3)));
    s.w.desk.close(DM.badge, b).unwrap();
    s.w.talk();
    assert_eq!(s.w.studio.cursor(), None);
    let gone = s.w.desk.set_cursor(0, b, None);
    assert_eq!(gone, Err(Refusal::NoSuchSurface));
}

/// Of the places of the text cursor only the newest waits, however slow the
/// studio is.
#[test]
fn one_text_cursor_waits() {
    let mut s = Scene::open();
    s.w.talk();
    let at = |x| Cursor {
        x,
        y: 0,
        width: 1,
        height: 1,
    };
    // Twenty messages wait before it.
    for x in 1..21 {
        let size = Size {
            width: 8,
            height: 8,
        };
        s.w.desk
            .create(DM.badge, x, Some(Kind::Window), size)
            .unwrap();
    }
    let mut told = vec![];
    for x in 0..200 {
        // It moves while they are taken, and stands still after that.
        s.w.desk.set_cursor(0, s.a, Some(at(x.min(9)))).unwrap();
        if let Some(ToStudio::Cursor(cursor)) = s.w.desk.next_message() {
            told.push(cursor);
        }
    }
    assert_eq!(told, [Some((s.a, at(9)))]);
}
