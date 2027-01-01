// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The studio: what documents may take, that a refused batch changes nothing,
//! that nothing half drawn is shown, and what is at a place.

mod common;

use aspis_display_svg::{
    Bound, Font, Kind, Limit, MANAGER, PIXEL, Problem, Refusal, Size, ToDesk, ToStudio, Turn,
    Unchanged, Under, Width,
    limits::{
        CLIENT_BUDGET, CLIENT_MEMORY, CONSOLE_MEMORY, MADE, MANAGER_MEMORY, MEMORY, ROOT_BUDGET,
        SECOND, SET_ASIDE, SHARED_MEMORY,
    },
    testing::{ELEMENT, ELEMENTS, EMPTY, Element, Op, TEXT, WORK, What, batch},
};
use common::{DM, F12, World, rect, shows, text};

fn over(limit: Limit, maximum: usize) -> Result<(), Refusal> {
    let maximum = maximum as u64;
    Err(Refusal::Unchanged(Unchanged::Over { limit, maximum }))
}

/// Fills a surface with texts up to this many octets.
fn fill(w: &mut World, surface: u64, octets: usize) -> Result<(), Refusal> {
    let first = w.elements(surface).len() as u32;
    let letters = octets - w.octets(surface) - ELEMENT;
    w.change(surface, &[Op::Create(first, text(letters as u32))])
}

#[test]
fn a_refused_batch_changes_nothing() {
    let mut w = World::new();
    let s = w.window(1);
    w.root(&[s]);
    w.change(s, &[Op::Create(1, rect(5, 1)), Op::Create(2, rect(7, 1))])
        .unwrap();
    w.rest();
    let (elements, octets) = (w.elements(s), w.octets(s));
    let (drawn, work) = (w.drawn(s).cloned(), w.work(s));
    // Each begins with operations that are fine by themselves.
    let good = [Op::Create(9, rect(1, 1)), Op::Move(1, 5, 5), Op::Remove(2)];
    let good_octets = batch(&good).len() as u32;
    let bad = |problem| {
        Err(Refusal::Unchanged(Unchanged::Bad {
            problem,
            at: good_octets,
        }))
    };
    let whole = WORK as usize;
    for (op, want) in [
        (Op::Create(9, rect(1, 1)), bad(Problem::ElementExists)),
        (Op::Create(1, rect(1, 1)), bad(Problem::ElementExists)),
        (Op::Remove(2), bad(Problem::NoSuchElement)),
        (Op::Move(3, 1, 1), bad(Problem::NoSuchElement)),
        (Op::Create(3, shows(s, 0, 0)), bad(Problem::NotAllowed)),
        (
            Op::Create(3, text(TEXT as u32 + 1)),
            over(Limit::Document(Bound::Text), TEXT),
        ),
        (
            Op::Create(3, rect(1, WORK as u32)),
            over(Limit::Document(Bound::Work), whole),
        ),
    ] {
        let ops = [&good[..], &[op]].concat();
        assert_eq!(w.change(s, &ops), want, "{op:?}");
        w.rest();
        assert_eq!((w.elements(s), w.octets(s)), (elements.clone(), octets));
        assert_eq!((w.drawn(s).cloned(), w.work(s)), (drawn.clone(), work));
    }
    // One octet that is missing refuses all before it too.
    let mut cut = batch(&good);
    cut.pop();
    w.now += SECOND;
    let n = w.next(s);
    let _ = w.desk.change(w.now, s, n, &cut);
    w.rest();
    let answer = w.desk.change(w.now, s, n, &[]);
    let malformed = matches!(
        answer,
        Err(Refusal::Unchanged(Unchanged::Bad {
            problem: Problem::Malformed,
            ..
        }))
    );
    assert!(malformed, "{answer:?}");
    assert_eq!(w.elements(s), elements);
    // The good ones alone are done, and drawn once.
    let was = w.pictures.of[&s].drawn;
    w.change(s, &good).unwrap();
    w.rest();
    assert_eq!(w.elements(s).len(), 2);
    assert_eq!(w.pictures.of[&s].drawn, was + 1);
    assert_eq!(w.drawn(s).unwrap().elements, w.elements(s));
}

#[test]
fn a_document_has_its_own_limits() {
    let mut w = World::new();
    let s = w.window(MANAGER);
    for from in (0..ELEMENTS as u32).step_by(1024) {
        let ops: Vec<_> = (from..from + 1024)
            .map(|h| Op::Create(h, rect(1, 0)))
            .collect();
        w.change(s, &ops).unwrap();
    }
    let one_more = [Op::Create(u32::MAX, rect(1, 0))];
    let no = over(Limit::Document(Bound::Elements), ELEMENTS);
    assert_eq!(w.change(s, &one_more), no);
    assert_eq!(w.elements(s).len(), ELEMENTS);
    w.change(s, &[&[Op::Remove(0)], &one_more[..]].concat())
        .unwrap();
    let t = w.window(MANAGER);
    w.change(t, &[Op::Create(1, text(TEXT as u32))]).unwrap();
    let no = over(Limit::Document(Bound::Text), TEXT);
    assert_eq!(w.change(t, &[Op::Create(2, text(1))]), no);
    // The ground costs one.
    w.change(t, &[Op::Create(3, rect(1, WORK as u32 - 1))])
        .unwrap();
    let no = over(Limit::Document(Bound::Work), WORK as usize);
    assert_eq!(w.change(t, &[Op::Create(4, rect(1, 1))]), no);
}

/// Each client's documents together, whatever number of them, and the window
/// manager's own part.
#[test]
fn a_client_has_so_much_memory() {
    for (client, most) in [(7, CLIENT_MEMORY), (MANAGER, MANAGER_MEMORY)] {
        let mut w = World::new();
        let mut left = most;
        let mut all = vec![];
        while left > 0 {
            // As much as one document may have, and what is left in the last.
            let one = left.min(EMPTY + ELEMENT + TEXT);
            let s = w.window(client);
            w.talk();
            fill(&mut w, s, one).unwrap();
            left -= one;
            all.push(s);
        }
        assert_eq!(w.studio.octets(), most);
        let s = all[0];
        let no = over(Limit::ClientMemory, most);
        w.change(s, &[Op::Remove(0)]).unwrap();
        w.change(s, &[Op::Create(0, text(TEXT as u32))]).unwrap();
        let last = *all.last().unwrap();
        assert_eq!(w.change(last, &[Op::Create(9, rect(1, 0))]), no);
        // An octet more in place of what is there.
        let (h, e) = w.elements(last)[0];
        let What::Text(letters) = e.what else {
            panic!("{e:?}")
        };
        let more = [Op::Remove(h), Op::Create(h, text(letters + 1))];
        assert_eq!(w.change(last, &more), no);
        let same = [Op::Remove(h), Op::Create(h, text(letters))];
        assert_eq!(w.change(last, &same), Ok(()));
        // Another client isn't touched by that.
        let other = w.window(8);
        w.change(other, &[Op::Create(9, rect(1, 0))]).unwrap();
        // What ends gives its part back.
        w.desk.close(DM.badge, s).unwrap();
        w.talk();
        assert_eq!(w.change(last, &more), Ok(()));
    }
}

/// All clients' documents together leave the window manager's part free, and
/// what is set aside for every surface.
#[test]
fn clients_share_what_is_left() {
    let mut w = World::new();
    let one = EMPTY + ELEMENT + TEXT;
    let mut used = 0;
    let mut first = None;
    // Clients with two surfaces each, until nothing is left to share.
    'all: for client in 1.. {
        for _ in 0..2 {
            let s = w.window(client);
            w.talk();
            first.get_or_insert(s);
            let share = (SHARED_MEMORY - used).min(one - SET_ASIDE);
            let share = share.min(CLIENT_MEMORY / 2 - SET_ASIDE);
            fill(&mut w, s, share + SET_ASIDE).unwrap();
            used += share;
            if used == SHARED_MEMORY {
                break 'all;
            }
        }
    }
    let no = over(Limit::SharedMemory, SHARED_MEMORY);
    // A new client has what is set aside, to the octet.
    let late = w.window(1_000);
    w.talk();
    let left = SET_ASIDE - EMPTY - ELEMENT;
    let make = |more: usize| [Op::Create(0, text((left + more) as u32))];
    assert_eq!(w.change(late, &make(1)), no);
    assert_eq!(w.change(late, &make(0)), Ok(()));
    assert_eq!(w.change(late, &[Op::Create(1, rect(1, 0))]), no);
    // The window manager has all of its part, and with every surface at its
    // bound it is all that there may be.
    for _ in 0..3 {
        let s = w.window(MANAGER);
        w.talk();
        fill(&mut w, s, one).unwrap();
    }
    let s = w.window(MANAGER);
    w.talk();
    fill(&mut w, s, MANAGER_MEMORY - 3 * one).unwrap();
    while w.desk.surfaces().count() < MADE {
        let s = w.window(2_000);
        w.talk();
        fill(&mut w, s, SET_ASIDE).unwrap();
    }
    let kept = 4 * SET_ASIDE;
    assert_eq!(w.studio.octets(), MEMORY - kept, "four are the manager's");
    // The console's memory is beside all that, and its own.
    let console = w.desk.make_console(common::SMALL).unwrap();
    w.talk();
    fill(&mut w, console, CONSOLE_MEMORY).unwrap();
    let no = over(Limit::ClientMemory, CONSOLE_MEMORY);
    assert_eq!(w.change(console, &[Op::Create(9, rect(1, 0))]), no);
    assert_eq!(w.studio.octets(), MEMORY - kept + CONSOLE_MEMORY);
    // Whoever gives something back lets another have it.
    w.desk.close(DM.badge, first.unwrap()).unwrap();
    w.talk();
    assert_eq!(w.change(late, &[Op::Create(1, rect(1, 0))]), Ok(()));
}

#[test]
fn nothing_half_drawn_is_shown() {
    let mut w = World::new();
    let s = w.window(1);
    w.root(&[s]);
    w.change(s, &[Op::Create(1, rect(5, 10))]).unwrap();
    w.rest();
    let before = w.drawn(s).cloned().unwrap();
    let shown = w.desk.describe(s).unwrap();
    assert_eq!((shown.shown, shown.overruns), (1, 0));

    // Three budgets and a bit: four rounds, with the old picture meanwhile.
    w.now += SECOND;
    let slow = rect(6, 3 * CLIENT_BUDGET);
    let ops = batch(&[Op::Create(2, slow)]);
    let _ = w.desk.change(w.now, s, 2, &ops);
    let began = w.studio.rounds();
    let mut next = None;
    for _ in 0..common::PATIENCE {
        if w.drawn(s) != Some(&before) {
            break;
        }
        w.turn();
        if w.pictures.of[&s].half && next.is_none() {
            // The change after it waits until this one is drawn.
            w.now += SECOND;
            next = Some(w.desk.change(w.now, s, 3, &batch(&[Op::Remove(1)])));
            w.turn();
            assert_eq!(w.elements(s).len(), 2);
            let again = w.desk.change(w.now, s, 3, &[]);
            assert_eq!(again, Err(Refusal::Checking));
        }
    }
    assert_eq!(next, Some(Err(Refusal::Checking)));
    assert_eq!(w.studio.rounds() - began, 4);
    assert_eq!(w.drawn(s).unwrap().elements.len(), 2);
    w.rest();
    let end = w.desk.describe(s).unwrap();
    assert_eq!((end.shown, end.last_change), (3, 3));
    // Both pictures took three rounds too long.
    assert_eq!(end.overruns, 6);
    assert_eq!(w.drawn(s).unwrap().elements, [(2, slow)]);
}

/// A surface that isn't shown costs nothing, and never waits for a drawing
/// that nobody finishes.
#[test]
fn what_is_not_shown_is_not_drawn() {
    let mut w = World::new();
    let [a, b] = [w.window(1), w.window(1)];
    let root = w.root(&[a]);
    let slow = rect(1, 5 * CLIENT_BUDGET);
    for s in [a, b] {
        w.change(s, &[Op::Create(1, slow)]).unwrap();
    }
    w.rest();
    assert_eq!(w.studio.placed().collect::<Vec<_>>(), [a]);
    assert!(w.drawn(a).is_some() && w.drawn(b).is_none() && w.work(b) == 0);
    assert_eq!(w.desk.describe(b).unwrap().shown, 0);

    // It is taken from the screen in the middle of a drawing.
    w.change(a, &[Op::Move(1, 3, 3)]).unwrap();
    while !w.pictures.of[&a].half {
        w.turn();
    }
    let half = w.pictures.of[&a].clone();
    w.change(root, &[Op::Remove(0), Op::Create(0, shows(b, 0, 0))])
        .unwrap();
    w.rest();
    assert_eq!(w.studio.placed().collect::<Vec<_>>(), [b]);
    assert_eq!(w.drawn(a), half.shown.as_ref());
    assert!(w.drawn(b).is_some());
    let work = w.work(a);
    w.change(a, &[Op::Move(1, 4, 4)]).unwrap();
    w.rest();
    assert_eq!(w.work(a), work);

    // Back again, it is drawn from the beginning.
    w.change(root, &[Op::Create(1, shows(a, 0, 0))]).unwrap();
    w.rest();
    assert_eq!(w.work(a) - work, u64::from(slow.cost) + 1);
    assert_eq!(w.drawn(a).unwrap().elements, w.elements(a));
    assert_eq!(w.desk.describe(a).unwrap().shown, 3);

    // Without a root document nothing is shown.
    w.desk.close(DM.badge, root).unwrap();
    w.rest();
    assert_eq!(w.studio.placed().count(), 0);
    w.change(a, &[Op::Move(1, 5, 5)]).unwrap();
    w.rest();
    assert_eq!(w.work(a) - work, u64::from(slow.cost) + 1);
}

/// The root document may name what isn't there, itself, and one twice.
#[test]
fn a_root_document_may_say_anything() {
    let mut w = World::new();
    let s = w.window(1);
    let root = w.make(MANAGER, Kind::Root).unwrap();
    let says = [root, 0, u64::MAX, s, s, 77].into_iter().enumerate();
    let ops: Vec<_> = says
        .map(|(i, n)| Op::Create(i as u32, shows(n, 0, 0)))
        .collect();
    w.change(root, &ops).unwrap();
    w.rest();
    assert_eq!(w.studio.placed().collect::<Vec<_>>(), [s]);
    assert_eq!(w.pictures.of[&s].drawn, 1);
    // It guessed the next number. That shows nothing before the root is drawn
    // again.
    w.change(root, &[Op::Create(9, shows(root + 1, 0, 0))])
        .unwrap();
    w.rest();
    let next = w.window(1);
    assert_eq!(next, root + 1);
    w.rest();
    assert_eq!(w.studio.placed().collect::<Vec<_>>(), [s]);
    w.change(root, &[Op::Move(9, 1, 1)]).unwrap();
    w.rest();
    assert_eq!(w.studio.placed().collect::<Vec<_>>(), [s, next]);
    assert!(w.drawn(next).is_some());
}

#[test]
fn a_change_that_shows_nothing_new_is_shown_at_once() {
    let mut w = World::new();
    let s = w.window(1);
    w.root(&[s]);
    w.change(s, &[Op::Create(1, rect(1, 1))]).unwrap();
    w.rest();
    let frames = w.frames;
    w.change(s, &[]).unwrap();
    w.rest();
    assert_eq!((w.desk.describe(s).unwrap().shown, w.frames), (2, frames));
    // A refused one is never on the screen.
    w.change(s, &[Op::Remove(9)]).unwrap_err();
    w.rest();
    assert_eq!(w.desk.describe(s).unwrap().shown, 2);
}

#[test]
fn a_new_size_is_drawn_from_the_beginning() {
    let mut w = World::new();
    let s = w.window(1);
    w.root(&[s]);
    let slow = 2 * CLIENT_BUDGET;
    w.change(s, &[Op::Create(1, rect(1, slow))]).unwrap();
    while !w.pictures.of.get(&s).is_some_and(|p| p.half) {
        w.turn();
    }
    let size = Size {
        width: 9,
        height: 8,
    };
    w.desk.resize(DM.badge, s, size).unwrap();
    let work = w.work(s);
    w.rest();
    assert_eq!(w.work(s) - work, u64::from(slow) + 1);
    assert_eq!(w.drawn(s).unwrap().size, size);
}

#[test]
fn a_click_finds_the_topmost() {
    let mut w = World::new();
    let [a, b] = [w.window(1), w.window(2)];
    let hit = |w: &mut World, x: i32, y: i32| {
        let (x, y) = (x * PIXEL, y * PIXEL);
        let hit = ToStudio::Hit { ticket: 5, x, y };
        w.studio.take(hit, &mut w.pictures);
        w.studio.turn(&mut w.pictures);
        loop {
            match w.studio.next_message().expect("an answer") {
                ToDesk::Hit { ticket, under } => {
                    assert_eq!(ticket, 5);
                    return under;
                }
                m => w.desk.take(m),
            }
        }
    };
    assert_eq!(hit(&mut w, 0, 0), None, "there is no root document");
    let root = w.root(&[a]);
    // The second lies over the right half of the first.
    let ops = [
        Op::Create(1, shows(b, 50, 0)),
        Op::Create(
            2,
            Element {
                y: 60 * PIXEL,
                ..rect(10, 0)
            },
        ),
        Op::Create(
            3,
            Element {
                y: 80 * PIXEL,
                ..shows(99, 0, 80)
            },
        ),
    ];
    w.change(root, &ops).unwrap();
    w.change(a, &[Op::Create(8, rect(20, 0)), Op::Create(9, rect(10, 0))])
        .unwrap();
    let mut under = |x, y| hit(&mut w, x, y);
    let at = |surface, x, y, element| {
        Some(Under {
            surface,
            x: x * PIXEL,
            y: y * PIXEL,
            element,
        })
    };
    assert_eq!(under(9, 9), at(a, 9, 9, Some(9)));
    assert_eq!(under(10, 9), at(a, 10, 9, Some(8)));
    assert_eq!(under(10, 10), at(a, 10, 10, None));
    assert_eq!(under(50, 0), at(b, 0, 0, None));
    assert_eq!(under(149, 49), at(b, 99, 49, None));
    assert_eq!(under(150, 49), at(root, 150, 49, None));
    assert_eq!(under(3, 62), at(root, 3, 62, Some(2)));
    assert_eq!(under(3, 81), at(root, 3, 81, Some(3)), "nobody has it");
    assert_eq!(under(-1, 0), at(root, -1, 0, None));
}

#[test]
fn a_text_is_measured() {
    let mut w = World::new();
    let s = w.window(1);
    let letter = 8 * PIXEL;
    let width = |width, letter| {
        Ok(Width {
            width,
            letter,
            monospaced: true,
            ascent: 8 * PIXEL,
            descent: 0,
        })
    };
    assert_eq!(w.measure(s, "", None), width(0, None));
    assert_eq!(w.measure(s, "aé€", None), width(3 * letter, None));
    for (at, octets) in [
        (i32::MIN, 0),
        (letter / 2 - 1, 0),
        (letter / 2, 1),
        (2 * letter, 3),
        (3 * letter, 6),
        (i32::MAX, 6),
    ] {
        let want = width(3 * letter, Some(octets));
        assert_eq!(w.measure(s, "aé€", Some(at)), want, "{at}");
    }
}

/// Nothing is left of a surface that ends at any moment of its life, and the
/// others go on.
#[test]
fn a_surface_may_end_at_any_moment() {
    // The whole takes some 40 turns.
    for end in 0..80 {
        let mut w = World::new();
        let [a, b] = [w.window(1), w.window(2)];
        w.root(&[a, b]);
        w.now += SECOND;
        let slow = [Op::Create(1, rect(1, 2 * CLIENT_BUDGET))];
        for s in [a, b] {
            let _ = w.desk.change(w.now, s, 1, &batch(&slow));
            let _ = w.desk.measure(w.now, s, 1, Font::INITIAL, "abc", None);
        }
        for turn in 0..end {
            if turn == 20 {
                let _ = w.desk.change(w.now, a, 2, &batch(&[Op::Remove(1)]));
            }
            w.turn();
        }
        if end % 2 == 0 {
            w.desk.close(DM.badge, a).unwrap();
        } else {
            w.desk.settle(|_| true, |s| s != a);
        }
        w.rest();
        assert!(w.studio.document(a).is_none(), "{end}");
        assert_eq!(w.studio.placed().collect::<Vec<_>>(), [b], "{end}");
        assert_eq!(w.drawn(b).unwrap().elements.len(), 1);
        assert_eq!(w.desk.describe(b).unwrap().shown, 1);
        assert_eq!(
            w.desk
                .measure(w.now, b, 1, Font::INITIAL, "", None)
                .unwrap()
                .width,
            3 * 8 * PIXEL
        );
        assert_eq!(w.turn(), Turn::Idle);
    }
}

/// `shown` speaks of what is on the screen. A frame that is whole isn't there
/// before the program has said so, and one that the attention key ended never
/// is.
#[test]
fn only_what_is_on_the_screen_is_shown() {
    let mut w = World::new();
    let (root, _) = w.with_pad(&[]);
    w.rest();
    w.presents = false;
    let shown = |w: &World| w.desk.describe(root).unwrap().shown;
    let was = shown(&w);
    let change = |w: &mut World, cost| {
        w.now += SECOND;
        let (now, number) = (w.now, w.next(root));
        let ops = batch(&[Op::Create(60 + number as u32, rect(3, cost))]);
        let sent = w.desk.change(now, root, number, &ops);
        assert_eq!(sent, Err(Refusal::Checking));
    };
    change(&mut w, 9);
    let drawn = w.pictures.of[&root].drawn;
    assert!(matches!(w.turn(), Turn::Frame { changed: true, .. }));
    // Until it is there, no other drawing of the root begins, though it has
    // changed again.
    change(&mut w, 2 * ROOT_BUDGET);
    w.rest();
    assert_eq!(w.elements(root).len(), 3);
    assert_eq!((w.pictures.of[&root].drawn, shown(&w)), (drawn + 1, was));
    w.studio.presented();
    w.talk();
    assert_eq!(shown(&w), was + 1);

    w.turn();
    assert!(w.pictures.of[&root].half);
    let work = w.work(root);
    w.down(F12, "");
    while !matches!(w.turn(), Turn::Frame { .. }) {
        assert_eq!(shown(&w), was + 1);
    }
    let whole = u64::from(2 * ROOT_BUDGET) + 10;
    assert_eq!(w.work(root) - work, whole, "it began again");
    assert_eq!(
        (w.pictures.of[&root].drawn, shown(&w)),
        (drawn + 2, was + 1)
    );
    w.studio.presented();
    w.talk();
    assert_eq!(shown(&w), was + 2);
    // Said twice, it means nothing.
    w.studio.presented();
    assert_eq!(w.turn(), Turn::Idle);
}

/// A surface's picture never changes while the root document is drawn, and the
/// new one is in the next frame.
#[test]
fn a_new_picture_waits_for_the_root() {
    let mut w = World::new();
    let s = w.window(1);
    let root = w.root(&[s]);
    w.change(root, &[Op::Create(9, rect(3, 2 * ROOT_BUDGET))])
        .unwrap();
    w.change(s, &[Op::Create(1, rect(1, 1))]).unwrap();
    w.rest();
    let one = w.elements(s);
    // A move of the root document, and while that is drawn, a change of the
    // surface.
    w.change(root, &[Op::Move(9, 1, 1)]).unwrap();
    while !w.pictures.of[&root].half {
        w.turn();
    }
    let frames = w.frames;
    w.change(s, &[Op::Create(2, rect(2, 1))]).unwrap();
    let drawn = w.pictures.of[&s].drawn;
    while w.pictures.of[&s].drawn == drawn {
        w.turn();
    }
    assert_eq!(w.frames, frames, "the root is still being drawn");
    w.now += SECOND;
    let third = batch(&[Op::Create(3, rect(3, 1))]);
    let waits = Err(Refusal::Checking);
    assert_eq!(w.desk.change(w.now, s, 3, &third), waits);
    while w.frames == frames {
        assert_eq!(w.drawn(s).unwrap().elements, one);
        // It is drawn, and as long as nobody shows it the next change waits.
        assert_eq!(w.pictures.of[&s].drawn, drawn + 1);
        assert_eq!(w.elements(s).len(), 2);
        w.turn();
    }
    let front = &w.pictures.front;
    assert_eq!(front.surfaces[&s].as_ref().unwrap().elements, one);
    w.rest();
    assert_eq!(w.frames, frames + 2, "both changes are in one frame");
    assert_eq!(w.elements(s).len(), 3);
    assert_eq!(w.pictures.front.surfaces[&s].as_ref(), w.drawn(s));
    assert_eq!(w.desk.describe(s).unwrap().shown, 3);
}
