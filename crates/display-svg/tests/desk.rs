// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The desk: who the window manager is, the surfaces and their ends, the
//! numbers of calls, and the rates, each at its edge and one past it.

mod common;

use aspis_display_svg::{
    Bell, CONSOLE, Cursor, Desk, Font, Kind, Limit, MANAGER, NotDone, Owner, Refusal, Size, ToDesk,
    ToStudio, TooMany, Unchanged, Whose, Width, Words,
    limits::{
        ATTENTION, BATCH, CHANGES, CLIENT_BUDGET, CLIENT_MEMORY, CONSOLE_BUDGET, CONSOLE_MEMORY,
        MADE, MANAGER_MEMORY, MEASURES, OCTETS, PAD_BUDGET, PIXELS, ROOT_BUDGET, SCREEN_PIXELS,
        SECOND, SIDE, SURFACES,
    },
    testing::{Op, batch},
};
use aspis_interfaces::aspis::{
    screen::v1::errors as screen,
    surface::v1::{errors as surface, types::SurfaceKind},
};
use common::{DM, Reader, SMALL, Told, World, rect};

const NOT_YOURS: Result<(), NotDone> = Err(NotDone::NotTheWindowManager);

fn owner(badge: u64, session: u64, grant: u8) -> Owner<u8> {
    Owner {
        badge,
        session,
        grant,
    }
}

/// A place is free once the program was told and the document is gone.
fn clear(desk: &mut Desk<u8>) {
    while desk.next_ended().is_some() {}
    while let Some(m) = desk.next_message() {
        if let ToStudio::Close { surface } = m {
            desk.take(ToDesk::Gone { surface });
        }
    }
}

#[test]
fn one_session_at_a_time_is_the_window_managers() {
    let mut desk = Desk::new();
    // Before anybody opened it, nobody may do anything.
    let make = |desk: &mut Desk<u8>, badge| desk.create(badge, 0, Some(Kind::Window), SMALL);
    assert_eq!(make(&mut desk, 1), Err(NotDone::NotTheWindowManager));
    let (first, second) = (owner(1, 10, 1), owner(2, 11, 1));
    assert_eq!(desk.open(first), Ok(()));
    let old = make(&mut desk, 1).unwrap();
    // Again changes nothing.
    assert_eq!(desk.open(first), Ok(()));
    assert_eq!(desk.surfaces().collect::<Vec<_>>(), [old]);
    // Another grant's is refused, however new.
    assert_eq!(desk.open(owner(3, 99, 2)), NOT_YOURS);
    assert_eq!(desk.manager(), Some(first));

    // A newer one of the grant takes over, and the old one's surfaces end.
    assert_eq!(desk.open(second), Ok(()));
    assert_eq!(desk.manager(), Some(second));
    assert_eq!(desk.surfaces().count(), 0);
    assert_eq!(desk.next_ended(), Some(old));
    assert_eq!(desk.describe(old), Err(Refusal::NoSuchSurface));
    // The older one can't take it back, and can do nothing.
    assert_eq!(desk.open(first), NOT_YOURS);
    assert_eq!(make(&mut desk, 1), Err(NotDone::NotTheWindowManager));
    let new = make(&mut desk, 2).unwrap();
    assert_ne!(new, old);

    // Its end frees the screen for anybody who may open it, but for sessions
    // from before it: neither its own run before, which wakes up late, nor
    // another grant's.
    desk.settle(|badge| badge != 2, |_| true);
    assert_eq!((desk.manager(), desk.surfaces().count()), (None, 0));
    assert_eq!(desk.open(first), NOT_YOURS);
    assert_eq!(desk.open(owner(3, 5, 2)), NOT_YOURS);
    assert_eq!(desk.open(owner(3, 12, 2)), Ok(()));
    desk.settle(|_| false, |_| true);
    assert_eq!(desk.open(second), NOT_YOURS);
}

#[test]
fn nobody_else_can_name_a_surface() {
    let mut w = World::new();
    let [a, b] = [w.window(1), w.window(2)];
    w.change(a, &[Op::Create(1, rect(1, 1))]).unwrap();
    let was = [a, b].map(|s| w.desk.describe(s).unwrap());
    for badge in [0, 1, DM.badge + 1] {
        let desk = &mut w.desk;
        let window = Some(Kind::Window);
        let made = desk.create(badge, 1, window, SMALL).map(|_| ());
        assert_eq!(made, NOT_YOURS);
        assert_eq!(desk.close(badge, a), NOT_YOURS);
        let size = Size {
            width: 1,
            height: 1,
        };
        assert_eq!(desk.resize(badge, a, size), NOT_YOURS);
    }
    assert_eq!([a, b].map(|s| w.desk.describe(s).unwrap()), was);
    assert_eq!(w.desk.next_message(), None);
    // What the holder of one does is told of that one alone.
    let empty = w.elements(b);
    w.change(a, &[Op::Remove(1)]).unwrap();
    assert_eq!(w.desk.describe(b).unwrap(), was[1]);
    assert_eq!(w.elements(b), empty);
    // The window manager itself names none that isn't there.
    assert_eq!(w.desk.close(DM.badge, 77), Err(NotDone::NoSuchSurface));
    let resized = w.desk.resize(DM.badge, 77, SMALL);
    assert_eq!(resized, Err(NotDone::NoSuchSurface));
}

#[test]
fn only_so_many_surfaces_and_kinds() {
    let mut w = World::new();
    let no = |what| Err(NotDone::OverLimit(what));
    // The root and the pad are the window manager's, and there is one of each.
    for kind in [Kind::Root, Kind::Pad] {
        assert_eq!(w.make(1, kind), Err(NotDone::NoSuchKindHere));
        let made = w.make(MANAGER, kind).unwrap();
        assert_eq!(w.make(MANAGER, kind), no(TooMany::OfThisKind));
        assert_eq!(w.desk.describe(made).unwrap().kind, kind);
    }
    // The console is the server's own, and the interface may know more kinds.
    assert_eq!(w.make(MANAGER, Kind::Console), Err(NotDone::NoSuchKindHere));
    assert_eq!(Kind::of(SurfaceKind(9)), None);
    let made = w.desk.create(DM.badge, 0, None, SMALL);
    assert_eq!(made, Err(NotDone::NoSuchKindHere));
    for k in [Kind::Root, Kind::Window, Kind::Pad, Kind::Console] {
        assert_eq!(Kind::of(k.into()), Some(k));
    }

    assert_eq!((MADE, SURFACES), (31, 32));
    let mut all = vec![];
    for client in 2..MADE as u32 {
        all.push(w.window(client));
    }
    assert_eq!(w.desk.surfaces().count(), 31);
    assert_eq!(w.make(1, Kind::Window), no(TooMany::Surfaces));
    assert_eq!(TooMany::Surfaces.maximum(), 31);
    // One that ends makes room for one, but not at once.
    w.desk.close(DM.badge, all[0]).unwrap();
    assert_eq!(w.make(1, Kind::Window), Err(NotDone::Later));
    w.talk();
    let new = w.window(1);
    assert!(all.iter().all(|s| *s < new), "a number is never used again");
    assert_eq!(w.make(1, Kind::Window), no(TooMany::Surfaces));
}

#[test]
fn a_surface_has_two_sides_within_bounds() {
    let mut w = World::new();
    let size = |width, height| Size { width, height };
    let s = w.window(1);
    w.talk();
    let bad = Err(NotDone::OverLimit(TooMany::Side));
    for (good, sides) in [
        (true, size(1, 1)),
        (true, size(SIDE, 1)),
        (true, size(1, SIDE)),
        (false, size(0, 1)),
        (false, size(1, 0)),
        (false, size(SIDE + 1, 1)),
        (false, size(1, SIDE + 1)),
        (false, size(u32::MAX, u32::MAX)),
    ] {
        let was = w.desk.describe(s).unwrap().size;
        let made = w.desk.create(DM.badge, 1, Some(Kind::Window), sides);
        let resized = w.desk.resize(DM.badge, s, sides);
        if good {
            made.unwrap();
            resized.unwrap();
            assert_eq!(w.desk.describe(s).unwrap().size, sides);
            w.rest();
            assert_eq!(w.studio.document(s).unwrap().size(), sides);
        } else {
            assert_eq!((made.map(|_| ()), resized), (bad, bad));
            assert_eq!(w.desk.describe(s).unwrap().size, was);
        }
    }
    assert_eq!(SIDE, 4096);
    // Of sizes that nobody took yet, the newest goes over, and none that is
    // the same.
    w.desk.resize(DM.badge, s, size(5, 5)).unwrap();
    w.desk.resize(DM.badge, s, size(6, 6)).unwrap();
    w.desk.resize(DM.badge, s, size(6, 6)).unwrap();
    let told = ToStudio::Resize {
        surface: s,
        size: size(6, 6),
    };
    assert_eq!(w.desk.next_message(), Some(told));
    assert_eq!(w.desk.next_message(), None);
}

/// The windows' pixels are counted together, at once and to the pixel, and the
/// pad's by itself.
#[test]
fn the_pictures_have_a_bound() {
    let mut w = World::new();
    let size = |width, height| Size { width, height };
    let make =
        |w: &mut World, client, kind, size| w.desk.create(DM.badge, client, Some(kind), size);
    let full = Err(NotDone::OverLimit(TooMany::Pixels { most: PIXELS }));
    assert_eq!(PIXELS, 4096 * 1536);
    assert_eq!(
        make(&mut w, 1, Kind::Window, size(4096, 1537)).map(|_| ()),
        full
    );
    let a = make(&mut w, 1, Kind::Window, size(4096, 1535)).unwrap();
    let b = make(&mut w, 2, Kind::Window, size(4095, 1)).unwrap();
    // One pixel is left, whoever's it is.
    let two = make(&mut w, MANAGER, Kind::Window, size(2, 1));
    assert_eq!(two.map(|_| ()), full);
    let c = make(&mut w, MANAGER, Kind::Window, size(1, 1)).unwrap();
    assert_eq!(w.desk.resize(DM.badge, c, size(2, 1)), full);
    assert_eq!(w.desk.describe(c).unwrap().size, size(1, 1));
    w.desk.resize(DM.badge, c, size(1, 1)).unwrap();
    // A window's own pixels make room for its new size.
    w.desk.resize(DM.badge, a, size(1535, 4096)).unwrap();
    // The root document and the pad have parts of their own.
    make(&mut w, MANAGER, Kind::Root, size(4096, 4096)).unwrap();
    let most = 1024 * 768;
    assert_eq!(SCREEN_PIXELS, most);
    let pad_full = Err(NotDone::OverLimit(TooMany::Pixels { most }));
    let pad = make(&mut w, MANAGER, Kind::Pad, size(1025, 768));
    assert_eq!(pad.map(|_| ()), pad_full);
    let pad = make(&mut w, MANAGER, Kind::Pad, size(1024, 768)).unwrap();
    assert_eq!(w.desk.resize(DM.badge, pad, size(1025, 768)), pad_full);
    // On a larger screen it may fill that.
    w.desk.set_screen(size(2000, 1000));
    w.desk.resize(DM.badge, pad, size(2000, 1000)).unwrap();
    // What ends or gets smaller gives its pixels back.
    w.desk.close(DM.badge, b).unwrap();
    w.desk.resize(DM.badge, c, size(4096, 1)).unwrap();
    assert_eq!(w.desk.resize(DM.badge, c, size(4097 / 2, 3)), full);
    w.desk.resize(DM.badge, a, size(1, 1)).unwrap();
    make(&mut w, 3, Kind::Window, size(4096, 1534)).unwrap();
}

/// The server makes it once. Whoever is the window manager may place it and give
/// it a size, and no more.
#[test]
fn the_console_is_the_servers_own() {
    let mut desk: Desk<u8> = Desk::new();
    let size = |width, height| Size { width, height };
    desk.set_screen(size(1024, 768));
    assert_eq!(desk.console(), None);
    let full = NotDone::OverLimit(TooMany::Pixels {
        most: SCREEN_PIXELS,
    });
    assert_eq!(desk.make_console(size(1024, 769)), Err(full));
    let side = NotDone::OverLimit(TooMany::Side);
    assert_eq!(desk.make_console(size(0, 1)), Err(side));
    let console = desk.make_console(size(1024, 700)).unwrap();
    assert_eq!(desk.make_console(SMALL), Ok(console));
    assert_eq!(desk.console(), Some(console));
    let d = desk.describe(console).unwrap();
    assert_eq!((d.client, d.kind), (CONSOLE, Kind::Console));
    assert_eq!(d.size, size(1024, 700));
    assert_eq!(
        (d.client_memory, d.budget),
        (CONSOLE_MEMORY, CONSOLE_BUDGET)
    );

    for run in 1..4 {
        // Each window manager finds it, and can make as many of its own.
        desk.open(owner(run, run, 1)).unwrap();
        assert_eq!(desk.console(), Some(console));
        for kind in [Kind::Root, Kind::Pad, Kind::Window, Kind::Console] {
            let made = desk.create(run, CONSOLE, Some(kind), SMALL);
            assert_eq!(made, Err(NotDone::NoSuchKindHere));
        }
        for _ in 0..MADE {
            desk.create(run, 1, Some(Kind::Window), SMALL).unwrap();
        }
        let more = desk.create(run, 1, Some(Kind::Window), SMALL);
        assert_eq!(more, Err(NotDone::OverLimit(TooMany::Surfaces)));

        desk.resize(run, console, size(300, 200 + run as u32))
            .unwrap();
        let size = desk.describe(console).unwrap().size;
        assert_eq!((size.width, size.height), (300, 200 + run as u32));
        let large = Size {
            width: 1024,
            height: 769,
        };
        assert_eq!(desk.resize(run, console, large), Err(full));
        let none = Err(NotDone::NoSuchSurface);
        assert_eq!(desk.close(run, console), none);
        assert_eq!(desk.focus(run, Some(console)), none);
        // Nobody holds a session of it.
        desk.settle(|_| true, |_| false);
        desk.settle(|_| false, |_| false);
        assert_eq!(desk.surfaces().collect::<Vec<_>>(), [console]);
        clear(&mut desk);
    }
}

/// Whatever waits, the studio has at no moment more pixels than are counted
/// for.
#[test]
fn a_new_size_waits_at_its_place() {
    let mut desk = Desk::new();
    desk.open(DM).unwrap();
    let size = |width| Size {
        width,
        height: 1536,
    };
    let make = |desk: &mut Desk<u8>, width| {
        let made = desk.create(DM.badge, 1, Some(Kind::Window), size(width));
        made.unwrap()
    };
    let a = make(&mut desk, 4096);
    desk.resize(DM.badge, a, size(1000)).unwrap();
    let b = make(&mut desk, 3096);
    desk.resize(DM.badge, b, size(96)).unwrap();
    desk.resize(DM.badge, a, size(3000)).unwrap();
    let c = make(&mut desk, 1000);
    // Its three sizes become two, and each other surface fits beside them.
    desk.resize(DM.badge, a, size(900)).unwrap();
    let mut has = std::collections::BTreeMap::new();
    let mut sizes = 0;
    while let Some(m) = desk.next_message() {
        match m {
            ToStudio::Create { surface, size, .. } => _ = has.insert(surface, size.width),
            ToStudio::Resize { surface, size } => {
                sizes += 1;
                *has.get_mut(&surface).unwrap() = size.width;
            }
            _ => {}
        }
        assert!(has.values().sum::<u32>() <= 4096, "{has:?}");
    }
    assert_eq!(sizes, 3);
    assert!(has.into_iter().eq([(a, 900), (b, 96), (c, 1000)]));
    // One that ends goes before what was counted without it.
    desk.close(DM.badge, a).unwrap();
    let d = make(&mut desk, 3000);
    desk.close(DM.badge, b).unwrap();
    let closed = |surface| Some(ToStudio::Close { surface });
    assert_eq!(desk.next_message(), closed(b));
    assert_eq!(desk.next_message(), closed(a));
    let last = desk.next_message();
    assert!(matches!(last, Some(ToStudio::Create { surface, .. }) if surface == d));
}

#[test]
fn a_place_is_free_once_both_sides_are_done() {
    for gone_first in [false, true] {
        let mut desk = Desk::new();
        desk.open(DM).unwrap();
        let make = |desk: &mut Desk<u8>| desk.create(DM.badge, 1, Some(Kind::Window), SMALL);
        let all: Vec<_> = (0..MADE).map(|_| make(&mut desk).unwrap()).collect();
        while desk.next_message().is_some() {}
        let s = all[3];
        desk.close(DM.badge, s).unwrap();
        assert_eq!(desk.close(DM.badge, s), Err(NotDone::NoSuchSurface));
        assert_eq!(desk.next_message(), Some(ToStudio::Close { surface: s }));
        assert_eq!(make(&mut desk), Err(NotDone::Later));
        let gone = ToDesk::Gone { surface: s };
        if gone_first {
            desk.take(gone);
            assert_eq!(make(&mut desk), Err(NotDone::Later));
            assert_eq!(desk.next_ended(), Some(s));
        } else {
            assert_eq!(desk.next_ended(), Some(s));
            assert_eq!(make(&mut desk), Err(NotDone::Later));
            desk.take(gone);
        }
        assert_eq!(desk.next_ended(), None, "it is told once");
        // A second word of it frees nothing else.
        desk.take(gone);
        let new = make(&mut desk).unwrap();
        assert!(new > s);
        let full = Err(NotDone::OverLimit(TooMany::Surfaces));
        assert_eq!(make(&mut desk), full);
    }
}

#[test]
fn a_surface_that_nobody_holds_ends() {
    let mut w = World::new();
    let [a, b, c] = [1, 1, 2].map(|client| w.window(client));
    w.rest();
    w.desk.settle(|_| true, |_| true);
    assert_eq!(w.desk.surfaces().count(), 3);
    w.desk.settle(|_| true, |s| s != a);
    assert_eq!(w.desk.surfaces().collect::<Vec<_>>(), [b, c]);
    // One that was made and got no session goes the same way.
    let d = w.window(3);
    w.desk.unmade(d);
    assert_eq!(w.desk.surfaces().count(), 2);
    // Nothing is answered for one that has ended, and what the studio still
    // says of it changes nothing.
    assert_eq!(w.desk.change(0, a, 1, &[]), Err(Refusal::NoSuchSurface));
    let measured = w.desk.measure(0, a, 1, Font::INITIAL, "", None);
    assert_eq!(measured, Err(Refusal::NoSuchSurface));
    w.desk.take(ToDesk::Changed {
        surface: a,
        number: 0,
        answer: Ok(()),
    });
    w.desk.take(ToDesk::Shown {
        surface: a,
        change: 9,
    });
    assert_eq!(w.desk.describe(a), Err(Refusal::NoSuchSurface));
    // The studio never heard that d was made, and lets both go.
    w.rest();
    assert!(w.studio.document(a).is_none() && w.studio.document(d).is_none());
    // Without the window manager all go.
    w.desk.settle(|_| false, |_| true);
    assert_eq!(w.desk.surfaces().count(), 0);
    w.rest();
    assert_eq!(w.studio.octets(), 0);
}

#[test]
fn each_number_runs_once() {
    let mut desk = Desk::new();
    desk.open(DM).unwrap();
    let s = desk.create(DM.badge, 1, Some(Kind::Window), SMALL).unwrap();
    while desk.next_message().is_some() {}
    let wrong = |next| Err(Refusal::WrongNumber { next });
    for n in [0, 2, u64::MAX] {
        assert_eq!(desk.change(0, s, n, b"a"), wrong(1), "{n}");
        assert_eq!(
            desk.measure(0, s, n, Font::INITIAL, "a", None).map(|_| ()),
            wrong(1)
        );
    }
    assert_eq!(desk.next_message(), None);

    assert_eq!(desk.change(0, s, 1, b"a"), Err(Refusal::Checking));
    let told = desk.next_message();
    let first = ToStudio::Change {
        surface: s,
        number: 1,
        batch: Words(b"a".to_vec()),
    };
    assert_eq!(told, Some(first));
    // A repeat waits with it, and the next has to wait.
    assert_eq!(desk.change(0, s, 1, b"other"), Err(Refusal::Checking));
    let later = Err(Refusal::Later { after: 0 });
    assert_eq!(desk.change(0, s, 2, b"b"), later);
    assert_eq!(desk.change(0, s, 3, b"b"), wrong(2));
    assert_eq!(desk.describe(s).unwrap().last_change, 1);
    // A text to measure counts for itself.
    let asked = desk.measure(0, s, 1, Font::INITIAL, "text", Some(4));
    assert_eq!(asked, Err(Refusal::Checking));
    assert!(matches!(
        desk.next_message(),
        Some(ToStudio::Measure { number: 1, .. })
    ));
    assert_eq!(desk.next_message(), None);

    // The answer is the last one's, whatever a repeat brings, and an answer to
    // another number is nobody's.
    let no = Unchanged::Over {
        limit: Limit::ClientMemory,
        maximum: 5,
    };
    let answer = |number, answer| ToDesk::Changed {
        surface: s,
        number,
        answer,
    };
    desk.take(answer(2, Ok(())));
    assert_eq!(desk.change(0, s, 1, b""), Err(Refusal::Checking));
    desk.take(answer(1, Err(no)));
    for octets in [&b"a"[..], b"", &[0; BATCH + 1]] {
        let repeated = desk.change(0, s, 1, octets);
        assert_eq!(repeated, Err(Refusal::Unchanged(no)));
    }
    assert_eq!(desk.next_message(), None);
    assert_eq!(desk.change(0, s, 0, b""), wrong(2));
    // The next goes on, and the one before is forgotten.
    assert_eq!(desk.change(0, s, 2, b"b"), Err(Refusal::Checking));
    assert_eq!(desk.change(0, s, 1, b"a"), wrong(3));
    desk.take(answer(2, Ok(())));
    assert_eq!(desk.change(0, s, 2, b"b"), Ok(()));

    let width = Width {
        width: 7,
        letter: Some(1),
        ..Width::default()
    };
    desk.take(ToDesk::Measured {
        surface: s,
        number: 1,
        width,
    });
    assert_eq!(desk.measure(0, s, 1, Font::INITIAL, "", None), Ok(width));
    let next = desk.measure(0, s, 2, Font::INITIAL, "", None);
    assert_eq!(next, Err(Refusal::Checking));
}

/// Every surface hears of other fonts, once for all that came before it looks.
#[test]
fn whoever_lays_out_text_hears_of_other_fonts() {
    let mut w = World::new();
    let (s, other) = (w.window(1), w.window(2));
    let mut reader = Reader::open(&mut w.desk, Whose::Surface(s), None).unwrap();
    reader.read(&mut w.desk);
    while w.desk.next_bell().is_some() {}
    for generation in [1, 2] {
        w.desk.take(ToDesk::Fonts { generation });
    }
    let rung = std::iter::from_fn(|| w.desk.next_bell()).filter(|b| *b != Bell::Manager);
    assert_eq!(rung.count(), 2);
    assert_eq!(reader.read(&mut w.desk), [Told::Fonts(2)]);
    assert_eq!(reader.read(&mut w.desk), []);
    // One who comes later is told of it too, with all else that is new.
    let mut late = Reader::open(&mut w.desk, Whose::Surface(other), None).unwrap();
    assert!(late.read(&mut w.desk).contains(&Told::Fonts(2)));
}

#[test]
fn a_batch_has_so_many_octets() {
    let mut w = World::new();
    let s = w.window(1);
    w.now = SECOND;
    let long = vec![0; BATCH + 1];
    // At the bound it is read, and these octets are none that the document
    // knows.
    let read = w.desk.change(w.now, s, 1, &long[..BATCH]);
    assert_eq!(read, Err(Refusal::Checking));
    w.rest();
    let bad = w.desk.change(w.now, s, 1, &[]);
    let malformed = matches!(bad, Err(Refusal::Unchanged(Unchanged::Bad { at: 0, .. })));
    assert!(malformed, "{bad:?}");
    let no = Err(Refusal::Unchanged(Unchanged::Over {
        limit: Limit::Batch,
        maximum: 65_536,
    }));
    assert_eq!(w.desk.change(w.now, s, 2, &long), no);
    assert_eq!(w.desk.change(w.now, s, 2, &long), no, "it is the answer");
    assert_eq!(w.desk.next_message(), None);
    assert_eq!(w.desk.describe(s).unwrap().last_change, 2);
}

/// So many calls at once, then one for each part of a second, to the
/// nanosecond.
#[test]
fn calls_have_a_rate() {
    let mut desk = Desk::new();
    desk.open(DM).unwrap();
    let make = |desk: &mut Desk<u8>| {
        let made = desk.create(DM.badge, 1, Some(Kind::Window), SMALL);
        made.unwrap()
    };
    let (s, other) = (make(&mut desk), make(&mut desk));
    // Changes, each answered at once.
    let change = |desk: &mut Desk<u8>, now, s, octets: &[u8]| {
        let number = desk.describe(s).unwrap().last_change + 1;
        let taken = desk.change(now, s, number, octets);
        if taken == Err(Refusal::Checking) {
            desk.take(ToDesk::Changed {
                surface: s,
                number,
                answer: Ok(()),
            });
        }
        while desk.next_message().is_some() {}
        taken
    };
    let taken = Err(Refusal::Checking);
    let later = |after| Err(Refusal::Later { after });
    let start = 5 * SECOND;
    for _ in 0..CHANGES.burst {
        assert_eq!(change(&mut desk, start, s, b"x"), taken);
    }
    let each = SECOND / 125;
    let number = desk.describe(s).unwrap().last_change;
    assert_eq!(change(&mut desk, start, s, b"x"), later(each));
    assert_eq!(change(&mut desk, start + each - 1, s, b"x"), later(1));
    assert_eq!(
        desk.describe(s).unwrap().last_change,
        number,
        "none is taken"
    );
    assert_eq!(change(&mut desk, start + each, s, b"x"), taken);
    assert_eq!(change(&mut desk, start + each, s, b"x"), later(each));
    // Another surface has its own.
    assert_eq!(change(&mut desk, start, other, b"x"), taken);
    // After a rest it is a burst again, and no more.
    let rested = start + 100 * SECOND;
    for _ in 0..CHANGES.burst {
        assert_eq!(change(&mut desk, rested, s, b"x"), taken);
    }
    assert_eq!(change(&mut desk, rested, s, b"x"), later(each));

    // Octets: two of the longest batches, then a microsecond for each octet.
    assert_eq!((OCTETS.burst, OCTETS.per_second), (131_072, 1_000_000));
    let now = rested + 100 * SECOND;
    let long = vec![0; BATCH];
    assert_eq!(change(&mut desk, now, s, &long), taken);
    assert_eq!(change(&mut desk, now, s, &long[1..]), taken);
    assert_eq!(change(&mut desk, now, s, b"xy"), later(1_000));
    assert_eq!(change(&mut desk, now, s, b"x"), taken);
    assert_eq!(change(&mut desk, now, s, &long), later(65_536_000));
    assert_eq!(change(&mut desk, now + 65_536_000, s, &long), taken);
    // No octets cost none.
    assert_eq!(change(&mut desk, now + 65_536_000, s, b""), taken);

    // Texts to measure.
    let mut measure = |now| {
        let number = desk.describe(s).unwrap().last_measure + 1;
        let taken = desk.measure(now, s, number, Font::INITIAL, "x", None);
        let width = Width {
            width: 1,
            letter: None,
            ..Width::default()
        };
        if taken == Err(Refusal::Checking) {
            desk.take(ToDesk::Measured {
                surface: s,
                number,
                width,
            });
        }
        while desk.next_message().is_some() {}
        taken.map(|_| ())
    };
    for _ in 0..MEASURES.burst {
        assert_eq!(measure(now), taken);
    }
    assert_eq!(measure(now), later(4_000_000));
    assert_eq!(measure(now + 4_000_000), taken);
    // A clock that goes back or stands at its end makes nobody free or stuck
    // for good.
    assert_eq!(measure(0), later(now + 8_000_000));
    assert_eq!(measure(u64::MAX), taken);
}

/// New places of the text cursor have the rate of changes, and none of it is
/// for the same one again.
#[test]
fn a_text_cursor_has_a_rate() {
    let mut desk: Desk<u8> = Desk::new();
    desk.open(DM).unwrap();
    let mut make = || {
        let made = desk.create(DM.badge, 1, Some(Kind::Window), SMALL);
        made.unwrap()
    };
    let (s, other) = (make(), make());
    let at = |x| {
        Some(Cursor {
            x,
            y: 0,
            width: 1,
            height: 1,
        })
    };
    let now = SECOND;
    for x in 0..32 {
        for _ in 0..9 {
            assert_eq!(desk.set_cursor(now, s, at(x)), Ok(()));
        }
    }
    let later = |after| Err(Refusal::Later { after });
    for to in [at(32), None] {
        assert_eq!(desk.set_cursor(now, s, to), later(SECOND / 125));
    }
    assert_eq!(desk.set_cursor(now + SECOND / 125 - 1, s, at(32)), later(1));
    // The old one stays, and may be said again.
    assert_eq!(desk.set_cursor(now, s, at(31)), Ok(()));
    assert_eq!(desk.set_cursor(now + SECOND / 125, s, None), Ok(()));
    assert_eq!(desk.set_cursor(now + SECOND / 125, s, None), Ok(()));
    // Each surface has its own, and so have changes.
    assert_eq!(desk.set_cursor(now, other, at(1)), Ok(()));
    assert_eq!(desk.change(now, s, 1, b"x"), Err(Refusal::Checking));
}

#[test]
fn a_holder_is_told_its_bounds() {
    let mut w = World::new();
    let (mine, theirs) = (w.window(MANAGER), w.window(4));
    let memory = |s| w.desk.describe(s).unwrap().client_memory;
    assert_eq!(
        (memory(mine), memory(theirs)),
        (MANAGER_MEMORY, CLIENT_MEMORY)
    );
    assert_eq!((MANAGER_MEMORY, CLIENT_MEMORY), (4 << 20, 2 << 20));
    // The root and the pad each have a budget of their own (`a_frame_has_budgets`
    // in fairness.rs). A window has its client's, the window manager's too.
    let root = w.make(MANAGER, Kind::Root).unwrap();
    let pad = w.make(MANAGER, Kind::Pad).unwrap();
    let budget = |s| w.desk.describe(s).unwrap().budget;
    let all = [root, pad, mine, theirs].map(budget);
    assert_eq!(all, [ROOT_BUDGET, PAD_BUDGET, CLIENT_BUDGET, CLIENT_BUDGET]);
    assert_ne!(ROOT_BUDGET, CLIENT_BUDGET);
}

/// A flood of messages that nobody takes stays within the bound, which a debug
/// assertion watches.
#[test]
fn what_waits_for_the_studio_is_bounded() {
    let mut desk = Desk::new();
    desk.open(DM).unwrap();
    for round in 1..50 {
        let mut all = vec![];
        while let Ok(s) = desk.create(DM.badge, 1, Some(Kind::Window), SMALL) {
            all.push(s);
        }
        for s in &all {
            for side in 1..5 {
                let size = Size {
                    width: side,
                    height: round,
                };
                desk.resize(DM.badge, *s, size).unwrap();
            }
            for n in 1..4 {
                let _ = desk.change(0, *s, n, &batch(&[Op::Remove(1)]));
                let _ = desk.measure(0, *s, n, Font::INITIAL, "x", None);
            }
        }
        // All end, and nobody says that they are gone but every fifth time.
        let session = 2 * u64::from(round);
        desk.open(owner(DM.badge + 1, session, 1)).unwrap();
        desk.settle(|_| false, |_| true);
        desk.open(owner(DM.badge, session + 1, 1)).unwrap();
        if round % 5 == 0 {
            clear(&mut desk);
        }
    }
    let mut waiting = 0;
    while desk.next_message().is_some() {
        waiting += 1;
    }
    assert!(waiting <= SURFACES, "{waiting}");
}

/// A newer message comes behind what was said since the older one. Both sizes
/// go over then: other surfaces may have been counted with the first.
#[test]
fn a_newer_message_overtakes_nothing() {
    let mut desk = Desk::new();
    desk.open(DM).unwrap();
    let s = desk.create(DM.badge, 1, Some(Kind::Window), SMALL).unwrap();
    while desk.next_message().is_some() {}
    let wide = |width| Size { width, ..SMALL };
    desk.resize(DM.badge, s, wide(20)).unwrap();
    let _ = desk.change(0, s, 1, &batch(&[Op::Remove(1)]));
    desk.resize(DM.badge, s, wide(30)).unwrap();
    let resize = |width| {
        let size = wide(width);
        Some(ToStudio::Resize { surface: s, size })
    };
    assert_eq!(desk.next_message(), resize(20));
    let second = desk.next_message();
    assert!(
        matches!(second, Some(ToStudio::Change { .. })),
        "{second:?}"
    );
    assert_eq!(desk.next_message(), resize(30));
    assert_eq!(desk.next_message(), None);
}

/// Each refusal is an error of its interface, with the limit's name.
#[test]
fn refusals_are_the_interfaces_errors() {
    use aspis_display_svg::{Bound, Problem};
    let over = |limit| Unchanged::Over { limit, maximum: 9 };
    let limits = [
        Limit::Batch,
        Limit::ClientMemory,
        Limit::SharedMemory,
        Limit::Document(Bound::Elements),
        Limit::Document(Bound::Levels),
        Limit::Document(Bound::Text),
        Limit::Document(Bound::Work),
        Limit::Document(Bound::Pieces),
        Limit::Document(Bound::Rules),
        Limit::Document(Bound::Styled),
        Limit::Document(Bound::Classes),
        Limit::Document(Bound::Moved),
    ];
    for (i, limit) in limits.into_iter().enumerate() {
        let error = surface::Error::from(Refusal::Unchanged(over(limit)));
        let surface::Error::OverLimit(d) = error else {
            panic!("{error:?}");
        };
        assert_eq!((usize::from(d.limit.0), d.maximum), (i + 1, 9));
    }
    let problems = [
        Problem::Malformed,
        Problem::NoSuchElement,
        Problem::ElementExists,
        Problem::NotAllowed,
        Problem::BadValue,
        Problem::Loop,
        Problem::Unsupported,
        Problem::TooLarge,
    ];
    for (i, problem) in problems.into_iter().enumerate() {
        let error = Refusal::Unchanged(Unchanged::Bad { problem, at: 3 }).into();
        let surface::Error::BadOperations(d) = error else {
            panic!("{error:?}");
        };
        assert_eq!((usize::from(d.problem.0), d.at), (i + 1, 3));
    }
    for (refusal, name) in [
        (Refusal::NoSuchSurface, "no_such_surface"),
        (Refusal::Later { after: 5 }, "later"),
        (Refusal::Checking, "checking"),
        (Refusal::WrongNumber { next: 5 }, "wrong_number"),
    ] {
        assert_eq!(surface::Error::from(refusal).name(), Some(name));
    }
    for (refusal, name) in [
        (NotDone::NotTheWindowManager, "not_the_window_manager"),
        (NotDone::NoSuchSurface, "no_such_surface"),
        (NotDone::Later, "later"),
        (NotDone::NoSuchKindHere, "no_such_kind_here"),
    ] {
        assert_eq!(screen::Error::from(refusal).name(), Some(name));
    }
    let all = [
        TooMany::Surfaces,
        TooMany::OfThisKind,
        TooMany::Side,
        TooMany::Pixels { most: 7 },
    ];
    for (i, what) in all.into_iter().enumerate() {
        let screen::Error::OverLimit(d) = NotDone::OverLimit(what).into() else {
            panic!("{what:?}");
        };
        assert_eq!(usize::from(d.limit.0), i + 1);
        assert_eq!(d.maximum, [31, 1, 4096, 7][i]);
    }
}

/// A client's words are in no text that a program might log.
#[test]
fn words_are_not_shown() {
    let mut w = World::new();
    let s = w.window(1);
    while w.desk.next_message().is_some() {}
    let _ = w.desk.change(0, s, 1, b"secret");
    let _ = w.desk.measure(0, s, 1, Font::INITIAL, "secret", None);
    let all = format!("{:?}", w.desk);
    assert!(all.contains("6 octets") && !all.contains("secret"), "{all}");
    // Nor its octets, as numbers.
    assert!(!all.contains("115"), "{all}");
}

/// F12, with nothing that has to be held.
#[test]
fn the_attention_key() {
    assert_eq!((ATTENTION.modifiers.0, ATTENTION.usage), (0, 0x7_0045));
}
