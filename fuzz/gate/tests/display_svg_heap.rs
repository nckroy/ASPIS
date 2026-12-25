// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! How much heap Display SVG's logic takes with every limit reached (C45a),
//! for its program's row: all surfaces, all documents' memory, the places for
//! events, and a longest batch and a longest text that wait at each surface.
//! And that typing takes none, so no copy of a letter is left behind in a block
//! that was given back. It is here since
//! counting needs an allocator, which needs `unsafe`, and `fuzz-alloc` is one.
//!
//! The pictures' pixels aren't in it.

use aspis_display_svg::{
    Action, Desk, Key, Kind, Layers, MANAGER, Mode, NotDone, Owner, Refusal, Size, Studio, ToDesk,
    ToStudio, Turn, Unchanged,
    limits::{
        ATTENTION, BATCH, CHORDS, CLIENT_MEMORY, EVENTS, MADE, MANAGER_MEMORY, MEASURED, MEMORY,
        SECOND, SET_ASIDE, SHARED_MEMORY, WAITING,
    },
    testing::{ELEMENT, EMPTY, Element, Flat, Op, Picture, TEXT, What, batch},
};
use aspis_interfaces::aspis::{
    screen::v1::types::{Chord, u1::Modifiers as Beside},
    surface::v1::types::Modifiers,
};
use fuzz_alloc::{Bounded, live, peak, reset_peak};

#[global_allocator]
static ALLOC: Bounded = Bounded::mib(64);

const DM: u64 = 1;
/// What both halves may take beside the documents and what waits: their lists
/// and queues.
const OWN: usize = 64 * 1024;

/// The places for events of a surface, or of the window manager: 32 octets of
/// text each, a pointer event, and some numbers.
const QUEUE: usize = EVENTS * 96;

/// Nothing is shown, so nothing is drawn.
struct Nowhere(Picture);

impl Layers<Picture> for Nowhere {
    fn layer(&mut self, _: u64) -> &mut Picture {
        &mut self.0
    }
}

struct Server {
    desk: Desk<u8>,
    studio: Studio<Flat>,
    now: u64,
}

impl Server {
    fn talk(&mut self) {
        while let Some(m) = self.desk.next_message() {
            self.studio.take(m);
        }
        while let Some(m) = self.studio.next_message() {
            self.desk.take(m);
        }
    }

    fn window(&mut self, client: u32) -> u64 {
        let size = Size {
            width: 1,
            height: 1,
        };
        let made = self.desk.create(DM, client, Some(Kind::Window), size);
        self.talk();
        made.unwrap()
    }

    /// Fills a document up to this price with one text.
    fn fill(&mut self, surface: u64, octets: usize) {
        let element = Element {
            what: What::Text((octets - EMPTY - ELEMENT) as u32),
            x: 0,
            y: 0,
            width: 0,
            height: 0,
            cost: 0,
        };
        let ops = batch(&[Op::Create(1, element)]);
        self.now += SECOND;
        let asked = self.desk.change(self.now, surface, 1, &ops);
        assert_eq!(asked, Err(Refusal::Checking));
        self.talk();
        while self.studio.turn(&mut Nowhere(Picture::default())) != Turn::Idle {}
        self.talk();
        assert_eq!(self.desk.change(self.now, surface, 1, &[]), Ok(()));
    }
}

/// Keys go to a pad and a window, more than wait, and nobody takes any memory
/// for that.
fn typing_takes_nothing() {
    let mut desk: Desk<u8> = Desk::new();
    let by = Owner {
        badge: DM,
        session: 1,
        grant: 0,
    };
    desk.open(by).unwrap();
    let size = Size {
        width: 1,
        height: 1,
    };
    let mut made = |client, kind| desk.create(DM, client, Some(kind), size).unwrap();
    let (pad, window) = (made(MANAGER, Kind::Pad), made(1, Kind::Window));
    let types = |desk: &mut Desk<u8>| {
        for n in 1..3 * EVENTS as u32 {
            for action in [Action::Down, Action::Repeat, Action::Up] {
                let text = if action == Action::Up { "" } else { "secret" };
                desk.key(&Key::new(n, action, Modifiers(0), text).unwrap());
            }
        }
    };
    let begin = live();
    reset_peak();
    // A list of reserved keys takes none either. So a right one is never
    // refused as a wrong one because the memory is short.
    let chord = |usage| Chord {
        modifiers: Beside(1),
        usage,
    };
    for count in [CHORDS, 1, CHORDS] {
        let all = (0..count as u32).map(|n| chord(1_000 + n));
        assert_eq!(desk.reserve(DM, all), Ok(()));
        let one_more = (0..=CHORDS as u32).map(chord);
        assert_eq!(desk.reserve(DM, one_more), Err(NotDone::BadChords));
    }
    assert_eq!((live(), peak()), (begin, begin));
    let press = Key::new(ATTENTION.usage, Action::Down, Modifiers(0), "").unwrap();
    desk.key(&press);
    types(&mut desk);
    desk.focus(DM, Some(pad)).unwrap();
    let show = std::iter::from_fn(|| desk.next_message())
        .filter_map(|m| match m {
            ToStudio::Show { epoch, .. } => Some(epoch),
            _ => None,
        })
        .last();
    let surface = pad;
    let epoch = show.unwrap();
    desk.take(ToDesk::PadShown { surface, epoch });
    assert_eq!(desk.mode(), Mode::Entry { pad });
    types(&mut desk);
    assert_eq!(desk.remains().len(), EVENTS);
    // That list took some.
    reset_peak();
    desk.focus(DM, Some(window)).unwrap();
    types(&mut desk);
    assert_eq!((live(), peak()), (begin, begin));
    assert!(desk.remains().iter().all(|(s, ..)| *s == window));
}

#[test]
fn every_limit_at_once() {
    typing_takes_nothing();
    let begin = live();
    let mut s = Server {
        desk: Desk::new(),
        studio: Studio::new(),
        now: 0,
    };
    let empty = live() - begin;
    s.desk
        .open(Owner {
            badge: DM,
            session: 1,
            grant: 0,
        })
        .unwrap();
    let largest = EMPTY + ELEMENT + TEXT;
    let mut all = vec![];
    // The window manager's part, then what is shared, by clients with two
    // surfaces each, and what is set aside at every other surface.
    let mut left = MANAGER_MEMORY;
    while left > 0 {
        let one = left.min(largest);
        left -= one;
        all.push((MANAGER, one));
    }
    let mut left = SHARED_MEMORY;
    for i in 0.. {
        let one = left.min(CLIENT_MEMORY / 2 - SET_ASIDE);
        left -= one;
        all.push((1 + i / 2, one + SET_ASIDE));
        if all.len() == MADE {
            break;
        }
    }
    let documents: usize = all.iter().map(|(_, n)| n).sum();
    let surfaces: Vec<_> = all
        .into_iter()
        .map(|(client, octets)| {
            let surface = s.window(client);
            s.fill(surface, octets);
            surface
        })
        .collect();
    assert_eq!(s.studio.octets(), documents);
    assert!(documents <= MEMORY);
    let full = live() - begin;

    // The longest of each waits at every surface. No batch is checked before
    // all are there.
    let long = vec![0xff; BATCH];
    let words = "x".repeat(MEASURED);
    let others = live() - begin - full;
    reset_peak();
    s.now += SECOND;
    for surface in &surfaces {
        let changed = s.desk.change(s.now, *surface, 2, &long);
        assert_eq!(changed, Err(Refusal::Checking));
        let measured = s.desk.measure(s.now, *surface, 1, 0, &words, None);
        assert_eq!(measured, Err(Refusal::Checking));
        s.talk();
    }
    let waiting = live() - begin - others;
    while s.studio.turn(&mut Nowhere(Picture::default())) != Turn::Idle {}
    s.talk();
    let most = peak() - begin - others;
    for surface in &surfaces {
        let refused = s.desk.change(s.now, *surface, 2, &[]);
        assert!(matches!(
            refused,
            Err(Refusal::Unchanged(Unchanged::Bad { .. }))
        ));
    }
    let bound = documents + WAITING + MADE * (MEASURED + QUEUE) + QUEUE + OWN;
    assert!(empty <= QUEUE + OWN && most <= bound, "{most} of {bound}");

    // All of it comes back.
    s.desk.settle(|_| false, |_| true);
    while s.desk.next_ended().is_some() {}
    s.talk();
    assert_eq!(s.studio.octets(), 0);
    drop(surfaces);
    let after = live() - begin - others;
    // Not before the last count: the test runner keeps what is printed.
    println!(
        "empty {empty}, documents {documents} of {MEMORY}, full {full}, \
         with all that waits {waiting}, most {most}"
    );
    assert!(after <= empty, "{after} of {empty}");
}
