// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! How much heap Display SVG's logic takes with every limit reached (C45a),
//! for its program's row: all surfaces, all documents' memory, and a longest
//! batch and a longest text that wait at each surface. It is here since
//! counting needs an allocator, which needs `unsafe`, and `fuzz-alloc` is one.
//!
//! The pictures' pixels aren't in it, nor the events that wait, which come with
//! the step after.

use aspis_display_svg::{
    Desk, Kind, Layers, MANAGER, Owner, Refusal, Size, Studio, Turn, Unchanged,
    limits::{
        BATCH, CLIENT_MEMORY, MADE, MANAGER_MEMORY, MEASURED, MEMORY, SECOND, SET_ASIDE,
        SHARED_MEMORY, WAITING,
    },
    testing::{ELEMENT, EMPTY, Element, Flat, Op, Picture, TEXT, What, batch},
};
use fuzz_alloc::{Bounded, live, peak, reset_peak};

#[global_allocator]
static ALLOC: Bounded = Bounded::mib(64);

const DM: u64 = 1;
/// What both halves may take beside the documents and what waits: their lists
/// and queues.
const OWN: usize = 64 * 1024;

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

#[test]
fn every_limit_at_once() {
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
    let bound = documents + WAITING + MADE * MEASURED + OWN;
    assert!(empty <= OWN && most <= bound, "{most} of {bound}");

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
