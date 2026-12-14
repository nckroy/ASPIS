// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The log ring's stream against a host ring that reads as the kernel's
//! does (kernel/src/syscall/log.rs): records by position, the oldest when
//! none is given, text longer than the buffer's room in pieces, and loss
//! when the reader falls behind.

mod common;

use std::cell::RefCell;
use std::rc::Rc;

use aspis_rt::interfaces::log_ring::v1 as log_ring;
use aspis_rt::kernel::LogRing;
use common::{Answer, TestPage, recorder};
use idl_rt::kernel::{Slot, Text, Writer, buffer};
use log_ring::Calls as _;

/// A writer that runs before a read, with the read's position and offset.
type Meddle = dyn FnMut(&mut Ring, Option<u64>, u64);

/// The host ring: record i ends at position i + 1, and the ring holds
/// those from `oldest` on.
#[derive(Default)]
struct Ring {
    texts: Vec<String>,
    oldest: usize,
    count: u64,
    /// Called before each read with the read's (after, offset): a writer
    /// that runs between pieces.
    meddle: Option<Box<Meddle>>,
}

const LOG_RING: u16 = 0x0110;

fn serve(ring: Rc<RefCell<Ring>>, page: aspis_rt::buffer::Page) {
    recorder(move |s| {
        assert_eq!(s.interface, LOG_RING);
        let mut r = ring.borrow_mut();
        match s.method {
            1 => {
                let after = (s.input[0] != 0).then_some(s.input[1]);
                let offset = s.input[2];
                if let Some(mut m) = r.meddle.take() {
                    m(&mut r, after, offset);
                    r.meddle = Some(m);
                }
                let mut at = after.map_or(r.oldest, |p| p as usize);
                let lost = at < r.oldest;
                at = at.max(r.oldest);
                let Some(text) = r.texts.get(at) else {
                    return Answer {
                        word: 0,
                        output: vec![at as u64, 0, 0, 0, lost as u64],
                    };
                };
                let mut area = [0u8; buffer::ROOM];
                let mut w = Writer::new(&mut area);
                w.word(at as u64 * 10).unwrap(); // sequence
                w.word(at as u64 * 100).unwrap(); // ticks
                w.word(2).unwrap(); // level
                w.word(1).unwrap(); // cpu
                w.octets(b"test").unwrap();
                w.word(text.len() as u64).unwrap();
                let pre = w.len();
                let rest = &text.as_bytes()[offset as usize..];
                let n = rest.len().min(buffer::ROOM - pre);
                area[pre..pre + n].copy_from_slice(&rest[..n]);
                page.write(buffer::BUFFER_WORDS, &area);
                Answer {
                    word: 0,
                    output: vec![at as u64 + 1, n as u64, text.len() as u64, 1, lost as u64],
                }
            }
            2 => {
                // Nothing will arrive: say the count moved, once.
                r.count = s.input[0] + 1;
                if r.texts.len() <= r.oldest + 1 {
                    r.texts.push("arrived".into());
                }
                Answer {
                    word: 0,
                    output: vec![r.count],
                }
            }
            m => panic!("method {m}"),
        }
    });
}

fn text_of(i: usize, len: usize) -> String {
    (0..len)
        .map(|k| char::from(b'a' + ((i + k) % 26) as u8))
        .collect()
}

#[test]
fn records_resume_by_position() {
    let p = TestPage::install();
    let ring = Rc::new(RefCell::new(Ring {
        texts: vec![
            "one".into(),
            "two".into(),
            text_of(2, 900),
            text_of(3, 1024),
        ],
        ..Ring::default()
    }));
    serve(ring.clone(), p.page());
    let r = LogRing::from(Slot(9));
    let mut s = r.read(None).expect("stream");
    assert_eq!(s.position(), None);
    let a = s.try_next().unwrap().expect("one");
    assert_eq!(
        (a.value.text.as_str(), a.position, a.lost),
        ("one", 1, false)
    );
    assert_eq!(a.value.sequence, 0);
    assert_eq!(a.value.tag, Text::new("test").unwrap());
    assert_eq!(a.value.level, log_ring::types::Level(2));
    let b = s.try_next().unwrap().expect("two");
    assert_eq!((b.value.text.as_str(), b.position), ("two", 2));
    // Longer than the room: two pieces.
    let c = s.try_next().unwrap().expect("long");
    assert_eq!(c.value.text.as_str(), text_of(2, 900));
    let d = s.try_next().unwrap().expect("longest");
    assert_eq!(d.value.text.as_str(), text_of(3, 1024));
    assert_eq!(d.value.sequence, 30);
    // Nothing more: None, and the same position.
    assert!(s.try_next().unwrap().is_none());
    assert_eq!(s.position(), Some(4));
    // A stream resumes from a position.
    let mut again = r.read(Some(1)).expect("stream");
    assert_eq!(
        again.try_next().unwrap().unwrap().value.text.as_str(),
        "two"
    );
}

#[test]
fn falling_behind_reports_loss() {
    let p = TestPage::install();
    let ring = Rc::new(RefCell::new(Ring {
        texts: (0..6).map(|i| format!("r{i}")).collect(),
        oldest: 4,
        ..Ring::default()
    }));
    serve(ring.clone(), p.page());
    let mut s = LogRing::from(Slot(9)).read(Some(1)).expect("stream");
    let a = s.try_next().unwrap().unwrap();
    assert_eq!((a.value.text.as_str(), a.lost), ("r4", true));
    let b = s.try_next().unwrap().unwrap();
    assert_eq!((b.value.text.as_str(), b.lost), ("r5", false));
}

#[test]
fn an_item_overwritten_between_pieces_starts_again() {
    let p = TestPage::install();
    let ring = Rc::new(RefCell::new(Ring {
        texts: vec![text_of(0, 1000), text_of(1, 1000)],
        ..Ring::default()
    }));
    // The first second piece finds record 0 gone.
    let mut once = true;
    ring.borrow_mut().meddle = Some(Box::new(move |r: &mut Ring, _, offset| {
        if offset != 0 && once {
            once = false;
            r.oldest = 1;
        }
    }));
    serve(ring.clone(), p.page());
    let mut s = LogRing::from(Slot(9)).read(None).expect("stream");
    let a = s.try_next().unwrap().unwrap();
    assert_eq!(a.value.text.as_str(), text_of(1, 1000));
    assert!(a.lost, "the overwritten record was lost");
    assert_eq!(a.position, 2);
}

#[test]
fn next_waits_through_the_ring() {
    let p = TestPage::install();
    let ring = Rc::new(RefCell::new(Ring::default()));
    serve(ring.clone(), p.page());
    let mut s = LogRing::from(Slot(9)).read(None).expect("stream");
    assert!(s.try_next().unwrap().is_none());
    let a = s.wait_next().expect("arrives");
    assert_eq!(a.value.text.as_str(), "arrived");
}

/// After a loss, every piece of the oldest record is read from the same
/// stale position, so each reports the loss: the record still comes back
/// whole, once, and the stream moves on.
#[test]
fn a_long_record_after_a_loss_is_read() {
    let p = TestPage::install();
    let ring = Rc::new(RefCell::new(Ring {
        texts: vec!["r0".into(), "r1".into(), text_of(2, 1000), "r3".into()],
        oldest: 2,
        ..Ring::default()
    }));
    serve(ring.clone(), p.page());
    let mut s = LogRing::from(Slot(9)).read(Some(1)).expect("stream");
    let a = s.try_next().unwrap().expect("the long record");
    assert_eq!(a.value.text.as_str(), text_of(2, 1000));
    assert_eq!((a.position, a.lost), (3, true));
    let b = s.try_next().unwrap().expect("r3");
    assert_eq!(
        (b.value.text.as_str(), b.position, b.lost),
        ("r3", 4, false)
    );
    assert!(s.try_next().unwrap().is_none());
}
