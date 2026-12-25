// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Every refusal of `aspis.display`, by name, and that a refusal changes
//! nothing: not the output, not the memory, not the screen.

mod common;

use aspis_display::{
    BAND, BUFFERS, MAX_BUFFER, MAX_FRAMEBUFFER, Output, Owner, PAGE, PixelFormat, Rect, Refusal,
    Shape,
};
use aspis_interfaces::aspis::display::v1::errors::Error;
use common::{Fake, Frame, NotMapped2, State, rect};
use idl_rt::error::Outcome;

/// The rows of the framebuffer are longer than the output's.
const FRAME: Frame = Frame {
    width: 200,
    height: 6,
    stride: 210,
    offset: 64,
};
const BGRX: PixelFormat = PixelFormat::BGRX8888;

const A: Owner<u8> = Owner {
    badge: 9,
    session: 1,
    grant: 1,
};
/// A newer session of the same grant. Its badge is a smaller number, since a
/// badge says nothing about which is newer.
const A2: Owner<u8> = Owner {
    badge: 2,
    session: 2,
    grant: 1,
};
const B: Owner<u8> = Owner {
    badge: 3,
    session: 3,
    grant: 2,
};

/// Two bands and five rows.
const TALL: Frame = Frame {
    width: 20,
    height: 2 * BAND + 5,
    stride: 23,
    offset: 64,
};

struct World {
    out: Output<u8>,
    port: Fake,
    size: (u32, u32, u32),
}

impl World {
    fn new() -> Self {
        World::of(FRAME)
    }

    fn of(frame: Frame) -> Self {
        World {
            out: Output::new(Some(frame.shape())),
            port: Fake::new(frame.octets()),
            size: (frame.width, frame.height, 4 * frame.width),
        }
    }

    fn claim(&mut self, by: Owner<u8>) -> Result<Option<&'static str>, Refusal> {
        self.out.claim(&mut self.port, by, 0)
    }

    fn import(&mut self, by: Owner<u8>, memory: usize) -> Result<u32, Refusal> {
        self.out
            .import(&mut self.port, by.badge, memory, BGRX, self.size)
    }

    fn present(&mut self, by: Owner<u8>, buffer: u32, damage: &[Rect]) -> Result<u64, Refusal> {
        let damage = damage.iter().cloned();
        self.out
            .present(&mut self.port, by.badge, 0, buffer, damage)
    }

    fn drop_buffer(&mut self, by: Owner<u8>, buffer: u32) -> Result<(), Refusal> {
        self.out.drop_buffer(&mut self.port, by.badge, buffer)
    }

    /// Does `f`, which must be refused with `why`, and must change nothing.
    fn refused<T: std::fmt::Debug>(
        &mut self,
        why: Refusal,
        f: impl FnOnce(&mut Self) -> Result<T, Refusal>,
    ) {
        let out = format!("{:?}", self.out);
        let port = self.port.clone();
        assert_eq!(f(self).unwrap_err(), why);
        assert_eq!(format!("{:?}", self.out), out, "{why:?} changed the output");
        assert_eq!(self.port, port, "{why:?} changed something");
    }
}

#[test]
fn each_refusal_is_its_error_of_the_interface() {
    let all = [
        (Refusal::NoSuchOutput, 1, "no_such_output"),
        (Refusal::AlreadyClaimed, 2, "already_claimed"),
        (Refusal::NotClaimed, 3, "not_claimed"),
        (Refusal::BadBuffer, 4, "bad_buffer"),
        (
            Refusal::TooManyBuffers { maximum: 4 },
            5,
            "too_many_buffers",
        ),
        (Refusal::NoSuchBuffer, 6, "no_such_buffer"),
        (Refusal::BadDamage, 7, "bad_damage"),
        (Refusal::NotSupported, 8, "not_supported"),
        (Refusal::OutputGone, 9, "output_gone"),
        (Refusal::BufferLost, 10, "buffer_lost"),
        (Refusal::NoMemory, 11, "no_memory"),
    ];
    for (r, code, name) in all {
        let e = Error::from(r);
        assert_eq!((e.code(), e.name()), (code, Some(name)));
        // Only a lost buffer and a lost output may leave part of a frame.
        let refused = e.outcome() == Outcome::Refused;
        let partly = matches!(r, Refusal::BufferLost | Refusal::OutputGone);
        assert_eq!(refused, !partly, "{r:?}");
    }
}

#[test]
fn no_such_output() {
    let mut w = World::new();
    w.claim(A).unwrap();
    let m = w.port.memory(2, 1);
    let b = w.import(A, m).unwrap();
    let gone = Refusal::NoSuchOutput;
    for output in [1, 7, u32::MAX] {
        w.refused(gone, |w| w.out.claim(&mut w.port, A, output));
        w.refused(gone, |w| w.out.present(&mut w.port, A.badge, output, b, []));
        w.refused(gone, |w| w.out.points(output));
        assert_eq!(w.out.set_mode(A.badge, output), gone);
        assert_eq!(w.out.flip(A.badge, output, b), gone);
    }
    assert_eq!(w.out.points(0), Ok(()));
    // Without a framebuffer it can use, a driver has no output at all.
    w.out = Output::new(None);
    w.port = Fake::new(0);
    w.refused(gone, |w| w.claim(A));
    w.refused(gone, |w| w.present(A, 1, &[]));
    w.refused(gone, |w| w.out.points(0));
    let m = w.port.memory(2, 1);
    w.refused(Refusal::NotClaimed, |w| w.import(A, m));
}

#[test]
fn already_claimed_and_who_may_take_over() {
    let mut w = World::new();
    assert_eq!(w.claim(A), Ok(Some("console")));
    w.refused(Refusal::AlreadyClaimed, |w| w.claim(B));
    // Its own claim again changes nothing, and has no console.
    let m = w.port.memory(2, 1);
    let b = w.import(A, m).unwrap();
    assert_eq!(w.claim(A), Ok(None));
    assert_eq!(w.out.buffers().count(), 1);
    // A newer session of the grant takes over, and the old one's buffers go.
    assert_eq!(w.claim(A2), Ok(None));
    assert_eq!(w.out.owner(), Some(A2));
    assert_eq!((w.out.buffers().count(), w.port.mapped), (0, [None; 4]));
    w.refused(Refusal::NotClaimed, |w| w.present(A, b, &[]));
    w.refused(Refusal::NoSuchBuffer, |w| w.present(A2, b, &[]));
    // The older one, which still lives, can't take it back.
    let b = w.import(A2, m).unwrap();
    w.refused(Refusal::AlreadyClaimed, |w| w.claim(A));
    assert_eq!(w.present(A2, b, &[]), Ok(1));
    // A session that lives keeps its claim, and one that has ended doesn't.
    w.out.settle(&mut w.port, |badge| badge == A2.badge);
    assert_eq!(w.out.owner(), Some(A2));
    w.out.settle(&mut w.port, |_| false);
    assert_eq!(w.out.owner(), None);
    // Once nobody has it, any session may claim, an older one too.
    assert_eq!(w.claim(A), Ok(None));
    w.out.settle(&mut w.port, |_| false);
    assert_eq!(w.claim(B), Ok(None));
}

#[test]
fn not_claimed() {
    let mut w = World::new();
    let m = w.port.memory(2, 1);
    let no = Refusal::NotClaimed;
    // Nobody has it, and then somebody else.
    for _ in 0..2 {
        w.refused(no, |w| w.import(A, m));
        w.refused(no, |w| w.present(A, 1, &[]));
        assert_eq!(w.out.set_mode(A.badge, 0), no);
        assert_eq!(w.out.flip(A.badge, 0, 1), no);
        w.refused(Refusal::NoSuchBuffer, |w| w.drop_buffer(A, 1));
        w.claim(B).unwrap();
        let _ = w.import(B, m);
    }
}

#[test]
fn bad_buffer() {
    let mut w = World::new();
    w.claim(A).unwrap();
    let m = w.port.memory(2, 1);
    let shape = |w: &mut World, format, size| {
        w.refused(Refusal::BadBuffer, |w| {
            w.out.import(&mut w.port, A.badge, m, format, size)
        });
    };
    for format in [0, 2, 3, 255] {
        shape(&mut w, PixelFormat(format), (200, 6, 800));
    }
    for size in [
        (0, 6, 800),
        (200, 0, 800),
        (200, 6, 0),
        (200, 6, 799),
        (200, 6, 796),
        (200, 6, 802),
        // A row's octets, or all rows', past 32 bits, and past the bound.
        (1 << 30, 1, 800),
        (u32::MAX, 1, u32::MAX),
        (u32::MAX, u32::MAX, u32::MAX - 3),
        (1, u32::MAX, u32::MAX - 3),
        (1, 1, 1 << 31),
        // One page more than the object has.
        (200, 11, 800),
    ] {
        shape(&mut w, BGRX, size);
    }
    // Not anonymous, or destroyed.
    let pager = w.port.memory(2, 1);
    w.port.memories[pager].anonymous = false;
    w.refused(Refusal::BadBuffer, |w| w.import(A, pager));
    let gone = w.port.memory(2, 1);
    w.port.memories[gone].gone = true;
    w.refused(Refusal::BadBuffer, |w| w.import(A, gone));
    // Gone just before it is mapped.
    w.port.faults.map = Some(NotMapped2::Memory);
    assert_eq!(w.import(A, m), Err(Refusal::BadBuffer));
    assert_eq!(w.out.buffers().count(), 0);
    // The rows fill the object to its last octet.
    let last = (200, 8192 / 800, 800);
    assert_eq!(w.out.import(&mut w.port, A.badge, m, BGRX, last), Ok(1));
}

/// The rows of a buffer may begin a page each, and be no further apart. A
/// wider step would spread a picture over more of the driver's addresses.
#[test]
fn a_buffers_rows_lie_a_page_apart_at_most() {
    let mut w = World::new();
    w.claim(A).unwrap();
    let m = w.port.memory(1_000, 1);
    let import = |w: &mut World, stride| {
        let size = (200, 6, stride);
        w.out.import(&mut w.port, A.badge, m, BGRX, size)
    };
    for stride in [4100, 8192, 400_000] {
        assert_eq!(import(&mut w, stride), Err(Refusal::BadBuffer), "{stride}");
    }
    assert_eq!(import(&mut w, 4096), Ok(1));
    let most = |width, height| {
        let size = (width, height, width);
        let shape = Shape::new(size, BGRX, 0, MAX_FRAMEBUFFER).unwrap();
        shape.most()
    };
    for (width, height, pages) in [(1, 1, 1), (200, 6, 6), (1024, 768, 768), (1025, 768, 1536)] {
        assert_eq!(most(width, height), pages * PAGE, "{width}x{height}");
    }
    // A picture of 8192x4096 fills the bound to its last octet, and no
    // output's buffer is larger.
    assert_eq!(most(8192, 4096), MAX_BUFFER);
    assert_eq!(most(8192, 4097), MAX_BUFFER);
    assert_eq!(most(1, 1 << 20), MAX_BUFFER);
}

#[test]
fn too_many_buffers_and_no_place_left() {
    let mut w = World::new();
    w.claim(A).unwrap();
    let m = w.port.memory(2, 1);
    let full = |maximum| Refusal::TooManyBuffers { maximum };
    for id in 1..=BUFFERS as u32 {
        assert_eq!(w.import(A, m), Ok(id));
    }
    w.refused(full(4), |w| w.import(A, m));
    // A dropped buffer's place is free, and its ID is never used again.
    w.drop_buffer(A, 2).unwrap();
    w.refused(Refusal::NoSuchBuffer, |w| w.drop_buffer(A, 2));
    assert_eq!(w.import(A, m), Ok(5));
    w.refused(Refusal::NoSuchBuffer, |w| w.present(A, 2, &[]));
    // An unmap that fails loses the place. The client's drop is done.
    for (lost, id) in [1, 3, 4, 5].into_iter().enumerate() {
        w.port.faults.unmap = true;
        assert_eq!(w.drop_buffer(A, id), Ok(()));
        if lost < 3 {
            // All the places that are left hold a buffer.
            w.refused(full(3 - lost as u32), |w| w.import(A, m));
        }
    }
    w.refused(full(0), |w| w.import(A, m));
    // A new claim doesn't bring them back, and never touches them.
    assert_eq!(w.claim(A2), Ok(None));
    w.refused(full(0), |w| w.import(A2, m));
}

#[test]
fn no_such_buffer() {
    let mut w = World::new();
    w.claim(A).unwrap();
    let m = w.port.memory(2, 1);
    let b = w.import(A, m).unwrap();
    for id in [0, b + 1, u32::MAX] {
        w.refused(Refusal::NoSuchBuffer, |w| w.present(A, id, &[]));
        w.refused(Refusal::NoSuchBuffer, |w| w.drop_buffer(A, id));
        assert_eq!(w.out.flip(A.badge, 0, id), Refusal::NoSuchBuffer);
    }
    // Another client's isn't one that it can name.
    w.refused(Refusal::NoSuchBuffer, |w| w.drop_buffer(B, b));
}

#[test]
fn bad_damage() {
    let mut w = World::new();
    w.claim(A).unwrap();
    let m = w.port.memory(4, 1);
    let b = w.import(A, m).unwrap();
    let whole = rect(0, 0, 200, 6);
    let good = rect(3, 1, 5, 2);
    let max = u32::MAX;
    for bad in [
        rect(0, 0, 201, 1),
        rect(0, 0, 1, 7),
        rect(200, 0, 1, 1),
        rect(0, 6, 1, 1),
        rect(max, 0, 2, 1),
        rect(1, 0, max, 1),
        rect(0, max, 1, 2),
        rect(0, 1, 1, max),
        rect(max, max, max, max),
        rect(201, 0, 0, 1),
    ] {
        // One bad rectangle refuses the call, the good ones before it too.
        w.refused(Refusal::BadDamage, |w| {
            w.present(A, b, &[good.clone(), bad])
        });
    }
    // Rectangles that overlap count as often as they come.
    let pixel = rect(0, 0, 1, 1);
    w.refused(Refusal::BadDamage, |w| {
        w.present(A, b, &[whole.clone(), pixel.clone()])
    });
    w.refused(Refusal::BadDamage, |w| {
        w.present(A, b, &vec![whole.clone(); 16])
    });
    // More than the interface lets a client send.
    w.refused(Refusal::BadDamage, |w| {
        w.present(A, b, &vec![pixel.clone(); 17])
    });
    // A buffer of another size than the output's.
    for size in [(199, 6, 800), (200, 5, 800), (200, 7, 800)] {
        let other = w.out.import(&mut w.port, A.badge, m, BGRX, size).unwrap();
        w.refused(Refusal::BadDamage, |w| w.present(A, other, &[]));
        w.drop_buffer(A, other).unwrap();
    }
    assert_eq!(w.port.copies, 0, "nothing was read for a refused frame");
    // The most that is taken: the whole output, and rectangles of nothing.
    let nothing = rect(200, 6, 0, 0);
    let all = [whole, nothing, rect(5, 0, 0, 6), rect(0, 3, 200, 0)];
    assert_eq!(w.present(A, b, &all), Ok(1));
    assert_eq!((w.port.copies, w.port.copied), (1, 6 * 800), "one band");
}

#[test]
fn not_supported() {
    let mut w = World::new();
    w.claim(A).unwrap();
    let m = w.port.memory(2, 1);
    let b = w.import(A, m).unwrap();
    assert_eq!(w.out.set_mode(A.badge, 0), Refusal::NotSupported);
    assert_eq!(w.out.flip(A.badge, 0, b), Refusal::NotSupported);
}

#[test]
fn output_gone() {
    // Retired before anybody claimed: the claim is refused, and not kept.
    let mut w = World::new();
    w.port.state = State::Retired;
    w.refused(Refusal::OutputGone, |w| w.claim(A));
    // Retired after: the next frame is refused, and so is a claim, which
    // ends the one there was, with its buffers.
    let mut w = World::new();
    w.claim(A).unwrap();
    let m = w.port.memory(2, 1);
    let b = w.import(A, m).unwrap();
    w.port.state = State::Retired;
    w.refused(Refusal::OutputGone, |w| w.present(A, b, &[]));
    w.refused(Refusal::AlreadyClaimed, |w| w.claim(B));
    assert_eq!(w.claim(A), Err(Refusal::OutputGone));
    assert_eq!((w.out.owner(), w.port.mapped), (None, [None; 4]));
}

/// Another driver retires the framebuffer while a frame is copied: the copy
/// stops at the next band, and the frame doesn't count.
#[test]
fn output_gone_during_a_copy() {
    // The retire comes before the first row, in each band, at its last row
    // and its first, and at the last row, after which nothing is left to copy.
    let (all, two) = (TALL.height, 2 * BAND);
    let cases = [(0, 1), (5, 1), (BAND - 1, 1), (BAND, 2), (two - 1, 2)];
    let last = [(two, 3), (all - 1, 3)];
    for (row, bands) in cases.into_iter().chain(last) {
        let rows = (bands * BAND).min(all);
        let mut w = World::of(TALL);
        w.claim(A).unwrap();
        let m = w.port.memory(3, 1);
        let b = w.import(A, m).unwrap();
        w.port.faults.retire = Some(row);
        let got = w.present(A, b, &[rect(0, 0, 20, all)]);
        assert_eq!(got, Err(Refusal::OutputGone), "row {row}");
        assert_eq!((w.out.frame(), w.port.count), (0, 0));
        assert_eq!(w.port.copies, u64::from(bands), "row {row}");
        assert_eq!(w.port.late, 80 * (rows - row) as usize);
        assert!(w.port.late <= 80 * BAND as usize, "more than a band after");
        for y in 0..all {
            let want = if y < rows { [1; 4] } else { [0xee; 4] };
            assert_eq!(w.port.screen[TALL.at(19, y)], want, "row {y}");
        }
        // It stays so, and a claim ends what the session had.
        w.refused(Refusal::OutputGone, |w| w.present(A, b, &[]));
        assert_eq!(w.claim(A), Err(Refusal::OutputGone));
        assert_eq!(w.port.mapped, [None; 4]);
    }
}

#[test]
fn buffer_lost() {
    let mut w = World::new();
    w.claim(A).unwrap();
    let m = w.port.memory(2, 1);
    let b = w.import(A, m).unwrap();
    let whole = [rect(0, 0, 200, 6)];
    // Gone before the first row.
    w.port.memories[m].gone = true;
    let before = w.port.screen.clone();
    assert_eq!(w.present(A, b, &whole), Err(Refusal::BufferLost));
    assert_eq!((w.port.copies, w.out.frame()), (0, 0));
    assert_eq!(w.port.screen, before);
    // Lost in the third row: what came before is drawn, and no frame counts.
    w.port.memories[m].gone = false;
    w.port.faults.lose = Some(2);
    assert_eq!(w.present(A, b, &whole), Err(Refusal::BufferLost));
    assert_eq!((w.out.frame(), w.port.count), (0, 0));
    assert_eq!(w.port.screen[FRAME.at(199, 1)], [1; 4]);
    assert_eq!(w.port.screen[FRAME.at(99, 2)], [1; 4]);
    assert_eq!(w.port.screen[FRAME.at(100, 2)], [0xee; 4]);
    assert_eq!(w.port.screen[FRAME.at(0, 3)], [0xee; 4]);
    // The buffer is there until the client drops it, and another shows the
    // same damage.
    w.drop_buffer(A, b).unwrap();
    let again = w.port.memory(2, 9);
    let c = w.import(A, again).unwrap();
    assert_eq!(w.present(A, c, &whole), Ok(1));
    assert_eq!(w.port.screen[FRAME.at(199, 5)], [9; 4]);
}

/// A page that was never written, under the damage, loses the frame before
/// anything is drawn. Each page is asked for once, whatever the rectangles,
/// and none if nothing is missing in the whole object.
#[test]
fn each_page_is_asked_for_once() {
    let mut w = World::of(TALL);
    w.claim(A).unwrap();
    // Each row has a page of its own, and the object a page after them.
    let rows = u64::from(TALL.height);
    let m = w.port.memory(TALL.height as usize + 1, 1);
    let size = (TALL.width, TALL.height, PAGE as u32);
    let b = w.out.import(&mut w.port, A.badge, m, BGRX, size).unwrap();
    // Sixteen columns, from the right to the left, one of them twice.
    let mut columns: Vec<Rect> = (0..15).rev().map(|x| rect(x, 0, 1, TALL.height)).collect();
    columns.push(rect(3, 0, 1, TALL.height));
    assert_eq!(w.present(A, b, &columns), Ok(1));
    assert!(w.port.asked.is_empty());
    w.port.memories[m].missing.insert(rows);
    assert_eq!(w.present(A, b, &columns), Ok(2));
    assert!(w.port.asked.iter().copied().eq(0..rows));
    // Only what is under the damage counts.
    for (missing, damage, want) in [
        (5, vec![rect(0, 0, 20, 5)], Ok(3)),
        (5, vec![rect(0, 0, 20, 6)], Err(Refusal::BufferLost)),
        (5, vec![rect(9, 6, 1, 2), rect(0, 4, 1, 1)], Ok(4)),
        (0, vec![rect(0, 0, 0, 9), rect(0, 0, 9, 0)], Ok(5)),
        (rows - 1, columns.clone(), Err(Refusal::BufferLost)),
    ] {
        w.port.memories[m].missing = [missing].into();
        (w.port.asked, w.port.copies) = Default::default();
        assert_eq!(w.present(A, b, &damage), want, "{missing} {damage:?}");
        assert!(want.is_ok() || w.port.copies == 0, "something is drawn");
    }
}

/// Where a row has several pages, one that a rectangle further right has
/// passed is still asked for.
#[test]
fn a_page_left_of_the_one_before_is_asked_for() {
    const WIDE: Frame = Frame {
        width: 3 * 1024,
        height: 2,
        stride: 3 * 1024,
        offset: 0,
    };
    let mut w = World::of(WIDE);
    w.claim(A).unwrap();
    let m = w.port.memory(6, 1);
    let b = w.import(A, m).unwrap();
    let damage = [rect(2048, 0, 1024, 2), rect(0, 0, 1024, 2)];
    for (missing, lost) in [(0, true), (1, false), (2, true), (3, true), (4, false)] {
        w.port.memories[m].missing = [missing].into();
        w.port.asked.clear();
        let got = w.present(A, b, &damage);
        assert_eq!(got.err(), lost.then_some(Refusal::BufferLost), "{missing}");
    }
    assert!(w.port.asked.iter().copied().eq([0, 2, 3, 5]));
}

#[test]
fn no_memory() {
    let mut w = World::new();
    w.claim(A).unwrap();
    let m = w.port.memory(2, 1);
    w.port.faults.map = Some(NotMapped2::NoMemory);
    assert_eq!(w.import(A, m), Err(Refusal::NoMemory));
    assert_eq!((w.out.buffers().count(), w.port.mapped), (0, [None; 4]));
    // The ID wasn't given to anybody.
    assert_eq!(w.import(A, m), Ok(1));
}

#[test]
fn a_framebuffer_the_driver_cannot_draw_on_has_no_shape() {
    let new = |size, format, offset, octets| Shape::new(size, format, offset, octets);
    let size = (200, 6, 210);
    let octets = 210 * 6 * 4;
    let s = new(size, BGRX, 64, octets + 64).unwrap();
    assert_eq!((s.width(), s.height(), s.format()), (200, 6, BGRX));
    assert!(new(size, PixelFormat::RGBX8888, 0, octets).is_some());
    // The last row doesn't fit, the first pixel isn't aligned, the format
    // is another.
    assert_eq!(new(size, BGRX, 64, octets + 63), None);
    assert_eq!(new(size, BGRX, 2, octets + 64), None);
    for format in [0, 3, 255] {
        assert_eq!(new(size, PixelFormat(format), 0, octets), None);
    }
    for size in [(0, 6, 210), (200, 0, 210), (211, 6, 210)] {
        assert_eq!(new(size, BGRX, 0, octets), None);
    }
    let max = u32::MAX;
    assert_eq!(new((max, max, max), BGRX, u64::MAX - 3, u64::MAX), None);
    assert_eq!(new((1, 1, 1), BGRX, u64::MAX - 3, u64::MAX), None);
    assert!(new((1, 1, 1), BGRX, 0, MAX_FRAMEBUFFER).is_some());
    assert_eq!(new((1, 1, 1), BGRX, 0, MAX_FRAMEBUFFER + 1), None);
}
