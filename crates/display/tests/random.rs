// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Three clients of two grants use one output at random, with numbers drawn
//! over all of `u32`, while their memory goes away under them and the
//! driver's copies, maps and unmaps fail (ADR 0080, rules 2 to 4).
//!
//! A model that knows the rules and copies pixel by pixel says what each
//! call must answer. After each one:
//!
//! - the output has the owner that the model has, whose session lives, and
//!   exactly its buffers; without an owner there is none;
//! - every mapping is a buffer's, or one that couldn't be taken away;
//! - the screen shows what the frames that succeeded give. Under the damage
//!   of a frame that was lost, a pixel is the old one or the new one. So it is
//!   when the framebuffer is retired during the copy, and then at most the
//!   rest of one band was written after the retire;
//! - both counts stand at the last frame;
//! - a frame took one copy for each band of each rectangle, and wrote the
//!   damage and nothing more;
//! - a page that was never written loses the frame before a pixel is drawn,
//!   and no page is asked for twice, or is loaded without being there.
//!
//! 20,000 seeds per change; `KSCHED_RUNS_SCALE` times as many nightly, as
//! for the other seeded host tests.

mod common;

use aspis_display::{BAND, BUFFERS, Output, Owner, PixelFormat, Rect, Refusal};
use common::{Fake, Frame, NotMapped2, State, rect};

fn runs() -> u64 {
    let scale = std::env::var("KSCHED_RUNS_SCALE")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(1)
        .max(1);
    20_000u64.saturating_mul(scale)
}

/// SplitMix64.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    fn one_in(&mut self, n: u64) -> bool {
        self.below(n) == 0
    }

    /// `good`, or now and then a number near it, or any.
    fn near(&mut self, good: u32) -> u32 {
        match self.below(160) {
            0 => self.next() as u32,
            1 => good.wrapping_add(1),
            2 => good.wrapping_sub(1),
            3 => 0,
            4 => u32::MAX - self.below(4) as u32,
            _ => good,
        }
    }
}

struct Seed(u64);

impl Drop for Seed {
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!("aspis-display: seed {:#x} failed", self.0);
        }
    }
}

/// A buffer as the model has it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Buffer {
    id: u32,
    memory: usize,
    size: (u32, u32, u32),
}

struct Client {
    grant: u8,
    /// Its session's badge, which another session may have had, its number,
    /// and whether it lives.
    badge: u64,
    session: u64,
    lives: bool,
    /// The IDs that it ever got, its earlier runs' too.
    ids: Vec<u32>,
}

/// What the runs reached.
#[derive(Debug, Default)]
struct Totals {
    frames: u64,
    lost: u64,
    /// Those of a page that wasn't there, before the copy.
    missing: u64,
    imports: u64,
    takeovers: u64,
    /// Claims of a session older than the owner's.
    late_claims: u64,
    /// Frames of more than one band.
    bands: u64,
    /// Frames during whose copy the framebuffer was retired.
    cut: u64,
    refused: u64,
    stuck: u64,
    ended: u64,
}

struct World {
    rng: Rng,
    frame: Frame,
    out: Output<u8>,
    port: Fake,
    clients: Vec<Client>,
    next_session: u64,
    // The model.
    owner: Option<usize>,
    buffers: Vec<Buffer>,
    last_id: u32,
    screen: Vec<u8>,
    frames: u64,
}

impl World {
    fn new(seed: u64) -> Self {
        let mut rng = Rng(seed);
        // Wide or tall: a picture of a few pages, of up to three bands.
        let (width, height) = match rng.below(3) {
            0 => (1 + rng.below(12) as u32, 1 + rng.below(190) as u32),
            _ => (1 + rng.below(140) as u32, 1 + rng.below(6) as u32),
        };
        let frame = Frame {
            width,
            height,
            stride: width + rng.below(4) as u32,
            offset: 4 * rng.below(4) as u32,
        };
        let mut port = Fake::new(frame.octets());
        for i in 0..5 {
            let pages = 1 + frame.octets() / 4096 + rng.below(2) as usize;
            let m = port.memory(pages, i + 1);
            port.memories[m].anonymous = !rng.one_in(12);
        }
        let client = |grant, session| Client {
            grant,
            badge: session,
            session,
            lives: true,
            ids: Vec::new(),
        };
        World {
            rng,
            frame,
            out: Output::new(Some(frame.shape())),
            screen: port.screen.clone(),
            port,
            clients: vec![client(1, 1), client(1, 2), client(2, 3)],
            next_session: 4,
            owner: None,
            buffers: Vec::new(),
            last_id: 0,
            frames: 0,
        }
    }

    fn by(&self, c: usize) -> Owner<u8> {
        Owner {
            badge: self.clients[c].badge,
            session: self.clients[c].session,
            grant: self.clients[c].grant,
        }
    }

    /// The places that can still hold a buffer.
    fn usable(&self) -> usize {
        self.port.stuck.iter().filter(|s| !**s).count()
    }

    fn end_claim(&mut self) {
        self.owner = None;
        self.buffers.clear();
    }

    /// Something of the outside changes: a fault to come, a client's memory,
    /// or the framebuffer's state.
    fn meddle(&mut self) {
        let r = &mut self.rng;
        let f = &mut self.port.faults;
        let rows = 2 * u64::from(self.frame.height);
        match r.below(11) {
            10 => {
                let m = &mut self.port.memories[r.below(5) as usize];
                m.missing.insert(r.below(m.pages()));
            }
            0 => f.lose = Some(r.below(rows) as u32),
            1 => f.map = Some([NotMapped2::NoMemory, NotMapped2::Memory][r.below(2) as usize]),
            2 => f.unmap = r.one_in(2),
            3 => {
                let m = r.below(5) as usize;
                self.port.memories[m].gone = r.one_in(3);
            }
            4 if r.one_in(30) => self.port.state = State::Retired,
            5 if r.one_in(10) => f.retire = Some(r.below(rows) as u32),
            // The client draws its next picture.
            _ => {
                let m = r.below(5) as usize;
                let (fill, step) = (r.next() as u8, r.below(3) as u8);
                self.port.memories[m].missing.clear();
                let rows = self.port.memories[m].data.iter_mut().enumerate();
                for (i, o) in rows {
                    *o = fill.wrapping_add((i as u8).wrapping_mul(step));
                }
            }
        }
    }

    fn claim(&mut self, c: usize, t: &mut Totals) {
        let output = if self.rng.one_in(30) {
            self.rng.next() as u32
        } else {
            0
        };
        let state = self.port.state;
        let by = self.by(c);
        let got = self.out.claim(&mut self.port, by, output);
        let other = self.owner.filter(|o| *o != c);
        let want = if output != 0 {
            Err(Refusal::NoSuchOutput)
        } else if other.is_some_and(|o| self.clients[o].grant != self.clients[c].grant) {
            Err(Refusal::AlreadyClaimed)
        } else if other.is_some_and(|o| self.clients[o].session > self.clients[c].session) {
            t.late_claims += 1;
            Err(Refusal::AlreadyClaimed)
        } else {
            if other.is_some() {
                t.takeovers += 1;
                self.end_claim();
            }
            match state {
                State::Kernel => Ok(Some("console")),
                State::Claimed => Ok(None),
                State::Retired => Err(Refusal::OutputGone),
            }
        };
        assert_eq!(got, want, "claim");
        match want {
            Ok(_) => self.owner = Some(c),
            Err(Refusal::OutputGone) => self.end_claim(),
            Err(_) => t.refused += 1,
        }
    }

    fn import(&mut self, c: usize, t: &mut Totals) {
        let f = self.frame;
        let r = &mut self.rng;
        let memory = r.below(5) as usize;
        let longer = [0, 0, 1, 7][r.below(4) as usize];
        let size = (
            r.near(f.width),
            r.near(f.height),
            r.near(4 * (f.width + longer)),
        );
        let format = if r.one_in(30) { r.next() as u8 } else { 1 };
        let failing = self.port.faults.map;
        let badge = self.clients[c].badge;
        let format = PixelFormat(format);
        let got = self.out.import(&mut self.port, badge, memory, format, size);

        let (w, h, stride) = (u128::from(size.0), u128::from(size.1), u128::from(size.2));
        let m = &self.port.memories[memory];
        let good = format == PixelFormat::BGRX8888
            && w > 0
            && h > 0
            && stride >= 4 * w
            && stride % 4 == 0
            && stride * h <= u128::from((4 * f.width).div_ceil(4096) * 4096 * f.height)
            && m.anonymous
            && !m.gone
            && stride * h <= m.data.len() as u128;
        let want = if self.owner != Some(c) {
            Err(Refusal::NotClaimed)
        } else if self.buffers.len() == self.usable() {
            let maximum = self.usable() as u32;
            Err(Refusal::TooManyBuffers { maximum })
        } else if !good {
            Err(Refusal::BadBuffer)
        } else {
            match failing {
                Some(NotMapped2::NoMemory) => Err(Refusal::NoMemory),
                Some(NotMapped2::Memory) => Err(Refusal::BadBuffer),
                None => Ok(()),
            }
        };
        assert_eq!(got.map(|_| ()), want, "import {size:?} {format:?}");
        let Ok(id) = got else {
            t.refused += 1;
            return;
        };
        t.imports += 1;
        assert!(id > self.last_id, "ID {id} used again");
        self.last_id = id;
        self.clients[c].ids.push(id);
        self.buffers.push(Buffer { id, memory, size });
    }

    /// An ID that the client may know: one of its own, or any.
    fn an_id(&mut self, c: usize) -> u32 {
        let ids = &self.clients[c].ids;
        match (self.rng.below(12), ids.len() as u64) {
            (0, _) | (_, 0) => self.rng.next() as u32,
            (1, _) => self.last_id,
            // One of its newest.
            (_, n) => ids[(n - 1 - self.rng.below(n.min(3))) as usize],
        }
    }

    fn drop_buffer(&mut self, c: usize, t: &mut Totals) {
        let id = self.an_id(c);
        let badge = self.clients[c].badge;
        let got = self.out.drop_buffer(&mut self.port, badge, id);
        let held = self.buffers.iter().position(|b| b.id == id);
        match held.filter(|_| self.owner == Some(c)) {
            Some(i) => {
                assert_eq!(got, Ok(()), "drop {id}");
                self.buffers.remove(i);
            }
            None => {
                assert_eq!(got, Err(Refusal::NoSuchBuffer), "drop {id}");
                t.refused += 1;
            }
        }
    }

    /// Damage that is mostly inside the output, and sometimes too much.
    fn damage(&mut self) -> Vec<Rect> {
        let (w, h) = (u64::from(self.frame.width), u64::from(self.frame.height));
        let r = &mut self.rng;
        let count = match r.below(8) {
            0 => 0,
            1 => 16,
            2 => 17,
            _ => 1 + r.below(3),
        };
        let mut out = Vec::new();
        for _ in 0..count {
            let (x, y) = (r.below(w), r.below(h));
            let mut size = |room: u64| match r.below(4) {
                0 => room,
                _ => r.below(room + 1) / 2,
            };
            let (cols, rows) = (size(w - x), size(h - y));
            out.push(rect(
                r.near(x as u32),
                r.near(y as u32),
                r.near(cols as u32),
                r.near(rows as u32),
            ));
        }
        out
    }

    fn present(&mut self, c: usize, t: &mut Totals) {
        let output = if self.rng.one_in(40) {
            self.rng.next() as u32
        } else {
            0
        };
        let id = self.an_id(c);
        let damage = self.damage();
        let badge = self.clients[c].badge;
        let before = self.port.state;
        (self.port.copies, self.port.copied) = (0, 0);
        (self.port.unreadable, self.port.late) = (false, 0);
        self.port.asked.clear();
        let got = (self.out).present(&mut self.port, badge, output, id, damage.iter().cloned());

        let f = self.frame;
        let held = self.buffers.iter().find(|b| b.id == id).copied();
        let end = |a: u32, b: u32| u64::from(a) + u64::from(b);
        let inside = |r: &Rect| {
            end(r.x, r.width) <= u64::from(f.width) && end(r.y, r.height) <= u64::from(f.height)
        };
        let area = |r: &Rect| u128::from(r.width) * u128::from(r.height);
        let drawn = damage.len() <= 16
            && damage.iter().all(inside)
            && damage.iter().map(area).sum::<u128>() <= u128::from(f.width * f.height);
        let missing = || {
            let Some(b) = held else { return false };
            let m = &self.port.memories[b.memory];
            let rows = |r: &Rect| (r.width > 0).then_some(r.y..r.y + r.height);
            damage.iter().any(|r| {
                rows(r).into_iter().flatten().any(|y| {
                    let from = u64::from(y * b.size.2 + 4 * r.x);
                    let end = from + 4 * u64::from(r.width);
                    m.gone
                        || m.missing
                            .iter()
                            .any(|p| p * 4096 < end && from < (p + 1) * 4096)
                })
            })
        };
        let mut early = false;
        let want = if output != 0 {
            Err(Refusal::NoSuchOutput)
        } else if self.owner != Some(c) {
            Err(Refusal::NotClaimed)
        } else if held.is_none() {
            Err(Refusal::NoSuchBuffer)
        } else if before == State::Retired {
            Err(Refusal::OutputGone)
        } else if held.is_some_and(|b| (b.size.0, b.size.1) != (f.width, f.height)) || !drawn {
            Err(Refusal::BadDamage)
        } else if missing() {
            early = true;
            Err(Refusal::BufferLost)
        } else if self.port.unreadable {
            Err(Refusal::BufferLost)
        } else if self.port.state == State::Retired {
            Err(Refusal::OutputGone)
        } else {
            Ok(self.frames + 1)
        };
        assert_eq!(got, want, "present {id} on {output}: {damage:?}");

        let late = 4 * f.width as usize * BAND as usize;
        assert!(self.port.late <= late, "past one band");
        if want.is_ok() {
            let some = damage.iter().filter(|r| r.width > 0);
            let bands: u64 = some.map(|r| u64::from(r.height.div_ceil(BAND))).sum();
            let octets = 4 * damage.iter().map(area).sum::<u128>();
            assert_eq!(self.port.copies, bands);
            assert_eq!(u128::from(self.port.copied), octets);
        }
        let cut = before != self.port.state;
        let copied = want.is_ok() || self.port.unreadable || cut;
        let Some(b) = held.filter(|_| copied) else {
            assert_eq!(self.port.copies, 0, "a refused frame was read");
            if early {
                t.missing += 1;
            } else {
                assert!(self.port.asked.is_empty(), "a refused frame was asked for");
                t.refused += 1;
            }
            return;
        };
        let data = &self.port.memories[b.memory].data;
        for r in &damage {
            for y in r.y..r.y + r.height {
                for x in r.x..r.x + r.width {
                    let from = (y * b.size.2 + 4 * x) as usize;
                    let (new, at) = (&data[from..from + 4], f.at(x, y));
                    let shown = &self.port.screen[at.clone()];
                    if want.is_err() {
                        // Lost: it may have come this far, or not.
                        assert!(shown == new || *shown == self.screen[at.clone()]);
                    } else {
                        assert_eq!(shown, new, "pixel {x}, {y}");
                    }
                    self.screen[at.clone()].copy_from_slice(shown);
                }
            }
        }
        if want.is_ok() {
            self.frames += 1;
            t.frames += 1;
            t.bands += u64::from(damage.iter().any(|r| r.width > 0 && r.height > BAND));
        } else if cut {
            t.cut += 1;
        } else {
            t.lost += 1;
        }
    }

    /// The driver does this after every request.
    fn settle(&mut self) {
        let clients = &self.clients;
        let lives = |badge| clients.iter().any(|c| c.lives && c.badge == badge);
        self.out.settle(&mut self.port, lives);
        if self.owner.is_some_and(|o| !self.clients[o].lives) {
            self.end_claim();
        }
    }

    fn step(&mut self, t: &mut Totals) {
        let mut c = self.rng.below(3) as usize;
        // Mostly the owner, so that frames get made.
        if let Some(o) = self.owner
            && self.rng.below(4) != 0
        {
            c = o;
        }
        // And mostly a claim when nobody has it.
        let what = match self.owner {
            None if self.rng.one_in(2) => 7,
            _ => self.rng.below(24),
        };
        match what {
            // The session ends, or its program does and starts again.
            0 if self.clients[c].lives => {
                self.clients[c].lives = false;
                t.ended += u64::from(self.owner == Some(c));
            }
            1..=6 => self.meddle(),
            what if self.clients[c].lives => match what {
                7..=8 => self.claim(c, t),
                9..=11 => self.import(c, t),
                12 => self.drop_buffer(c, t),
                13 => {
                    let id = self.an_id(c);
                    let badge = self.clients[c].badge;
                    let named = self.buffers.iter().any(|b| b.id == id);
                    let (mode, flip) = match self.owner == Some(c) {
                        false => (Refusal::NotClaimed, Refusal::NotClaimed),
                        true if named => (Refusal::NotSupported, Refusal::NotSupported),
                        true => (Refusal::NotSupported, Refusal::NoSuchBuffer),
                    };
                    assert_eq!(self.out.set_mode(badge, 0), mode);
                    assert_eq!(self.out.flip(badge, 0, id), flip);
                }
                _ => self.present(c, t),
            },
            _ => {
                // Any badge that no other client has, its last one too.
                let free = |b: &u64| self.clients.iter().all(|o| o.badge != *b);
                let free: Vec<_> = (1..=6)
                    .filter(|b| *b == self.clients[c].badge || free(b))
                    .collect();
                let badge = free[self.rng.below(free.len() as u64) as usize];
                let client = &mut self.clients[c];
                (client.badge, client.session) = (badge, self.next_session);
                client.lives = true;
                self.next_session += 1;
            }
        }
        self.settle();
        self.check();
    }

    fn check(&self) {
        let owner = self.owner.map(|o| self.by(o));
        assert_eq!(self.out.owner(), owner, "the owner");
        assert!(self.owner.is_none_or(|o| self.clients[o].lives));
        assert!(owner.is_some() || self.out.buffers().next().is_none());

        let mut held: Vec<_> = (self.out.buffers())
            .map(|(place, b)| {
                let (memory, pages) = self.port.mapped[place].expect("a buffer is mapped");
                assert!(!self.port.stuck[place]);
                assert_eq!(
                    pages,
                    (u64::from(b.stride) * u64::from(b.height)).div_ceil(4096)
                );
                Buffer {
                    id: b.id,
                    memory,
                    size: (b.width, b.height, b.stride),
                }
            })
            .collect();
        held.sort_by_key(|b| b.id);
        assert_eq!(held, self.buffers, "the buffers");
        let mapped = self.port.mapped.iter().flatten().count();
        let stuck = self.port.stuck.iter().filter(|s| **s).count();
        assert_eq!(mapped, held.len() + stuck, "a mapping that is no buffer's");
        assert!(mapped <= BUFFERS);

        assert_eq!(self.port.screen, self.screen, "the screen");
        assert_eq!(
            (self.out.frame(), self.port.count),
            (self.frames, self.frames)
        );
    }
}

#[test]
fn three_clients_of_two_grants_share_an_output() {
    let mut t = Totals::default();
    for i in 0..runs() {
        let seed = 0xc24_3000 + i;
        let _seed = Seed(seed);
        let mut w = World::new(seed);
        for _ in 0..1 + w.rng.below(64) {
            w.step(&mut t);
        }
        t.stuck += (BUFFERS - w.usable()) as u64;
    }
    eprintln!("aspis-display: {} runs, {t:?}", runs());
    // The runs reach what they are for.
    assert!(t.frames > runs() && t.imports > runs() && t.refused > runs());
    assert!(t.lost > 100 && t.takeovers > 100 && t.stuck > 100 && t.ended > 100);
    assert!(t.missing > 100 && t.late_claims > 100 && t.cut > 100 && t.bands > 100);
}
