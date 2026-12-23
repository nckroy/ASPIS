// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the encrypted store needs of the entropy service, and that
//! [`Service`] gives it: a random prefix for its numbers, at each start,
//! after each reseed and each minute, and none from before a restore. The
//! store here is a model of the storage server's rules, no more than what it
//! takes to use the service as it will.
//!
//! **The property:** no number is ever made from a prefix that is older than
//! a restore that was signaled.

mod common;

use aspis_random::{DRAW, Error, KEYS, Service, Waits};
use aspis_session::testing::Thread;
use common::{Asked, Drawn, View, World};

/// How old a prefix gets while blocks are sealed.
const RENEW_MS: u64 = 60_000;
/// How long a question may take, and how long it is until the next, after
/// one in vain.
const ASK_MS: u64 = 500;
const RETRY_MS: u64 = 5_000;
/// How long the store waits for the reseed after a restore, in one turn.
const HOLD_MS: u64 = 10_000;

/// A prefix, and what the watch said before it was asked for.
#[derive(Clone, Copy)]
struct Prefix {
    octets: [u8; 32],
    generation: u64,
    restores: u64,
    at: u64,
}

/// Why nothing is sealed any more.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Stopped;

struct Store<'w> {
    w: &'w World,
    s: Service<'static, Thread, View>,
    prefix: Prefix,
    count: u32,
    /// When the last question was asked in vain.
    failed: Option<u64>,
    stopped: bool,
}

/// Asks for a prefix. What the watch says is read first.
fn draw(w: &World, s: &mut Service<'static, Thread, View>, ms: u64) -> Result<Prefix, Error> {
    let by = s.within(ms);
    s.wait_points(by)?;
    s.watch_points(by)?;
    let watch = s.watch().ok_or(Error::Gone)?;
    let generation = watch.generation().ok_or(Error::Gone)?;
    let restores = watch.restores().ok_or(Error::Gone)?;
    let mut octets = [0; 32];
    s.generate(&mut octets, by)?;
    let at = w.node.now();
    Ok(Prefix {
        octets,
        generation,
        restores,
        at,
    })
}

impl<'w> Store<'w> {
    fn start(w: &'w World) -> Result<Store<'w>, Error> {
        let mut s = w.service(DRAW);
        let prefix = draw(w, &mut s, ASK_MS)?;
        Ok(Store {
            w,
            s,
            prefix,
            count: 0,
            failed: None,
            stopped: false,
        })
    }

    /// Seals one block, and gives its number.
    fn seal(&mut self) -> Result<([u8; 32], u32), Stopped> {
        if self.stopped {
            return Err(Stopped);
        }
        let watch = self.s.watch();
        let seen = watch.and_then(|w| Some((w.generation()?, w.restores()?)));
        let restored = match seen {
            Some((_, restores)) => restores != self.prefix.restores,
            // The session was bound again. Nobody says what was missed.
            None => true,
        };
        let now = self.w.node.now();
        let due = seen.is_none_or(|(g, _)| g != self.prefix.generation)
            || now - self.prefix.at >= RENEW_MS;
        let rested = self.failed.is_none_or(|t| now - t >= RETRY_MS);
        if restored {
            self.hold()?;
        } else if due && rested {
            match draw(self.w, &mut self.s, ASK_MS) {
                Ok(p) => self.renew(p),
                Err(Error::NotYet(Waits::Reseed)) => self.hold()?,
                // Nothing was copied as far as anybody knows.
                Err(_) => self.failed = Some(self.w.node.now()),
            }
        }
        // The property, for this block.
        let made = Drawn::of(&self.prefix.octets).restores;
        assert_eq!(made, self.w.c.restores(), "an old prefix after a restore");
        self.count += 1;
        Ok((self.prefix.octets, self.count))
    }

    /// Waits for a prefix from after the restore. The old one isn't used
    /// again.
    fn hold(&mut self) -> Result<(), Stopped> {
        let by = self.s.within(HOLD_MS);
        // The service has reseeded, or it refuses. So a second refusal
        // follows another restore.
        while self.w.node.now() < by {
            let left = by - self.w.node.now();
            match draw(self.w, &mut self.s, left) {
                Ok(p) => {
                    self.renew(p);
                    return Ok(());
                }
                Err(Error::NotYet(what)) => {
                    if self.s.wait_for(what, by).is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        self.stopped = true;
        Err(Stopped)
    }

    fn renew(&mut self, p: Prefix) {
        assert_ne!(p.octets, self.prefix.octets);
        self.prefix = p;
        self.count = 0;
        self.failed = None;
    }
}

/// How often the service was asked for a prefix.
fn asked(w: &World) -> usize {
    w.c.count(Asked::Generate)
}

/// A start draws. After that the prefix lasts a minute, and an idle volume
/// asks for nothing.
#[test]
fn a_start_and_a_minute() {
    let w = World::new();
    w.c.open();
    let mut store = Store::start(&w).unwrap();
    let first = store.seal().unwrap();
    for n in 2..100 {
        w.node.pass(500);
        assert_eq!(store.seal(), Ok((first.0, n)));
    }
    assert_eq!(asked(&w), 1);
    w.node.pass(600_000);
    assert_eq!(asked(&w), 1);
    let second = store.seal().unwrap();
    assert!(second.0 != first.0 && second.1 == 1);
    // The next start of the server draws anew.
    drop(store);
    let mut store = Store::start(&w).unwrap();
    assert!(![first.0, second.0].contains(&store.seal().unwrap().0));
}

/// The generation moves at a reseed, and the next block has a new prefix.
#[test]
fn a_reseed_changes_it() {
    let w = World::new();
    w.c.open();
    let mut store = Store::start(&w).unwrap();
    let first = store.seal().unwrap();
    w.c.reseed();
    assert_eq!(asked(&w), 1);
    let second = store.seal().unwrap();
    assert_ne!(first.0, second.0);
    assert_eq!(store.seal(), Ok((second.0, 2)));
    assert_eq!(asked(&w), 2);
}

/// Before the gate there is no prefix, so there is no store.
#[test]
fn no_start_before_the_gate() {
    let w = World::new();
    let r = Store::start(&w).err();
    assert_eq!(r, Some(Error::NotYet(Waits::Gate)));
    assert_eq!(w.node.now(), 1_000, "the store decides how long it waits");
}

/// A restore that nobody noticed yet: the next block waits for the reseed.
#[test]
fn a_restore_holds_the_next_block() {
    let w = World::new();
    w.c.open();
    let mut store = Store::start(&w).unwrap();
    let first = store.seal().unwrap();
    w.c.restore();
    let c = w.c.clone();
    w.node.at(8_000, move || c.reseed());
    let second = store.seal().unwrap();
    assert_eq!(w.node.now(), 8_000);
    assert_ne!(first.0, second.0);
}

/// A restore while the answer is on its way: the prefix came from before it,
/// so the next block doesn't take it.
#[test]
fn a_restore_while_a_request_waits() {
    let w = World::new();
    w.c.open();
    let mut store = Store::start(&w).unwrap();
    store.seal().unwrap();
    // The service takes 300 ms, and the restore comes in the middle of it.
    w.c.reseed();
    w.c.takes.set(300);
    let c = w.c.clone();
    w.node.at(1_100, move || c.restore());
    let c = w.c.clone();
    w.node.at(4_000, move || c.reseed());
    store.seal().unwrap();
    assert_eq!(w.node.now(), 4_000);
    // And one more in the wait, so the first reseed isn't enough.
    w.c.restore();
    let c = w.c.clone();
    w.node.at(5_000, move || c.reseed());
    let c = w.c.clone();
    w.node.at(5_000, move || c.restore());
    let c = w.c.clone();
    w.node.at(6_000, move || c.reseed());
    store.seal().unwrap();
    assert_eq!(w.node.now(), 6_000);
}

/// No answer, and no restore: the store goes on with what it has, asks again
/// after 5 s, and no more than once in a turn.
#[test]
fn no_answer_and_no_restore() {
    let w = World::new();
    w.c.open();
    let mut store = Store::start(&w).unwrap();
    let first = store.seal().unwrap();
    w.stops();
    w.c.reseed();
    let begun = w.node.now();
    assert_eq!(store.seal(), Ok((first.0, 2)));
    assert_eq!(w.node.now() - begun, ASK_MS);
    for n in 3..12 {
        w.node.pass(400);
        assert_eq!(store.seal(), Ok((first.0, n)));
    }
    assert_eq!(w.node.now() - begun, ASK_MS + 9 * 400);
    w.answers();
    assert_eq!(store.seal(), Ok((first.0, 12)), "5 s aren't over");
    w.node.pass(RETRY_MS);
    assert_ne!(store.seal().unwrap().0, first.0);
}

/// A restore, and no answer, or none but refusals: the store waits for 10 s
/// and stops for good. It says nothing under the old prefix.
#[test]
fn a_service_that_never_comes_back() {
    for silent in [false, true] {
        let w = World::new();
        w.c.open();
        let mut store = Store::start(&w).unwrap();
        store.seal().unwrap();
        w.c.restore();
        if silent {
            w.stops();
        }
        let begun = w.node.now();
        assert_eq!(store.seal(), Err(Stopped));
        assert_eq!(w.node.now() - begun, HOLD_MS);
        if silent {
            w.answers();
        }
        w.c.reseed();
        assert_eq!(store.seal(), Err(Stopped));
    }
}

/// The volume's key is long-lived. Its service says "refused" and "gone" in
/// two ways, as the store's start needs.
#[test]
fn a_long_lived_key() {
    let w = World::new();
    w.c.open();
    let mut s = w.service(KEYS);
    let mut key = [0; 32];
    let by = s.within(1_000);
    let refused = Err(Error::NotYet(Waits::Physical));
    assert_eq!(s.generate_pr(&mut key, by), refused);
    w.c.bits();
    assert_eq!(s.wait_for(Waits::Physical, by), Ok(()));
    assert_eq!(s.generate_pr(&mut key, by), Ok(()));
    w.stops();
    let by = s.within(1_000);
    assert_eq!(s.generate_pr(&mut key, by), Err(Error::Late));
}
