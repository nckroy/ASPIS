// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A sender's buffer: a receiver has one body or none, whatever it does with
//! its capability, and the sender loses nothing.

use std::{cell::Cell, rc::Rc};

use aspis_rt::{slots::CSlot, window::CopyError};
use aspis_session::{
    Buffer, Kernel, Space,
    testing::{Fault, MEMORY, Node, Op, Thread, Window},
};
use idl_rt::{
    cap::Rights,
    error::{LocalError, Outcome, RpcError},
};

const PAGES: usize = 3;
const LEN: usize = PAGES * 4_096;

struct Rig {
    node: Node,
    k: Thread,
    space: Space,
    /// The object, in a slot of the program's.
    memory: CSlot,
    client: Thread,
}

fn rig() -> Rig {
    let node = Node::new();
    let (k, client) = (node.process(), node.process());
    let memory = k.slot(1);
    k.memory(memory, PAGES);
    let space = Space::new(&mut k.slots());
    Rig {
        node,
        k,
        space,
        memory,
        client,
    }
}

impl Rig {
    fn window(&self) -> Window {
        self.k.map(self.memory, 0, PAGES as u64, true).unwrap()
    }

    fn buffer(&self) -> Buffer<'_, Thread> {
        let b = Buffer::new(&self.k, &self.space, self.memory, self.window());
        let b = b.unwrap_or_else(|e| panic!("{e:?}"));
        self.k.take_ops();
        b
    }

    /// Sends what is in `sent` to the client's slot `to`, and deletes it, as
    /// whoever sends a message does.
    fn send(&self, sent: CSlot, to: CSlot) {
        self.node
            .give((&self.k, sent), (&self.client, to), Rights(15), 0);
        self.space.discard(&self.k, sent);
    }

    /// Puts a body and sends it.
    fn put(&self, b: &Buffer<'_, Thread>, body: &[u8], to: CSlot) {
        let sent = b.put(body).unwrap_or_else(|e| panic!("{e:?}"));
        self.send(sent, to);
    }

    /// All of the memory, as the client reads it.
    fn read(&self, from: CSlot) -> Result<Vec<u8>, CopyError> {
        let c = &self.client;
        let mut out = vec![0xaa; LEN];
        let mut copier = c.copier(PAGES as u64 + 1);
        let r = c.copy_out(&mut copier, from, 0, &mut out, &mut || true);
        r.map(|()| out)
    }

    /// All of the memory, as the program sees it.
    fn contents(&self) -> Vec<u8> {
        let w = self.k.map(self.memory, 0, PAGES as u64, false).unwrap();
        let mut out = vec![0xaa; LEN];
        assert!(w.read(0, &mut out));
        self.k.unmap(&w);
        out
    }
}

/// A body, and zeros up to the memory's end.
fn padded(body: &[u8]) -> Vec<u8> {
    let mut all = body.to_vec();
    all.resize(LEN, 0);
    all
}

/// A body with no zero in it, unlike another of another `seed`.
fn body(seed: u8, len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 7) as u8 | seed << 3 | 0x80).collect()
}

fn refused(r: Result<CSlot, LocalError>) {
    let e = r.expect_err("an error");
    assert_eq!(e.outcome, Outcome::Refused);
    assert!(matches!(e.error, RpcError::Internal(_)), "{e:?}");
}

#[test]
fn every_page_is_there_from_the_start() {
    let r = rig();
    let w = r.window();
    assert!(r.k.write(&w, 4_000, &body(1, 200)));
    r.k.unmap(&w);
    assert_eq!(r.k.resident(r.memory), 2);

    let free = r.space.available();
    let b = Buffer::new(&r.k, &r.space, r.memory, r.window()).unwrap_or_else(|e| panic!("{e:?}"));
    assert_eq!((b.len(), b.is_empty()), (LEN as u64, false));
    assert_eq!(r.k.resident(r.memory), PAGES);
    assert_eq!(r.contents(), padded(&[]));
    // One slot, whose capability only reads.
    let Op::Copy { from, to, rights } = r.k.take_ops()[0] else {
        panic!("no copy");
    };
    assert_eq!((from, rights), (r.memory.address, Rights::READ));
    assert_eq!(r.k.full(), [r.memory.address, to]);
    assert_eq!(r.space.available(), free - 1);

    // A receiver finds them all, whatever was put.
    let to = r.client.slot(1);
    r.put(&b, b"hello", to);
    assert_eq!(r.client.holds(to).unwrap().rights, Rights::READ);
    assert!(r.client.map(to, 0, 1, true).is_none());
    assert_eq!(r.read(to).unwrap(), padded(b"hello"));
}

/// The receiver keeps its capability, a copy of it, one that it gave to
/// another process, and mappings through each. All go before the next body
/// is written.
#[test]
fn a_receiver_that_never_lets_go_loses_it() {
    let r = rig();
    let b = r.buffer();
    let c = &r.client;
    let other = r.node.process();
    let [first, copy, third] = [c.slot(1), c.slot(2), other.slot(1)];
    let mut old = padded(&[]);
    for round in 0..20u8 {
        let new = body(round % 15, 100 + 531 * usize::from(round));
        // Up to the revoke, what they see is the last body, whole.
        let seen = (round > 0).then(|| c.map(first, 0, PAGES as u64, false).unwrap());
        let before = std::mem::replace(&mut old, padded(&new));
        let revoked = Rc::new(Cell::new(false));
        if let Some(w) = seen.clone() {
            let told = revoked.clone();
            let look = move || {
                let mut out = vec![0; LEN];
                assert!(w.read(0, &mut out) && out == before, "written while out");
                told.set(true);
                None
            };
            r.k.before(|o| matches!(o, Op::Revoke(_)), look);
        }
        let maps = (round > 0).then(|| {
            c.copy(first, copy, Rights::READ).unwrap();
            r.node.give((c, copy), (&other, third), Rights::READ, 0);
            // The one in the middle goes, and its child stays in the run.
            assert!(round % 2 == 0 || c.delete(copy));
            other.map(third, 0, 1, false).unwrap()
        });
        let sent = b.put(&new).unwrap_or_else(|e| panic!("{e:?}"));
        assert_eq!(revoked.get(), round > 0);
        for s in [first, copy] {
            assert_eq!(c.holds(s), None, "round {round}");
        }
        assert_eq!(other.holds(third), None);
        assert!(seen.is_none_or(|w| !w.is_there()));
        assert!(maps.is_none_or(|w| !w.is_there()));
        assert_eq!((c.mappings(), other.mappings()), (0, 0));
        r.send(sent, first);
        assert_eq!(r.read(first).unwrap(), old, "round {round}");
    }
    assert_eq!(r.k.mappings(), 1, "its own window stays");
}

/// It costs a revoke and a copy, and no revoke when nothing left since the
/// last one.
#[test]
fn it_takes_back_only_what_left() {
    let r = rig();
    let b = r.buffer();
    assert!(b.take_back() && b.take_back());
    assert_eq!(r.k.take_ops(), []);
    let sent = b.put(b"one").unwrap_or_else(|e| panic!("{e:?}"));
    let [Op::Copy { from, to, rights }] = r.k.take_ops()[..] else {
        panic!("one copy");
    };
    assert_eq!((to, rights), (sent.address, Rights::READ));
    assert_ne!(from, r.memory.address);

    assert!(b.take_back());
    assert_eq!(r.k.take_ops(), [Op::Revoke(from)]);
    assert_eq!(r.k.holds(sent), None, "one that never left goes too");
    r.space.discard(&r.k, sent);
    r.k.take_ops();
    assert!(b.take_back());
    assert_eq!(r.k.take_ops(), []);

    // `put` takes back by itself.
    r.put(&b, b"two", r.client.slot(1));
    r.k.take_ops();
    let sent = b.put(b"three").unwrap_or_else(|e| panic!("{e:?}"));
    let copied = Op::Copy {
        from,
        to: sent.address,
        rights: Rights::READ,
    };
    assert_eq!(r.k.take_ops(), [Op::Revoke(from), copied]);
}

/// Bodies of every length that matters, each after each: a receiver reads
/// zeros after its own.
#[test]
fn nothing_of_a_longer_body_is_left() {
    let r = rig();
    let b = r.buffer();
    let to = r.client.slot(1);
    let lengths = [LEN, 0, 1, 511, 512, 513, 4_096, 5_000, LEN - 1];
    for a in lengths {
        for z in lengths {
            r.put(&b, &body(1, a), to);
            assert_eq!(r.read(to).unwrap(), padded(&body(1, a)), "{a}");
            r.put(&b, &body(2, z), to);
            assert_eq!(r.read(to).unwrap(), padded(&body(2, z)), "{a}, {z}");
        }
    }
}

#[test]
fn a_body_that_is_too_long_changes_nothing() {
    let r = rig();
    let b = r.buffer();
    let to = r.client.slot(1);
    r.put(&b, b"before", to);
    r.k.take_ops();
    let e = b.put(&body(1, LEN + 1)).expect_err("an error");
    assert_eq!(e.outcome, Outcome::Refused);
    let RpcError::TooLarge(d) = e.error else {
        panic!("{e:?}");
    };
    assert_eq!(d.limit as usize, LEN);
    assert_eq!(r.k.take_ops(), []);
    assert_eq!(r.read(to).unwrap(), padded(b"before"));
}

/// The kernel refuses one revoke. The receiver may still read, so its body
/// stays as it is for good, whatever the kernel would do later.
#[test]
fn a_buffer_that_cant_be_taken_back_is_never_written_again() {
    for by_put in [false, true] {
        let r = rig();
        let b = r.buffer();
        let free = r.space.available();
        let to = r.client.slot(1);
        r.put(&b, b"theirs", to);
        let seen = r.client.map(to, 0, 1, false).unwrap();
        r.k.take_ops();
        r.k.fault_at(0, Fault::Refuse);
        if by_put {
            refused(b.put(b"another"));
        } else {
            assert!(!b.take_back());
        }
        assert_eq!(r.k.take_ops().len(), 1);
        for _ in 0..3 {
            assert!(!b.take_back());
            refused(b.put(b"another"));
        }
        assert_eq!(r.k.take_ops(), [], "nor asked again");
        assert_eq!(r.read(to).unwrap(), padded(b"theirs"));

        // Its slot comes back all the same. The object is still the
        // program's to take back.
        drop(b);
        assert_eq!(r.space.available(), free + 1);
        assert_eq!(r.k.full(), [r.memory.address]);
        assert_eq!(r.contents(), padded(b"theirs"));
        assert!(seen.is_there());
        assert!(r.k.revoke(r.memory));
        assert!(!seen.is_there() && r.client.full().is_empty());
    }
}

#[test]
fn a_copy_that_fails_leaves_it_usable() {
    let r = rig();
    let b = r.buffer();
    let to = r.client.slot(1);
    r.put(&b, &body(1, 9_000), to);
    let free = r.space.available();
    // The revoke goes well, and the copy doesn't.
    r.k.fault_at(1, Fault::Refuse);
    refused(b.put(&body(2, 5_000)));
    assert_eq!((r.space.available(), r.client.holds(to)), (free, None));

    // No slot for it.
    let mut all = Vec::new();
    while let Some(s) = r.space.alloc() {
        all.push(s);
    }
    refused(b.put(&body(3, 6_000)));
    for s in all {
        r.space.free(s);
    }
    r.k.take_ops();
    r.put(&b, b"short", to);
    let revoked = |o: &Op| matches!(o, Op::Revoke(_));
    assert!(!r.k.take_ops().iter().any(revoked), "nothing was out");
    assert_eq!(r.read(to).unwrap(), padded(b"short"));
}

#[test]
fn a_drop_loses_nothing() {
    for out in [false, true] {
        let r = rig();
        let free = r.space.available();
        let b = r.buffer();
        let to = r.client.slot(1);
        r.put(&b, &body(1, LEN), to);
        r.put(&b, &body(2, 7_000), to);
        if !out {
            assert!(b.take_back());
        }
        drop(b);
        assert_eq!(r.space.available(), free);
        assert_eq!(r.k.full(), [r.memory.address]);
        assert!(r.client.full().is_empty());
        assert_eq!(r.contents(), padded(&[]));
        // The window and the object are the program's, which uses them
        // again.
        assert_eq!(r.k.mappings(), 1);
        let b = r.buffer();
        r.put(&b, b"again", to);
        assert_eq!(r.read(to).unwrap(), padded(b"again"));
    }
}

#[test]
fn one_that_cant_be_made_takes_nothing() {
    let r = rig();
    let free = r.space.available();
    r.k.fault_at(0, Fault::Refuse);
    let new = || Buffer::new(&r.k, &r.space, r.memory, r.window());
    assert_eq!(new().err().expect("an error").outcome, Outcome::Refused);
    assert_eq!(r.space.available(), free);
    let mut all = Vec::new();
    while let Some(s) = r.space.alloc() {
        all.push(s);
    }
    assert_eq!(new().err().expect("an error").outcome, Outcome::Refused);
    for s in all {
        r.space.free(s);
    }
    assert_eq!((r.space.available(), r.k.full()), (free, vec![1]));
    assert!(new().is_ok());
}

/// The object of a buffer is memory like any other: it needn't be immutable.
#[test]
fn what_is_sent_is_a_memory_object() {
    let r = rig();
    let b = r.buffer();
    let to = r.client.slot(1);
    r.put(&b, b"x", to);
    assert_eq!(r.client.holds(to).unwrap().interface, Some(MEMORY));
    let id = r.client.identify(to).unwrap();
    assert_eq!((id.rights, id.immutable), (Rights::READ, false));
}

/// Another thread writes to the memory while it has the window. Then the
/// buffer reads it, and its next body leaves nothing of that behind.
#[test]
fn a_window_that_is_lent() {
    let r = rig();
    let b = r.buffer();
    let to = r.client.slot(1);
    r.put(&b, &body(1, 5_000), to);
    let free = r.space.available();
    let window = b.lend_window().unwrap();
    assert!(b.lend_window().is_none(), "there is one");
    // It takes no body meanwhile, and the last one stays out.
    refused(b.put(b"no"));
    assert_eq!(r.read(to).unwrap(), padded(&body(1, 5_000)));
    let mut out = vec![0; 9_000];
    assert!(!b.read(0, &mut out));
    // The lent window writes, whoever has the last body or not.
    assert!(b.take_back());
    assert!(r.client.holds(to).is_none());
    assert!(r.k.write(&window, 0, &body(2, 9_000)));
    b.return_window(window, 9_000);
    assert!(b.read(0, &mut out));
    assert_eq!(out, body(2, 9_000));
    assert!(b.read(8_999, &mut out[..1]) && !b.read(LEN as u64, &mut out[..1]));
    r.put(&b, b"short", to);
    assert_eq!(r.read(to).unwrap(), padded(b"short"));
    assert_eq!(r.space.available(), free);

    // An answer that is shorter than the last body changes nothing of what
    // has to be cleared.
    r.put(&b, &body(1, 5_000), to);
    b.return_window(b.lend_window().unwrap(), 10);
    r.put(&b, b"short", to);
    assert_eq!(r.read(to).unwrap(), padded(b"short"));

    // It ends without its window: the capabilities go.
    let window = b.lend_window().unwrap();
    drop(b);
    assert!(window.is_there() && r.client.full().is_empty());
}
