// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The fake kernel, held to the kernel's own logic: its capability
//! operations, transfers and mappings against `kcap`'s, over the cases that a
//! client and a server use. Then the rules of its messages and its memory,
//! which the other tests rest on.

#[path = "../../kcap/tests/common/mod.rs"]
mod kernel;

use aspis_call::client::Stopped;
use aspis_rt::{slots::CSlot, window::CopyError};
use aspis_session::{
    Kernel,
    kernel::{RecvError, ReplyError, WaitError},
    testing::{DEVICE_MEMORY, EVENTCOUNT, Fault, MEMORY, Node, Op, Thread, Window},
};
use idl_rt::{cap::Rights, error::Outcome};
use kcap::{
    cap::Cap,
    ops::{self, MintData},
    transfer::{Send, transfer},
};
use kernel::World;
use kmem::untyped::ObjectType;

const NONE: [Option<CSlot>; 3] = [None; 3];

/// Slots 20 to 49 of kcap's root CNode, and of the fake's process.
const FIRST: u64 = 20;
const SLOTS: u64 = 30;

/// The mappings that the random test makes at once.
const MAPPED: usize = 8;

/// What both say is in each slot: the object, the badge and the rights. And
/// which mappings are there.
fn compare(w: &World, k: &Thread, maps: &[Option<Window>; MAPPED], step: usize) {
    for (i, m) in maps.iter().enumerate() {
        let kernel = !w.empty(kernel::record(i as u64));
        let fake = m.as_ref().is_some_and(Window::is_there);
        assert_eq!(fake, kernel, "mapping {i}, step {step}");
    }
    for i in FIRST..FIRST + SLOTS {
        let kernel = match w.cap(w.slot(i)) {
            Cap::Null => None,
            Cap::Endpoint { rights, badge, .. } => Some((None, badge, rights.bits())),
            Cap::Eventcount { rights, .. } => Some((Some(EVENTCOUNT), 0, rights.bits())),
            Cap::MemoryObject { rights, .. } => Some((Some(MEMORY), 0, rights.bits())),
            c => panic!("{c:?}"),
        };
        let fake = k.holds(k.slot(i));
        // There is one object of each kind.
        let fake = fake.map(|h| (h.interface, h.badge, h.rights.0));
        assert_eq!(fake, kernel, "slot {i}, step {step}");
    }
}

/// The one endpoint there is, whose first capability never goes.
fn endpoint(w: &World) -> u64 {
    match w.cap(w.slot(10)) {
        Cap::Endpoint { ptr, .. } => ptr,
        c => panic!("{c:?}"),
    }
}

/// Random mints, copies, moves, deletes, revokes, transfers, maps and unmaps,
/// on both. The first capability to each object is in slot 10, 11 or 12, and
/// stays there: what a last deletion does is the objects' business, not the
/// tree's.
#[test]
fn its_capabilities_behave_as_the_kernels() {
    for seed in 0..20 {
        let mut rng = kernel::Lcg(seed);
        let mut w = World::new();
        w.make(ObjectType::Endpoint, 10);
        w.make(ObjectType::Eventcount, 11);
        w.make(ObjectType::MemoryObject, 12);
        let node = Node::new();
        let k = node.process();
        k.endpoint(k.slot(10));
        k.eventcount(k.slot(11));
        k.memory(k.slot(12), 1);
        let mut maps = [const { None }; MAPPED];
        let mut done = [0; 7];
        // Of mappings that went without an unmap.
        let mut taken = 0;
        for step in 0..2_000 {
            let mut any = || FIRST + rng.below(SLOTS);
            let (a, b) = (any(), any());
            let three = [any(), any(), any()];
            let from = match rng.below(4) {
                0 => 10 + rng.below(3),
                _ => a,
            };
            let rights = match rng.below(3) {
                0 => rng.below(16) as u8,
                _ => 15,
            };
            let (kf, kb) = (w.slot(from), w.slot(b));
            let (ff, fb) = (k.slot(from), k.slot(b));
            let op = rng.below(28);
            let (kernel, fake) = match op {
                0..6 => {
                    let badge = rng.below(5);
                    let data = MintData::Badge(badge);
                    let r = ops::mint(&mut w.mem, kf, kb, kcap::rights::Rights::ALL, data);
                    // The kernel makes an unbadged copy for badge 0, which
                    // this crate never asks for.
                    if badge == 0 && r.is_ok() {
                        w.delete(kb);
                    }
                    (r.is_ok() && badge != 0, k.mint(ff, fb, badge).is_ok())
                }
                6..14 => {
                    let kr = kcap::rights::Rights::from_bits(rights);
                    let r = ops::mint(&mut w.mem, kf, kb, kr, MintData::None);
                    (r.is_ok(), k.copy(ff, fb, Rights(rights)).is_ok())
                }
                14..16 if from >= FIRST => {
                    let r = ops::move_cap(&mut w.mem, kf, kb);
                    (r.is_ok(), k.move_to(ff, fb).is_ok())
                }
                16..20 => {
                    w.delete(kb);
                    (true, k.delete(fb))
                }
                20 => {
                    w.revoke(kf);
                    (true, k.revoke(ff))
                }
                21..24 => {
                    let grant = rng.below(4) > 0;
                    let addrs = [from, a, b].map(|i| i);
                    let n = rng.below(4) as usize;
                    // Its receive slots differ, as any real ones.
                    if three[0] == three[1] || three[1] == three[2] || three[0] == three[2] {
                        continue;
                    }
                    let send = Send {
                        root: w.root,
                        addrs: &addrs[..n],
                        grant,
                        endpoint: endpoint(&w),
                    };
                    let into = three.map(|i| w.slot(i));
                    let t = transfer(&mut w.mem, &send, &into);
                    let f = k.transfer(
                        &addrs.map(|i| k.slot(i))[..n],
                        grant,
                        Some(k.slot(10)),
                        &three.map(|i| k.slot(i)),
                    );
                    assert_eq!(
                        (usize::from(f.0), f.1),
                        (t.count, t.unwrapped),
                        "step {step}"
                    );
                    let badges: Vec<u64> = f.2.as_slice().to_vec();
                    assert_eq!(badges, t.badges[..t.count], "step {step}");
                    (true, true)
                }
                24..28 => {
                    let i = rng.below(MAPPED as u64);
                    let (record, map) = (kernel::record(i), &mut maps[i as usize]);
                    if let Some(m) = map.take() {
                        taken += u32::from(w.empty(record));
                        // As `address_space/unmap` does.
                        w.revoke(record);
                        w.delete(record);
                        k.unmap(&m);
                        (true, true)
                    } else {
                        // The kernel looks at the kind and the right first.
                        let read = kcap::rights::Rights::READ;
                        let can = matches!(w.cap(kf), Cap::MemoryObject { rights, .. }
                            if rights.contains(read));
                        let r = can && ops::bind_mapping_copy(&mut w.mem, kf, record).is_ok();
                        *map = k.map(ff, 0, 1, false);
                        (r, map.is_some())
                    }
                }
                _ => continue,
            };
            assert_eq!(fake, kernel, "seed {seed}, step {step}, operation {op}");
            done[usize::try_from(op / 4).unwrap()] += u32::from(kernel);
            compare(&w, &k, &maps, step);
        }
        assert!(done.iter().all(|n| *n > 5) && taken > 0, "{done:?} {taken}");
    }
}

/// A process with an endpoint, a reply object and three empty slots, and
/// another with a badged capability to it.
struct Pair {
    node: Node,
    server: Thread,
    client: Thread,
    ep: CSlot,
    reply: CSlot,
    on: CSlot,
}

fn pair() -> Pair {
    let node = Node::new();
    let (server, client) = (node.process(), node.process());
    let (ep, reply, on) = (server.slot(1), server.slot(2), client.slot(1));
    server.endpoint(ep);
    server.reply_object(reply);
    node.give((&server, ep), (&client, on), Rights(14), 7);
    Pair {
        node,
        server,
        client,
        ep,
        reply,
        on,
    }
}

fn into(k: &Thread) -> [CSlot; 3] {
    [10, 11, 12].map(|i| k.slot(i))
}

impl Pair {
    fn call(&self, deadline: Option<u64>) -> Result<Vec<u8>, Stopped> {
        let k = &self.client;
        let r = k.call(self.on, b"ask", &NONE, &into(k), deadline);
        r.map(|d| d.data.as_slice().to_vec())
    }

    /// A server that takes this long, then answers. Returns what its last
    /// answer came to.
    fn serve(&self, takes: u64) -> std::rc::Rc<std::cell::Cell<Option<Result<(), ReplyError>>>> {
        let told = std::rc::Rc::new(std::cell::Cell::new(None));
        let (k, ep, reply, t) = (self.server.clone(), self.ep, self.reply, told.clone());
        self.node.serve(&self.server, ep, move || {
            if let Ok(d) = k.recv(ep, reply, &into(&k), None) {
                assert_eq!((d.data.as_slice(), d.badge), (&b"ask"[..], 7));
                k.node().pass(takes);
                t.set(Some(k.reply(reply, b"told", &NONE)));
            }
        });
        told
    }
}

#[test]
fn a_call_runs_its_servers_turn() {
    let p = pair();
    let told = p.serve(5);
    assert_eq!(p.call(None).unwrap(), b"told");
    assert_eq!((told.get(), p.node.now()), (Some(Ok(())), 1_005));
    // It took longer than the caller waited.
    assert_eq!(p.call(Some(1_006)), Err(Stopped::TimedOutAfter));
    assert_eq!(told.get(), Some(Err(ReplyError::NoCaller)));
    // Nobody receives it.
    p.node.stop(&p.server, p.ep);
    assert_eq!(p.call(Some(1_100)), Err(Stopped::TimedOutBefore));
    assert_eq!(p.node.now(), 1_100);
    assert_eq!(p.call(Some(1_100)), Err(Stopped::TimedOutBefore));
    // A receive with nothing queued ends the turn.
    let k = &p.server;
    assert_eq!(
        k.recv(p.ep, p.reply, &into(k), None),
        Err(RecvError::Canceled)
    );
}

#[test]
fn a_server_that_goes_ends_its_calls() {
    let p = pair();
    let (k, ep, reply) = (p.server.clone(), p.ep, p.reply);
    p.node.serve(&p.server, ep, move || {
        k.recv(ep, reply, &into(&k), None).unwrap();
        // It has the message, and its reply object goes.
        assert!(k.delete(reply));
        k.node().stop(&k, ep);
    });
    assert_eq!(p.call(Some(2_000)), Err(Stopped::ServerExited));
    // Its endpoint goes, with a message queued on it.
    let k = p.server.clone();
    p.node
        .at(1_500, move || assert!(k.delete(ep) && k.delete(k.slot(1))));
    match p.call(Some(2_000)) {
        // The client's copy keeps the endpoint, so this only times out.
        Err(Stopped::TimedOutBefore) => {}
        r => panic!("{r:?}"),
    }
}

#[test]
fn a_canceled_thread_stops_waiting() {
    let p = pair();
    let c = p.client.clone();
    p.node.at(1_010, move || c.cancel());
    assert_eq!(p.call(None), Err(Stopped::CanceledBefore));
    let c = p.client.clone();
    p.node.at(1_020, move || c.cancel());
    assert!(!p.client.sleep_until(9_000));
    assert_eq!(p.node.now(), 1_020);
    assert!(p.client.sleep_until(1_030));
}

#[test]
fn faults_end_a_message_as_the_kernel_would() {
    for f in Fault::ALL {
        let p = pair();
        let told = p.serve(1);
        p.client.fault([f]);
        let r = p.call(Some(1_050));
        let refused = |r: &Result<_, Stopped>, outcome| {
            assert!(matches!(r, Err(Stopped::Other(e)) if e.outcome == outcome));
        };
        let ran = Some(Err(ReplyError::NoCaller));
        match f {
            Fault::Refuse => refused(&r, Outcome::Refused),
            Fault::Gone => refused(&r, Outcome::Unreachable),
            Fault::TimeOutBefore => assert_eq!(r, Err(Stopped::TimedOutBefore)),
            Fault::CancelBefore => assert_eq!(r, Err(Stopped::CanceledBefore)),
            Fault::TimeOutAfter => {
                assert_eq!((r, told.get()), (Err(Stopped::TimedOutAfter), ran));
                assert_eq!(p.node.now(), 1_050);
            }
            Fault::CancelAfter => {
                assert_eq!((r, told.get()), (Err(Stopped::CanceledAfter), ran));
            }
            Fault::Exit => assert_eq!((r, told.get()), (Err(Stopped::ServerExited), ran)),
            Fault::Unreadable => {
                assert_eq!((r, told.get()), (Ok(Vec::new()), Some(Ok(()))));
            }
            Fault::Unknown => {
                refused(&r, Outcome::Indeterminate);
                assert_eq!(told.get(), ran);
            }
        }
        // Only that one.
        assert_eq!(p.call(None).unwrap(), b"told");
    }
}

#[test]
fn a_bound_eventcount_wakes_the_receiver() {
    let p = pair();
    let ec = p.server.slot(3);
    p.server.eventcount(ec);
    p.node.bind(&p.server, p.ep, ec);
    let recv = || p.server.recv(p.ep, p.reply, &into(&p.server), None);
    assert_eq!(recv(), Err(RecvError::Canceled));
    assert!(p.server.advance(ec) && p.server.advance(ec));
    let d = recv().unwrap();
    assert_eq!((d.advance, d.badge, d.data.len()), (true, 2, 0));
    assert_eq!(recv(), Err(RecvError::Canceled));

    assert_eq!(p.server.count(ec), Some(2));
    assert_eq!(p.server.wait_count(ec, 2, None), Ok(2));
    let t = p.server.wait_count(ec, 3, Some(1_010));
    assert_eq!((t, p.node.now()), (Err(WaitError::TimedOut), 1_010));
    let k = p.server.clone();
    p.node.at(1_020, move || assert!(k.advance(ec)));
    assert_eq!(p.server.wait_count(ec, 3, None), Ok(3));
}

#[test]
fn revoking_a_badge_takes_the_clients_copy() {
    let p = pair();
    let kept = p.server.slot(4);
    p.server.mint(p.ep, kept, 9).unwrap();
    let theirs = p.client.slot(2);
    p.node
        .give((&p.server, kept), (&p.client, theirs), Rights(14), 0);
    assert_eq!(p.client.holds(theirs).unwrap().badge, 9);
    assert!(p.server.revoke(kept));
    assert_eq!(p.client.holds(theirs), None);
    assert_eq!(p.server.holds(kept).unwrap().badge, 9);
    let r = p.client.call(theirs, b"ask", &NONE, &into(&p.client), None);
    assert!(matches!(r, Err(Stopped::Other(e)) if e.outcome == Outcome::Unreachable));
    // A deletion of it instead gives the copy to its parent's parent.
    p.node
        .give((&p.server, kept), (&p.client, theirs), Rights(14), 0);
    assert!(p.server.delete(kept));
    assert!(p.client.holds(theirs).is_some());
    assert!(p.server.revoke(p.ep));
    assert_eq!(p.client.holds(theirs), None);
    // An object's kind and rights are what identify says.
    p.client.object(theirs, MEMORY, Rights::READ, true);
    let id = p.client.identify(theirs).unwrap();
    assert_eq!((id.rights, id.immutable), (Rights::READ, true));
}

/// What a sender's buffer rests on, by both: the copy that was sent goes, and
/// a revoke of what it was made from still takes the receiver's copy and its
/// mapping. The sender's own window isn't in that run, and stays.
#[test]
fn a_copy_of_a_deleted_copy_is_still_its_ancestors() {
    let mut w = World::new();
    w.make(ObjectType::MemoryObject, 12);
    let node = Node::new();
    let k = node.process();
    k.memory(k.slot(12), 1);

    let (window, theirs) = (kernel::record(0), kernel::record(1));
    let at = |i| w.slot(i);
    let [object, shown, sent, got] = [12, 13, 14, 15].map(at);
    let read = kcap::rights::Rights::READ;
    ops::bind_mapping_copy(&mut w.mem, object, window).unwrap();
    ops::mint(&mut w.mem, object, shown, read, MintData::None).unwrap();
    ops::mint(&mut w.mem, shown, sent, read, MintData::None).unwrap();
    let send = Send {
        root: w.root,
        addrs: &[14],
        grant: true,
        endpoint: 0,
    };
    assert_eq!(transfer(&mut w.mem, &send, &[got]).count, 1);
    w.delete(sent);
    ops::bind_mapping_copy(&mut w.mem, got, theirs).unwrap();
    w.revoke(shown);
    let kernel = [object, shown, sent, got, window, theirs].map(|s| !w.empty(s));

    let [object, shown, sent, got] = [12, 13, 14, 15].map(|i| k.slot(i));
    let window = k.map(object, 0, 1, true).unwrap();
    k.copy(object, shown, Rights::READ).unwrap();
    k.copy(shown, sent, Rights::READ).unwrap();
    let into = [got, k.slot(16), k.slot(17)];
    assert_eq!(k.transfer(&[sent], true, None, &into).0, 1);
    assert!(k.delete(sent));
    let theirs = k.map(got, 0, 1, false).unwrap();
    assert!(k.revoke(shown));
    let slots = [object, shown, sent, got].map(|s| k.holds(s).is_some());
    let fake = [&slots[..], &[window.is_there(), theirs.is_there()]].concat();

    assert_eq!(kernel, [true, true, false, false, true, false]);
    assert_eq!(fake, kernel);
    assert_eq!(k.mappings(), 1);
}

/// The octets that the memory tests write at `at`.
fn octets(at: usize, len: usize) -> Vec<u8> {
    (at..at + len).map(|i| (i ^ (i >> 8)) as u8 | 1).collect()
}

/// A copy of the fake's, into a buffer that isn't empty.
fn copy(k: &Thread, from: CSlot, at: u64, len: usize) -> (Result<(), CopyError>, Vec<u8>) {
    let mut out = vec![0xaa; len];
    let r = k.copy_out(&mut k.copier(3), from, at, &mut out, &mut || true);
    (r, out)
}

#[test]
fn memory_is_there_once_it_is_touched() {
    let node = Node::new();
    let (k, other) = (node.process(), node.process());
    let (m, read, none) = (k.slot(1), other.slot(1), other.slot(2));
    k.memory(m, 3);
    node.give((&k, m), (&other, read), Rights::READ, 0);
    node.give((&k, m), (&other, none), Rights::WRITE, 0);
    assert_eq!(k.resident(m), 0);

    // Rights and ranges.
    assert!(k.map(m, 0, 4, true).is_none() && k.map(m, 3, 1, true).is_none());
    assert!(k.map(m, u64::MAX, 2, true).is_none() && k.map(m, 0, 0, true).is_none());
    assert!(other.map(read, 0, 3, true).is_none());
    assert!(other.map(none, 0, 3, false).is_none());
    assert!(other.map(other.slot(9), 0, 1, false).is_none());

    let w = k.map(m, 1, 2, true).unwrap();
    assert_eq!(k.window_len(&w), 8_192);
    assert!(k.write(&w, 4_090, &octets(0, 12)));
    assert_eq!(k.resident(m), 2);
    assert!(!k.write(&w, 8_190, &octets(0, 3)) && !k.write(&w, u64::MAX, &[1]));
    let seen = other.map(read, 0, 3, false).unwrap();
    let mut got = [0; 12];
    assert!(seen.read(4_096 + 4_090, &mut got));
    assert_eq!(got[..], octets(0, 12));
    // A read makes a page be there, as any touch.
    assert!(seen.read(0, &mut got) && got == [0; 12]);
    assert_eq!(k.resident(m), 3);
    k.decommit(m, 2);
    assert_eq!(k.resident(m), 2);
    assert!(w.read(4_090, &mut got));
    assert_eq!((&got[..6], &got[6..]), (&octets(0, 6)[..], &[0; 6][..]));

    // Its own window goes with the object, or with an unmap.
    assert_eq!((k.mappings(), other.mappings()), (1, 1));
    other.unmap(&seen);
    assert!(!seen.is_there() && !seen.read(0, &mut got));
    k.destroy(m);
    assert_eq!((k.mappings(), other.full(), k.full()), (0, vec![], vec![]));
    let write = || k.write(&w, 0, &[1]);
    assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(write)).is_err());
}

/// A copy ends as `aspis_rt::window::Copier`'s does, by whose doing it is
/// (`crates/rt/tests/copier.rs`).
#[test]
fn a_copy_ends_as_the_runtimes() {
    let node = Node::new();
    let (k, me) = (node.process(), node.process());
    let (m, at) = (k.slot(1), me.slot(1));
    k.memory(m, 5);
    let w = k.map(m, 0, 5, true).unwrap();
    assert!(k.write(&w, 0, &octets(0, 5 * 4_096)));
    node.give((&k, m), (&me, at), Rights::READ, 0);

    // The longest, from a page's last octet, and what it asks for.
    let longest = me.copier(3).longest() as usize;
    assert_eq!(longest, 2 * 4_096 + 1);
    let (r, out) = copy(&me, at, 4_095, longest);
    assert!(r.is_ok() && out == octets(4_095, longest));
    let mut asked = vec![Op::Map {
        from: at.address,
        first: 0,
        pages: 3,
    }];
    asked.extend(vec![Op::ReadMemory(512); 16]);
    asked.extend([Op::ReadMemory(1), Op::Unmap]);
    assert_eq!(me.take_ops(), asked);

    // No call at all.
    assert_eq!(copy(&me, at, u64::MAX, 0), (Ok(()), vec![]));
    let zeros = |n| vec![0; n];
    let ours = |n| (Err(CopyError::Ours), zeros(n));
    let theirs = |n| (Err(CopyError::Theirs), zeros(n));
    assert!(copy(&me, at, 0, longest + 1) == ours(longest + 1));
    assert_eq!(copy(&me, at, u64::MAX - 5, 9), theirs(9));
    assert_eq!(me.take_ops(), []);

    // What can't be mapped, or can't be read.
    let [none, count, device, gone] = [2, 3, 4, 5].map(|i| me.slot(i));
    node.give((&k, m), (&me, none), Rights::WRITE, 0);
    me.eventcount(count);
    me.object(device, DEVICE_MEMORY, Rights::READ, false);
    for from in [none, count, device, gone] {
        assert_eq!(copy(&me, from, 0, 9), theirs(9), "{from:?}");
    }
    assert_eq!(copy(&me, at, 5 * 4_096 - 3, 4), theirs(4));
    k.decommit(m, 1);
    assert_eq!(copy(&me, at, 4_090, 7), theirs(7));
    assert_eq!(copy(&me, at, 4_090, 6), (Ok(()), octets(4_090, 6)));
    assert_eq!(k.resident(m), 4, "nobody made it be there");
    assert!(k.write(&w, 0, &octets(0, 5 * 4_096)));

    // A fault at each operation of a copy of three pieces.
    me.take_ops();
    for fault in Fault::ALL {
        for n in 0..5 {
            me.fault_at(n, fault);
            let mut copier = me.copier(3);
            let mut out = [0xaa; 1_100];
            let r = me.copy_out(&mut copier, at, 7, &mut out, &mut || true);
            let whose = match fault {
                Fault::Gone => CopyError::Theirs,
                _ => CopyError::Ours,
            };
            // A lost unmap takes nothing from the copy, but the next has no
            // area.
            let want = if n < 4 { Err(whose) } else { Ok(()) };
            assert_eq!(r, want, "{fault:?} at {n}");
            let good = if n < 4 {
                zeros(1_100)
            } else {
                octets(7, 1_100)
            };
            assert!(out[..] == good, "{fault:?} at {n}");
            assert_eq!(copier.longest() == 0, n == 4);
            assert_eq!(me.mappings(), usize::from(n == 4), "{fault:?} at {n}");
            let again = me.copy_out(&mut copier, at, 7, &mut out, &mut || true);
            assert_eq!(again.is_err(), n == 4);
            let left = me.take_ops().iter().filter(|o| **o == Op::Unmap).count();
            assert_eq!(left, usize::from(n > 0) + usize::from(n < 4));
            // For the next round.
            if n == 4 {
                me.revoke(at);
                me.take_ops();
            }
        }
    }
    assert_eq!(me.mappings(), 0);

    // It stops where it is told to.
    for n in 0..3 {
        let (mut left, mut out) = (n, [0xaa; 1_100]);
        let mut go_on = || {
            left -= 1;
            left >= 0
        };
        let r = me.copy_out(&mut me.copier(2), at, 7, &mut out, &mut go_on);
        assert_eq!(r, Err(CopyError::Stopped));
        assert!(out == [0; 1_100]);
        assert_eq!((me.take_ops().len(), me.mappings()), (n as usize + 2, 0));
    }

    // Its owner takes it back in the middle, or writes it.
    let rewrite = |k: &Thread, w: &Window| assert!(k.write(w, 512, &[9; 512]));
    let (k2, w2) = (k.clone(), w.clone());
    me.before(
        |o| *o == Op::ReadMemory(512),
        move || {
            rewrite(&k2, &w2);
            None
        },
    );
    let (r, out) = copy(&me, at, 0, 1_024);
    assert!(r.is_ok() && out[..512] == octets(0, 512) && out[512..] == [9; 512]);
    let k2 = k.clone();
    let left = std::cell::Cell::new(0);
    let mut out = [0xaa; 1_024];
    let mut go_on = || {
        left.set(left.get() + 1);
        if left.get() == 2 {
            assert!(k2.revoke(m));
        }
        true
    };
    let r = me.copy_out(&mut me.copier(2), at, 0, &mut out, &mut go_on);
    assert_eq!(r, Err(CopyError::Theirs));
    assert!(out == [0; 1_024]);
    assert_eq!((left.get(), me.holds(at), me.mappings()), (2, None, 0));
}

#[test]
#[should_panic(expected = "a wait that nothing ends")]
fn a_wait_for_ever_is_a_mistake() {
    let _ = pair().call(None);
}
