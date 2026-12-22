// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The fake kernel, held to the kernel's own logic: its capability
//! operations and transfers against `kcap`'s, over the cases that a client
//! and a server use. Then the rules of its messages, which the other tests
//! rest on.

#[path = "../../kcap/tests/common/mod.rs"]
mod kernel;

use aspis_call::client::Stopped;
use aspis_rt::slots::CSlot;
use aspis_session::{
    Kernel,
    kernel::{RecvError, ReplyError, WaitError},
    testing::{Fault, MEMORY, Node, Thread},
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

/// What both say is in each slot: an endpoint or not, the badge and rights.
fn compare(w: &World, k: &Thread, step: usize) {
    for i in FIRST..FIRST + SLOTS {
        let kernel = match w.cap(w.slot(i)) {
            Cap::Null => None,
            Cap::Endpoint {
                ptr, rights, badge, ..
            } => Some((ptr, badge, rights.bits())),
            Cap::Eventcount { ptr, rights, .. } => Some((ptr, 0, rights.bits())),
            c => panic!("{c:?}"),
        };
        let fake = k.holds(k.slot(i));
        // Objects have other names here, so only their kinds are compared.
        let kernel = kernel.map(|(ptr, b, r)| (ptr == endpoint(w), b, r));
        let fake = fake.map(|h| (h.interface.is_none(), h.badge, h.rights.0));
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

/// Random mints, copies, moves, deletes, revokes and transfers, on both. The
/// first capability to each object is in slot 10 or 11, and stays there: what
/// a last deletion does is the objects' business, not the tree's.
#[test]
fn its_capabilities_behave_as_the_kernels() {
    for seed in 0..20 {
        let mut rng = kernel::Lcg(seed);
        let mut w = World::new();
        w.make(ObjectType::Endpoint, 10);
        w.make(ObjectType::Eventcount, 11);
        let node = Node::new();
        let k = node.process();
        k.endpoint(k.slot(10));
        k.eventcount(k.slot(11));
        let mut done = [0; 6];
        for step in 0..600 {
            let mut any = || FIRST + rng.below(SLOTS);
            let (a, b) = (any(), any());
            let three = [any(), any(), any()];
            let from = match rng.below(4) {
                0 => 10 + rng.below(2),
                _ => a,
            };
            let rights = match rng.below(3) {
                0 => rng.below(16) as u8,
                _ => 15,
            };
            let (kf, kb) = (w.slot(from), w.slot(b));
            let (ff, fb) = (k.slot(from), k.slot(b));
            let op = rng.below(24);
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
                _ => continue,
            };
            assert_eq!(fake, kernel, "seed {seed}, step {step}, operation {op}");
            done[usize::try_from(op / 4).unwrap()] += u32::from(kernel);
            compare(&w, &k, step);
        }
        assert!(done.iter().all(|n| *n > 5), "{done:?}");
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
            if let Ok(d) = k.recv(ep, reply, &into(&k)) {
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
    assert_eq!(k.recv(p.ep, p.reply, &into(k)), Err(RecvError::Canceled));
}

#[test]
fn a_server_that_goes_ends_its_calls() {
    let p = pair();
    let (k, ep, reply) = (p.server.clone(), p.ep, p.reply);
    p.node.serve(&p.server, ep, move || {
        k.recv(ep, reply, &into(&k)).unwrap();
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
    let recv = || p.server.recv(p.ep, p.reply, &into(&p.server));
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

#[test]
#[should_panic(expected = "a wait that nothing ends")]
fn a_wait_for_ever_is_a_mistake() {
    let _ = pair().call(None);
}
