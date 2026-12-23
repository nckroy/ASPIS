// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! R40: long messages between two processes (C18; ADR 0064, rule 11). The
//! client checks nearly all of it itself (`programs/test-call/src/bodies.rs`):
//! bodies in memory objects both ways, some that can't be read, and some that
//! it takes back or writes over while the server copies them.
//!
//! The program answers one of the client's calls by hand, with a body that
//! isn't there.

use aspis_call::{
    header::{Answer, Info, Message, ResponseHead},
    spill::SpillRef,
};
use aspis_rt::untyped::Object as Obj;
use aspis_session::Kernel;
use idl_rt::wire::Writer;

use super::{As, Calls, MANAGED, Said, Status, Step, mode};
use crate::note;

pub const STEPS: [Step; 1] = [(40, 2, bodies)];

/// The interface that the server serves, `org.example.long`: its object ID
/// (`programs/test-call`).
const LONG: [u8; 32] = [
    0x0e, 0x8a, 0x3c, 0x1f, 0x5b, 0x7d, 0x8e, 0x2a, 0x9c, 0x4f, 0x6d, 0x1b, 0x3a, 0x5e, 0x7c, 0x90,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x0c, 0xa4, 0x01, 0x00, 0x06, 0xca, 0x11, 0xca, 0x11, 0xca,
];

/// The pages of the answer's memory, and the octets that it says are there.
const PAGES: u64 = 4;
const LENGTH: u64 = 16_008;

fn bodies(c: &mut Calls<'_, '_, '_>) {
    let kernel = c.caller.kernel;
    let events = ["reached", "go"].map(|name| (name, c.l.make(Obj::Eventcount)));
    let [reached, go] = events.map(|(name, e)| (name, e.address));
    let (peer, answer) = (c.l.make(Obj::Endpoint), c.l.make(Obj::Reply));
    let untouched = c.l.slot();
    if let Err(e) = c.l.pool.make_memory(PAGES, &untouched) {
        panic!("no memory object: {e:?}");
    }

    let (server, mut minter) = c.server_as(mode::LENDS, MANAGED, &[reached, go]);
    let grant = c.grant_of(LONG, (&server, &mut minter), 1, &[(1, None)]);
    let caps = [
        ("grant", grant.address),
        reached,
        go,
        ("peer", peer.address),
    ];
    let away = As {
        core: usize::from(c.l.cores > 1),
        ..MANAGED
    };
    let client = c.spawn(mode::BODIES, away, &caps);
    let all = [&client, &server];
    for part in 1..=4 {
        c.reports(&client, &all, part);
    }
    // For the log: what became of the bodies that were taken back at any time.
    match c.hears(&client, &all) {
        Said::Report(Status::RUNNING, n) => note(40, n.into()),
        s => panic!("not its report: {s:?}"),
    }

    // Nobody has touched a page of the memory that this answer names.
    let slots = [(); 3].map(|()| c.l.slot());
    let method = match kernel.recv(peer, answer, &slots, None) {
        Ok(d) => match Message::decode(d.data.as_slice()) {
            Ok(Message::Request(r)) => r.head.method,
            m => panic!("not a request: {m:?}"),
        },
        Err(e) => {
            c.ends(&all);
            panic!("no message from the client: {e:?}");
        }
    };
    let head = ResponseHead {
        answer: Answer::Reply { stream: false },
        info: Info::NONE,
        method,
    };
    let at = SpillRef {
        offset: 0,
        length: LENGTH,
    };
    let mut m = [0; ResponseHead::OCTETS + SpillRef::LEN];
    let r = head.encode(&mut Writer::new(&mut m), Some(&at));
    assert_eq!(r, Ok(()));
    let sent = kernel.reply(answer, &m, &[Some(untouched), None, None]);
    assert_eq!(sent, Ok(()));

    let reply = c.ends(&all);
    c.end(client, Some(reply));
    c.forget(grant);
    drop(minter);
    c.end(server, None);
    for s in [peer, answer, untouched].into_iter().chain(slots) {
        c.l.remove(s);
    }
    for (_, e) in events {
        c.l.remove(e);
    }
}
