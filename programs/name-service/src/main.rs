// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The name service (ADR 0078): the node's directories, as
//! `aspis.directory/1` and `aspis.collection/1` serve them.
//!
//! It has one thread, and calls nobody once it is ready. What it does is
//! `aspis-names`', tested on the host. This program gives that a process:
//!
//! 1. The tree stays where it is, in a static that takes no room in the
//!    program's file. It starts with two empty directories, `/` and `//`, at
//!    the node's virtual count, so that every position is above those of the
//!    last run.
//! 2. The readiness eventcounts of the directories that are watched are all
//!    made now, and never deleted: a process's untyped memory doesn't come
//!    back, so with one for each first watch a client could use it up.
//! 3. The server starts. The root server gets its grant minter and a session to
//!    ask whether it still takes calls (ADR 0082, rule 7), and hears that the
//!    service is ready. Then it serves for good.
//!
//! **Nothing is stored.** Every name is gone with the process, until storage
//! has the directories (ADR 0078, rule 11).
//!
//! **It logs its start and its end, and nothing that a client causes.** A
//! client could fill the log otherwise, and take the time of all the others
//! for it: the service has a small share of a core.

#![no_std]
#![no_main]
#![forbid(unsafe_code)]

#[cfg(aspis_test_build)]
mod meter;

use aspis_call::MAX_INLINE;
use aspis_driver::server::offer_lifecycle;
use aspis_driver::{Process, limit, say, with};
use aspis_names::server::{Directories, LIMITS, Names, Roles, SERVED};
use aspis_names::tree::Tree;
use aspis_rt::handoff::InPlace;
use aspis_rt::slots::CSlot;
use aspis_rt::start::Start;
use aspis_rt::untyped::Object;
use aspis_session::{Kernel as _, Parts, Stop};
use idl_rt::cap::CapArg;

/// The endpoint that it serves on, by its name in the boot manifest.
const ENDPOINT: &str = "names";

/// It is most of what the main thread's stack would hold.
static TREE: InPlace<Tree> = InPlace::new(Tree::VACANT);

fn serve(p: &mut Process<'_, '_>) -> Stop {
    let Some(tree) = TREE.take() else {
        panic!("the tree was taken before");
    };
    tree.start(p.caller.kernel.now());
    let eventcounts = core::array::from_fn(|_| p.make(Object::Eventcount));
    let (kernel, space) = (p.caller.kernel, p.caller.space);
    let mut directories = Directories::new(tree, eventcounts, kernel, space);

    let parts = Parts {
        endpoint: p.named(ENDPOINT),
        reply: p.make(Object::Reply),
        limits: LIMITS,
        epoch: p.run,
        served: &SERVED,
        long: None,
    };
    let mut names = match Names::start(parts, p.caller, Roles) {
        Ok(n) => n,
        Err(e) => panic!("the server doesn't start: {e:?}"),
    };
    let (core, port) = names.split();
    let minter: CSlot = match core.issue_minter(port) {
        Ok(m) => m.cap,
        Err(e) => panic!("no grant minter: {e:?}"),
    };
    if let Err(e) = p.manager().announce(CapArg::Move(minter), limit()) {
        panic!("announce: {e:?}");
    }
    offer_lifecycle(p, &mut names, &SERVED);
    p.ready();

    let mut buf = [0; MAX_INLINE];
    #[cfg(aspis_test_build)]
    if let Some(mut m) = meter::Meter::started(p) {
        return m.serve(p, &mut names, &mut directories, &mut buf);
    }
    names.run(&mut directories, &mut buf)
}

fn main(start: &mut Start<'_>) -> u64 {
    with(start, "names", |p| {
        let why = serve(p);
        say!(p, "the server stopped: {why:?}");
    });
    // It was to serve for good.
    1
}

aspis_rt::entry!(main);
