// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The manager and the client of the boot test's call between two nodes
//! (C29): one program, which the root server starts under two names. What
//! they do is `aspis-rpc-trial`'s, as at the other node, `tools/rpc-peer`. The
//! table that says how they are started is `tools/boot-manifest`'s `rpc`, and
//! the run is `xtask/src/rpc_peer.rs`'s.
//!
//! **The environment says what the process does:** `BEHAVIOR` names one of
//! the modules below, and `calls` says how many `[readonly]` calls each
//! client makes. A check that fails panics, and the run waits in vain for the
//! line that says that all is right.

#![no_std]
#![no_main]
#![forbid(unsafe_code)]
// An error is returned by value: there is no allocator to box it in.
#![allow(clippy::result_large_err)]

#[cfg(not(aspis_test_build))]
compile_error!("test-rpc is a test program: `cargo xtask boot-test` builds it");

mod t_rpc_client;
mod t_rpc_server;

use aspis_boot::env;
use aspis_driver::{Process, with};
use aspis_rpc_trial::BODY;
use aspis_rt::kernel::Memory;
use aspis_rt::slots::CSlot;
use aspis_rt::start::Start;
use aspis_rt::window::{Copier, Rw};
use aspis_session::{Buffer, Rt};
use idl_rt::kernel::Slot;

/// The pages of a long body, and those that a copier maps for one.
const PAGES: u64 = (BODY as u64).div_ceil(4_096);

/// Memory for a long body.
fn buffer<'p>(p: &mut Process<'p, '_>) -> Buffer<'p, Rt> {
    let memory: CSlot = p.slot();
    if let Err(e) = p.start.untyped.make_memory(PAGES, &memory) {
        panic!("no memory for a buffer: {e:?}");
    }
    let area = p.addresses(PAGES);
    let window = match Rw::map_in(area, Memory::from(Slot(memory.address)), 0) {
        Ok(w) => w,
        Err((_, e)) => panic!("can't map a buffer: {e:?}"),
    };
    match Buffer::new(&p.caller.kernel, p.caller.space, memory, window) {
        Ok(b) => b,
        Err(e) => panic!("no buffer: {e:?}"),
    }
}

fn copier(p: &mut Process<'_, '_>) -> Copier {
    Copier::new(p.addresses(PAGES + 1))
}

/// How many `[readonly]` calls each client makes.
fn calls(p: &Process<'_, '_>) -> usize {
    let text = p.text("calls");
    match text.parse() {
        Ok(n) if n <= MOST => n,
        _ => panic!("not a number of calls up to {MOST}: {text}"),
    }
}

/// The most of them.
const MOST: usize = 200;

fn main(start: &mut Start<'_>) -> u64 {
    let behavior = env::get(start.environment(), "BEHAVIOR").unwrap_or(&[]);
    match behavior {
        b"t-rpc-client" => with(start, "t-rpc-client", t_rpc_client::run),
        b"t-rpc-server" => with(start, "t-rpc-server", t_rpc_server::run),
        _ => panic!("an unknown behavior"),
    }
}

aspis_rt::entry!(main);
