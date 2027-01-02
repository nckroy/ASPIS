// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The entries of the boot test (C19; ADR 0073): one program, which the root
//! server starts under many names. The tables that say how are in
//! `tools/boot-manifest/src/test_entries.rs`, and the runs in
//! `xtask/src/boot_test.rs`.
//!
//! **The environment says what the process does:** `BEHAVIOR` names one of
//! the modules below, and the other variables are its numbers. What it says
//! goes to the log through the route `log`, after its behavior's name.
//!
//! The tests judge mostly by what the root server says of an entry. A check
//! that fails here panics, which ends the entry with a status that isn't 0.

#![no_std]
#![no_main]
// An error is returned by value: there is no allocator to box it in.
#![allow(clippy::result_large_err)]

#[cfg(not(aspis_test_build))]
compile_error!("test-entry is a test program: `cargo xtask boot-test` builds it");

#[cfg(feature = "enforce")]
extern crate alloc;

/// Logs a line: `say!(p, "holds {n} pages")`.
macro_rules! say {
    ($p:expr, $($text:tt)+) => { $p.say(format_args!($($text)+)) };
}

mod after_gate;
mod asker;
mod asks;
mod attack;
#[cfg(feature = "authz")]
mod authz;
mod big;
mod borrow;
mod cache;
mod callers;
#[cfg(feature = "chain")]
mod chain;
mod client_a;
mod client_b;
mod crash;
mod crowd;
mod deaf;
mod deaf_client;
mod done;
mod draws;
mod driver;
mod early;
mod fails;
mod flaky;
mod flood;
mod gate;
mod greedy;
mod handed;
mod held;
mod hungry;
mod keeper;
mod kept;
mod key;
#[cfg(feature = "keys")]
mod keys;
mod last;
mod late;
mod lender;
mod lent;
mod liar;
mod load;
#[cfg(feature = "login")]
mod login;
mod names;
mod narrow;
mod never;
mod objects;
mod offer;
mod paged;
mod panics;
mod passive;
mod pause;
mod pdp;
mod pieces;
mod prefix;
mod randomness;
mod server;
mod short;
mod silent;
mod sources;
mod stopping;
mod store;
mod stored;
mod threads;
mod throng;
mod timed;
mod uses;
mod waits;

/// The bindings of the program's own interfaces. The program has no `alloc`
/// feature, which they name. An enum's `to_json` takes it by reference, as all
/// others do.
#[allow(dead_code, unexpected_cfgs, clippy::wrong_self_convention)]
mod interfaces {
    include!(concat!(env!("OUT_DIR"), "/interfaces.rs"));
}

use core::fmt::{self, Write as _};
use core::sync::atomic::{AtomicU64, Ordering};

use aspis_boot::env;
use aspis_call::limits::Timing;
use aspis_rt::interfaces::{address_space::v1 as space, log_ring::v1 as log_ring};
use aspis_rt::kernel::{AddressSpace, LogRing, Memory};
use aspis_rt::slots::CSlot;
use aspis_rt::start::Start;
use aspis_rt::time;
use aspis_rt::untyped::Object;
use aspis_rt::window::{Area, Rw};
use aspis_session::{Caller, Manager, Rt, Space, Until};
use idl_rt::channel::CallOptions;
use idl_rt::kernel::Slot;

/// What the process's calls are made with, on the real kernel.
type Calls<'a> = Caller<'a, Rt>;

const PAGE: u64 = 4096;

/// The process, as every behavior gets it.
struct Process<'p, 's> {
    start: &'p mut Start<'s>,
    caller: &'p Calls<'p>,
    environment: &'static [u8],
    /// The addresses that nothing uses yet.
    area: Option<Area>,
    /// Its behavior's name, or the entry's where several do the same.
    name: &'static str,
}

/// The environment block's octets.
fn environment(start: &Start<'_>) -> &'static [u8] {
    match start.block.environment {
        // SAFETY: the spawner mapped the environment read-only at this
        // address, for the process's life (K65).
        Some(e) => unsafe {
            core::slice::from_raw_parts(
                core::ptr::with_exposed_provenance::<u8>(e.address as usize),
                e.length as usize,
            )
        },
        None => &[],
    }
}

/// How long a call may take: 20 s from now. The root server's threads run
/// at a small share, on a machine that may be slow.
fn limit() -> Until {
    until_ms(20_000)
}

/// So many milliseconds from now.
fn until_ms(ms: u64) -> Until {
    match time::Deadline::after(ms.saturating_mul(1_000_000)) {
        Ok(d) => Until::At(d.counts()),
        Err(e) => panic!("no clock: {e:?}"),
    }
}

/// The same, for a generated client's call.
fn opts() -> CallOptions {
    CallOptions::new(limit().deadline())
}

fn sleep_ms(ms: u64) {
    if let Err(e) = time::sleep(ms.saturating_mul(1_000_000)) {
        panic!("can't sleep: {e:?}");
    }
}

/// Does nothing more, until the root server ends the process.
fn stay() -> ! {
    static NEVER: AtomicU64 = AtomicU64::new(0);
    loop {
        let _ = <AddressSpace as space::Calls>::word_wait(NEVER.as_ptr() as u64, 8, 0, None);
    }
}

/// Reads a word where nothing is mapped, which faults.
fn fault() -> ! {
    // SAFETY: a deliberate fault, at an address where this process maps
    // nothing. It never returns: the root server ends the process.
    let n = unsafe { core::ptr::with_exposed_provenance::<u64>(0x10).read_volatile() };
    panic!("the fault read {n}");
}

/// One line of the log, as the kernel takes it.
struct Line {
    octets: [u8; 512],
    len: usize,
}

impl fmt::Write for Line {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let end = self.len + s.len();
        let to = self.octets.get_mut(self.len..end).ok_or(fmt::Error)?;
        to.copy_from_slice(s.as_bytes());
        self.len = end;
        Ok(())
    }
}

impl<'p> Process<'p, '_> {
    /// Logs a line. The ring takes few at once from one writer, so this
    /// waits when it is refused, and not for good.
    fn say(&self, what: fmt::Arguments<'_>) {
        let mut line = Line {
            octets: [0; 512],
            len: 0,
        };
        let _ = write!(line, "{}: {what}", self.name);
        let Some(ring) = self.start.cap("log") else {
            panic!("no log");
        };
        let ring = LogRing::from(Slot(ring));
        let text = line.octets.get(..line.len).unwrap_or(&[]);
        let text = core::str::from_utf8(text).unwrap_or("?");
        for _ in 0..50 {
            if log_ring::Calls::write(&ring, log_ring::types::Level::INFO, text).is_ok() {
                return;
            }
            sleep_ms(20);
        }
        panic!("the log takes nothing");
    }

    /// The text of a variable, or "".
    fn text(&self, name: &str) -> &'static str {
        let v = env::get(self.environment, name).unwrap_or(&[]);
        core::str::from_utf8(v).unwrap_or("")
    }

    /// The number a variable holds.
    fn number(&self, name: &str) -> u64 {
        match self.text(name).parse() {
            Ok(n) => n,
            Err(e) => panic!("{name}: {e}"),
        }
    }

    /// Which run of its entry it is.
    fn run(&self) -> u16 {
        env::run(self.environment).unwrap_or(0)
    }

    /// The slot of the capability that CAPS names `name`.
    fn named(&self, name: &str) -> CSlot {
        match self.start.cap(name).and_then(|a| self.start.slot(a)) {
            Some(s) => s,
            None => panic!("CAPS names no {name}"),
        }
    }

    /// The session with the root server.
    fn manager(&self) -> Manager<'p, Rt> {
        match Manager::of(self.start, self.caller) {
            Some(m) => m,
            None => panic!("no manager session"),
        }
    }

    /// Says that it is ready.
    fn ready(&self) {
        if let Err(e) = self.manager().ready(limit()) {
            panic!("ready: {e:?}");
        }
    }

    /// Makes an object from the process's own memory, in a slot of its own.
    fn make(&mut self, what: Object) -> CSlot {
        let s = self.slot();
        match self.start.untyped.retype(what, 1, &s) {
            Ok(_) => s,
            Err(e) => panic!("can't make {what:?}: {e:?}"),
        }
    }

    fn slot(&self) -> CSlot {
        match self.caller.space.alloc() {
            Some(s) => s,
            None => panic!("no free slot"),
        }
    }

    /// Makes a memory object of `pages`, none of which is there yet.
    fn memory(&mut self, pages: u64) -> CSlot {
        let s = self.slot();
        match self.start.untyped.make_memory(pages, &s) {
            Ok(_) => s,
            Err(e) => panic!("can't make a memory object: {e:?}"),
        }
    }

    /// Cuts `pages` off the addresses that nothing uses yet.
    fn addresses(&mut self, pages: u64) -> Area {
        match self.area.take().map(|a| a.split(pages)) {
            Some(Ok((there, rest))) => {
                self.area = rest;
                there
            }
            _ => panic!("no addresses for {pages} pages"),
        }
    }

    /// Maps `pages` of a memory object, to read and write.
    fn map(&mut self, object: CSlot, pages: u64) -> Rw {
        let object = Memory::from(Slot(object.address));
        match Rw::map_in(self.addresses(pages), object, 0) {
            Ok(rw) => rw,
            Err((_, e)) => panic!("can't map {pages} pages: {e:?}"),
        }
    }

    /// As many pages of its own, mapped, and not there before a touch.
    fn pages(&mut self, pages: u64) -> Rw {
        let object = self.memory(pages);
        self.map(object, pages)
    }
}

/// Touches the pages `which`, each of which then takes one of the job's.
fn touch(there: &Rw, which: core::ops::Range<u64>) {
    for n in which {
        assert!(there.write_word(n * PAGE, n), "the page {n} isn't mapped");
    }
}

fn main(start: &mut Start<'_>) -> u64 {
    LOG.store(start.cap("log").unwrap_or(0), Ordering::Relaxed);
    let environment = environment(start);
    let behavior = env::get(environment, "BEHAVIOR").unwrap_or(&[]);
    // Before anything else happens in the process.
    if behavior == b"crash" {
        crash::run();
    }
    // What every process gets from the root server.
    assert!(env::run(environment).is_some(), "no run number");
    assert!(aspis_rt::id::request_prefix().is_some(), "no prefix");
    let hz = match time::frequency() {
        Ok(hz) => hz,
        Err(e) => panic!("no clock: {e:?}"),
    };
    let Some(kernel) = Rt::new() else {
        panic!("no IPC buffer, or no root CNode");
    };
    let space = Space::new(&mut start.slots);
    let caller = Caller {
        kernel,
        space: &space,
        prefix: aspis_rt::id::request_prefix,
        timing: Timing::at(hz),
    };
    let mut p = Process {
        area: start.area(),
        start,
        caller: &caller,
        environment,
        name: core::str::from_utf8(behavior)
            .ok()
            .and_then(|b| b.rsplit('/').next())
            .unwrap_or("?"),
    };
    let p = &mut p;
    match behavior {
        b"after-gate" => after_gate::run(p),
        b"asker" => asker::run(p),
        b"asks" => asks::run(p),
        b"attack/copier" => attack::copier::run(p),
        b"attack/flood" => attack::flood::run(p),
        b"attack/greedy" => attack::greedy::run(p),
        b"attack/late" => attack::late::run(p),
        b"attack/quiet" => attack::quiet::run(p),
        b"attack/reuse" => attack::reuse::run(p),
        b"attack/steady" => attack::steady::run(p),
        b"attack/victim" => attack::victim::run(p),
        #[cfg(feature = "chain")]
        b"authz/founder" => authz::founder::run(p),
        #[cfg(feature = "authz")]
        b"authz/realm" => authz::realm::run(p),
        #[cfg(feature = "authz")]
        b"authz/asked" => authz::asked::run(p),
        b"big" => big::run(p),
        b"borrow" => borrow::run(p),
        b"cache" => cache::run(p),
        b"callers" => callers::run(p),
        b"client-a" => client_a::run(p),
        b"client-b" => client_b::run(p),
        b"crowd" => crowd::run(p),
        b"deaf" => deaf::run(p),
        b"deaf-client" => deaf_client::run(p),
        b"done" => done::run(p),
        b"draws" => draws::run(p),
        b"driver" => driver::run(p),
        b"early" => early::run(p),
        b"fails" => fails::run(p),
        b"flaky" => flaky::run(p),
        b"flood" => flood::run(p),
        b"gate" => gate::run(p),
        b"greedy" => greedy::run(p),
        b"handed" => handed::run(p),
        b"held" => held::run(p),
        b"hungry" => hungry::run(p),
        b"keeper" => keeper::run(p),
        b"kept" => kept::run(p),
        b"key" => key::run(p),
        #[cfg(feature = "keys")]
        b"keys/dry" => keys::dry::run(p),
        #[cfg(feature = "keys")]
        b"keys/leaves" => keys::leaves::run(p),
        #[cfg(feature = "keys")]
        b"keys/roots" => keys::roots::run(p),
        #[cfg(feature = "keys")]
        b"keys/purposes" => keys::purposes::run(p),
        #[cfg(feature = "keys")]
        b"keys/signs" => keys::signs::run(p),
        #[cfg(feature = "keys")]
        b"keys/waits" => keys::waits::run(p),
        b"last" => last::run(p),
        b"late" => late::run(p),
        b"lender" => lender::run(p),
        b"liar" => liar::run(p),
        b"load" => load::run(p),
        #[cfg(feature = "login")]
        b"login/user" => login::user::run(p),
        b"names/a" => names::a::run(p),
        b"names/b" => names::b::run(p),
        b"names/before" => names::before::run(p),
        b"names/crowd" => names::crowd::run(p),
        b"names/full" => names::full::run(p),
        b"names/kept" => names::kept::run(p),
        b"names/lives" => names::lives::run(p),
        b"names/trusted" => names::trusted::run(p),
        b"narrow" => narrow::run(p),
        b"never" => never::run(p),
        b"objects" => objects::run(p),
        b"offer" => offer::run(p),
        b"panics" => panics::run(p),
        b"passive" => passive::run(p),
        b"pause" => pause::run(p),
        #[cfg(feature = "chain")]
        b"pdp/c-buys" => pdp::c_buys::run(p),
        #[cfg(feature = "chain")]
        b"pdp/c-shop" => pdp::c_shop::run(p),
        b"pdp/p-alive" => pdp::p_alive::run(p),
        b"pdp/p-asks" => pdp::p_asks::run(p),
        #[cfg(feature = "enforce")]
        b"pdp/p-buys" => pdp::p_buys::run(p),
        #[cfg(feature = "enforce")]
        b"pdp/p-names" => pdp::p_names::run(p),
        #[cfg(feature = "enforce")]
        b"pdp/p-people" => pdp::p_people::run(p),
        b"pdp/p-restores" => pdp::p_restores::run(p),
        #[cfg(feature = "enforce")]
        b"pdp/p-shop" => pdp::p_shop::run(p),
        b"pdp/p-sizes" => pdp::p_sizes::run(p),
        b"pdp/restored" => pdp::restored::run(p),
        b"pieces" => pieces::run(p),
        b"prefix" => prefix::run(p),
        b"short" => short::run(p),
        b"silent" => silent::run(p),
        b"sources" => sources::run(p),
        b"stopping" => stopping::run(p),
        b"store" => store::run(p),
        b"stored/big" => stored::big::run(p),
        b"stored/kept" => stored::kept::run(p),
        b"stored/late" => stored::late::run(p),
        b"stored/mapped" => stored::mapped::run(p),
        b"stored/owner" => stored::owner::run(p),
        b"stored/past-end" => stored::past_end::run(p),
        b"stored/power" => stored::power::run(p),
        b"stored/squeeze" => stored::squeeze::run(p),
        b"stored/worker" => stored::worker::run(p),
        b"threads" => threads::run(p),
        b"throng" => throng::run(p),
        b"uses" => uses::run(p),
        b"timed/t-admin" => timed::t_admin::run(p),
        b"timed/t-clock" => timed::t_clock::run(p),
        b"timed/t-date" => timed::t_date::run(p),
        b"timed/t-kept" => timed::t_kept::run(p),
        b"timed/t-flood" => timed::t_flood::run(p),
        b"timed/t-network" => timed::t_network::run(p),
        b"timed/t-no-role" => timed::t_no_role::run(p),
        b"timed/t-read" => timed::t_read::run(p),
        b"timed/t-wait" => timed::t_wait::run(p),
        _ => panic!("an unknown behavior: {}", p.name),
    }
}

/// The log's capability, for [`panic`].
static LOG: AtomicU64 = AtomicU64::new(0);

/// The panic function. The root server can tell what a process's first thread
/// panicked with, and of the others only that one did. So this logs it first.
fn panic(info: &core::panic::PanicInfo<'_>) -> ! {
    let mut line = Line {
        octets: [0; 512],
        len: 0,
    };
    let (file, at) = info.location().map_or(("?", 0), |l| (l.file(), l.line()));
    let _ = write!(line, "a thread panics: {file}:{at}: {}", info.message());
    let text = line.octets.get(..line.len).unwrap_or(&[]);
    let ring = LogRing::from(Slot(LOG.load(Ordering::Relaxed)));
    if let Ok(text) = core::str::from_utf8(text) {
        let _ = log_ring::Calls::write(&ring, log_ring::types::Level::ERROR, text);
    }
    aspis_rt::exit::panic(info)
}

aspis_rt::entry!(main, panic = panic);
