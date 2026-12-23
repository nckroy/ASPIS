// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The storage server (ADR 0077): the object store on the node's disk.
//!
//! It has one thread. What it does is `aspis-storage`'s, tested on the
//! host. This program gives that the kernel's calls ([`kernel`]), the
//! process and its memory, and starts it:
//!
//! 1. It has its memory, and touches all of it, so that a job that is too
//!    small shows now and not in the middle of a commit.
//! 2. It opens the disk, finds the store's partition, and formats or mounts
//!    the volume. It keeps a new seed for the next start.
//! 3. It offers the root server the session that it is stopped with, as
//!    number 0, and with `SEQUENCE=1` in its environment one of
//!    `aspis.sequence/1`, as number 1. It hands over its grant minter, and
//!    is ready.
//!
//! A start that fails says why and ends. Storage is a critical entry, so the
//! boot stops there.
//!
//! **Only a test build has it so far.** The volume's key and its random
//! numbers are the kernel arguments `root.storage.test-key` and
//! `root.storage.test-random` (`aspis_storage::test_start`): the server
//! doesn't draw from the entropy service before C22's step 6, and no boot stub
//! hands over the disk's key yet.
//!
//! **No object can be opened yet:** the memory for their pages is the cache
//! job's, which comes with the clients.

#![no_std]
#![no_main]
#![forbid(unsafe_code)]
// An error is returned by value: there is no allocator to box it in.
#![allow(clippy::result_large_err)]

#[cfg(not(aspis_test_build))]
compile_error!(
    "the storage server's key and random numbers are a test's: build it with `cargo xtask \
     boot-test`"
);

mod kernel;

use core::cell::{Cell, RefCell};
use core::fmt;
use core::hint::black_box;
use core::marker::PhantomData;

use aspis_boot::check::LIFECYCLE_OFFER;
use aspis_boot::env;
use aspis_call::MAX_INLINE;
use aspis_call::authorize::Bootstrap;
use aspis_call::grants::Groups;
use aspis_call::server::Issue;
use aspis_call::session::Object;
use aspis_driver::{Log, Process, now_ms, say, sleep_ms, with};
use aspis_gpt::Scratch;
use aspis_interfaces::aspis::manager::v1::types::Status;
use aspis_rt::exit::exit;
use aspis_rt::handoff::InPlace;
use aspis_rt::slots::CSlot;
use aspis_rt::start::Start;
use aspis_rt::untyped::Object as Kind;
use aspis_session::{Parts, Rt, Turn, Until};
use aspis_storage::calls::{self, Driver, Limit, ROOT_MS};
use aspis_storage::disk::{Disk, Line, Volume};
use aspis_storage::handed::PAGE_LEN;
use aspis_storage::open::{ROWS, Slots, Table};
use aspis_storage::pager::{Machine, Storage};
use aspis_storage::prefixes::Prefixes;
use aspis_storage::serve::{Server, Step};
use aspis_storage::start::{self, Begun, End};
use aspis_storage::test_start::{self, Stream, Values};
use aspis_storage::volume::{self, MAX_BLOCKS, Room};
use aspis_storage::wire::{LIFECYCLE, LIMITS, SEQUENCE, SERVED, Sessions};
use aspis_store::cache::Tag;
use aspis_store::{Block, Memory, Work};
use idl_rt::cap::CapArg;

use kernel::{Buffer, Cache};

/// Frames for the volume's tree.
const FRAMES: usize = 192;
/// The words of the space map of the largest volume.
const BITMAPS: usize = Memory::bitmap_words(MAX_BLOCKS);
/// How much of the main stack [`main`] touches. It has 512 KiB, and the entry
/// point's own frames are above. [`run`] and what it calls take some 340 KiB
/// at the most, with the server's tables twice while it starts.
const STACK: usize = 480 << 10;
/// The number under which the root server is offered `aspis.sequence/1`.
const SEQUENCE_OFFER: u16 = 1;

// All of the memory that is large (module docs, 1).
static FRAME: InPlace<[Block; FRAMES]> = InPlace::new([const { Block::ZERO }; FRAMES]);
static TAGS: InPlace<[Tag; FRAMES]> = InPlace::new([Tag::FREE; FRAMES]);
static BITMAP: InPlace<[u64; BITMAPS]> = InPlace::new([0; BITMAPS]);
static WORK: InPlace<Work> = InPlace::new(Work::NEW);
static SCRATCH: InPlace<Scratch> = InPlace::new(Scratch::new());
/// A page of an object, on its way.
static PAGE: InPlace<Block> = InPlace::new(Block::ZERO);
/// What the boot stub will hand over: the volume's key. This one is made
/// here, so the witness in it doesn't outlive the run.
static HANDED: InPlace<[u8; PAGE_LEN]> = InPlace::new([0; PAGE_LEN]);

fn take<T>(of: &'static InPlace<T>) -> &'static mut T {
    match of.take() {
        Some(t) => t,
        None => panic!("the memory was taken before"),
    }
}

/// The process, as the server's logic has it.
#[derive(Clone, Copy)]
struct Host(Log);

impl start::Process for Host {
    fn now_ms(&mut self) -> u64 {
        now_ms()
    }

    fn sleep_ms(&mut self, ms: u64) {
        sleep_ms(ms);
    }

    fn log(&mut self, line: fmt::Arguments<'_>) {
        self.0.say(line);
    }
}

/// What the server runs with.
struct Node<'p>(PhantomData<&'p ()>);

impl<'p> Machine for Node<'p> {
    type Device = Volume<'p, Driver<'p, Rt, Buffer>>;
    type Source = Prefixes<'p, Stream<'p>, Host>;
    type Memory = Cache<'p>;
    type Process = Host;
    type Random = Stream<'p>;
}

/// Makes `call` to the root server, with a time of its own.
fn root<R>(p: &Process<'_, '_>, call: impl FnOnce(Until) -> R) -> R {
    let kernel = &p.caller.kernel;
    let limit = Limit::after(kernel, &p.caller.timing, ROOT_MS);
    calls::apart(kernel, limit, call)
}

/// Offers the root server a session of the interface at the place `served`.
fn offer(p: &Process<'_, '_>, sessions: &mut Sessions<'_>, served: u8, number: u16) {
    let Some(of) = SERVED.get(usize::from(served)) else {
        panic!("no interface {served}");
    };
    let (core, port) = sessions.split();
    let Some(payer) = core.open_account() else {
        panic!("no account for an offered session");
    };
    let issue = Issue {
        served,
        groups: Groups::All,
        object: Object::Unnamed,
        label: "offered",
    };
    let session: CSlot = match core.issue(payer, issue, port) {
        Ok(s) => s.cap,
        Err(e) => panic!("no session to offer: {e:?}"),
    };
    let mut manager = p.manager();
    let offered = root(p, |until| {
        manager.offer(number, of.meta, CapArg::Move(session), until)
    });
    if let Err(e) = offered {
        panic!("offer {number}: {e:?}");
    }
}

/// Ends the process. The log says why already.
fn end() -> ! {
    exit(1)
}

/// Writes one octet of each page of its frame.
#[inline(never)]
fn touch_stack() {
    let mut there = [0u8; STACK];
    touch(&mut there);
}

fn touch(memory: &mut [u8]) {
    for page in memory.chunks_mut(4_096) {
        if let Some(octet) = page.first_mut() {
            *octet = black_box(0);
        }
    }
    black_box(memory);
}

fn run<'a, 'p: 'a>(
    p: &mut Process<'p, '_>,
    line: &'a Line,
    values: &'a Values,
    count: &'a Cell<u64>,
) -> ! {
    let began = now_ms();
    let bitmaps = take(&BITMAP);
    for page in bitmaps.chunks_mut(512) {
        page.fill(black_box(0));
    }
    let (frames, tags, work) = (take(&FRAME), take(&TAGS), take(&WORK));
    for frame in frames.iter_mut() {
        touch(&mut frame.0);
    }
    tags.fill(black_box(Tag::FREE));
    *work = black_box(Work::NEW);
    let page_buffer = take(&PAGE);
    touch(&mut page_buffer.0);
    let mut room = Room {
        frames,
        tags,
        bitmaps,
        work,
    };

    let mut host = Host(p.log());
    let driver = Driver::new(p.caller, p.named("disk"), Buffer::new(p));
    let disk = match Disk::open(driver, line) {
        Ok(d) => d,
        Err(why) => {
            say!(p, "the disk can't be used: {}", why.reason());
            end();
        }
    };
    line.turn();
    let Ok(mut device) = start::partition(disk, take(&SCRATCH), &mut host) else {
        end();
    };
    line.turn();
    let found = match volume::probe(&mut device, &mut room) {
        Ok(found) => found,
        Err(e) => {
            say!(p, "{}", End::Probe(e));
            end();
        }
    };
    let page = test_start::page(take(&HANDED), found, Some(values));
    let mut entropy = Stream::new(values, p.run.into(), count);
    line.turn();
    let begun = start::begin(device, room, page, entropy.clone(), line, &mut host);
    let Ok(Begun { mut store, .. }) = begun else {
        end();
    };
    line.turn();
    let mut random = entropy.clone();
    let kept = start::exchange_seed(&mut store, &mut entropy, &mut random, &mut host);
    if kept.is_err() {
        end();
    }

    let endpoint = p.named("store");
    let slots: [Slots; ROWS] = core::array::from_fn(|_| Slots {
        untyped: p.slot(),
        pager: p.slot(),
        memory: p.slot(),
        read_only: p.slot(),
    });
    let Some(table) = Table::new(p.run, slots) else {
        panic!("no table for run {}", p.run);
    };
    let cache = Cache::new(p, endpoint);
    let storage = Storage::<Node<'_>>::new(store, line, page_buffer, table, cache, host, random);
    let storage = RefCell::new(storage);
    let Some(mut server) = Server::new(&storage, p.caller.timing.hz) else {
        panic!("the server doesn't start");
    };
    let parts = Parts {
        endpoint,
        reply: p.make(Kind::Reply),
        limits: LIMITS,
        epoch: p.run,
        long: None,
        served: &SERVED,
    };
    let mut sessions: Sessions<'_> = match Sessions::start(parts, p.caller, Bootstrap) {
        Ok(s) => s,
        Err(e) => panic!("the server doesn't start: {e:?}"),
    };
    let (number, _, _) = LIFECYCLE_OFFER;
    offer(p, &mut sessions, LIFECYCLE, number);
    if p.text("SEQUENCE") == "1" {
        offer(p, &mut sessions, SEQUENCE, SEQUENCE_OFFER);
    }
    let (core, port) = sessions.split();
    let minter: CSlot = match core.issue_minter(port) {
        Ok(m) => m.cap,
        Err(e) => panic!("no grant minter: {e:?}"),
    };
    let mut manager = p.manager();
    if let Err(e) = root(p, |until| manager.announce(CapArg::Move(minter), until)) {
        panic!("announce: {e:?}");
    }
    say!(p, "the start took {} ms", now_ms() - began);
    let mut manager = p.manager();
    if let Err(e) = root(p, |until| manager.ready(until)) {
        panic!("ready: {e:?}");
    }
    serve(p, &mut server, &mut sessions)
}

/// The server's loop, for good.
fn serve(
    p: &Process<'_, '_>,
    server: &mut Server<'_, '_, Node<'_>>,
    sessions: &mut Sessions<'_>,
) -> ! {
    let mut buf = [0; MAX_INLINE];
    loop {
        match server.step() {
            Step::Receive { until } => {
                // The first count of that millisecond, or one after it.
                let count = |ms: u64| p.caller.timing.counts(ms.saturating_mul(1_000_000));
                match sessions.turn_until(server, &mut buf, until.map(count)) {
                    Turn::Message | Turn::Advance(_) => server.message(),
                    Turn::TimedOut => server.nothing(),
                    Turn::Stop(why) => panic!("the server stopped: {why:?}"),
                }
            }
            Step::Do(piece) => {
                // Nobody asks for pages yet, so there is nobody to tell.
                let _ = server.work(piece);
            }
            Step::Report => {
                say!(p, "the volume has stopped: it takes no more changes");
                let mut manager = p.manager();
                let told = root(p, |until| manager.report(Status::FAILED, 0, None, until));
                if let Err(e) = told {
                    say!(p, "the root server wasn't told: {e:?}");
                }
            }
        }
    }
}

fn main(start: &mut Start<'_>) -> u64 {
    touch_stack();
    let text = |name| {
        let value = env::get(start.environment(), name)?;
        core::str::from_utf8(value).ok()
    };
    let values = Values::read(text("test-key"), text("test-random"));
    let (line, count) = (Line::new(), Cell::new(0));
    with(start, "storage", |p| match &values {
        Some(values) => run(p, &line, values, &count),
        None => {
            say!(p, "no key and no random numbers for a test");
            end()
        }
    })
}

aspis_rt::entry!(main);
