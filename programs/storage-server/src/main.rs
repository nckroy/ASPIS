// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The storage server (ADR 0077): the object store on the node's disk.
//!
//! What it does is `aspis-storage`'s, tested on the host. This program gives
//! that the kernel's calls ([`kernel`]), the process and its memory, and
//! starts it. It has two threads. **The server is a worker**
//! ([`aspis_driver::worker`]), and does all of this:
//!
//! 1. It has its memory, and touches all of it, so that a job that is too
//!    small shows now and not in the middle of a commit.
//! 2. It opens the disk, finds the store's partition, and formats or mounts
//!    the volume, with the key in the page that the boot stub handed over. It
//!    keeps a new seed for the next start.
//! 3. It cuts the memory for the objects that may be open out of
//!    `cache_memory`, which is the cache job's. If the root server gave it a
//!    `cache_pager`, it makes an endpoint for the memory server and registers
//!    it there. Then that can ask for pages of that job. Without, or when
//!    that fails, nobody asks.
//! 4. It offers the root server the session that it is stopped with, as
//!    number 0, and with `SEQUENCE=1` in its environment one of
//!    `aspis.sequence/1`, as number 1. It hands over its grant minter, and
//!    is ready.
//!
//! **The main thread is the server's ear** ([`mod@ear`]): it waits on the memory
//! server's endpoint, also while the server is in a long commit, and wakes
//! the server if that waits.
//!
//! A start that fails says why, and has the main thread end the process with
//! status 1 ([`ear::end`]). The root server starts the entry again within its
//! bound. Storage is critical, so past that the boot stops.
//!
//! **A node without a store is no failure.** If the boot stub handed over no
//! page, or the unlock service left it empty, and the disk has no place for a store, the server ends with status 3
//! ([`ear::end_idle`]), and the root server goes on without it.
//!
//! **The page is the boot's, and outlives a run of the server.** The next run
//! finds the key and the volume's witness there, so nobody has to type the
//! passphrase again. The root server gives it to every run, and clears it in
//! a shutdown.
//!
//! **Its random numbers are the entropy service's** (`aspis_storage::entropy`).
//! A test build alone takes a test's instead, if the kernel argument
//! `root.storage.test-random` gives it a value for them
//! (`aspis_storage::test_start`). It also gives the authority of the test's
//! objects its row, but for an entry with `NO_TEST_AUTHORITY=1` in its
//! environment: its volume has no authority until the key service stores one.
//!
//! **The key service's slot goes through this program** a piece at a time
//! (`aspis_storage::genesis`), with private keys in it. After each message of
//! that interface the program clears its buffer, the thread's IPC buffer and
//! the stack that the turn used. The store keeps the slot in memory, in the
//! open, as it is on the disk.

#![no_std]
#![no_main]
#![forbid(unsafe_code)]
// An error is returned by value: there is no allocator to box it in.
#![allow(clippy::result_large_err)]

mod ear;
mod kernel;
mod long;

#[cfg(aspis_test_build)]
use core::cell::Cell;
use core::cell::RefCell;
use core::fmt;
use core::hint::black_box;
use core::marker::PhantomData;

use aspis_boot::check::{CACHE_MEMORY, CACHE_PAGER, CACHE_ROW_BITS, LIFECYCLE_OFFER};
#[cfg(aspis_test_build)]
use aspis_boot::env;
use aspis_call::authorize::Bootstrap;
use aspis_call::badge::Badge;
use aspis_call::grants::Groups;
use aspis_call::loans::Loan;
use aspis_call::server::Issue;
use aspis_call::session::Object;
use aspis_crypto::stack;
use aspis_driver::storage::{EAR, SHARE};
use aspis_driver::worker::{self, Beside};
use aspis_driver::{Calls, Log, Process, now_ms, say, sleep_ms};
use aspis_gpt::Scratch;
use aspis_interfaces::aspis::manager::v1::types::Status;
use aspis_log::fixed;
use aspis_pager::registry::Done;
use aspis_random::Mapped;
use aspis_rt::buffer::Page as IpcBuffer;
use aspis_rt::handoff::InPlace;
use aspis_rt::kernel::Memory as PageObject;
use aspis_rt::slots::CSlot;
use aspis_rt::start::Start;
use aspis_rt::untyped::{Object as Kind, Pool};
use aspis_rt::window::{Only, Shared};
use aspis_session::memory::{Lock, Pager};
use aspis_session::{Kernel as _, LongParts, Parts, Rt, Turn, Until};
use aspis_storage::calls::{self, Driver, Limit, MEMORY_MS, ROOT_MS};
use aspis_storage::disk::{Disk, Line, Volume};
use aspis_storage::ear::{Asked, Seen};
use aspis_storage::entropy::Entropy;
use aspis_storage::genesis::{ROLE, Staging};
use aspis_storage::handed::{HEAD_LEN, PAGE_LEN, Page, is_filled};
use aspis_storage::open::{ROWS, Slots, Table};
use aspis_storage::pager::{Machine, Storage};
use aspis_storage::prefixes::Prefixes;
use aspis_storage::serve::{Lender, Server, Step};
use aspis_storage::start::{self, Begun};
#[cfg(aspis_test_build)]
use aspis_storage::test_start::{self, Drawn, Stream, Value};
use aspis_storage::volume::{MAX_BLOCKS, Room};
use aspis_storage::wire::{BUFFERS, GENESIS, LIFECYCLE, LIMITS, LONG, SEQUENCE, SERVED, Sessions};
#[cfg(aspis_test_build)]
use aspis_store::Error;
use aspis_store::cache::Tag;
use aspis_store::{Block, Memory, Work};
use idl_rt::cap::CapArg;
use idl_rt::kernel::Slot;

use ear::end;
use kernel::{Buffer, Cache};

/// Frames for the volume's tree.
const FRAMES: usize = 192;
/// The words of the space map of the largest volume.
const BITMAPS: usize = Memory::bitmap_words(MAX_BLOCKS);
/// How much of its stack the server touches. It has 512 KiB, with the
/// worker's own frames above. [`run`] and what it calls take some 340 KiB at
/// the most, with the server's tables twice while it starts.
const STACK: usize = 480 << 10;
/// The same of the main thread's, which has 128 KiB (`build.rs`).
const MAIN_STACK: usize = 96 << 10;
/// How much of the server's stack is cleared after a message with a piece of
/// the genesis slot.
const PIECE_STACK: usize = 128 << 10;
/// The number under which the root server is offered `aspis.sequence/1`.
const SEQUENCE_OFFER: u16 = 1;
/// How long the memory server has to hear a `done`. Clients wait for pages
/// meanwhile, and it looks at the job's accounts without one.
const DONE_MS: u64 = 200;
/// A turn that takes longer than this is logged, if none was longer before,
/// and so is a time without a look whether the memory server asks.
const LONG_TURN_MS: u64 = 500;

// All of the memory that is large (module docs, 1).
static FRAME: InPlace<[Block; FRAMES]> = InPlace::new([const { Block::ZERO }; FRAMES]);
static TAGS: InPlace<[Tag; FRAMES]> = InPlace::new([Tag::FREE; FRAMES]);
static BITMAP: InPlace<[u64; BITMAPS]> = InPlace::new([0; BITMAPS]);
static WORK: InPlace<Work> = InPlace::new(Work::NEW);
static SCRATCH: InPlace<Scratch> = InPlace::new(Scratch::new());
/// A page of an object, on its way.
static PAGE: InPlace<Block> = InPlace::new(Block::ZERO);
/// The genesis slot's next record, while its pieces come.
static STAGING: InPlace<Staging> = InPlace::new(Staging::NEW);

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

/// The entropy service, through the grant that CAPS names `entropy`. `'p` is
/// the process, and `'a` the server in it.
type Service<'a, 'p> = &'a Entropy<'p, 'a, Rt, Mapped>;
/// What the server draws from (module docs).
#[cfg(not(aspis_test_build))]
type Numbers<'a, 'p> = Service<'a, 'p>;
#[cfg(aspis_test_build)]
type Numbers<'a, 'p> = Drawn<'a, Service<'a, 'p>>;

/// What the server runs with.
struct Node<'a, 'p>(PhantomData<(&'a (), &'p ())>);

impl<'a, 'p: 'a> Machine for Node<'a, 'p> {
    type Device = Volume<'a, Driver<'a, Rt, Buffer>>;
    type Source = Prefixes<'a, Numbers<'a, 'p>, Host>;
    type Memory = Cache<'a>;
    type Process = Host;
    type Random = Numbers<'a, 'p>;
}

/// Makes `call`, which may take so many milliseconds, apart from whatever
/// client is served.
fn within<R>(caller: &Calls<'_>, ms: u64, call: impl FnOnce(Limit) -> R) -> R {
    let kernel = &caller.kernel;
    let limit = Limit::after(kernel, &caller.timing, ms);
    calls::apart(kernel, limit, |_| call(limit))
}

/// Makes `call` to the root server.
fn root<R>(p: &Process<'_, '_>, call: impl FnOnce(Until) -> R) -> R {
    within(p.caller, ROOT_MS, |limit| call(Until::At(limit.count())))
}

/// The memory of the objects that may be open, one piece of the cache job's
/// for each.
fn rows(p: &Process<'_, '_>) -> [Slots; ROWS] {
    let mut pool = Pool::<1>::new();
    let bits = CACHE_ROW_BITS + ROWS.ilog2() as u8;
    let found = p.start.cap(CACHE_MEMORY);
    if !found.is_some_and(|piece| pool.add(piece, bits, false)) {
        say!(p, "no {CACHE_MEMORY}: its entry has no cache job");
        end();
    }
    core::array::from_fn(|n| {
        let untyped = p.slot();
        if let Err(e) = pool.retype(Kind::Untyped(CACHE_ROW_BITS), 1, &untyped) {
            say!(p, "{CACHE_MEMORY} is too small for {n} objects: {e:?}");
            end();
        }
        Slots {
            untyped,
            pager: p.slot(),
            memory: p.slot(),
            read_only: p.slot(),
        }
    })
}

/// The memory server, which lends to the cache job.
struct MemoryServer<'p> {
    caller: &'p Calls<'p>,
    pager: Pager<'p, Rt>,
    /// The last request that the server saw.
    seen: Seen,
    log: Log,
    /// Whether it has had pages back.
    has_some: bool,
}

impl Lender for MemoryServer<'_> {
    fn asked(&mut self) -> Option<Asked> {
        ear::ASKED.take(&mut self.seen)
    }

    /// One that isn't heard is no loss ([`DONE_MS`]).
    fn done(&mut self, done: Done) {
        let pager = &mut self.pager;
        let heard = within(self.caller, DONE_MS, |limit| {
            pager.done(done.ask, done.evicted, limit.count())
        });
        let n = done.evicted;
        if heard && n > 0 && !core::mem::replace(&mut self.has_some, true) {
            say!(
                self.log,
                "the first {n} pages went back to the memory server"
            );
        }
    }
}

/// When the cache job may call the memory server again. Nobody else has a
/// session for that job.
static LOCK: Lock = Lock::new();

/// Registers an endpoint as the cache job's pager, with the memory server.
/// Only that has a capability to it, and the main thread waits there and
/// rings `bell`. The store works without it, so a failure is only logged.
/// Then the job never gets more than its reservation, once it has to give
/// pages back.
fn lender<'p>(
    p: &mut Process<'p, '_>,
    bell: CSlot,
    server: &mut Server<'_, '_, impl Machine>,
) -> Option<MemoryServer<'p>> {
    let registration = p.start.cap(CACHE_PAGER).and_then(|a| p.start.slot(a))?;
    let badge = Badge::kernel(server.key().value())?;
    let endpoint = p.make(Kind::Endpoint);
    let badged = p.slot();
    if let Err(e) = p.caller.kernel.mint(endpoint, badged, badge.0) {
        say!(p, "no endpoint for the memory server: {e:?}");
        return None;
    }
    ear::listen(p, endpoint, bell);
    let mut pager = Pager::new(p.caller, registration, &LOCK);
    match within(p.caller, MEMORY_MS, |limit| {
        pager.register(badged, limit.count())
    }) {
        Ok(number) => {
            server.registered(number);
            say!(p, "the memory server has it as pager {number}");
            Some(MemoryServer {
                caller: p.caller,
                pager,
                seen: Seen::default(),
                log: p.log(),
                has_some: false,
            })
        }
        Err(e) => {
            say!(p, "the memory server didn't take it as a pager: {e:?}");
            None
        }
    }
}

/// The address of the page that the boot stub handed over, if it did.
fn key_page(p: &Process<'_, '_>) -> Option<u64> {
    p.start.cap("disk_key")
}

/// Whether that page has something for this server. The unlock service leaves it
/// without if there is nothing to unlock (ADR 0110).
fn has_key(p: &mut Process<'_, '_>) -> bool {
    let Some(page) = key_page(p) else {
        return false;
    };
    match Shared::map_in(p.addresses(1), PageObject::from(Slot(page)), 0) {
        Ok(page) => {
            let mut head = [0; HEAD_LEN];
            page.read(0, &mut head);
            // It is mapped anew for its use.
            let _ = page.unmap();
            is_filled(&head)
        }
        // Its use says what is wrong.
        Err(_) => true,
    }
}

/// The page that the boot stub handed over, for as long as the process runs.
/// No other process maps it meanwhile (`aspis_rt::window::Only`).
///
/// The stub hands over none if it asked for no passphrase: the disk has
/// something else, or a volume of another version. Then this is a page with
/// nothing in it, and [`start::begin`] says what is wrong with the disk.
fn handed(p: &mut Process<'_, '_>) -> &'static mut [u8; PAGE_LEN] {
    static NONE: InPlace<[u8; PAGE_LEN]> = InPlace::new([0; PAGE_LEN]);
    let Some(page) = key_page(p) else {
        say!(p, "the boot stub handed over no page with the disk's key");
        return take(&NONE);
    };
    let area = p.addresses(1);
    match Only::map_in(area, PageObject::from(Slot(page))) {
        Ok(page) => match page.keep().first_chunk_mut() {
            Some(used) => used,
            None => panic!("a page is shorter than what is used of it"),
        },
        Err((_, e)) => {
            say!(p, "the page with the disk's key can't be mapped: {e:?}");
            end();
        }
    }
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

/// Writes one octet of each page of its frame.
#[inline(never)]
fn touch_stack<const N: usize>() {
    let mut there = [0u8; N];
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
    bell: CSlot,
    line: &'a Line,
    numbers: Numbers<'a, 'p>,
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
    let room = Room {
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
    let device = match start::partition(disk, take(&SCRATCH), &mut host) {
        Ok(d) => d,
        Err(why) if why.is_no_place() && !has_key(p) => {
            fixed!(
                p.log(),
                INFO,
                "this node has no disk to store on, and goes on without"
            );
            ear::end_idle();
        }
        Err(_) => end(),
    };
    line.turn();
    let page: Page<'_> = Page::open(handed(p));
    line.turn();
    let begun = start::begin(device, room, page, numbers, line, &mut host);
    // What the start gave for the disk's next lock goes to the slot's
    // interface. The one that is prepared may be stored only there.
    let Ok(Begun {
        mut store, relock, ..
    }) = begun
    else {
        end();
    };
    line.turn();
    let (mut random, mut seeds) = (numbers, numbers);
    let kept = start::exchange_seed(&mut store, &mut seeds, &mut random, &mut host);
    if kept.is_err() {
        end();
    }

    #[cfg(aspis_test_build)]
    if p.text("NO_TEST_AUTHORITY") != "1" {
        match store.add_authority(&test_start::AUTHORITY) {
            // It has its row since the first start.
            Ok(()) | Err(Error::Exists) => {}
            Err(e) => {
                say!(p, "the test's authority has no row: {e:?}");
                end();
            }
        }
    }
    line.turn();

    let endpoint = p.named("store");
    let Some(table) = Table::new(p.run, rows(p)) else {
        panic!("no table for run {}", p.run);
    };
    let cache = Cache::new(p, endpoint);
    let storage =
        Storage::<Node<'_, '_>>::new(store, line, page_buffer, table, cache, host, random)
            .with_slot(relock, take(&STAGING));
    let storage = RefCell::new(storage);
    let mut memory_server;
    let Some(mut server) = Server::new(&storage) else {
        panic!("the server doesn't start");
    };
    memory_server = lender(p, bell, &mut server);
    if let Some(lender) = &mut memory_server {
        server.lends(lender);
    }
    let (room, answer) = (take(&long::ROOM), take(&long::ANSWER));
    touch(room);
    touch(answer);
    let (copier, mut buffers) = (long::copier(p), long::buffers(p));
    let mut loans = [Loan::Free; long::COUNT];
    let parts = Parts {
        endpoint,
        reply: p.make(Kind::Reply),
        limits: LIMITS,
        epoch: p.run,
        long: Some(LongParts {
            copier,
            room,
            buffers: &mut buffers,
            loans: &mut loans,
            shares: BUFFERS,
        }),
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
    serve(p, &mut server, &mut sessions, answer)
}

/// Clears what a message of the genesis slot went through (module docs). Its
/// answer is with the client.
fn clear_piece(buf: &mut [u8; LONG]) {
    buf.fill(0);
    black_box(buf);
    if let Some(page) = IpcBuffer::current() {
        page.clear_message();
    }
    stack::wiped::<PIECE_STACK, _>(|| ());
}

/// The server's loop, for good.
fn serve(
    p: &Process<'_, '_>,
    server: &mut Server<'_, '_, impl Machine>,
    sessions: &mut Sessions<'_>,
    answer: &mut [u8; LONG],
) -> ! {
    let (mut longest, mut deaf) = (LONG_TURN_MS, LONG_TURN_MS);
    loop {
        if server.longest() > longest {
            longest = server.longest();
            say!(p, "the longest turn so far took {longest} ms");
        }
        if server.deaf() > deaf {
            deaf = server.deaf();
            say!(p, "it didn't look for the memory server for {deaf} ms");
        }
        match server.step() {
            Step::Receive { until } => {
                // The first count of that millisecond, or one after it.
                let count = |ms: u64| p.caller.timing.counts(ms.saturating_mul(1_000_000));
                match sessions.turn_until(server, answer, until.map(count)) {
                    Turn::Message => {
                        let (core, _) = sessions.split();
                        let live = core.registry().numbers(GENESIS, ROLE);
                        if server.forget_staged(live) {
                            clear_piece(answer);
                        }
                        // It may have made or ended a grant.
                        server.grants(&core.registry().roles());
                        server.message();
                    }
                    Turn::Advance(_) => server.rung(),
                    Turn::TimedOut => server.nothing(),
                    Turn::Stop(why) => panic!("the server stopped: {why:?}"),
                }
            }
            Step::Do(piece) => {
                server.work(piece);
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

/// The worker's work.
fn server(p: &mut Process<'_, '_>, bell: CSlot) -> ! {
    touch_stack::<STACK>();
    let line = Line::new();
    #[cfg(aspis_test_build)]
    if let Some(text) = env::get(p.start.environment(), "test-random") {
        let count = Cell::new(0);
        let Some(value) = Value::read(core::str::from_utf8(text).ok()) else {
            fixed!(
                p.log(),
                INFO,
                "test-random is no value for a test's random numbers"
            );
            end();
        };
        fixed!(p.log(), INFO, "its random numbers are a test's");
        let numbers = Drawn::Stream(Stream::new(&value, p.run.into(), &count));
        run(p, bell, &line, numbers);
    }
    let page = Mapped::new(p.addresses(1));
    let entropy = Entropy::new(p.caller, p.named("entropy"), "storage", page, &line);
    let service: Service<'_, '_> = &entropy;
    #[cfg(aspis_test_build)]
    let service = Drawn::Service(service);
    run(p, bell, &line, service)
}

fn main(start: &mut Start<'_>) -> u64 {
    touch_stack::<MAIN_STACK>();
    let hears = Beside {
        budget: EAR,
        work: ear::run,
    };
    worker::run_beside(start, "storage", SHARE, hears, server)
}

aspis_rt::entry!(main);
