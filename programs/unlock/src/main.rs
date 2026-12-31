// SPDX-FileCopyrightText: 2026 Timothy Middelkoop
// SPDX-License-Identifier: MPL-2.0

//! The unlock service (ADR 0110): it asks a person at the console for the disk's
//! passphrase once the node runs, and hands the storage server the disk's key.
//! Which disk has the store, what is asked and what goes into the page is
//! `aspis_unlock`'s, as in the boot stub, which asks before the kernel runs where
//! the image has no such program (ADR 0097).
//!
//! 1. It is ready at once: a person may take hours, and nothing but storage waits.
//! 2. It opens the disk, to read alone, and asks. A wrong try costs time and
//!    nothing else. If the console goes away, or the person leaves it, it begins
//!    anew.
//!    **If the boot handed over a passphrase that the machine keeps,** it tries that
//!    first, and asks nobody if it opens the disk (`aspis_seal::kept`). It never
//!    sets up a new disk so: that takes a person.
//! 3. It fills the page that the boot handed over empty, gives back the disk and
//!    all of its memory, and says that it is done ([`DONE`]). The storage server
//!    waits for that as for a condition of the manifest's.
//!
//! **It is done too if there is nothing to unlock:** no store's partition, or one
//! that isn't known. The page is empty then, and the storage server says what is
//! there. If the store can't be told from something else that is wrong, such as two
//! of them or a disk that can't be read, it says so at the console and is never
//! done. The node then goes on without storage.
//!
//! **A new run finds the page filled,** and has nothing to do.
//!
//! **What it leaves in memory.** The library clears its keys, and the heap each
//! block. This program overwrites its stack and what was typed. Its entry has
//! `never_debug`. The 256 MiB for the derivation are given back before it is done.
//! From the first try up to then a shutdown has them to clear.
//!
//! It logs fixed words only.

#![no_std]
#![no_main]
#![forbid(unsafe_code)]
// An error is returned by value: there is no allocator to box it in.
#![allow(clippy::result_large_err)]

extern crate alloc;

use alloc::boxed::Box;

use aspis_crypto::stack::wiped;
use aspis_driver::{Calls, Log, Process, limit, opts, sleep_ms, stay, with};
use aspis_gpt::{ReadError, SECTOR_SIZE, SectorReader};
use aspis_interfaces::aspis::console::v1 as console;
use aspis_interfaces::aspis::manager::v1::types::Status;
use aspis_log::fixed;
use aspis_random::{DRAW, Mapped, Service};
use aspis_rt::heap::given::Given;
use aspis_rt::heap::{Clearing, ThreadPointer};
use aspis_rt::kernel::Memory;
use aspis_rt::slots::CSlot;
use aspis_rt::start::Start;
use aspis_rt::window::{Area, Only, Rw, Shared};
use aspis_seal::disk::is_filled;
use aspis_seal::kept::{self, Kept};
use aspis_seal::page;
use aspis_seal::prompt::{ConsoleError, Key, Stop};
use aspis_session::{Binder, Rt, Session, Want};
use aspis_storage::calls::{Buffers, Driver};
use aspis_storage::disk::{Disk, Line};
use aspis_unlock::{Halt, Machine, Ready, RealCosts, unlock};
use idl_rt::kernel::Slot;
use idl_rt::view::Unknown;
use zeroize::Zeroize;

#[global_allocator]
static HEAP: Clearing<Given<ThreadPointer>> = Clearing::new(Given::new());

/// What the derivation takes at the most, 256 MiB (ADR 0097, rule 5), and room for
/// the allocator, which looks for a block a sixteenth larger, and for the rest
/// (`tools/boot-manifest/src/entries/unlock.rs` has the same).
const HEAP_PAGES: u64 = (288 << 20) / 4_096;
/// How much of the stack is overwritten after the prompt.
const STACK: usize = 64 << 10;
/// The detail of the report that the page is as it stays: the manifest's condition.
const DONE: u32 = 1;
/// How often it looks for keys, and how long it waits for a console.
const LOOKS_MS: u64 = 50;
const AGAIN_MS: u64 = 1_000;
/// How long the entropy service has for 16 octets.
const RANDOM_MS: u64 = 10_000;

/// The first page of the disk driver's buffer.
struct Buffer(Option<Area>);

impl Buffers for Buffer {
    type Buffer = Rw;

    fn map(&mut self, memory: CSlot) -> Option<Rw> {
        match Rw::map_in(self.0.take()?, Memory::from(Slot(memory.address)), 0) {
            Ok(window) => Some(window),
            Err((area, _)) => {
                self.0 = Some(area);
                None
            }
        }
    }

    fn copy_out(&mut self, buffer: &Rw, into: &mut [u8]) -> bool {
        buffer.read(0, into)
    }

    /// Nothing here writes to a disk.
    fn copy_in(&mut self, _: &Rw, _: &[u8]) -> bool {
        false
    }

    fn unmap(&mut self, buffer: Rw) {
        self.0 = buffer.unmap().ok();
    }
}

/// The one disk, which is the storage server's too.
struct Disks<'a, 'l>(Disk<'l, Driver<'a, Rt, Buffer>>);

impl aspis_unlock::Disks for Disks<'_, '_> {
    fn count(&self) -> usize {
        1
    }

    fn sectors(&self, _: usize) -> u64 {
        self.0.sectors()
    }

    fn is_for_storage(&self, _: usize) -> bool {
        true
    }

    fn read(&mut self, _: usize, sector: u64, into: &mut [u8]) -> Result<(), ReadError> {
        let (sectors, rest) = into.as_chunks_mut::<SECTOR_SIZE>();
        if !rest.is_empty() {
            return Err(ReadError);
        }
        for (at, into) in (sector..).zip(sectors) {
            self.0.read(at, into)?;
        }
        Ok(())
    }
}

/// The console, with what was typed there and isn't used yet.
struct Console<'p> {
    client: console::Client<Session<'p, Rt>>,
    typed: [u8; console::consts::MAX_TYPED as usize],
    at: usize,
    len: usize,
    /// Somebody was there at the last look, with the focus here.
    here: bool,
    /// The session is of no use any more.
    broken: bool,
}

impl<'p> Console<'p> {
    /// Waits for as long as there is none: its driver may start anew.
    fn bind(caller: &'p Calls<'p>, grant: CSlot, log: Log) -> Console<'p> {
        let want = Want::all(&console::META, "unlock");
        let mut said = false;
        loop {
            if let Ok(channel) = Binder::new(caller, grant).bind(&want, limit()) {
                return Console {
                    client: console::Client { channel },
                    typed: [0; _],
                    at: 0,
                    len: 0,
                    here: false,
                    broken: false,
                };
            }
            if !core::mem::replace(&mut said, true) {
                fixed!(log, WARNING, "there is no console to ask at yet");
            }
            sleep_ms(AGAIN_MS);
        }
    }

    /// Gets what was typed, if all of the last was used. An error if the console is
    /// gone, and also if the person is, or if some of what they typed was lost: then
    /// the prompt begins anew, and whoever comes next doesn't go on with a phrase
    /// that somebody else began.
    fn look(&mut self) -> Result<(), ConsoleError> {
        if self.at < self.len {
            return Ok(());
        }
        self.forget();
        let req = console::methods::typed::Request {
            unknown_: Unknown::default(),
        };
        let Ok(reply) = self.client.typed(&opts(), req) else {
            self.broken = true;
            return Err(ConsoleError);
        };
        for (to, from) in self.typed.iter_mut().zip(reply.octets.iter()) {
            *to = *from;
            self.len += 1;
        }
        let left = core::mem::replace(&mut self.here, reply.here) && !reply.here;
        let lost = reply.lost;
        self.client.channel.clear_messages();
        if left || lost {
            self.forget();
            return Err(ConsoleError);
        }
        Ok(())
    }

    fn forget(&mut self) {
        self.typed.zeroize();
        (self.at, self.len) = (0, 0);
    }
}

/// Who answers the questions: the machine itself, once, or a person.
enum Talk<'p> {
    /// The passphrase that it keeps, and how much of it was typed.
    Kept(Kept, usize),
    Person(Box<Console<'p>>),
}

impl aspis_unlock::Console for Talk<'_> {
    fn can_type(&self) -> bool {
        true
    }

    fn drop_keys(&mut self) -> Result<(), ConsoleError> {
        match self {
            Talk::Kept(..) => Ok(()),
            Talk::Person(c) => c.drop_keys(),
        }
    }

    /// The passphrase and Enter, and then an end: if it is asked again, that was
    /// wrong, or the disk is new.
    fn key(&mut self) -> Result<Key, ConsoleError> {
        match self {
            Talk::Kept(kept, at) => {
                let phrase = kept.phrase();
                let key = match phrase.get(*at) {
                    Some(octet) => char::from(*octet),
                    None if *at == phrase.len() => '\r',
                    None => return Err(ConsoleError),
                };
                *at += 1;
                Ok(Key::Char(key))
            }
            Talk::Person(c) => c.key(),
        }
    }

    fn show(&mut self, text: &str) -> Result<(), ConsoleError> {
        match self {
            Talk::Kept(..) => Ok(()),
            Talk::Person(c) => c.show(text),
        }
    }
}

impl aspis_unlock::Console for Console<'_> {
    fn can_type(&self) -> bool {
        true
    }

    fn drop_keys(&mut self) -> Result<(), ConsoleError> {
        // The console keeps no more than four times as much as one call brings.
        for _ in 0..8 {
            self.forget();
            self.look()?;
            if self.len == 0 {
                break;
            }
        }
        self.forget();
        Ok(())
    }

    fn key(&mut self) -> Result<Key, ConsoleError> {
        loop {
            self.look()?;
            if let Some(octet) = self.typed.get(self.at..self.len).and_then(|t| t.first()) {
                let key = Key::Char((*octet).into());
                self.at += 1;
                return Ok(key);
            }
            sleep_ms(LOOKS_MS);
        }
    }

    fn show(&mut self, text: &str) -> Result<(), ConsoleError> {
        let mut rest = text;
        while !rest.is_empty() {
            let end = rest.floor_char_boundary(console::consts::MAX_TEXT as usize);
            let (now, later) = rest.split_at(end);
            let req = console::methods::show::Request {
                text: now.into(),
                unknown_: Unknown::default(),
            };
            if self.client.show(&opts(), req).is_err() {
                self.broken = true;
                return Err(ConsoleError);
            }
            rest = later;
        }
        Ok(())
    }
}

struct Random<'p>(Service<'p, Rt, Mapped>);

impl aspis_unlock::Random for Random<'_> {
    fn random(&mut self) -> Option<[u8; 16]> {
        let mut out = [0; 16];
        let by = self.0.within(RANDOM_MS);
        self.0.generate(&mut out, by).ok().map(|()| out)
    }
}

/// The page's object, and the addresses to map it at.
struct Page {
    object: Memory,
    area: Option<Area>,
}

impl Page {
    fn area(&mut self) -> Area {
        match self.area.take() {
            Some(a) => a,
            None => panic!("the page's addresses are gone"),
        }
    }

    /// Whether it has something for the storage server. That may have the page
    /// too, if this is a new run: so this maps it to read alone, and reads its head.
    fn is_filled(&mut self) -> bool {
        let window = match Shared::map_in(self.area(), self.object, 0) {
            Ok(w) => w,
            Err((_, e)) => panic!("the page for the disk's key can't be mapped: {e:?}"),
        };
        let mut head = [0; page::HEAD_LEN];
        window.read(0, &mut head);
        self.area = window.unmap().ok();
        is_filled(&head)
    }

    /// The passphrase that the boot left behind the storage server's part, if it did.
    fn kept(&mut self) -> Option<Kept> {
        self.behind(|page| Kept::read(|to| _ = page.read(kept::AT as u64, to)))
    }

    /// Clears that.
    fn forget_kept(&mut self) {
        self.behind(|page| page.zero(kept::AT as u64, kept::LEN as u64));
    }

    fn behind<R>(&mut self, f: impl FnOnce(&Rw) -> R) -> R {
        let window = match Rw::map_in(self.area(), self.object, 0) {
            Ok(w) => w,
            Err((_, e)) => panic!("the page for the disk's key can't be mapped: {e:?}"),
        };
        let done = f(&window);
        self.area = window.unmap().ok();
        done
    }

    /// Has `f` fill it, from zeros: a run that ended while it asked has left a head
    /// there. The storage server waits until this program is done, so nobody else
    /// has it mapped.
    fn fill<R>(&mut self, f: impl FnOnce(&mut [u8; page::LEN]) -> R) -> R {
        let mut page = match Only::map_in(self.area(), self.object) {
            Ok(p) => p,
            Err((_, e)) => panic!("the page for the disk's key can't be mapped: {e:?}"),
        };
        let Some(used) = page.octets().first_chunk_mut() else {
            panic!("a page is shorter than what is used of it");
        };
        used.zeroize();
        let done = f(used);
        self.area = page.unmap().ok();
        done
    }
}

/// Asks until the page is as it stays. False if a person has to do something else
/// first, which the console says.
fn ask(p: &mut Process<'_, '_>, page: &mut Page) -> bool {
    let line = Line::new();
    let grant = p.named("disk");
    let driver = Driver::reading(p.caller, grant, Buffer(Some(p.addresses(1))));
    let disk = match Disk::open(driver, &line) {
        Ok(d) => d,
        Err(_) => panic!("the disk can't be used"),
    };
    let random = Mapped::new(p.addresses(1));
    let random = Service::new(p.caller, p.named("entropy"), DRAW, "unlock", random);
    let grant = p.named("console");
    let person = || Talk::Person(Box::new(Console::bind(p.caller, grant, p.log())));
    let mut on = Machine {
        disks: Disks(disk),
        console: page.kept().map_or_else(person, |kept| Talk::Kept(kept, 0)),
        random: Random(random),
        costs: RealCosts,
    };
    loop {
        let done = page.fill(|page| wiped::<STACK, _>(|| unlock(&mut on, page, None)));
        if let Talk::Person(console) = &mut on.console {
            console.forget();
        }
        match (done, &mut on.console) {
            (Ok(Ready::Page), Talk::Kept(..)) => {
                fixed!(
                    p.log(),
                    NOTICE,
                    "the disk is unlocked, by the passphrase that this machine keeps"
                );
                return true;
            }
            (Ok(Ready::Page), Talk::Person(console)) => {
                let _ =
                    aspis_unlock::Console::show(&mut **console, "This node's storage starts.\r\n");
                fixed!(p.log(), INFO, "the disk is unlocked");
                return true;
            }
            (Ok(Ready::Nothing(_)), _) => {
                fixed!(p.log(), INFO, "there is nothing to unlock");
                return true;
            }
            // The console went away, or the person did.
            (Err(Halt::Prompt(Stop::Console)), Talk::Person(console)) => {
                if console.broken {
                    sleep_ms(AGAIN_MS);
                    on.console = person();
                }
            }
            (Err(_), Talk::Kept(..)) => {
                fixed!(
                    p.log(),
                    WARNING,
                    "the passphrase that this machine keeps doesn't open the disk"
                );
                on.console = person();
            }
            (Err(_), Talk::Person(_)) => {
                fixed!(
                    p.log(),
                    ERROR,
                    "the disk isn't unlocked: the console says why"
                );
                return false;
            }
        }
    }
}

/// Asks with a heap, and gives that back.
fn ask_with_heap(p: &mut Process<'_, '_>, page: &mut Page) -> bool {
    let object = p.slot();
    if p.start.untyped.make_memory(HEAP_PAGES, &object).is_err() {
        panic!("no memory for the derivation");
    }
    let memory = Memory::from(Slot(object.address));
    let window = match Rw::map_in(p.addresses(HEAP_PAGES), memory, 0) {
        Ok(w) => w,
        Err((_, e)) => panic!("the heap can't be mapped: {e:?}"),
    };
    if HEAP.inner().open(window).is_err() {
        panic!("the heap can't be opened");
    }
    let done = ask(p, page);
    match HEAP.inner().close().map(Rw::unmap) {
        Ok(Ok(_)) => p.caller.space.discard(&p.caller.kernel, object),
        _ => panic!("the heap can't be given back"),
    }
    done
}

fn run(p: &mut Process<'_, '_>) -> u64 {
    p.ready();
    let mut page = Page {
        object: Memory::from(Slot(p.named("disk_key").address)),
        area: Some(p.addresses(1)),
    };
    let done = if page.is_filled() {
        fixed!(p.log(), INFO, "the disk is unlocked already");
        true
    } else {
        ask_with_heap(p, &mut page)
    };
    page.forget_kept();
    if done && let Err(e) = p.manager().report(Status::RUNNING, DONE, None, limit()) {
        panic!("the root server doesn't take the report: {e:?}");
    }
    stay()
}

fn main(start: &mut Start<'_>) -> u64 {
    with(start, "unlock", run)
}

aspis_rt::entry!(main);
