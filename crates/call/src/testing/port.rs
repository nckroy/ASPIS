// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The capability space of a server and of its clients, as the kernel would
//! keep it: which capability derives from which, with which rights, and who
//! holds it.
//!
//! It panics when a holder uses a capability that is gone or deletes one
//! twice, or copies more rights than a capability has. A real program would
//! then act on whatever took the slot since.
//!
//! It allocates slots as the server's runtime does: one that a revoke has
//! emptied is still taken until the server deletes it.
//!
//! It keeps the server's buffers too. A body really overwrites the last one
//! of its buffer, and it panics when a buffer is written that wasn't taken
//! back.

use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    rc::Rc,
    vec::Vec,
};

use idl_rt::{
    cap::{CapIn, Rights},
    error::{LocalError, Outcome, RpcError},
    meta::{Identity, Kind},
    rpc::v1::errors::detail,
    view::Unknown,
};

use crate::{
    accounts::Payer,
    badge::Badge,
    port::{ALL_RIGHTS, Port, Unread},
    spill::SpillRef,
};

/// A capability, wherever it is held.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Cap(pub u32);

/// The kernel interfaces of the objects the tests use.
pub const MEMORY: &str = "aspis.kernel.memory";
pub const EVENTCOUNT: &str = "aspis.kernel.eventcount";

/// What the server asked for, in order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    Mint(Badge),
    Copy(Cap, Rights),
    /// The three steps of a badge's release.
    Revoke(Badge),
    CancelSends(Badge),
    DeleteKept(Badge),
    Delete(Cap),
    Advance(Cap),
}

/// What a capability names.
#[derive(Debug, Clone, PartialEq, Eq)]
enum What {
    /// The server's endpoint, with a badge.
    Session(Badge),
    /// A session of another server's.
    Foreign,
    /// A kernel object, by its interface.
    Object(&'static str),
    /// Memory that holds a spilled body, and that nobody writes.
    Body(Rc<[u8]>),
    /// Memory that its owner may write again.
    Memory(Rc<RefCell<Vec<u8>>>),
}

/// One of the server's buffers.
#[derive(Debug)]
struct Buffer {
    /// What every copy that it lends derives from. It is in no slot that
    /// [`Ledger::slots`] counts.
    root: Cap,
    memory: Rc<RefCell<Vec<u8>>>,
    /// It was taken back since it last lent anything.
    ready: bool,
    lost: bool,
}

/// The longest body that a buffer takes.
pub const BUFFER: usize = 8192;

#[derive(Debug, Clone)]
struct Entry {
    what: What,
    rights: Rights,
    parent: Option<Cap>,
    /// The first capability to the same object.
    object: Cap,
    /// It fills one of the server's slots, and not a client's.
    server: bool,
}

#[derive(Debug, Default)]
struct State {
    now: u64,
    /// After this many more readings of the count, it moves on by so many.
    stall: Option<(u32, u64)>,
    last: u32,
    caps: BTreeMap<Cap, Entry>,
    /// Those of the server's that are in its receive slots.
    received: Vec<Cap>,
    /// Those of the server's that a revoke deleted, whose slots it hasn't
    /// freed.
    emptied: BTreeSet<Cap>,
    ops: Vec<Op>,
    /// The eventcounts' values, by object. A waiter's copy still reads one
    /// after the server deleted its own.
    counts: BTreeMap<Cap, u64>,
    /// How many more capabilities can be made before one fails.
    room: Option<u32>,
    /// What it fails with, if not with `no_memory`.
    refusal: Option<LocalError>,
    /// The IDs of the server's objects. None for a server that is its only
    /// object, and has no ID.
    objects: Option<Vec<[u8; 32]>>,
    /// Sessions of other servers', dup'd and closed.
    dups: u32,
    closed: u32,
    buffers: Vec<Buffer>,
    /// The buffers that the server asked for, with whether each was taken
    /// back.
    readied: Vec<(u8, bool)>,
    /// How many of the next buffers asked for are lost.
    breaks: u32,
    /// How many bodies the server asked to copy.
    copies: u32,
    /// How long each copy takes, and what the next one says instead.
    slow: u64,
    unread: Option<Unread>,
}

impl State {
    fn add(&mut self, e: Entry) -> Cap {
        self.last += 1;
        self.caps.insert(Cap(self.last), e);
        Cap(self.last)
    }

    /// Adds a capability to a new object.
    fn create(&mut self, what: What, rights: Rights, server: bool) -> Cap {
        let object = Cap(self.last + 1);
        self.add(Entry {
            what,
            rights,
            parent: None,
            object,
            server,
        })
    }

    /// Takes one from `room`.
    fn make(&mut self) -> Result<(), LocalError> {
        match &mut self.room {
            Some(0) => Err(self.refusal.clone().unwrap_or(LocalError {
                outcome: Outcome::Failed,
                error: RpcError::NoMemory(detail::NoMemory {
                    unknown_: Unknown::default(),
                }),
            })),
            Some(n) => {
                *n -= 1;
                Ok(())
            }
            None => Ok(()),
        }
    }

    fn held(&self, c: Cap, server: bool) -> Entry {
        match self.caps.get(&c) {
            Some(e) if e.server == server => e.clone(),
            Some(_) if server => panic!("{c:?} isn't the server's"),
            Some(_) => panic!("{c:?} isn't a client's"),
            None => panic!("{c:?} is gone"),
        }
    }

    /// Deletes whatever derives from `c`.
    fn revoke(&mut self, c: Cap) {
        let children: Vec<Cap> = self
            .caps
            .iter()
            .filter(|(_, e)| e.parent == Some(c))
            .map(|(c, _)| *c)
            .collect();
        for child in children {
            self.revoke(child);
            let e = self.caps.remove(&child);
            if e.is_some_and(|e| e.server) && !self.received.contains(&child) {
                self.emptied.insert(child);
            }
            self.received.retain(|r| *r != child);
        }
    }

    /// Deletes one capability. Its copies stay, as in the kernel: only a
    /// revoke deletes them, and that of what it was copied from still does.
    fn remove(&mut self, c: Cap) {
        let parent = self.caps.remove(&c).and_then(|e| e.parent);
        for e in self.caps.values_mut() {
            if e.parent == Some(c) {
                e.parent = parent;
            }
        }
        self.received.retain(|r| *r != c);
    }
}

/// The capability spaces, and what the server did to its own. Clones name
/// the same ones.
#[derive(Debug, Clone, Default)]
pub struct Ledger {
    state: Rc<RefCell<State>>,
}

impl Ledger {
    pub fn new() -> Ledger {
        Ledger::default()
    }

    /// Gives the server this many buffers, all free, and takes away those
    /// that it had.
    pub fn set_buffers(&self, n: u16) {
        let mut s = self.state.borrow_mut();
        for b in std::mem::take(&mut s.buffers) {
            s.revoke(b.root);
        }
        for _ in 0..n {
            s.last += 1;
            let root = Cap(s.last);
            s.buffers.push(Buffer {
                root,
                memory: Rc::default(),
                ready: false,
                lost: false,
            });
        }
    }

    /// The buffer that holds the body of a capability, wherever that is.
    pub fn buffer_of(&self, c: Cap) -> Option<u8> {
        let s = self.state.borrow();
        let What::Memory(m) = &s.caps.get(&c)?.what else {
            return None;
        };
        let at = s.buffers.iter().position(|b| Rc::ptr_eq(&b.memory, m))?;
        u8::try_from(at).ok()
    }

    /// The buffers that the server asked for since the last time, with
    /// whether each was taken back.
    pub fn take_readied(&self) -> Vec<(u8, bool)> {
        std::mem::take(&mut self.state.borrow_mut().readied)
    }

    /// The same, which stay for [`Ledger::take_readied`].
    pub fn readied(&self) -> Vec<(u8, bool)> {
        self.state.borrow().readied.clone()
    }

    /// What is in a buffer now, whoever may read it.
    pub fn buffer(&self, i: u8) -> Vec<u8> {
        let s = self.state.borrow();
        s.buffers[usize::from(i)].memory.borrow().clone()
    }

    /// The kernel takes back none of the next `n` buffers asked for.
    pub fn break_buffers(&self, n: u32) {
        self.state.borrow_mut().breaks = n;
    }

    /// How many bodies the server asked to copy.
    pub fn copies(&self) -> u32 {
        self.state.borrow().copies
    }

    /// Each copy takes this many counts.
    pub fn slow_copies(&self, counts: u64) {
        self.state.borrow_mut().slow = counts;
    }

    /// The next copy fails so.
    pub fn fail_copy(&self, why: Unread) {
        self.state.borrow_mut().unread = Some(why);
    }

    /// Makes memory that its owner may write again.
    pub fn new_memory(&self, octets: &[u8], rights: Rights, server: bool) -> Cap {
        let memory = Rc::new(RefCell::new(octets.into()));
        self.new_cap(What::Memory(memory), rights, server)
    }

    /// Moves the count on.
    pub fn pass(&self, counts: u64) {
        self.state.borrow_mut().now += counts;
    }

    pub fn set_now(&self, now: u64) {
        self.state.borrow_mut().now = now;
    }

    /// Stalls the server after `readings` more readings of the count, for
    /// `counts`: it was preempted there.
    pub fn stall_after(&self, readings: u32, counts: u64) {
        self.state.borrow_mut().stall = Some((readings, counts));
    }

    /// Gives the server objects with these IDs. It then isn't one itself.
    pub fn name_objects(&self, ids: &[[u8; 32]]) {
        self.state.borrow_mut().objects = Some(ids.into());
    }

    /// The IDs of the server's objects, if they have any.
    pub fn objects(&self) -> Option<Vec<[u8; 32]>> {
        self.state.borrow().objects.clone()
    }

    fn new_cap(&self, what: What, rights: Rights, server: bool) -> Cap {
        self.state.borrow_mut().create(what, rights, server)
    }

    /// Makes an eventcount, in one of the server's slots.
    pub fn other(&self, rights: Rights) -> Cap {
        self.object(EVENTCOUNT, rights, true)
    }

    /// Makes a kernel object, in a slot of the server's or a client's.
    pub fn object(&self, interface: &'static str, rights: Rights, server: bool) -> Cap {
        self.new_cap(What::Object(interface), rights, server)
    }

    /// Makes a session of another server's.
    pub fn foreign(&self, server: bool) -> Cap {
        self.foreign_with(Rights::WRITE.union(Rights::GRANT_REPLY), server)
    }

    /// The same, with these rights: one whose methods take capabilities
    /// needs grant too.
    pub fn foreign_with(&self, rights: Rights, server: bool) -> Cap {
        self.new_cap(What::Foreign, rights, server)
    }

    /// Sends one of the server's capabilities to a client, as a reply does:
    /// the client gets a copy, and the server's slot is freed.
    pub fn send(&self, c: Cap) -> Cap {
        let mut s = self.state.borrow_mut();
        s.held(c, true);
        // One entry stands for both, which nothing here can tell apart.
        if let Some(e) = s.caps.get_mut(&c) {
            e.server = false;
        }
        c
    }

    /// Sends one of a client's capabilities to the server, as a request
    /// does. The kernel gives the badge of one to the server's endpoint,
    /// and copies any other into a receive slot.
    pub fn arrive(&self, c: Cap) -> CapIn<Cap> {
        let mut s = self.state.borrow_mut();
        let e = s.held(c, false);
        if let What::Session(b) = e.what {
            return CapIn::Own(b.0);
        }
        let got = s.add(Entry {
            parent: Some(c),
            server: true,
            ..e
        });
        s.received.push(got);
        CapIn::Slot(got)
    }

    /// The server keeps a capability that it received: it moves it out of
    /// its receive slot.
    pub fn keep(&self, c: Cap) {
        let mut s = self.state.borrow_mut();
        let n = s.received.len();
        s.received.retain(|r| *r != c);
        assert_eq!(s.received.len() + 1, n, "{c:?} is in no receive slot");
    }

    /// How many receive slots are full.
    pub fn received(&self) -> usize {
        self.state.borrow().received.len()
    }

    /// Lets this many more capabilities be made, then none.
    pub fn leave_room(&self, n: Option<u32>) {
        self.state.borrow_mut().room = n;
    }

    /// What fails for want of room fails with this error, as another server
    /// may answer a dup, or the kernel a spill.
    pub fn refuse_with(&self, e: LocalError) {
        self.state.borrow_mut().refusal = Some(e);
    }

    /// The rights of a capability, or None once it is deleted.
    pub fn rights(&self, c: Cap) -> Option<Rights> {
        self.state.borrow().caps.get(&c).map(|e| e.rights)
    }

    pub fn badge(&self, c: Cap) -> Option<Badge> {
        match self.state.borrow().caps.get(&c)?.what {
            What::Session(b) => Some(b),
            _ => None,
        }
    }

    /// The kernel's identify operation, for whoever holds the capability.
    pub fn identity(&self, c: Cap) -> Option<Identity<'static>> {
        let s = self.state.borrow();
        let e = s.caps.get(&c)?;
        Some(Identity {
            kind: match &e.what {
                What::Session(_) | What::Foreign => Kind::Endpoint,
                What::Object(name) => Kind::Object(name),
                What::Body(_) | What::Memory(_) => Kind::Object(MEMORY),
            },
            rights: e.rights,
            immutable: matches!(e.what, What::Body(_)),
        })
    }

    /// The value of an eventcount, for a holder with read.
    pub fn count(&self, c: Cap) -> u64 {
        let s = self.state.borrow();
        let e = &s.caps[&c];
        assert!(e.rights.contains(Rights::READ), "reading needs read");
        s.counts.get(&e.object).copied().unwrap_or(0)
    }

    /// How often an eventcount was advanced, whoever still has it: the
    /// capability is the one its maker got.
    pub fn advances(&self, object: Cap) -> u64 {
        self.state
            .borrow()
            .counts
            .get(&object)
            .copied()
            .unwrap_or(0)
    }

    /// The octets of a spilled body's memory object, as they are now.
    pub fn body(&self, c: Cap) -> Option<Rc<[u8]>> {
        match &self.state.borrow().caps.get(&c)?.what {
            What::Body(b) => Some(b.clone()),
            What::Memory(m) => Some(m.borrow()[..].into()),
            _ => None,
        }
    }

    /// Makes a spilled body's memory object.
    pub fn new_body(&self, octets: &[u8], server: bool) -> Cap {
        self.new_cap(What::Body(octets.into()), Rights::READ, server)
    }

    /// A client's copy of one of its capabilities.
    pub fn client_copy(&self, c: Cap, rights: Rights) -> Cap {
        let mut s = self.state.borrow_mut();
        let from = s.held(c, false);
        assert!(from.rights.contains(rights), "a copy never gains a right");
        s.add(Entry {
            rights,
            parent: Some(c),
            ..from
        })
    }

    /// Deletes a client's capability.
    pub fn client_delete(&self, c: Cap) {
        let mut s = self.state.borrow_mut();
        s.held(c, false);
        s.remove(c);
    }

    /// Deletes a client's capability that the server may have revoked, as a
    /// client deletes an address whatever is there.
    pub fn client_delete_any(&self, c: Cap) {
        let mut s = self.state.borrow_mut();
        if s.caps.contains_key(&c) {
            s.held(c, false);
            s.remove(c);
        }
    }

    /// How many of the server's slots are taken: those that are full, and
    /// those that a revoke emptied and the server hasn't freed.
    pub fn slots(&self) -> usize {
        let s = self.state.borrow();
        s.caps.values().filter(|e| e.server).count() + s.emptied.len()
    }

    /// The clients' sessions of this server's, in the order in which they
    /// were made.
    pub fn sessions(&self) -> Vec<Cap> {
        let s = self.state.borrow();
        let all = s.caps.iter().filter(|(_, e)| !e.server);
        all.filter(|(_, e)| matches!(e.what, What::Session(_)))
            .map(|(c, _)| *c)
            .collect()
    }

    /// How many capabilities the clients hold.
    pub fn client_slots(&self) -> usize {
        let s = self.state.borrow();
        s.caps.values().filter(|e| !e.server).count()
    }

    /// How many sessions of other servers' the server dup'd and closed.
    pub fn foreign_calls(&self) -> (u32, u32) {
        let s = self.state.borrow();
        (s.dups, s.closed)
    }

    /// What was asked since the last time.
    pub fn take_ops(&self) -> Vec<Op> {
        std::mem::take(&mut self.state.borrow_mut().ops)
    }
}

impl Port for Ledger {
    type Cap = Cap;

    fn now(&self) -> u64 {
        let mut s = self.state.borrow_mut();
        let now = s.now;
        match &mut s.stall {
            Some((0, counts)) => {
                s.now += *counts;
                s.stall = None;
            }
            Some((n, _)) => *n -= 1,
            None => {}
        }
        now
    }

    fn mint(&self, badge: Badge, _: Option<Payer>) -> Result<Cap, LocalError> {
        let mut s = self.state.borrow_mut();
        s.make()?;
        s.ops.push(Op::Mint(badge));
        Ok(s.create(What::Session(badge), ALL_RIGHTS, true))
    }

    fn copy(&self, kept: &Cap, rights: Rights) -> Result<Cap, LocalError> {
        let mut s = self.state.borrow_mut();
        let from = s.held(*kept, true);
        assert!(from.rights.contains(rights), "a copy never gains a right");
        s.make()?;
        s.ops.push(Op::Copy(*kept, rights));
        Ok(s.add(Entry {
            rights,
            parent: Some(*kept),
            ..from
        }))
    }

    fn cancel_sends(&self, kept: &Cap) {
        let mut s = self.state.borrow_mut();
        let e = s.held(*kept, true);
        assert_eq!(e.rights, ALL_RIGHTS, "canceling a badge's sends needs all");
        let What::Session(b) = e.what else {
            panic!("{kept:?} is no badge's kept copy");
        };
        s.ops.push(Op::CancelSends(b));
    }

    fn release_badge(&self, kept: Cap, _: Payer) {
        let mut s = self.state.borrow_mut();
        let e = s.held(kept, true);
        assert_eq!(e.rights, ALL_RIGHTS, "canceling a badge's sends needs all");
        let What::Session(b) = e.what else {
            panic!("{kept:?} is no badge's kept copy");
        };
        s.revoke(kept);
        s.caps.remove(&kept);
        s.ops
            .extend([Op::Revoke(b), Op::CancelSends(b), Op::DeleteKept(b)]);
    }

    fn delete(&self, cap: Cap) {
        let mut s = self.state.borrow_mut();
        if !s.emptied.remove(&cap) {
            s.held(cap, true);
            s.remove(cap);
        }
        s.ops.push(Op::Delete(cap));
    }

    fn advance(&self, eventcount: &Cap) {
        let mut s = self.state.borrow_mut();
        let e = s.held(*eventcount, true);
        assert!(e.rights.contains(Rights::WRITE), "an advance needs write");
        *s.counts.entry(e.object).or_default() += 1;
        s.ops.push(Op::Advance(*eventcount));
    }

    fn identify(&self, cap: &Cap) -> Option<Identity<'static>> {
        self.identity(*cap)
    }

    fn fetch(&self, cap: &Cap, at: &SpillRef, out: &mut [u8], until: u64) -> Result<(), Unread> {
        let mut s = self.state.borrow_mut();
        s.copies += 1;
        let e = s.held(*cap, true);
        // The part that was copied is there after an error too.
        out.fill(0xBD);
        if let Some(why) = s.unread.take() {
            return Err(why);
        }
        assert!(s.now < until, "a copy that has no time");
        s.now += s.slow;
        if s.now >= until {
            s.now = until;
            return Err(Unread::Late);
        }
        drop(s);
        if !e.rights.contains(Rights::READ) {
            return Err(Unread::Theirs);
        }
        let from = self.body(*cap).ok_or(Unread::Theirs)?;
        if !at.fits(from.len() as u64) {
            return Err(Unread::Theirs);
        }
        let from = &from[at.offset as usize..];
        out.copy_from_slice(&from[..at.length as usize]);
        Ok(())
    }

    fn ready(&self, i: u8) -> bool {
        let mut s = self.state.borrow_mut();
        let b = &s.buffers[usize::from(i)];
        assert!(!b.lost, "buffer {i} was lost before");
        let root = b.root;
        let went = s.breaks == 0;
        s.readied.push((i, went));
        if went {
            s.revoke(root);
        } else {
            s.breaks -= 1;
        }
        let b = &mut s.buffers[usize::from(i)];
        (b.ready, b.lost) = (went, !went);
        went
    }

    fn lend(&self, i: u8, body: &[u8]) -> Result<Cap, LocalError> {
        let mut s = self.state.borrow_mut();
        let b = &mut s.buffers[usize::from(i)];
        assert!(b.ready, "buffer {i} is written, and somebody may read it");
        assert!(body.len() <= BUFFER, "a body longer than the buffer");
        // One body after each taking back, whether its copy can be made or
        // not.
        b.ready = false;
        *b.memory.borrow_mut() = body.into();
        let (root, memory) = (b.root, b.memory.clone());
        s.make()?;
        let object = root;
        Ok(s.add(Entry {
            what: What::Memory(memory),
            rights: Rights::READ,
            parent: Some(root),
            object,
            server: true,
        }))
    }

    fn spill(&self, body: &[u8]) -> Result<Cap, LocalError> {
        self.state.borrow_mut().make()?;
        Ok(self.new_body(body, true))
    }

    fn dup(&self, session: &Cap) -> Result<Cap, LocalError> {
        let mut s = self.state.borrow_mut();
        let e = s.held(*session, true);
        assert_eq!(e.what, What::Foreign, "the server would wait for itself");
        s.make()?;
        s.dups += 1;
        Ok(s.add(Entry { parent: None, ..e }))
    }

    fn close(&self, session: Cap) {
        let mut s = self.state.borrow_mut();
        let e = s.held(session, true);
        assert_eq!(e.what, What::Foreign, "the server would wait for itself");
        s.remove(session);
        s.closed += 1;
    }

    fn delete_received(&self) {
        let mut s = self.state.borrow_mut();
        for c in std::mem::take(&mut s.received) {
            s.remove(c);
        }
    }
}
