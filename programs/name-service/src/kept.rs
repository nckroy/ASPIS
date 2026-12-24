// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The name service with its directories in the node's store (ADR 0078, rule
//! 11), in a test build and for an entry that has the grant [`STORE`]. A
//! production build gets it once the key service can say which authority the
//! node has. Until then a test gives one ([`crate::authority`]).
//!
//! What it does is `aspis_names`': [`Kept`] calls the servers, [`Begin`] finds
//! and reads the directories, and [`turn`] takes one message or one piece of
//! that. This gives them three clients and the memory for long messages:
//!
//! | The capability | Of whom | For |
//! |---|---|---|
//! | [`STORE`] | storage, by a grant | The directories' pages |
//! | [`SEQUENCE`] | storage, by the session that it offers the root server | The numbers of new directories |
//! | [`ENTROPY`] | the entropy service, by a grant | Their random bits |
//!
//! **It is ready before it has read anything,** so the boot waits for no
//! disk. A client gets `not_ready` until the start is over.
//!
//! **It ends itself when only another run can go on**
//! ([`Directories::must_end`]): after a commit of which nobody knows whether
//! it was made, and for a directory that can be read again. The client of that
//! change has its answer by then.
//!
//! **It logs what the start comes to, and what goes wrong, once each.** No
//! line has a name in it, and none comes for each message: a client could
//! fill the log otherwise. The boot test waits for some of these lines.

use aspis_call::MAX_INLINE;
use aspis_driver::server::offer_lifecycle;
use aspis_driver::{Process, limit, say};
use aspis_interfaces::aspis::{sequence::v1 as sequence, store::v1 as store};
use aspis_names::kept::clients::{Drawn, LONG, Sequence, Store};
use aspis_names::kept::{CHANGE_MS, Kept, NoNumbers, Trouble};
use aspis_names::server::{Directories, LIMITS, Names, Roles, SERVED, turn};
use aspis_names::start::{Start as Begin, Told, Why};
use aspis_rt::handoff::InPlace;
use aspis_rt::kernel::Memory;
use aspis_rt::slots::CSlot;
use aspis_rt::untyped::Object;
use aspis_rt::window::{Copier, Rw};
use aspis_session::{
    Binder, Buffer, Kernel as _, Long, Parts, Rt, Session, Stop, Turn, Until, Want,
};
use idl_rt::cap::CapArg;
use idl_rt::kernel::Slot;

use crate::authority::{ARGUMENT, TestNode};
use crate::{ENDPOINT, TREE};

/// The capabilities, by their names in the boot manifest
/// (`tools/boot-manifest/src/entries/names.rs`).
const STORE: &str = "store";
const ENTROPY: &str = "entropy";
const SEQUENCE: &str = "sequence";

/// The pages of a long message.
const LONG_PAGES: u64 = LONG as u64 / 4_096;
/// Where storage's long answers are copied to.
static ANSWER: InPlace<[u8; LONG]> = InPlace::new([0; LONG]);

type Backing<'s> = Kept<Store<'s, Rt>, Sequence<'s, Rt>, Drawn<'s, Rt>, Rt>;
type Stored<'t, 's> = Directories<'t, 's, Rt, Backing<'s>>;

/// Whether this entry's directories are stored.
pub fn is_given(p: &Process<'_, '_>) -> bool {
    p.start.cap(STORE).is_some()
}

/// A session with storage, which has memory for a page in either direction.
/// Storage may be in a long commit of another client's, so it has as long as
/// a change.
fn storage<'s>(p: &mut Process<'s, '_>) -> Store<'s, Rt> {
    let now = p.caller.kernel.now();
    let by = now.saturating_add(p.caller.timing.counts(CHANGE_MS * 1_000_000));
    let want = Want::all(&store::META, "names");
    let grant = p.named(STORE);
    let mut session: Session<'s, Rt, LONG> =
        match Binder::new(p.caller, grant).bind_with(&want, Until::At(by)) {
            Ok(s) => s,
            Err(e) => panic!("no session with storage: {e:?}"),
        };
    let slot = p.slot();
    if let Err(e) = p.start.untyped.make_memory(LONG_PAGES, &slot) {
        panic!("no memory for a long message: {e:?}");
    }
    let memory = Memory::from(Slot(slot.address));
    let window = match Rw::map_in(p.addresses(LONG_PAGES), memory, 0) {
        Ok(w) => w,
        Err((_, e)) => panic!("a long message's memory can't be mapped: {e:?}"),
    };
    let out = match Buffer::new(&p.caller.kernel, p.caller.space, slot, window) {
        Ok(b) => b,
        Err(e) => panic!("no buffer for a long message: {e:?}"),
    };
    let Some(answer) = ANSWER.take() else {
        panic!("the memory was taken before");
    };
    drop(session.set_long(Some(Long {
        // What is copied may start anywhere in its first page.
        copier: Copier::new(p.addresses(LONG_PAGES + 1)),
        answer,
        out: Some(out),
    })));
    Store::new(p.caller, session)
}

/// The store, over the three clients.
fn backing<'s>(p: &mut Process<'s, '_>) -> Backing<'s> {
    let storage = storage(p);
    // The root server has it, for the next run too.
    let numbers = Session::borrowed(p.caller, p.named(SEQUENCE), sequence::MINOR);
    let numbers = Sequence::new(p.caller, numbers);
    let randoms = Drawn::new(p.caller, p.named(ENTROPY));
    Kept::new(storage, numbers, randoms, p.caller.kernel, p.caller.timing)
}

/// Starts the server, as the volatile form does, and is ready.
fn server<'s>(p: &mut Process<'s, '_>) -> Names<'s> {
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
    names
}

/// Serves until something stops the server, or it has to end itself.
#[inline(never)]
pub fn serve(p: &mut Process<'_, '_>) {
    let Some(tree) = TREE.take() else {
        panic!("the tree was taken before");
    };
    tree.start_waiting(p.caller.kernel.now());
    let eventcounts = core::array::from_fn(|_| p.make(Object::Eventcount));
    let mut names = server(p);
    let backing = backing(p);
    let (kernel, space) = (p.caller.kernel, p.caller.space);
    let mut directories = Directories::stored(tree, backing, eventcounts, kernel, space);
    let mut node = TestNode::read(p.text(ARGUMENT));
    let free = (space.available(), p.start.untyped.free() >> 10);
    say!(p, "stored: {} slots and {} KiB are free", free.0, free.1);
    let why = answer(p, &mut names, &mut directories, &mut node);
    match why {
        Some(why) => say!(p, "the server stopped: {why:?}"),
        None => say!(p, "ends itself: only another run can read what is stored"),
    }
}

/// The loop. None when the program has to end itself.
fn answer<'s>(
    p: &Process<'s, '_>,
    names: &mut Names<'s>,
    directories: &mut Stored<'_, 's>,
    node: &mut TestNode,
) -> Option<Stop> {
    let mut begin = Begin::new(p.caller.timing);
    let mut buf = [0; MAX_INLINE];
    let (mut last, mut strange) = (Told::Nothing, false);
    loop {
        let (came, told) = turn(names, directories, &mut begin, node, &mut buf);
        if told != Told::Nothing && told != last {
            tell(p, told);
            last = told;
        }
        if begin.strange().is_some() && !strange {
            strange = true;
            say!(p, "one of its objects is no directory");
        }
        while let Some(t) = directories.backing_mut().trouble() {
            trouble(p, t);
        }
        if let Turn::Stop(why) = came {
            return Some(why);
        }
        // The answer to the message has gone out.
        if directories.must_end() {
            return None;
        }
    }
}

/// What a piece of the start came to. A directory is told of by its number in
/// this run.
fn tell(p: &Process<'_, '_>, told: Told) {
    match told {
        Told::Nothing => {}
        Told::NoAuthority => say!(p, "start: the node has no authority yet"),
        Told::Authority(_) => say!(p, "start: the node has an authority"),
        Told::SearchFailed => say!(p, "start: a search for the root failed, and begins again"),
        Told::Slow => say!(p, "start: storage is slow"),
        Told::Found(_) => say!(p, "start: found the root"),
        Told::FoundIncomplete(_) => {
            say!(
                p,
                "start: found the root, by a search that couldn't see all"
            )
        }
        Told::Made(_) => say!(p, "start: made the root"),
        Told::NotMade(why) => say!(p, "start: the root isn't made yet: {why:?}"),
        Told::Unusable(d, why) => {
            say!(p, "start: directory {} can't be used: {why:?}", d.raw())
        }
        Told::Ready {
            directories,
            others,
        } => {
            say!(
                p,
                "start: read {directories} directories, {others} objects are in none"
            );
        }
        Told::GaveUp(why) => gave_up(p, why),
        Told::ReadAgain(d) => say!(p, "start: directory {} can be read again", d.raw()),
        Told::Unsure => say!(p, "start: nobody knows whether the root was made"),
    }
}

fn gave_up(p: &Process<'_, '_>, why: Why) {
    match why {
        Why::Damaged => say!(p, "start: the store's list is damaged, and has no root"),
        why => say!(p, "start: no root: {why:?}"),
    }
}

/// What went wrong in a change, or in a piece of the start.
fn trouble(p: &Process<'_, '_>, t: Trouble) {
    match t {
        Trouble::Numbers(NoNumbers::NoSuchAuthority) => {
            say!(
                p,
                "trouble: storage has no numbers for the node's authority"
            )
        }
        Trouble::Numbers(NoNumbers::Other) => say!(p, "trouble: no number for a directory"),
        Trouble::Randoms => say!(p, "trouble: no random bits for a directory"),
        Trouble::Owed => say!(p, "trouble: a revert has to wait"),
        Trouble::Lost => say!(p, "trouble: a revert failed, and a directory is lost"),
        Trouble::Late => say!(p, "trouble: a change had no time left for its commit"),
    }
}
