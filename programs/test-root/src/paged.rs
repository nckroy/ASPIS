// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! R50: a window with a fetch timeout of 0, as a pager needs for its own
//! object (`aspis_rt::window`, "A pager's own window"; ADR 0056, rule 4).
//!
//! The program is the pager here, and nobody receives its page requests
//! meanwhile: an access that waited for one would wait for the object's own
//! time, [`FETCH_MS`], far longer than the test waits for the child's fault.

use aspis_rt::interfaces::{
    endpoint::v1 as endpoint, pager_object::v1 as pager_object, untyped::v1 as untyped,
};
use aspis_rt::kernel::{Endpoint, Memory, PagerObject, Untyped};
use aspis_rt::time;
use aspis_rt::untyped::Object as Obj;
use aspis_rt::window::{Access, Area, Paged};
use idl_rt::kernel::Slot;
use pager_object::types::{QueryFlags, Rights};

use crate::{Lab, PAGE, WAIT_MS, mode};

/// Where the pager maps its own object.
const PAGED_VIEW: u64 = 0x0000_6400_0000_0000;
/// The object's pages: the first is resident.
const PAGES: u64 = 3;
/// How long a mapping without a time of its own would wait: past the test's
/// end.
const FETCH_MS: u64 = 240_000;
/// From where on the pager zeroes page 0.
const TAIL: usize = 2_049;
/// The most time between the child's load and the program's look at its
/// fault, in milliseconds. It is a small part of [`WAIT_MS`], and long for
/// a host that is busy.
const AT_ONCE_MS: u64 = WAIT_MS / 2;

/// What page 0 is supplied with: no octet of it is 0.
#[repr(C, align(4096))]
struct Source([u8; PAGE as usize]);
static SOURCE: Source = Source([0xa5; PAGE as usize]);

/// R50 (module docs), twice. The page tables of the window's range stay with
/// the program's address space, so only the second time must leave the job's
/// memory and the slots as they were.
pub fn run(l: &mut Lab<'_>) {
    once(l);
    let before = l.state();
    once(l);
    let now = l.state();
    assert!(now == before, "R50: {before:x?} became {now:x?}");
}

fn once(l: &mut Lab<'_>) {
    let piece = l.memory(16);
    let u = Untyped::from(Slot(piece.slot));
    let asked = l.make(Obj::Endpoint);
    let (pager, object) = (l.slot(), l.slot());
    let fetch = time::to_counts(FETCH_MS * 1_000_000).unwrap_or(u64::MAX);
    let made = untyped::Calls::make_pager(
        &u,
        Slot(asked.address),
        PAGES,
        fetch,
        untyped::types::PagerFlags(0),
        pager.address,
    );
    if let Err(e) = made {
        panic!("R50: no paged object: {e:?}");
    }
    let p = PagerObject::from(Slot(pager.address));
    let both = Rights(Rights::READ.0 | Rights::WRITE.0);
    if let Err(e) = pager_object::Calls::derive(&p, object.address, both) {
        panic!("R50: no memory object: {e:?}");
    }
    // Only a pending page is supplied.
    if let Err(e) = pager_object::Calls::read_ahead(&p, 0, 1) {
        panic!("R50: page 0 can't be made pending: {e:?}");
    }
    match pager_object::Calls::supply(&p, 0, 1, SOURCE.0.as_ptr() as u64) {
        Ok(r) if r.supplied == 1 => {}
        r => panic!("R50: page 0 isn't supplied: {r:?}"),
    }

    own_window(l, &p, Memory::from(Slot(object.address)));
    child(l, object.address);

    // Nobody was asked for a page.
    let reply = l.make(Obj::Reply);
    let asked_for = endpoint::Calls::recv(
        &Endpoint::from(Slot(asked.address)),
        Slot(reply.address),
        &[],
        crate::after_ms(1),
    );
    if let Ok(d) = asked_for {
        panic!("R50: the pager was asked: {:?}", d.data.as_slice());
    }
    match pager_object::Calls::query(&p, 0, PAGES, QueryFlags(0)) {
        Ok(q) if q.resident == 1 => {}
        q => panic!("R50: not only page 0 is resident: {q:?}"),
    }

    l.remove(reply);
    l.revoke(piece.slot);
    l.spawner.slots().free(&pager);
    l.spawner.slots().free(&object);
    l.remove(asked);
    l.spare(piece);
}

/// The pager reads page 0 of its own object and zeroes its tail, without a
/// wait for itself.
fn own_window(l: &mut Lab<'_>, p: &PagerObject, object: Memory) {
    let dirty = || match pager_object::Calls::query(p, 0, PAGES, QueryFlags(0)) {
        Ok(q) => q.dirty,
        Err(e) => panic!("R50: no query: {e:?}"),
    };
    // SAFETY: the program's own address space, and a range of it that
    // nothing else uses.
    let area = unsafe { Area::new(l.own_space, PAGED_VIEW, 1) };
    let Some(area) = area else {
        panic!("R50: no area");
    };
    let mut page = [0u8; PAGE as usize];

    let w = match Paged::map_in(area, object, 0, Access::Read, 0) {
        Ok(w) => w,
        Err((_, e)) => panic!("R50: no window to read: {e:?}"),
    };
    assert!(w.read_page(0, &mut page));
    assert!(page == SOURCE.0, "R50: page 0 isn't what was supplied");
    assert!(!w.zero(0, 1), "R50: a write through a window to read");
    assert_eq!(dirty(), 0, "R50: a read makes a page dirty");
    let area = match w.unmap() {
        Ok(a) => a,
        Err(e) => panic!("R50: the window stays: {e:?}"),
    };

    let w = match Paged::map_in(area, object, 0, Access::ReadWrite, 0) {
        Ok(w) => w,
        Err((_, e)) => panic!("R50: no window to write: {e:?}"),
    };
    assert!(w.zero(TAIL as u64, PAGE - TAIL as u64));
    assert!(w.read_page(0, &mut page));
    let (head, tail) = page.split_at(TAIL);
    assert!(
        *head == SOURCE.0[..TAIL] && tail.iter().all(|&b| b == 0),
        "R50: page 0's tail alone isn't zero"
    );
    assert_eq!(dirty(), 1, "R50: a write leaves its page clean");
    if let Err(e) = w.unmap() {
        panic!("R50: the window stays: {e:?}");
    }
}

/// A child reads page 0, and faults at page 1.
fn child(l: &mut Lab<'_>, object: u64) {
    let mut env = [0u8; 9];
    env[0] = mode::PAGED;
    env[1..].copy_from_slice(&SOURCE.0[..8]);
    let (p, memory) = l.spawn(l.child, &env, &[("paged", object)]);
    let (ended, reply) = l.wait(&p);
    let now = time::now().unwrap_or(u64::MAX);
    let kmsg::Fault::PageDeadline { cause, .. } = ended.fault else {
        panic!(
            "R50: the child took no page-deadline fault: {:?}, x0 {:#x}",
            ended.fault, ended.regs.x[0]
        );
    };
    assert_eq!(cause, kmsg::DeadlineCause::TimedOut);
    let waited = time::to_nanos(now.saturating_sub(ended.regs.x[1])).unwrap_or(u64::MAX);
    assert!(
        waited / 1_000_000 < AT_ONCE_MS,
        "R50: the child's fault came {waited} ns after its load"
    );
    l.end(p, memory, reply);
}
