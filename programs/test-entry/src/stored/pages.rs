// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a manager does without mapping anything: it writes and reads whole
//! pages by calls, in long messages both ways, and finds its objects by a
//! search.

use aspis_interfaces::aspis::store::v1::{
    self as store,
    consts::{MAX_LISTED, PAGE_SIZE},
    errors::Error,
    methods as m,
};
use aspis_rt::handoff::InPlace;
use aspis_rt::kernel::Memory;
use aspis_rt::slots::CSlot;
use aspis_rt::window::{Copier, Rw};
use aspis_session::{Binder, Buffer, Long, Rt, Session, Want};
use idl_rt::kernel::Slot;
use idl_rt::view::Bytes;
use idl_rt::wire::Id;

use super::{Stored, must, unknown};
use crate::{PAGE, Process, limit, opts};

/// Its object, of this many pages and a few octets.
const OBJECT: u32 = 0x200;
const PAGES: u64 = 3;
/// The octets of the longest request and answer, a page with what is around
/// it, and the pages that they take.
const LONG: usize = 2 * PAGE as usize;
const LONG_PAGES: u64 = 2;

type Client<'p> = store::Client<Session<'p, Rt, LONG>>;

/// Another session of the grant, with memory for long messages.
fn client<'p>(p: &mut Process<'p, '_>, grant: CSlot) -> Client<'p> {
    static ANSWER: InPlace<[u8; LONG]> = InPlace::new([0; LONG]);
    let want = Want::all(&store::META, "pages");
    let mut channel = match Binder::new(p.caller, grant).bind_with(&want, limit()) {
        Ok(c) => c,
        Err(e) => panic!("no second session: {e:?}"),
    };
    let slot = p.memory(LONG_PAGES);
    let memory = Memory::from(Slot(slot.address));
    let window = match Rw::map_in(p.addresses(LONG_PAGES), memory, 0) {
        Ok(w) => w,
        Err((_, e)) => panic!("no window: {e:?}"),
    };
    let out = match Buffer::new(&p.caller.kernel, p.caller.space, slot, window) {
        Ok(b) => b,
        Err(e) => panic!("no buffer: {e:?}"),
    };
    let Some(answer) = ANSWER.take() else {
        panic!("the memory was taken before");
    };
    let long = Long {
        copier: Copier::new(p.addresses(LONG_PAGES + 1)),
        answer,
        out: Some(out),
    };
    drop(channel.set_long(Some(long)));
    store::Client { channel }
}

/// What a page of the object has, without a zero.
fn octets(page: u64) -> [u8; PAGE_SIZE as usize] {
    core::array::from_fn(|i| (i as u64 % 251 + page) as u8 | 1)
}

fn read(object: Id, page: u64) -> m::read_page::Request<'static> {
    m::read_page::Request {
        object,
        page,
        unknown_: unknown(),
    }
}

/// Writes a page, and requires that it works.
fn write(c: &mut Client<'_>, object: Id, page: u64, data: &[u8]) {
    let req = m::write_page::Request {
        object,
        page,
        data: Bytes::Borrowed(data),
        unknown_: unknown(),
    };
    if let Err(e) = c.write_page(&opts(), req) {
        panic!("page {page} can't be written: {:?}", super::why(&e));
    }
}

/// Reads a page, and requires these octets.
fn check(c: &mut Client<'_>, object: Id, page: u64, data: &[u8]) {
    match c.read_page(&opts(), read(object, page)) {
        Ok(got) => assert!(*got.data == *data, "page {page} has other octets"),
        Err(e) => panic!("page {page} can't be read: {:?}", super::why(&e)),
    }
}

pub fn run(p: &mut Process<'_, '_>, s: &mut Stored<'_>) {
    let id = s.id(OBJECT);
    let mut c = client(p, s.grant);
    let size = (PAGES - 1) * PAGE + 100;
    let o = must(s.create(id, size, 0), "create");
    match c.read_page(&opts(), read(id, 0)) {
        Err(e) => assert!(matches!(e.app(), Some(Error::ObjectIsOpen(_)))),
        Ok(_) => panic!("a page of an open object can be read by a call"),
    }
    s.close(o);
    for page in 0..PAGES {
        write(&mut c, id, page, &octets(page));
    }
    s.commit(&[id]);
    // Whole ones, and one that ends with the object.
    check(&mut c, id, 0, &octets(0));
    check(&mut c, id, 1, &octets(1));
    let last = octets(PAGES - 1);
    let end = last.get(..100).unwrap_or(&[]);
    write(&mut c, id, PAGES - 1, end);
    check(&mut c, id, PAGES - 1, end);
    match c.read_page(&opts(), read(id, PAGES)) {
        Err(e) => assert!(matches!(e.app(), Some(Error::PastEnd(_)))),
        Ok(_) => panic!("there is a page past the end"),
    }
    // What a commit doesn't have goes with a revert.
    write(&mut c, id, 1, &[7]);
    check(&mut c, id, 1, &[7]);
    must(s.revert(id), "revert");
    check(&mut c, id, 1, &octets(1));
    say!(p, "wrote and read {PAGES} pages by calls");

    // This one, `basic`'s and those of `set`, at the least.
    let n = search(&mut c, id);
    assert!(n >= 18, "a search found {n} objects");
    say!(p, "found its {n} objects by a search");
    must(s.delete(id), "delete");
    s.commit(&[id]);
    assert_eq!(search(&mut c, id), 0, "it is deleted");
}

/// Searches for all of the manager's objects. How many there are, and 0 if
/// this isn't one of them.
fn search(c: &mut Client<'_>, id: Id) -> usize {
    let (mut count, mut there) = (0, false);
    for call in 0..100 {
        let req = m::objects::Request {
            from_start: call == 0,
            unknown_: unknown(),
        };
        let got = match c.objects(&opts(), req) {
            Ok(got) => got,
            Err(e) => panic!("a search: {:?}", super::why(&e)),
        };
        assert!(got.objects.len() <= MAX_LISTED as usize);
        count += got.objects.len();
        there |= got.objects.iter().any(|o| o == id);
        assert!(!got.missing, "the store is damaged");
        if got.done {
            return if there { count } else { 0 };
        }
    }
    panic!("the search doesn't end");
}
