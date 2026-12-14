// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A memory object's record: every field round-trips at its extremes, the
//! capability slots and the part kept for later chunks are left alone, and
//! a record retype left zero holds no object.

mod common;

use common::{Host, J2};
use kcap::cap::SlotArray;
use kvm::index::Root;
use kvm::object::{self, Flags, KEPT, Kind, Links, List, ObjRec, Op, live};
use kvm::{Job, Obj, PhysWords, Status};

const AT: u64 = 0x4000_0200;

fn host() -> Host {
    let mut h = Host::two_jobs(1, 1);
    h.own_page(AT & !0xfff);
    h
}

#[test]
fn a_zero_record_holds_no_object() {
    let h = host();
    assert_eq!(object::read(&h, Obj(AT)), None);
}

#[test]
fn records_round_trip() {
    let mut h = host();
    let m = u64::MAX;
    let r = ObjRec {
        flags: Flags {
            kind: Kind::PagerBacked,
            immutable: true,
            destroyed: true,
            root_destroyed: true,
            being_made: true,
            snapshot: true,
            boot: true,
            outside_direct_map: true,
            non_cacheable: true,
            pager_gone: true,
            killed: true,
            cutting: true,
            library: true,
        },
        size: kvm::MAX_PAGES,
        job: J2,
        index: Root {
            node: (1 << 48) - 512,
            height: 6,
            count: 64,
        },
        resident: m,
        pinned: m - 1,
        param: kvm::MAX_TIMEOUT,
        mappings: List { head: 1, count: 2 },
        root: 3,
        root_offset: 4,
        source: 5,
        clones: List { head: 6, count: 7 },
        clone_links: Links { prev: 8, next: 9 },
        readers: List {
            head: 10,
            count: 11,
        },
        reader_links: Links { prev: 12, next: 13 },
        pending: List {
            head: 14,
            count: 15,
        },
        op: Op {
            what: 16,
            first: 17,
            end: 18,
            cursor_obj: 19,
            cursor_map: 20,
            cursor_at: 21,
            arg: 22,
            result: [m, 23],
        },
        buffers: List {
            head: 24,
            count: 25,
        },
        held: List {
            head: 26,
            count: 27,
        },
        source_offset: m - 2,
        cut_map: 28,
        cut_at: m - 3,
    };
    // The slots and the kept part hold something already.
    let slots = SlotArray::of_memory_object(AT);
    h.write(slots.slot(1).0, 0xa5);
    h.write(AT + KEPT, 0x5a);
    h.write(AT + 504, 0x77);
    object::write(&mut h, Obj(AT), &r);
    assert_eq!(object::read(&h, Obj(AT)), Some(r));
    assert_eq!(h.read(slots.slot(1).0), 0xa5, "a slot was written");
    assert_eq!((h.read(AT + KEPT), h.read(AT + 504)), (0x5a, 0x77));
    // Every kind, from a new record.
    for kind in [Kind::Anonymous, Kind::PagerBacked, Kind::Contiguous] {
        let n = ObjRec::new(kind, 1, Job::NONE);
        object::write(&mut h, Obj(AT), &n);
        assert_eq!(object::read(&h, Obj(AT)), Some(n));
    }
}

#[test]
fn flags_refuse_stray_bits() {
    let f = Flags::of(Kind::Anonymous);
    assert_eq!(Flags::decode(f.encode()), Some(f));
    assert_eq!(Flags::decode(0), None, "no kind");
    assert_eq!(Flags::decode(f.encode() | 1 << 20), None);
    assert_eq!(Flags::decode(f.encode() | 1 << 4), None);
}

#[test]
fn only_a_live_object_is_operated_on() {
    let mut r = ObjRec::new(Kind::Anonymous, 4, J2);
    assert_eq!(live(&r), Ok(()));
    r.flags.being_made = true;
    assert_eq!(live(&r), Err(Status::Busy));
    r.flags.destroyed = true;
    assert_eq!(
        live(&r),
        Err(Status::ObjectDestroyed),
        "destroyed comes first"
    );
    assert_eq!(object::BITS, 9);
    assert_eq!(KEPT, 0x188);
}
