// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! In-QEMU tests of `log_ring/write` (C19a; ADR 0042, rules 2, 3 and 5;
//! [`super::log`]): a record a server writes, its tag, the refusals, which
//! write nothing, the limit of each badge, and the badge as `cnode/mint`
//! sets it. The limit's arithmetic, the tag's text and what a text may hold
//! are `klog`'s, tested on the host (`crates/klog/tests/user.rs`).

use super::testkit::{Proc, abi, own, words};
use crate::cap::testkit::Scratch;
use crate::cap::{self, boot as cboot};
use crate::ipc::testkit::{give_buffer, idle_thread, idle_thread_in, scratch, set_buf, status};
use crate::log::{At, Level};
use crate::sched::object::Tcb;
use crate::sched::testkit::{self, ms, space};
use crate::testing::driver::run_until;
use abi::log_ring_v1 as lr;
use aspis_interfaces::aspis::kernel::log_ring::v1 as api;
use core::sync::atomic::{AtomicU64, Ordering};
use kabi::iface;
use kcap::cap::Cap;
use kcap::ops::MintData;
use kcap::rights::Rights;
use kipc::msg::{Status, buffer::BUFFER_WORDS};
use klog::limit::{BURST, RATE};
use kmem::untyped::ObjectType;

/// The address of a new copy of the root server's log-ring capability,
/// with `rights` and, unless it is 0, this badge.
fn ring(sc: &mut Scratch, rights: Rights, badge: u64) -> u64 {
    let d = sc.take();
    let data = match badge {
        0 => MintData::None,
        b => MintData::Badge(b),
    };
    cap::mint(cboot::root_slot(cboot::LOG_RING), d, rights, data)
        .unwrap_or_else(|e| panic!("can't make a copy with badge {badge:#x}: {e:?}"));
    sc.addr_of(d)
}

/// `write`'s request, whose text is in the IPC buffer.
fn at_level(level: Level) -> [u64; 16] {
    words(&lr::write::In {
        level: level as u64,
    })
}

/// Puts `text` where `write` takes it from.
fn set_text(p: &Proc, text: &str) {
    p.set_buffer_word(BUFFER_WORDS, text.len() as u64);
    p.set_buffer_octets(BUFFER_WORDS + 8, text.as_bytes());
}

/// How many records from position `at` on have the tag `tag`, and the last
/// one's level and text's length.
fn tagged(mut at: u64, tag: &str) -> (usize, Option<(Level, usize)>) {
    let (oldest, head) = crate::log::bounds();
    assert!(at >= oldest, "the ring has dropped what the test wrote");
    let (mut n, mut last) = (0, None);
    while at < head {
        match crate::log::read_at(at) {
            At::Record(r, next) => {
                if r.tag == tag {
                    n += 1;
                    last = Some((r.level, r.text.len()));
                }
                at = next;
            }
            At::Pad(next) => at = next,
            _ => panic!("no record at {at:#x}"),
        }
    }
    (n, last)
}

/// 512 octets of `x`: the longest text, and a record of 552 octets with a
/// tag of 1 to 8.
const LONG: [u8; klog::MAX_USER_TEXT] = [b'x'; klog::MAX_USER_TEXT];

fn long() -> &'static str {
    core::str::from_utf8(&LONG).unwrap()
}

crate::kernel_test!(a_servers_record_is_read_back_with_its_tag, {
    // Through the library: a record written through a badged write-only
    // copy wakes a wait on the ring's event count, and a reader gets it
    // with the level and the text given, the core that wrote it, and the
    // kernel's tag for the badge. The root server's own capability has no
    // badge, and its longest record is whole.
    let mut sc = scratch(20);
    let writer = ring(&mut sc, Rights::WRITE, 0x2a);
    let reader = ring(&mut sc, Rights::READ, 0);
    let own_ring = cboot::address(cboot::LOG_RING, 0);
    let read = |p: &mut Proc, after: u64| {
        let input = lr::read::In {
            after_present: 1,
            after,
            offset: 0,
        };
        p.push(iface::LOG_RING, lr::read::INDEX, reader, &words(&input))
    };
    for (by, tag, level, text) in [
        (
            writer,
            "user:2a",
            Level::Notice,
            "a server's line: prêt, 3 €",
        ),
        (own_ring, "user:0", Level::Debug, long()),
    ] {
        crate::log_ring::publish();
        let count = crate::ipc::eventcount::count(crate::log_ring::eventcount());
        let (_, at) = crate::log::bounds();
        let before = crate::timer::now();
        let mut p = Proc::new(&mut sc);
        set_text(&p, text);
        let w = p.push(iface::LOG_RING, lr::write::INDEX, by, &at_level(level));
        let wait = lr::wait::In {
            count,
            deadline: before + ms(5_000),
        };
        let e = p.push(iface::LOG_RING, lr::wait::INDEX, reader, &words(&wait));
        let r = read(&mut p, at);
        p.run(&mut sc);
        assert_eq!((p.ret(w), p.ret(e), p.ret(r)), (0, 0, 0), "{tag}");
        assert!(p.out::<lr::wait::Out>(e).result > count);
        let o = p.out::<lr::read::Out>(r);
        assert_eq!((o.present, o.length), (1, text.len() as u64));
        let mut area = [0u8; 928];
        p.buffer_octets(BUFFER_WORDS, &mut area);
        let whole = api::buffer::read_item_prefix(&area)
            .unwrap_or_else(|e| panic!("{tag}: no prefix: {e:?}"))
            + text.len().next_multiple_of(8);
        let rec = api::buffer::decode_read_item(&area[..whole])
            .unwrap_or_else(|e| panic!("{tag}: the record doesn't decode: {e:?}"));
        assert_eq!((rec.tag.as_str(), rec.text.as_str()), (tag, text));
        assert_eq!(u64::from(rec.level.0), level as u64);
        assert!((before..=crate::timer::now()).contains(&rec.ticks));
    }
    testkit::finish(sc);
});

crate::kernel_test!(a_refused_write_writes_nothing, {
    // Every refusal of `write`, and that none writes a record or takes
    // anything from the badge's bucket. The handler is called for a thread
    // that never runs, so each text needs no address space of its own.
    const BADGE: u64 = 0x51;
    let mut sc = scratch(20);
    let writer = ring(&mut sc, Rights::WRITE, BADGE);
    let reader = ring(&mut sc, Rights::READ, BADGE);
    let ep = sc.make(ObjectType::Endpoint);
    let ep = sc.addr_of(ep);
    let empty = sc.take();
    let empty = sc.addr_of(empty);
    let s = space(&mut sc);
    let (thread, t) = idle_thread_in(&mut sc, s, 10);
    let (_, pa) = give_buffer(&mut sc, s, thread, 0);
    let (_, bare) = idle_thread(&mut sc, 10);
    let put = |length: u64, text: &[u8]| {
        set_buf(pa, BUFFER_WORDS, length);
        for (i, c) in text.chunks(8).enumerate() {
            let mut w = [0u8; 8];
            w[..c.len()].copy_from_slice(c);
            set_buf(pa, BUFFER_WORDS + 8 * (1 + i as u64), u64::from_le_bytes(w));
        }
    };
    let call = |t: Tcb, to: u64, level: u64| {
        super::log::write(t, &[to, level, 0, 0, 0, 0, 0, 0]);
        status(t).0
    };
    let state = || (crate::log::committed(), crate::log::user_limit(BADGE));
    let before = state();
    let refused = |got: Status, want: Status, what: &str| {
        assert_eq!(got, want, "{what}");
        assert_eq!(state(), before, "{what}: something changed");
    };

    // The capability, before anything else: `bare` has no buffer.
    put(2, b"ok");
    for u in [t, bare] {
        refused(call(u, reader, 0), Status::MissingRight, "a read-only copy");
        refused(call(u, ep, 0), Status::WrongKind, "an endpoint");
        refused(call(u, empty, 0), Status::InvalidCapability, "nothing");
    }
    refused(call(bare, writer, 0), Status::InvalidArgument, "no buffer");
    // `panic` is the kernel's own level, and past it there is none.
    for level in [5, 6, 0xff, 0x100, 1 << 32, u64::MAX] {
        refused(call(t, writer, level), Status::InvalidArgument, "a level");
    }
    // Lengths, then texts that aren't one line of UTF-8.
    for length in [0, 513, 1 << 32, 1 << 63, u64::MAX] {
        put(length, &LONG);
        refused(call(t, writer, 1), Status::InvalidArgument, "a length");
    }
    for text in [
        &b"\xff"[..],
        b"cut \xe2\x82",
        b"kernel: a line\nkernel: another",
        b"\r",
        b"\x1b[2J",
        b"nul\0",
        b"del \x7f",
        "next line \u{85}".as_bytes(),
    ] {
        put(text.len() as u64, text);
        refused(call(t, writer, 1), Status::InvalidArgument, "a text");
    }
    // What the length leaves out isn't looked at, and every other level is
    // a server's to give.
    let (_, at) = crate::log::bounds();
    put(2, b"ok\n");
    for level in 0..5 {
        assert_eq!(call(t, writer, level), Status::Ok, "level {level}");
    }
    assert_eq!(tagged(at, "user:51"), (5, Some((Level::Error, 2))));
    assert!(state().1 > before.1, "five records took nothing");
    testkit::finish(sc);
});

/// When [`due`] is.
static DUE: AtomicU64 = AtomicU64::new(0);

fn due() -> bool {
    crate::timer::now() >= DUE.load(Ordering::Relaxed)
}

crate::kernel_test!(a_badge_writes_within_its_limit, {
    // Through the library: two copies of one badge draw on one bucket, and
    // over it a call is busy at once, with nothing written; another badge
    // still has room; and in time the bucket refills. The bounds hold
    // however slowly the host runs: the bucket refills with the kernel's
    // clock, so what is granted is counted against the time that passed.
    const WRITES: usize = 40;
    let mut sc = scratch(20);
    let one = ring(&mut sc, Rights::WRITE, 0x61);
    let two = {
        // A copy of the copy, as its holder would make one.
        let (first, d) = (sc.take(), sc.take());
        let from = cboot::root_slot(cboot::LOG_RING);
        cap::mint(from, first, Rights::WRITE, MintData::Badge(0x61)).unwrap();
        cap::copy(first, d).unwrap();
        sc.addr_of(d)
    };
    let other = ring(&mut sc, Rights::WRITE, 0x62);
    let octets = klog::record_octets("user:61".len(), LONG.len());
    let mut p = Proc::new(&mut sc);
    set_text(&p, long());
    let input = at_level(Level::Debug);
    let calls: [usize; WRITES] = core::array::from_fn(|k| {
        let by = if k % 2 == 0 { one } else { two };
        p.push(iface::LOG_RING, lr::write::INDEX, by, &input)
    });
    let last = p.push(iface::LOG_RING, lr::write::INDEX, other, &input);
    let (_, at) = crate::log::bounds();
    let start = crate::timer::now();
    p.run(&mut sc);
    let passed = crate::timer::now() - start;
    let mut granted = 0;
    for i in calls {
        match p.ret(i) {
            0 => granted += 1,
            w => assert_eq!(w, own(Status::Busy as u16), "call {i}"),
        }
    }
    assert_eq!(p.ret(last), 0, "another badge has no room");
    assert_eq!(tagged(at, "user:61").0, granted, "records written");
    assert_eq!(tagged(at, "user:62").0, 1);
    let refilled = RATE * passed / crate::timer::frequency() + 1;
    let n = granted as u64;
    assert!(
        n >= BURST / octets && n * octets <= BURST + refilled,
        "{n} records of {octets} octets, with {refilled} refilled"
    );
    // Only a run of more than 13 seconds would refill enough for them all,
    // and `run` waits 5.
    assert!(granted < WRITES, "nothing was refused");

    // One record's octets later, there is room for one record again.
    let wait = octets * crate::timer::frequency() / RATE;
    DUE.store(crate::timer::now() + wait, Ordering::Relaxed);
    assert!(run_until(due, wait + ms(1_000)));
    let mut p = Proc::new(&mut sc);
    set_text(&p, long());
    let i = p.push(iface::LOG_RING, lr::write::INDEX, two, &input);
    p.run(&mut sc);
    assert_eq!(p.ret(i), 0, "the bucket didn't refill");
    testkit::finish(sc);
});

crate::kernel_test!(a_log_rings_badge_is_minted_once, {
    // `cnode/mint` through the library, as the root server hands the ring
    // on: a badge below 2^44 on an unbadged copy, once, which a plain copy
    // keeps, and no call reports.
    use abi::cnode_v1 as cn;
    let mut sc = scratch(20);
    let c = sc.make(ObjectType::CNode(4));
    let Cap::CNode { ptr, .. } = cap::cap(c) else {
        panic!("{:x?} isn't a CNode", cap::cap(c));
    };
    let at = kcap::SlotRef(ptr);
    cap::copy(cboot::root_slot(cboot::LOG_RING), at.offset(1)).unwrap();
    let ca = sc.addr_of(c);
    let w = u64::from(Rights::WRITE.bits());
    let mut p = Proc::new(&mut sc);
    let mut mint = |index: u64, source_index: u64, data: u64| {
        let input = cn::mint::In {
            index,
            depth: 4,
            source_cnode: ca,
            source_index,
            source_depth: 4,
            rights: w,
            data,
        };
        p.push(iface::CNODE, cn::mint::INDEX, ca, &words(&input))
    };
    let made = [mint(2, 1, 0x2a), mint(3, 1, (1 << 44) - 1), mint(4, 2, 0)];
    let refused = [
        mint(5, 1, 1 << 44),
        mint(5, 1, u64::MAX),
        mint(5, 2, 0x2b),
        mint(5, 4, 0x2a),
    ];
    let named = cn::identify::In { index: 2, depth: 4 };
    let id = p.push(iface::CNODE, cn::identify::INDEX, ca, &words(&named));
    p.run(&mut sc);
    for i in made {
        assert_eq!(p.ret(i), 0, "call {i}");
    }
    for i in refused {
        assert_eq!(p.ret(i), own(Status::InvalidArgument as u16), "call {i}");
    }
    let ring = |badge| Cap::LogRing {
        rights: Rights::WRITE,
        badge,
    };
    assert_eq!(cap::cap(at.offset(2)), ring(0x2a));
    assert_eq!(cap::cap(at.offset(3)), ring((1 << 44) - 1));
    assert_eq!(cap::cap(at.offset(4)), ring(0x2a));
    assert!(cap::cap(at.offset(5)).is_null());
    assert_eq!(p.ret(id), 0);
    let o = p.out::<cn::identify::Out>(id);
    assert_eq!((o.kind, o.rights), (u64::from(iface::LOG_RING), w));
    testkit::finish(sc);
});
