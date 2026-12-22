// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The encoding of capabilities and slots: every field round-trips at its
//! extremes, and anything that isn't a valid capability is refused.

mod common;

use kcap::SlotRef;
use kcap::cap::{
    Binding, Cap, FrameSize, HANDLER_SLOTS, ItsRole, JOB_SLOTS, Kind, LOG_BADGE_BITS,
    MAX_JOB_PIECE_BITS, Piece, RECORD_SLOTS, SlotArray, THREAD_SLOTS, ZombieKind, wait_set_slots,
};
use kcap::derive::derive;
use kcap::rights::Rights;
use kcap::slot::{MAX_DEPTH, Slot};

const TOP: u64 = 1 << 48;

fn round_trip(c: Cap) {
    assert!(c.is_valid(), "{c:x?} should be valid");
    let w = c.encode();
    assert_eq!(Cap::decode(w), Some(c), "{c:x?} encodes as {w:x?}");
}

fn all_rights() -> impl Iterator<Item = Rights> {
    (0..16).map(Rights::from_bits)
}

#[test]
fn zero_is_null_and_an_empty_slot_is_all_zero() {
    assert_eq!(Cap::decode([0, 0]), Some(Cap::Null));
    assert_eq!(Cap::Null.encode(), [0, 0]);
    assert_eq!(Slot::EMPTY.encode(), [0; 4]);
    assert_eq!(Slot::decode([0; 4]), Some(Slot::EMPTY));
    // An empty capability with links or a depth is corrupt.
    assert_eq!(Slot::decode([0, 0, 1, 0]), None);
    assert_eq!(Slot::decode([0, 0, 1 << 48, 0]), None);
    assert_eq!(Slot::decode([0, 1, 0, 0]), None);
}

#[test]
fn untyped_fields_round_trip() {
    for bits in [12u8, 13, 30, 47] {
        for base in [0, 1 << bits, TOP - (1 << bits)] {
            for device in [false, true] {
                for watermark in [0, 1, (1 << bits) - 1, 1 << bits] {
                    round_trip(Cap::Untyped {
                        base,
                        bits,
                        device,
                        watermark,
                        job: 0,
                        piece: None,
                    });
                }
            }
        }
    }
    // Out of range: a watermark past the end, a size of 11 or 48, a
    // misaligned base.
    let bad = |base, bits, watermark| {
        let c = Cap::Untyped {
            base,
            bits,
            device: false,
            watermark,
            job: 0,
            piece: None,
        };
        assert!(!c.is_valid());
        assert_eq!(Cap::decode(c.encode()), None, "{c:x?}");
    };
    bad(0, 12, 4097);
    bad(0, 11, 0);
    bad(0, 48, 0);
    bad(0x1000, 13, 0);
}

#[test]
fn cnode_fields_round_trip() {
    for radix in [1u8, 7, 42] {
        let size = 1u64 << (radix + 5);
        for ptr in [0, size, TOP - size] {
            for (guard_size, guard) in [(0u8, 0u64), (5, 0x15), (63 - radix.min(63), 0)] {
                if guard_size as u32 + radix as u32 > 64 {
                    continue;
                }
                round_trip(Cap::CNode {
                    ptr,
                    radix,
                    guard_size,
                    guard,
                });
            }
        }
    }
    // The extremes of the guard: 63 bits with a radix of 1, all ones, and a
    // guard and radix that use all 64 bits.
    round_trip(Cap::CNode {
        ptr: 64,
        radix: 1,
        guard_size: 63,
        guard: (1 << 63) - 1,
    });
    round_trip(Cap::CNode {
        ptr: 1 << 12,
        radix: 7,
        guard_size: 57,
        guard: 1 << 56,
    });
    // A 64-bit guard can't be encoded; a guard wider than its size, or a
    // guard and radix over 64 bits, is invalid.
    for (radix, guard_size, guard) in [(1u8, 64u8, 0u64), (1, 3, 8), (2, 63, 0), (42, 23, 0)] {
        let c = Cap::CNode {
            ptr: 1 << 47,
            radix,
            guard_size,
            guard,
        };
        assert!(!c.is_valid(), "{c:x?}");
        assert_ne!(Cap::decode(c.encode()), Some(c));
    }
    // Radix 0 and 43 are out of range.
    for radix in [0u8, 43] {
        let c = Cap::CNode {
            ptr: 0,
            radix,
            guard_size: 0,
            guard: 0,
        };
        assert_eq!(Cap::decode(c.encode()), None);
    }
}

#[test]
fn frame_fields_round_trip() {
    for size in [FrameSize::Small, FrameSize::Large, FrameSize::Huge] {
        let n = size.bytes();
        // A base with bit 12 set, which must not touch any other field.
        let mut bases = vec![0, n, TOP - n];
        if size == FrameSize::Small {
            bases.push(0x1000);
            bases.push(0x4000_1000);
            bases.push(TOP - 0x1000);
        }
        for base in bases {
            for device in [false, true] {
                for rights in all_rights() {
                    let c = Cap::Frame {
                        base,
                        size,
                        device,
                        rights,
                        binding: None,
                    };
                    round_trip(c);
                    // The decoded fields are the ones put in.
                    let Some(Cap::Frame {
                        base: b, rights: r, ..
                    }) = Cap::decode(c.encode())
                    else {
                        panic!()
                    };
                    assert_eq!((b, r), (base, rights));
                }
            }
        }
    }
    // C11's frame mappings went with C16 (kernel specification K07): a
    // word 1 that held one is refused.
    for w1 in [1, 0x1000 | 1, 0x1000 | 3, 0x1000 | 5] {
        assert_eq!(Cap::decode([3, w1]), None, "{w1:#x}");
    }
    // Size code 3 is unknown.
    assert_eq!(Cap::decode([3 | 3 << 6, 0]), None);
}

#[test]
fn address_space_endpoint_and_zombie_fields_round_trip() {
    for rights in all_rights() {
        for base in [0, 1 << 13, TOP - (1 << 13)] {
            round_trip(Cap::AddressSpace { base, rights });
        }
        for ptr in [0, 64, TOP - 64] {
            for badge in [0, 1, u64::MAX] {
                for binding in [
                    None,
                    Some(Binding::FaultEndpoint),
                    Some(Binding::TimeoutEndpoint),
                ] {
                    round_trip(Cap::Endpoint {
                        ptr,
                        rights,
                        badge,
                        binding,
                    });
                }
            }
        }
    }
    for radix in [1u8, 42] {
        let size = 1u64 << (radix + 5);
        for ptr in [0, TOP - size] {
            for n in [0, 1, 1 << radix] {
                round_trip(Cap::Zombie {
                    kind: ZombieKind::CNode { radix },
                    ptr,
                    n,
                });
            }
        }
    }
    // An address space drains first (C15): its count is its slots plus
    // one while it drains.
    for n in [0, RECORD_SLOTS, RECORD_SLOTS + 1] {
        round_trip(Cap::Zombie {
            kind: ZombieKind::AddressSpace,
            ptr: TOP - (1 << 13),
            n,
        });
    }
    // n past the drain phase is invalid.
    let z = Cap::Zombie {
        kind: ZombieKind::AddressSpace,
        ptr: 0,
        n: RECORD_SLOTS + 2,
    };
    assert_eq!(Cap::decode(z.encode()), None);
}

#[test]
fn unknown_tags_and_stray_bits_are_refused() {
    // Tags 13 to 15 are C15's, 16 and 17 C16's, 18 C17a's, 20 to 23
    // C13b's, 24 to 26 C20a's, 19 C24's, 27 C72's; 28 to 31 are unused.
    for tag in 28..32 {
        assert_eq!(Cap::decode([tag, 0]), None, "tag {tag}");
    }
    // Zombie codes 0 to 8 name kinds: 6 is C15's memory object, 7 C13b's
    // handler (eventcount_round_trip_every_role_and_set_size checks each),
    // 8 C16's job, with bit 56 set
    // (the_job_zombie_widens_the_kind_field_into_bit_56), 9 C20a's device.
    // Codes 10 to 15 are unused.
    // A stray bit above each kind's fields.
    let caps = [
        Cap::Untyped {
            base: 0x4000_0000,
            bits: 20,
            device: false,
            watermark: 0,
            job: 0,
            piece: None,
        },
        Cap::CNode {
            ptr: 0x1000,
            radix: 7,
            guard_size: 0,
            guard: 0,
        },
        Cap::Frame {
            base: 0x1000,
            size: FrameSize::Small,
            device: false,
            rights: Rights::ALL,
            binding: None,
        },
        Cap::AddressSpace {
            base: 0x2000,
            rights: Rights::ALL,
        },
        Cap::Endpoint {
            ptr: 0x40,
            rights: Rights::ALL,
            badge: 0,
            binding: None,
        },
        Cap::Thread {
            ptr: 0x800,
            rights: Rights::ALL,
        },
        Cap::SchedContext {
            ptr: 0x100,
            bits: 8,
            binding: None,
        },
        Cap::SchedControl { core: 3 },
        Cap::Reply {
            ptr: 0x80,
            rights: Rights::ALL,
        },
        Cap::Eventcount {
            ptr: 0x40,
            rights: Rights::ALL,
            binding: Some(Binding::WaitSetEntry),
            set_bits: 12,
        },
        Cap::WaitSet {
            ptr: 0x1000,
            bits: 12,
            rights: Rights::ALL,
        },
        Cap::Job {
            ptr: 0x800,
            rights: Rights::ALL,
        },
        Cap::JobMemory { ptr: 0x800 },
    ];

    for c in caps {
        let [w0, w1] = c.encode();
        assert_eq!(Cap::decode([w0 | 1 << 63, w1]), None, "{c:x?}");
    }
    // An address space has nothing in word 1; a frame without a role
    // nothing either.
    let [w0, _] = caps[3].encode();
    assert_eq!(Cap::decode([w0, 8]), None);
    let [w0, _] = caps[2].encode();
    assert_eq!(Cap::decode([w0, 0x1000]), None);
}

#[test]
fn slot_links_and_depths_round_trip() {
    for prev in [
        None,
        Some(SlotRef(0)),
        Some(SlotRef(32)),
        Some(SlotRef(TOP - 32)),
    ] {
        for next in [None, Some(SlotRef(0)), Some(SlotRef(TOP - 32))] {
            for depth in [0, 1, MAX_DEPTH] {
                for barrier in [None, Some(0), Some(depth.saturating_sub(1))] {
                    if barrier.is_some_and(|b| b >= depth) {
                        continue;
                    }
                    let s = Slot {
                        cap: Cap::Endpoint {
                            ptr: 64,
                            rights: Rights::READ,
                            badge: 7,
                            binding: None,
                        },
                        prev,
                        next,
                        depth,
                        barrier,
                    };
                    assert_eq!(Slot::decode(s.encode()), Some(s));
                }
            }
        }
    }
    // A slot at physical address 0 is a link, not the end of the list.
    let s = Slot {
        cap: Cap::Endpoint {
            ptr: 64,
            rights: Rights::NONE,
            badge: 0,
            binding: None,
        },
        prev: Some(SlotRef(0)),
        next: None,
        depth: 0,
        barrier: None,
    };
    assert_ne!(s.encode()[2], 0);
    // A barrier sits above the slot's depth: a barrier word larger than the
    // depth, or a stray bit beside the next link, is corrupt.
    let s = Slot {
        depth: 3,
        barrier: Some(1),
        ..s
    };
    let w = s.encode();
    assert_eq!(w[3] >> 48, 2);
    assert_eq!(Slot::decode([w[0], w[1], w[2], w[3] | 4 << 48]), None);
    assert_eq!(Slot::decode([w[0], w[1], w[2], w[3] | 1 << 44]), None);
}

#[test]
fn identify_reports_kind_and_rights_only() {
    use kcap::ops::identify;
    let r = Rights::READ.union(Rights::GRANT);
    let cases = [
        (Cap::Null, Kind::Null, Rights::NONE),
        (
            Cap::Zombie {
                kind: ZombieKind::AddressSpace,
                ptr: 0,
                n: 3,
            },
            Kind::Null,
            Rights::NONE,
        ),
        (
            Cap::Untyped {
                base: 0,
                bits: 12,
                device: false,
                watermark: 0,
                job: 0,
                piece: None,
            },
            Kind::Untyped,
            Rights::NONE,
        ),
        (
            Cap::CNode {
                ptr: 0,
                radix: 1,
                guard_size: 0,
                guard: 0,
            },
            Kind::CNode,
            Rights::NONE,
        ),
        (
            Cap::Frame {
                base: 0,
                size: FrameSize::Small,
                device: false,
                rights: r,
                binding: None,
            },
            Kind::Frame,
            r,
        ),
        (
            Cap::AddressSpace { base: 0, rights: r },
            Kind::AddressSpace,
            r,
        ),
        (
            Cap::Endpoint {
                ptr: 0,
                rights: r,
                badge: 99,
                binding: Some(Binding::FaultEndpoint),
            },
            Kind::Endpoint,
            r,
        ),
        (Cap::Thread { ptr: 0, rights: r }, Kind::Thread, r),
        (
            Cap::SchedContext {
                ptr: 0,
                bits: 8,
                binding: Some(Binding::Context),
            },
            Kind::SchedContext,
            Rights::NONE,
        ),
        (
            Cap::SchedControl { core: 0 },
            Kind::SchedControl,
            Rights::NONE,
        ),
        (Cap::Reply { ptr: 0, rights: r }, Kind::Reply, r),
        (
            Cap::Eventcount {
                ptr: 0,
                rights: r,
                binding: Some(Binding::BoundEventcount),
                set_bits: 0,
            },
            Kind::Eventcount,
            r,
        ),
        (
            Cap::WaitSet {
                ptr: 0,
                bits: 7,
                rights: r,
            },
            Kind::WaitSet,
            r,
        ),
    ];
    for (c, kind, rights) in cases {
        assert_eq!(identify(&c), (kind, rights), "{c:x?}");
    }
}

#[test]
fn slot_arrays_have_their_geometry() {
    let a = SlotArray::of(ZombieKind::CNode { radix: 3 }, 0x1000).unwrap();
    assert_eq!((a.base, a.count), (0x1000, 8));
    assert_eq!(a.park(), SlotRef(0x1000));
    assert!(a.contains(SlotRef(0x10e0)) && !a.contains(SlotRef(0x1100)));
    // An address space's one slot, its park slot, follows its record's
    // 32-byte header (K07).
    let s = SlotArray::of_address_space(0x4000_2000);
    assert_eq!(s.base, 0x4000_3020);
    assert_eq!(s.count, 1);
    assert_eq!(s.park(), SlotRef(0x4000_3020));
}

#[test]
fn thread_context_control_and_reply_fields_round_trip() {
    // C12's kinds, at their extremes.
    for rights in all_rights() {
        for ptr in [0, 1 << 11, TOP - (1 << 11)] {
            round_trip(Cap::Thread { ptr, rights });
        }
        for ptr in [0, 128, TOP - 128] {
            round_trip(Cap::Reply { ptr, rights });
        }
    }
    for bits in 8u8..=12 {
        for ptr in [0, 1 << bits, TOP - (1 << bits)] {
            for binding in [None, Some(Binding::Context)] {
                round_trip(Cap::SchedContext { ptr, bits, binding });
            }
        }
    }
    for core in [0u8, 1, 7, u8::MAX] {
        round_trip(Cap::SchedControl { core });
    }
    for n in [0, 1, THREAD_SLOTS] {
        round_trip(Cap::Zombie {
            kind: ZombieKind::Thread,
            ptr: TOP - (1 << 11),
            n,
        });
    }
    // Out of range: a misaligned thread, reply or context, a context's
    // size outside 2^8 to 2^12, a thread zombie past its eight slots.
    let bad = [
        Cap::Thread {
            ptr: 0x400,
            rights: Rights::ALL,
        },
        Cap::Reply {
            ptr: 0x40,
            rights: Rights::ALL,
        },
        Cap::SchedContext {
            ptr: 0x80,
            bits: 8,
            binding: None,
        },
        Cap::SchedContext {
            ptr: 0,
            bits: 7,
            binding: None,
        },
        Cap::SchedContext {
            ptr: 0,
            bits: 13,
            binding: None,
        },
        Cap::Zombie {
            kind: ZombieKind::Thread,
            ptr: 0,
            n: THREAD_SLOTS + 1,
        },
    ];
    for c in bad {
        assert!(!c.is_valid(), "{c:x?}");
    }
    // Where the words can hold the bad value, decode refuses it.
    for c in &bad[3..] {
        assert_eq!(Cap::decode(c.encode()), None, "{c:x?}");
    }
    // Every role's code round-trips, and none fits the other kind: an
    // endpoint can't carry the context's role, nor a context an endpoint's.
    let ep = Cap::Endpoint {
        ptr: 64,
        rights: Rights::ALL,
        badge: 5,
        binding: None,
    };
    let sc = Cap::SchedContext {
        ptr: 256,
        bits: 8,
        binding: None,
    };
    for role in [Binding::FaultEndpoint, Binding::TimeoutEndpoint] {
        let b = ep.with_binding(role).unwrap();
        assert!(b.is_binding());
        assert_eq!(b.binding(), Some(role));
        round_trip(b);
        assert_eq!(sc.with_binding(role), None);
    }
    let b = sc.with_binding(Binding::Context).unwrap();
    assert_eq!(b.binding(), Some(Binding::Context));
    round_trip(b);
    assert_eq!(ep.with_binding(Binding::Context), None);
    // An endpoint's field holds its own values (C15): 3 is the pager
    // endpoint, not the context's code.
    let [w0, w1] = ep.encode();
    assert_eq!(
        Cap::decode([w0 | 3 << 51, w1]).and_then(|c| c.binding()),
        Some(Binding::PagerEndpoint)
    );
    assert_eq!(
        (
            Binding::FaultEndpoint.thread_slot(),
            Binding::TimeoutEndpoint.thread_slot(),
            Binding::Context.thread_slot()
        ),
        (3, 4, 5)
    );
    // Neither kind without a role, nor a thread, is a binding.
    assert!(!ep.is_binding() && !sc.is_binding());
    assert!(
        !Cap::Thread {
            ptr: 0,
            rights: Rights::ALL
        }
        .is_binding()
    );
    // Two scheduling controls are one object when they name one core.
    let c = |core| Cap::SchedControl { core };
    assert!(c(1).same_object(&c(1)) && !c(1).same_object(&c(2)));
    assert_eq!(c(1).object(), None);
    // A thread has its eight slots, and a zombie when its last capability
    // goes.
    let t = Cap::Thread {
        ptr: 0x4000_0800,
        rights: Rights::ALL,
    };
    assert!(t.has_slots());
    assert_eq!(
        t.zombie(),
        Some(Cap::Zombie {
            kind: ZombieKind::Thread,
            ptr: 0x4000_0800,
            n: 8
        })
    );
    let a = SlotArray::of_thread(0x4000_0800);
    assert_eq!((a.base, a.count), (0x4000_0800, 8));
    assert_eq!(a.slot(7).0 + 32, 0x4000_0900);
}

#[test]
fn eventcount_and_wait_set_fields_round_trip() {
    // C14's kinds, at their extremes (kernel specification K07 and K33).
    for rights in all_rights() {
        for ptr in [0, 64, TOP - 64] {
            round_trip(Cap::Eventcount {
                ptr,
                rights,
                binding: None,
                set_bits: 0,
            });
            round_trip(Cap::Eventcount {
                ptr,
                rights,
                binding: Some(Binding::BoundEventcount),
                set_bits: 0,
            });
            for set_bits in 7u8..=12 {
                round_trip(Cap::Eventcount {
                    ptr,
                    rights,
                    binding: Some(Binding::WaitSetEntry),
                    set_bits,
                });
            }
        }
        for bits in 7u8..=12 {
            for ptr in [0, 1 << bits, TOP - (1 << bits)] {
                round_trip(Cap::WaitSet { ptr, bits, rights });
            }
        }
    }
    for bits in 7u8..=12 {
        for n in [0, 1, wait_set_slots(bits)] {
            round_trip(Cap::Zombie {
                kind: ZombieKind::WaitSet { bits },
                ptr: TOP - (1 << bits),
                n,
            });
        }
    }
    for kind in [ZombieKind::Endpoint, ZombieKind::Eventcount] {
        for n in [0, 1] {
            round_trip(Cap::Zombie {
                kind,
                ptr: TOP - 64,
                n,
            });
        }
        assert!(kind.is_queue());
        // A queue zombie has no slots: no array is ever built over an
        // endpoint's or an eventcount's words.
        assert_eq!(SlotArray::of(kind, 0x4000_0040), None);
    }
    assert!(!ZombieKind::WaitSet { bits: 7 }.is_queue());
    // Out of range: misaligned objects, sizes outside 2^7 to 2^12, an
    // entry's size missing or a size on a copy that isn't an entry, a role
    // that isn't an eventcount's, and zombies past their slots or waiters.
    let ec = |binding, set_bits| Cap::Eventcount {
        ptr: 64,
        rights: Rights::ALL,
        binding,
        set_bits,
    };
    let bad = [
        Cap::Eventcount {
            ptr: 32,
            rights: Rights::ALL,
            binding: None,
            set_bits: 0,
        },
        Cap::WaitSet {
            ptr: 0x80,
            bits: 8,
            rights: Rights::ALL,
        },
        ec(None, 7),
        ec(Some(Binding::BoundEventcount), 9),
        ec(Some(Binding::WaitSetEntry), 0),
        ec(Some(Binding::WaitSetEntry), 6),
        ec(Some(Binding::WaitSetEntry), 13),
        ec(Some(Binding::FaultEndpoint), 0),
        ec(Some(Binding::IpcBuffer), 0),
        Cap::WaitSet {
            ptr: 0,
            bits: 6,
            rights: Rights::ALL,
        },
        Cap::WaitSet {
            ptr: 0,
            bits: 13,
            rights: Rights::ALL,
        },
        Cap::Zombie {
            kind: ZombieKind::WaitSet { bits: 7 },
            ptr: 0,
            n: 3,
        },
        Cap::Zombie {
            kind: ZombieKind::Endpoint,
            ptr: 0,
            n: 2,
        },
        Cap::Zombie {
            kind: ZombieKind::Eventcount,
            ptr: 0,
            n: 2,
        },
    ];
    for c in bad {
        assert!(!c.is_valid(), "{c:x?}");
    }
    // Where the words can hold the bad value, decode refuses it.
    for c in &bad[2..] {
        assert_eq!(Cap::decode(c.encode()), None, "{c:x?}");
    }
    // Stray bits past each encoding's fields are refused.
    let plain = ec(None, 0);
    let [w0, w1] = plain.encode();
    assert_eq!(Cap::decode([w0 | 1 << 58, w1]), None);
    assert_eq!(Cap::decode([w0, 1]), None);
    let ws = Cap::WaitSet {
        ptr: 0x1000,
        bits: 12,
        rights: Rights::ALL,
    };
    let [w0, w1] = ws.encode();
    assert_eq!(Cap::decode([w0 | 1 << 54, w1]), None);
    assert_eq!(Cap::decode([w0, 1]), None);
    // Codes 0 to 7 name kinds (C15's 6, C13b's 7), and C16's job is 8,
    // with bit 56 set; an eventcount's code with bit 56 set is 12, which
    // names none.
    let [z0, z1] = Cap::Zombie {
        kind: ZombieKind::Eventcount,
        ptr: 0,
        n: 1,
    }
    .encode();
    assert_eq!(Cap::decode([z0 | 1 << 56, z1]), None);
}

#[test]
fn c14_roles_round_trip_and_fit_one_kind() {
    let ec = Cap::Eventcount {
        ptr: 0x4000_0040,
        rights: Rights::READ,
        binding: None,
        set_bits: 0,
    };
    let frame = Cap::Frame {
        base: 0x4000_1000,
        size: FrameSize::Small,
        device: false,
        rights: Rights::ALL,
        binding: None,
    };
    // The bound eventcount's role, in thread slot 6.
    let b = ec.with_binding(Binding::BoundEventcount).unwrap();
    assert!(b.is_binding());
    assert_eq!(b.binding(), Some(Binding::BoundEventcount));
    round_trip(b);
    assert_eq!(Binding::BoundEventcount.thread_slot(), 6);
    // The IPC buffer's role, a frame's copy in thread slot 7 (K29).
    let f = frame.with_binding(Binding::IpcBuffer).unwrap();
    assert!(f.is_binding());
    assert_eq!(f.binding(), Some(Binding::IpcBuffer));
    round_trip(f);
    assert_eq!(f.encode()[1], 8, "the role is word 1's bit 3 alone");
    assert_eq!(Binding::IpcBuffer.thread_slot(), 7);
    // The role is the only bit word 1 holds.
    let [w0, w1] = f.encode();
    assert_eq!(Cap::decode([w0, w1 | 1]), None);
    // A frame takes no other role in its bit, nor any but its own.
    let wrong = Cap::Frame {
        base: 0x4000_1000,
        size: FrameSize::Small,
        device: false,
        rights: Rights::ALL,
        binding: Some(Binding::Context),
    };

    assert!(!wrong.is_valid());
    // A wait-set entry's copy records its set's size; the role needs it.
    assert_eq!(ec.with_binding(Binding::WaitSetEntry), None);
    for bits in 7u8..=12 {
        let e = ec.as_wait_set_entry(bits).unwrap();
        assert!(e.is_binding());
        assert_eq!(e.binding(), Some(Binding::WaitSetEntry));
        round_trip(e);
    }
    assert_eq!(ec.as_wait_set_entry(6), None);
    assert_eq!(ec.as_wait_set_entry(13), None);
    assert_eq!(frame.as_wait_set_entry(7), None);
    assert!(!Binding::WaitSetEntry.is_thread_role());
    assert!(Binding::IpcBuffer.is_thread_role() && Binding::BoundEventcount.is_thread_role());
    // No role fits another kind.
    for role in [
        Binding::BoundEventcount,
        Binding::IpcBuffer,
        Binding::WaitSetEntry,
    ] {
        for c in [
            Cap::Endpoint {
                ptr: 64,
                rights: Rights::ALL,
                badge: 0,
                binding: None,
            },
            Cap::SchedContext {
                ptr: 256,
                bits: 8,
                binding: None,
            },
        ] {
            assert_eq!(c.with_binding(role), None);
        }
    }
    assert_eq!(ec.with_binding(Binding::IpcBuffer), None);
    assert_eq!(frame.with_binding(Binding::BoundEventcount), None);
    // A copy of any of them is the plain capability.
    for kept in [b, f, ec.as_wait_set_entry(9).unwrap()] {
        let d = kcap::derive::derive(&kept, false).unwrap();
        assert_eq!(d.binding(), None);
        assert!(!d.is_binding());
        assert!(d.same_object(&kept));
        round_trip(d);
    }
    // Neither plain kind is a binding; a wait set has slots, and an
    // endpoint and an eventcount a queue.
    let ws = Cap::WaitSet {
        ptr: 0x4000_1000,
        bits: 12,
        rights: Rights::ALL,
    };
    assert!(!ec.is_binding() && !ws.is_binding());
    assert!(ws.has_slots() && !ws.has_queue());
    assert!(ec.has_queue() && !ec.has_slots());
    assert_eq!(
        ws.zombie(),
        Some(Cap::Zombie {
            kind: ZombieKind::WaitSet { bits: 12 },
            ptr: 0x4000_1000,
            n: 64
        })
    );
    assert_eq!(
        ec.zombie(),
        Some(Cap::Zombie {
            kind: ZombieKind::Eventcount,
            ptr: 0x4000_0040,
            n: 1
        })
    );
    let a = SlotArray::of_wait_set(0x4000_1000, 12);
    assert_eq!((a.base, a.count), (0x4000_1000, 64));
    assert_eq!(
        a.slot(63).0 + 32,
        0x4000_1800,
        "the slots fill the first half"
    );
    assert_eq!(
        SlotArray::of(ZombieKind::WaitSet { bits: 7 }, 0x4000_0080),
        Some(SlotArray {
            base: 0x4000_0080,
            count: 2
        })
    );
    assert!(ec.same_object(&b) && !ec.same_object(&ws));
    assert_eq!(ws.object(), Some((0x4000_1000, 4096)));
}

#[test]
fn encode_decode_new_kinds() {
    // C13b's kinds, at their extremes.
    round_trip(Cap::IrqControl);
    assert_eq!(Cap::IrqControl.encode(), [20, 0]);
    for ptr in [0, 128, 0x2000_0080, TOP - 128] {
        round_trip(Cap::IrqHandler { ptr });
        for n in 0..=HANDLER_SLOTS {
            round_trip(Cap::Zombie {
                kind: ZombieKind::IrqHandler,
                ptr,
                n,
            });
        }
    }
    for role in [
        ItsRole::CommandQueue,
        ItsRole::DeviceTable,
        ItsRole::CollectionTable,
    ] {
        for bits in 12u8..=21 {
            for ptr in [0, 1 << bits, TOP - (1 << bits)] {
                round_trip(Cap::ItsTable { ptr, bits, role });
            }
        }
    }
    for bits in 9u8..=12 {
        for ptr in [0, 1 << bits, TOP - (1 << bits)] {
            round_trip(Cap::ItsDevice { ptr, bits });
        }
    }
    // Zombie code 7 is the handler's.
    assert_eq!(
        Cap::decode([6 | 7 << 5, 2]),
        Some(Cap::Zombie {
            kind: ZombieKind::IrqHandler,
            ptr: 0,
            n: 2
        })
    );
    // Out of range: misaligned, sizes out of range, a role of 3, a zombie
    // past its two slots.
    let bad = [
        Cap::IrqHandler { ptr: 64 },
        Cap::ItsTable {
            ptr: 0x800,
            bits: 12,
            role: ItsRole::CommandQueue,
        },
        Cap::ItsTable {
            ptr: 0,
            bits: 11,
            role: ItsRole::CommandQueue,
        },
        Cap::ItsTable {
            ptr: 0,
            bits: 22,
            role: ItsRole::DeviceTable,
        },
        Cap::ItsDevice { ptr: 256, bits: 9 },
        Cap::ItsDevice { ptr: 0, bits: 8 },
        Cap::ItsDevice { ptr: 0, bits: 13 },
        Cap::Zombie {
            kind: ZombieKind::IrqHandler,
            ptr: 0,
            n: 3,
        },
        Cap::Zombie {
            kind: ZombieKind::IrqHandler,
            ptr: 64,
            n: 0,
        },
    ];
    for c in bad {
        assert!(!c.is_valid(), "{c:x?}");
    }
    // Where the words can hold the bad value, decode refuses it: a
    // misaligned pointer's low bits have no place in them.
    for i in [2, 3, 5, 6, 7] {
        assert_eq!(Cap::decode(bad[i].encode()), None, "{:x?}", bad[i]);
    }
    let [w0, w1] = Cap::ItsTable {
        ptr: 0x1000,
        bits: 12,
        role: ItsRole::CommandQueue,
    }
    .encode();
    assert_eq!(Cap::decode([w0 | 3 << 5, w1]), None, "role 3");
    // Non-canonical words: a stray bit past each encoding's fields, or in
    // word 1.
    let caps = [
        Cap::IrqControl,
        Cap::IrqHandler { ptr: TOP - 128 },
        Cap::ItsTable {
            ptr: TOP - (1 << 21),
            bits: 21,
            role: ItsRole::CollectionTable,
        },
        Cap::ItsDevice {
            ptr: TOP - 4096,
            bits: 12,
        },
    ];
    for c in caps {
        let [w0, w1] = c.encode();
        assert_eq!(Cap::decode([w0 | 1 << 63, w1]), None, "{c:x?}");
        assert_eq!(Cap::decode([w0, 1]), None, "{c:x?}");
    }
    assert_eq!(Cap::decode([20 | 1 << 5, 0]), None);
    // What each is.
    let h = Cap::IrqHandler { ptr: 0x2000_0080 };
    assert!(h.has_slots() && !h.has_queue() && !h.is_binding());
    assert_eq!(h.object(), Some((0x2000_0080, 128)));
    assert_eq!(
        h.zombie(),
        Some(Cap::Zombie {
            kind: ZombieKind::IrqHandler,
            ptr: 0x2000_0080,
            n: 2
        })
    );
    assert_eq!(
        SlotArray::of(ZombieKind::IrqHandler, 0x2000_0080),
        Some(SlotArray {
            base: 0x2000_0080,
            count: 2
        })
    );
    assert!(!ZombieKind::IrqHandler.is_queue());
    assert_eq!(Cap::IrqControl.object(), None);
    assert!(Cap::IrqControl.same_object(&Cap::IrqControl));
    assert!(!Cap::IrqControl.same_object(&h));
    assert!(h.same_object(&Cap::IrqHandler { ptr: 0x2000_0080 }));
    assert!(!h.same_object(&Cap::IrqHandler { ptr: 0x2000_0100 }));
    let t = Cap::ItsTable {
        ptr: 0x4000_0000,
        bits: 19,
        role: ItsRole::DeviceTable,
    };
    assert!(t.is_hardware_table() && !t.has_slots() && t.zombie().is_none());
    assert_eq!(t.object(), Some((0x4000_0000, 1 << 19)));
    let d = Cap::ItsDevice {
        ptr: 0x4008_0000,
        bits: 10,
    };
    assert!(!d.is_hardware_table() && !d.has_slots() && d.zombie().is_none());
    assert!(!t.same_object(&d));
    // Identify: three kinds and no rights; an ITS table, which no lookup
    // reaches, names none.
    use kcap::ops::identify;
    assert_eq!(identify(&Cap::IrqControl), (Kind::IrqControl, Rights::NONE));
    assert_eq!(identify(&h), (Kind::IrqHandler, Rights::NONE));
    assert_eq!(identify(&d), (Kind::ItsDevice, Rights::NONE));
    assert_eq!(identify(&t), (Kind::Null, Rights::NONE));
    // Masking rights changes nothing.
    for c in [Cap::IrqControl, h, t, d] {
        assert_eq!(c.masked(Rights::NONE), c);
    }
}

#[test]
fn eventcount_round_trip_every_role_and_set_size() {
    // Every eventcount role C14 has, with every set size its role takes,
    // round-trips; and the zombie field's codes 0 to 7 each decode to their
    // kind. A rebase that moves a field or reuses a code fails here at once.
    let roles = [
        None,
        Some(Binding::BoundEventcount),
        Some(Binding::WaitSetEntry),
    ];
    for binding in roles {
        let sizes: Vec<u8> = if binding == Some(Binding::WaitSetEntry) {
            (7..=12).collect()
        } else {
            vec![0]
        };
        for set_bits in sizes {
            for rights in all_rights() {
                let c = Cap::Eventcount {
                    ptr: TOP - 64,
                    rights,
                    binding,
                    set_bits,
                };
                round_trip(c);
                let [w0, _] = c.encode();
                assert_eq!(
                    (w0 >> 51) & 7,
                    match binding {
                        None => 0,
                        Some(Binding::BoundEventcount) => 4,
                        _ => 6,
                    }
                );
                assert_eq!((w0 >> 54) & 15, set_bits as u64);
            }
        }
    }
    let ptr = 0x10_0000;
    let kinds = [
        Some(ZombieKind::CNode { radix: 0 }),
        Some(ZombieKind::AddressSpace),
        Some(ZombieKind::Thread),
        Some(ZombieKind::Endpoint),
        Some(ZombieKind::Eventcount),
        Some(ZombieKind::WaitSet { bits: 0 }),
        Some(ZombieKind::MemoryObject),
        Some(ZombieKind::IrqHandler),
    ];
    for (code, want) in kinds.into_iter().enumerate() {
        let w0 = 6 | (code as u64) << 5 | (ptr >> 6) << 14;
        // The CNode's and the wait set's sizes ride in bits 8-13: give each
        // a valid one.
        let size = match want {
            Some(ZombieKind::CNode { .. }) => 1,
            Some(ZombieKind::WaitSet { .. }) => 7,
            _ => 0,
        };
        let got = Cap::decode([w0 | size << 8, 0]).map(|c| match c {
            Cap::Zombie { kind, .. } => kind,
            other => panic!("{other:x?}"),
        });
        let want = want.map(|k| match k {
            ZombieKind::CNode { .. } => ZombieKind::CNode { radix: 1 },
            ZombieKind::WaitSet { .. } => ZombieKind::WaitSet { bits: 7 },
            k => k,
        });
        assert_eq!(got, want, "zombie code {code}");
    }
}

#[test]
fn c15_kinds_round_trip_at_their_extremes() {
    use kcap::cap::{MAX_OBJECT_PAGES, MEMORY_OBJECT_SLOTS};
    for ptr in [0, 512, TOP - 512] {
        for rights in all_rights() {
            round_trip(Cap::MemoryObject {
                ptr,
                rights,
                binding: None,
                page: 0,
            });
            round_trip(Cap::Pager { ptr, rights });
        }
        let mo = Cap::MemoryObject {
            ptr,
            rights: Rights::ALL,
            binding: None,
            page: 0,
        };
        let m = mo.with_binding(Binding::Mapping).unwrap();
        assert!(m.is_binding() && m.binding() == Some(Binding::Mapping));
        round_trip(m);
        for page in [0, 1, MAX_OBJECT_PAGES - 1] {
            let b = mo.as_ipc_buffer(page).unwrap();
            assert_eq!(b.binding(), Some(Binding::IpcBuffer));
            round_trip(b);
        }
        assert_eq!(mo.as_ipc_buffer(MAX_OBJECT_PAGES), None);
        for n in 0..=MEMORY_OBJECT_SLOTS + 1 {
            round_trip(Cap::Zombie {
                kind: ZombieKind::MemoryObject,
                ptr,
                n,
            });
        }
        assert_eq!(
            Cap::decode(
                Cap::Zombie {
                    kind: ZombieKind::MemoryObject,
                    ptr,
                    n: MEMORY_OBJECT_SLOTS + 2,
                }
                .encode()
            ),
            None
        );
        assert_eq!(mo.kind(), Kind::MemoryObject);
        assert_eq!(
            Cap::Pager {
                ptr,
                rights: Rights::ALL
            }
            .kind(),
            Kind::Pager
        );
        assert_eq!(mo.object(), Some((ptr, 512)));
    }
    for bits in [12u8, 20, 47] {
        let base = TOP - (1 << bits);
        let max = 1u64 << (bits - 12);
        for (nc, pages) in [(false, 0), (true, 0), (true, 1), (true, max)] {
            let d = Cap::DeviceMemory {
                base,
                bits,
                rights: Rights::ALL,
                non_cacheable: nc,
                pages,
                binding: None,
            };
            round_trip(d);
            assert_eq!(d.kind(), Kind::DeviceMemory);
            assert_eq!(d.object(), Some((base, 1 << bits)));
            assert_eq!(d.zombie(), None, "a device memory object has no record");
            let m = d.with_binding(Binding::Mapping).unwrap();
            round_trip(m);
            assert_eq!(d.as_ipc_buffer(0), None, "never an IPC buffer");
        }
    }
}

#[test]
fn c15_stray_fields_are_refused() {
    let mo = Cap::MemoryObject {
        ptr: 0x4000,
        rights: Rights::ALL,
        binding: None,
        page: 0,
    };
    let [w0, w1] = mo.encode();
    // A page without the IPC-buffer role; a role that doesn't fit; the bit
    // past the pointer; a misaligned pointer.
    assert_eq!(Cap::decode([w0, 1]), None);
    for code in [1u64, 2, 3, 4, 6, 8, 9, 15] {
        assert_eq!(Cap::decode([w0 | code << 9, w1]), None, "code {code}");
    }
    assert_eq!(Cap::decode([w0 | 1 << 52, w1]), None);
    assert!(
        !Cap::MemoryObject {
            ptr: 0x4100,
            rights: Rights::ALL,
            binding: None,
            page: 0
        }
        .is_valid()
    );
    let pager = Cap::Pager {
        ptr: 0x4000,
        rights: Rights::ALL,
    };
    let [p0, _] = pager.encode();
    assert_eq!(Cap::decode([p0, 1]), None);
    assert_eq!(Cap::decode([p0 | 1 << 9, 0]), None);
    let d = Cap::DeviceMemory {
        base: 0x900_0000,
        bits: 21,
        rights: Rights::ALL,
        non_cacheable: true,
        pages: 512,
        binding: None,
    };
    let [d0, _] = d.encode();
    // More pages than the range; pages without the non-cacheable mark; a
    // role that doesn't fit; a size out of range; the bit past the role.
    assert_eq!(Cap::decode([d0, 513]), None);
    assert_eq!(Cap::decode([d0 & !(1 << 9), 1]), None);
    assert_eq!(Cap::decode([d0 | 5 << 52, 512]), None);
    assert_eq!(Cap::decode([(d0 & !(63 << 10)) | 11 << 10, 0]), None);
    assert_eq!(Cap::decode([d0 | 1 << 56, 512]), None);
    // An eventcount's three-bit field can't hold C15's roles.
    let ec = Cap::Eventcount {
        ptr: 0x40,
        rights: Rights::ALL,
        binding: None,
        set_bits: 0,
    };
    assert_eq!(ec.with_binding(Binding::Mapping), None);
    let [e0, e1] = ec.encode();
    assert_eq!(Cap::decode([e0 | 7 << 51, e1]), None);
}

#[test]
fn endpoint_roles_take_their_local_values() {
    // C15: the endpoint's field holds 1, 2 and 3 for its first three
    // roles; C16 widened it to three bits, 51 to 53, for 4, a job's memory
    // endpoint.
    let ep = Cap::Endpoint {
        ptr: 0x40,
        rights: Rights::ALL,
        badge: 7,
        binding: None,
    };
    for (role, v) in [
        (Binding::FaultEndpoint, 1u64),
        (Binding::TimeoutEndpoint, 2),
        (Binding::PagerEndpoint, 3),
        (Binding::MemoryEndpoint, 4),
    ] {
        let b = ep.with_binding(role).unwrap();
        round_trip(b);
        assert!(b.is_binding(), "{role:?}");
        assert_eq!((b.encode()[0] >> 51) & 7, v, "{role:?}");
    }
    // Field values 5 to 7 name no role.
    let [w0, w1] = ep.encode();
    for v in 5u64..8 {
        assert_eq!(Cap::decode([w0 | v << 51, w1]), None, "role value {v}");
    }
    // Bit 54, above the widened field, is stray.
    assert_eq!(Cap::decode([w0 | 1 << 54, w1]), None);
    for role in [
        Binding::PagerEndpoint,
        Binding::Mapping,
        Binding::WaitSetEntry,
        Binding::ReadThrough,
        Binding::MemoryEndpoint,
    ] {
        assert!(!role.is_thread_role(), "{role:?}");
        assert_eq!(role.thread_slot(), 0, "{role:?}");
    }
    // No endpoint value holds the read-through role (K78).
    let rt = Cap::Endpoint {
        ptr: 0x40,
        rights: Rights::ALL,
        badge: 7,
        binding: Some(Binding::ReadThrough),
    };
    assert!(!rt.is_valid());
    assert_eq!(ep.with_binding(Binding::ReadThrough), None);
    // Only an endpoint takes the pager endpoint's role, and only a memory
    // object or a device memory object the mapping's.
    let mo = Cap::MemoryObject {
        ptr: 0x200,
        rights: Rights::ALL,
        binding: None,
        page: 0,
    };
    assert_eq!(mo.with_binding(Binding::PagerEndpoint), None);
    assert_eq!(ep.with_binding(Binding::Mapping), None);
    assert_eq!(mo.with_binding(Binding::IpcBuffer), None, "needs the page");
}

#[test]
fn a_pager_and_its_memory_objects_are_one_object() {
    let p = Cap::Pager {
        ptr: 0x1000,
        rights: Rights::READ,
    };
    let m = Cap::MemoryObject {
        ptr: 0x1000,
        rights: Rights::WRITE,
        binding: Some(Binding::Mapping),
        page: 0,
    };
    let other = Cap::MemoryObject {
        ptr: 0x1200,
        rights: Rights::ALL,
        binding: None,
        page: 0,
    };
    assert!(p.same_object(&m) && m.same_object(&p) && m.same_object(&m));
    assert!(!p.same_object(&other) && !other.same_object(&p));
    let d = Cap::DeviceMemory {
        base: 0x1000,
        bits: 12,
        rights: Rights::ALL,
        non_cacheable: false,
        pages: 0,
        binding: None,
    };
    assert!(d.same_object(&d) && !d.same_object(&m) && !m.same_object(&d));
    // Both kinds end in one memory-object zombie, which drains first.
    assert_eq!(p.zombie(), m.zombie());
    let Some(Cap::Zombie { kind, n, .. }) = p.zombie() else {
        panic!()
    };
    assert!(kind.drains_first() && n == 3);
    assert!(ZombieKind::AddressSpace.drains_first());
    assert!(!ZombieKind::Thread.drains_first() && !ZombieKind::Endpoint.drains_first());
    // A derive from the pager capability only drops rights (ADR 0049,
    // rule 2).
    let full = Cap::Pager {
        ptr: 0x1000,
        rights: Rights::READ.union(Rights::WRITE),
    };
    let mo = full.memory_object_of_pager(Rights::ALL).unwrap();
    assert_eq!(mo.rights(), Rights::READ.union(Rights::WRITE));
    assert_eq!(
        p.memory_object_of_pager(Rights::ALL).unwrap().rights(),
        Rights::READ
    );
    assert_eq!(m.memory_object_of_pager(Rights::ALL), None);
    assert_eq!(SlotArray::of_memory_object(0x1000).count, 2);
}

#[test]
fn read_through_role_round_trips_in_a_memory_object() {
    // C15, K78: code 9 in a memory object's four-bit field, read only.
    let mo = Cap::MemoryObject {
        ptr: 0x200,
        rights: Rights::ALL,
        binding: None,
        page: 0,
    };
    let b = mo.as_read_through().unwrap();
    assert_eq!(
        b,
        Cap::MemoryObject {
            ptr: 0x200,
            rights: Rights::READ,
            binding: Some(Binding::ReadThrough),
            page: 0,
        }
    );
    assert!(b.is_binding());
    assert_eq!(b.binding(), Some(Binding::ReadThrough));
    round_trip(b);
    assert_eq!((b.encode()[0] >> 9) & 15, 9);
    // A page, or any right but read alone, is refused.
    let [w0, _] = b.encode();
    assert_eq!(Cap::decode([w0, 1]), None);
    for rights in all_rights() {
        let c = Cap::MemoryObject {
            ptr: 0x200,
            rights,
            binding: Some(Binding::ReadThrough),
            page: 0,
        };
        assert_eq!(c.is_valid(), rights == Rights::READ, "{c:x?}");
    }
    // No other kind takes the role.
    let dev = Cap::DeviceMemory {
        base: 0x1000,
        bits: 12,
        rights: Rights::READ,
        non_cacheable: false,
        pages: 0,
        binding: Some(Binding::ReadThrough),
    };
    assert!(!dev.is_valid());
    let ec = Cap::Eventcount {
        ptr: 0x40,
        rights: Rights::READ,
        binding: Some(Binding::ReadThrough),
        set_bits: 0,
    };
    assert!(!ec.is_valid());
    // A copy of the copy is a plain read-only capability, which the role
    // makes a clone of the clone's copy again.
    let d = kcap::derive::derive(&b, false).unwrap();
    assert_eq!(
        d,
        Cap::MemoryObject {
            ptr: 0x200,
            rights: Rights::READ,
            binding: None,
            page: 0,
        }
    );
    assert_eq!(d.as_read_through(), Some(b));
    // The role needs a memory object with the read right.
    let p = Cap::Pager {
        ptr: 0x200,
        rights: Rights::READ,
    };
    assert_eq!(p.as_read_through(), None);
    assert_eq!(mo.masked(Rights::WRITE).as_read_through(), None);
    assert_eq!(mo.with_binding(Binding::ReadThrough), None);
    assert!(!Binding::ReadThrough.is_thread_role());
    assert_eq!(Binding::ReadThrough.thread_slot(), 0);
}

#[test]
fn jobs_round_trip_and_are_one_object_with_their_job_memory() {
    // C16: a job and its job-memory capability, by the record's address
    // shifted right by 11, in bits 9 to 45.
    for ptr in [0, 1 << 11, TOP - (1 << 11)] {
        for rights in all_rights() {
            let j = Cap::Job { ptr, rights };
            round_trip(j);
            assert_eq!(j.kind(), Kind::Job);
            assert_eq!(j.rights(), rights);
            assert_eq!(j.object(), Some((ptr, 1 << 11)));
        }
        let m = Cap::JobMemory { ptr };
        round_trip(m);
        assert_eq!(m.kind(), Kind::JobMemory);
        assert_eq!(m.rights(), Rights::NONE, "its kind fixes what it allows");
        assert_eq!(m.masked(Rights::NONE), m);
    }
    for bad in [0x400, 0x800 + 8, TOP] {
        assert!(
            !Cap::Job {
                ptr: bad,
                rights: Rights::ALL
            }
            .is_valid(),
            "{bad:#x}"
        );
        assert!(!Cap::JobMemory { ptr: bad }.is_valid(), "{bad:#x}");
    }
    // One object: the same zombie, whichever is last.
    let j = Cap::Job {
        ptr: 0x4000,
        rights: Rights::READ,
    };
    let m = Cap::JobMemory { ptr: 0x4000 };
    let other = Cap::JobMemory { ptr: 0x4800 };
    assert!(j.same_object(&m) && m.same_object(&j) && m.same_object(&m));
    assert!(!j.same_object(&other) && !other.same_object(&j));
    assert!(j.has_slots() && m.has_slots() && !j.has_queue());
    assert_eq!(j.zombie(), m.zombie());
    assert_eq!(
        j.zombie(),
        Some(Cap::Zombie {
            kind: ZombieKind::Job,
            ptr: 0x4000,
            n: JOB_SLOTS + 1,
        })
    );
    assert!(ZombieKind::Job.drains_first() && !ZombieKind::Job.is_queue());
    assert_eq!(
        SlotArray::of(ZombieKind::Job, 0x4000),
        Some(SlotArray::of_job(0x4000))
    );
    assert_eq!(SlotArray::of_job(0x4000).count, 10);
    // Only a job capability with the write right makes a job-memory one.
    assert_eq!(j.job_memory_of(), None);
    assert_eq!(
        Cap::Job {
            ptr: 0x4000,
            rights: Rights::WRITE,
        }
        .job_memory_of(),
        Some(m)
    );
    assert_eq!(m.job_memory_of(), None);
    // Both copy unchanged.
    assert_eq!(derive(&j, false), Ok(j));
    assert_eq!(derive(&m, true), Ok(m));
}

#[test]
fn the_job_zombie_widens_the_kind_field_into_bit_56() {
    for n in [0, JOB_SLOTS, JOB_SLOTS + 1] {
        for ptr in [0, TOP - (1 << 11)] {
            let z = Cap::Zombie {
                kind: ZombieKind::Job,
                ptr,
                n,
            };
            round_trip(z);
            let [w0, _] = z.encode();
            assert_eq!((w0 >> 5) & 7, 0, "code 8's low bits");
            assert_eq!(w0 >> 56, 1, "code 8's high bit");
            assert_eq!(z.object(), Some((ptr, 1 << 11)));
        }
    }
    // Past the drain phase, and misaligned, are refused.
    for z in [
        Cap::Zombie {
            kind: ZombieKind::Job,
            ptr: 0,
            n: JOB_SLOTS + 2,
        },
        Cap::Zombie {
            kind: ZombieKind::Job,
            ptr: 0x400,
            n: 0,
        },
    ] {
        assert!(!z.is_valid());
        assert_eq!(Cap::decode(z.encode()), None, "{z:x?}");
    }
    // The earlier kinds keep bit 56 clear, and codes 10 to 15 name nothing.
    // Code 9 is C20a's device, which needs its size bits.
    let cn = Cap::Zombie {
        kind: ZombieKind::IrqHandler,
        ptr: 0x2000_0080,
        n: 0,
    };
    let [w0, w1] = cn.encode();
    assert_eq!(w0 >> 56, 0);
    for low in 1u64..8 {
        let w = (w0 & !(7 << 5)) | low << 5 | 1 << 56;
        assert_eq!(Cap::decode([w, w1]), None, "code {}", 8 + low);
        if low > 1 {
            assert_eq!(Cap::decode([w | 13 << 8, w1]), None, "code {}", 8 + low);
        }
    }
}

#[test]
fn untyped_capabilities_carry_their_job_and_piece_role() {
    // C16 (K04): a piece of at most 2^26 bytes names its job in word 1,
    // the record's address >> 11 above a 27-bit watermark.
    let jobs = [0, 1 << 11, TOP - (1 << 11)];
    for bits in [12u8, 20, MAX_JOB_PIECE_BITS] {
        for job in jobs {
            for watermark in [0, 1, 1 << bits] {
                for device in [false, true] {
                    let u = Cap::Untyped {
                        base: TOP - (1 << bits),
                        bits,
                        device,
                        watermark,
                        job,
                        piece: None,
                    };
                    round_trip(u);
                    assert_eq!(u.untyped_job(), Some(job));
                    let [_, w1] = u.encode();
                    assert_eq!(w1 >> 27 << 11, job);
                    assert_eq!(w1 & ((1 << 27) - 1), watermark);
                }
            }
        }
    }
    // A larger piece is the root job's: its job field is refused, and its
    // word 1 is its whole watermark.
    let big = Cap::Untyped {
        base: 0,
        bits: MAX_JOB_PIECE_BITS + 1,
        device: false,
        watermark: 1 << (MAX_JOB_PIECE_BITS + 1),
        job: 0,
        piece: None,
    };
    round_trip(big);
    assert_eq!(big.encode()[1], 1 << (MAX_JOB_PIECE_BITS + 1));
    let bits = MAX_JOB_PIECE_BITS + 1;
    let bad = |job, piece, device: bool, bits: u8| Cap::Untyped {
        base: 0,
        bits,
        device,
        watermark: 0,
        job,
        piece,
    };
    for c in [
        // A job on a piece larger than 2^26 bytes.
        bad(1 << 11, None, false, bits),
        // A misaligned job.
        bad(0x400, None, false, 20),
        // An object piece of the root job.
        bad(0, Some(Piece::Reserved), false, 20),
        // An object piece larger than a job's.
        bad(1 << 11, Some(Piece::Borrowed), false, bits),
        // A device piece of RAM, and a RAM piece of device memory.
        bad(1 << 11, Some(Piece::Device), false, 20),
        bad(1 << 11, Some(Piece::Reserved), true, 20),
        bad(1 << 11, Some(Piece::Borrowed), true, 20),
    ] {
        assert!(!c.is_valid(), "{c:x?}");
        // A larger piece's word 1 has no job field, so its encoding may be
        // another, valid, capability; never this one.
        assert_ne!(Cap::decode(c.encode()), Some(c), "{c:x?}");
    }
    // The three roles, in bits 48 to 50; the other values are stray.
    for (role, v) in [
        (Piece::Reserved, 0b001u64),
        (Piece::Borrowed, 0b011),
        (Piece::Device, 0b101),
    ] {
        let p = Cap::piece(1 << 20, 20, 1 << 11, role).unwrap();
        round_trip(p);
        assert_eq!((p.encode()[0] >> 48) & 7, v, "{role:?}");
        let Cap::Untyped {
            watermark,
            piece,
            device,
            job,
            ..
        } = p
        else {
            panic!()
        };
        assert_eq!(watermark, 1 << 20, "a piece is marked full");
        assert_eq!((piece, job), (Some(role), 1 << 11));
        assert_eq!(device, role == Piece::Device);
        // Every role's binding unbinds: a revoke of its giver, or of
        // anything above, may delete it (C16). Only the object pieces'
        // bindings go after their descendants in a revocation.
        assert!(p.is_binding());
        assert_eq!(p.piece_role(), Some(role));
        assert_eq!(p.is_object_piece(), role != Piece::Device);
        // Its copy is a plain untyped capability of the same job.
        let Ok(Cap::Untyped {
            piece: None,
            job: 0x800,
            ..
        }) = derive(&p, false)
        else {
            panic!("{:x?}", derive(&p, false))
        };
        // Setting its watermark keeps the job and the role.
        assert_eq!(p.with_watermark(0).untyped_job(), Some(1 << 11));
        assert_eq!(
            p.with_watermark(0),
            Cap::Untyped {
                base: 1 << 20,
                bits: 20,
                device: role == Piece::Device,
                watermark: 0,
                job: 1 << 11,
                piece: Some(role),
            }
        );
    }
    let [w0, w1] = Cap::piece(1 << 20, 20, 1 << 11, Piece::Reserved)
        .unwrap()
        .encode();
    for v in [0b010u64, 0b100, 0b110, 0b111] {
        let w = (w0 & !(7 << 48)) | v << 48;
        assert_eq!(Cap::decode([w, w1]), None, "role bits {v:#b}");
    }
    assert_eq!(Cap::decode([w0 | 1 << 51, w1]), None, "bit 51 is stray");
    assert_eq!(
        Cap::piece(0, MAX_JOB_PIECE_BITS + 1, 1 << 11, Piece::Reserved),
        None
    );
    assert_eq!(Cap::piece(0, 20, 0, Piece::Reserved), None);
    assert_eq!(Cap::piece(0x1000, 20, 1 << 11, Piece::Reserved), None);
    assert_eq!(Cap::Null.untyped_job(), None);
}

#[test]
fn a_jobs_memory_endpoint_role_fits_only_an_endpoint() {
    let ep = Cap::Endpoint {
        ptr: 0x40,
        rights: Rights::ALL,
        badge: 9,
        binding: None,
    };
    let b = ep.with_binding(Binding::MemoryEndpoint).unwrap();
    assert_eq!(b.binding(), Some(Binding::MemoryEndpoint));
    assert_eq!(derive(&b, false), Ok(ep), "its copy drops the role");
    let mo = Cap::MemoryObject {
        ptr: 0x200,
        rights: Rights::ALL,
        binding: Some(Binding::MemoryEndpoint),
        page: 0,
    };
    assert!(!mo.is_valid());
    assert_eq!(Cap::decode(mo.encode()), None);
    let ec = Cap::Eventcount {
        ptr: 0x40,
        rights: Rights::ALL,
        binding: None,
        set_bits: 0,
    };
    assert_eq!(ec.with_binding(Binding::MemoryEndpoint), None);
}

#[test]
fn the_log_ring_round_trips_with_its_rights_and_is_one_object() {
    // C17a's kind: tag 18 and four bits of rights, and nothing else while
    // it has no badge.
    for rights in all_rights() {
        let c = Cap::LogRing { rights, badge: 0 };
        round_trip(c);
        assert_eq!(c.encode(), [18 | (rights.bits() as u64) << 5, 0]);
        let [w0, w1] = c.encode();
        assert_eq!(Cap::decode([w0 | 1 << 9, w1]), None, "{c:x?}");
        assert_eq!(Cap::decode([w0 | 1 << 63, w1]), None, "{c:x?}");
        assert_eq!(kcap::ops::identify(&c), (Kind::LogRing, rights));
        assert_eq!(c.masked(Rights::READ).rights(), rights.mask(Rights::READ));
        // C19a's badge, the second word, below 2^44; dropping a right
        // keeps it, and identify never tells it.
        for badge in [1, 0x2a, (1 << LOG_BADGE_BITS) - 1] {
            let b = Cap::LogRing { rights, badge };
            round_trip(b);
            assert_eq!(b.encode(), [w0, badge]);
            assert_eq!(kcap::ops::identify(&b), (Kind::LogRing, rights));
            assert_eq!(
                b.masked(Rights::WRITE),
                Cap::LogRing {
                    rights: rights.mask(Rights::WRITE),
                    badge
                }
            );
            assert!(b.same_object(&c) && c.same_object(&b));
            assert_eq!(derive(&b, true), Ok(b));
        }
        for bad in [1 << LOG_BADGE_BITS, 1 << 63, u64::MAX] {
            assert_eq!(Cap::decode([w0, bad]), None, "{c:x?} badged {bad:#x}");
            assert!(!Cap::LogRing { rights, badge: bad }.is_valid());
        }
    }
    let all = Cap::LogRing {
        rights: Rights::ALL,
        badge: 0,
    };
    let read = Cap::LogRing {
        rights: Rights::READ,
        badge: 0,
    };
    // One ring: no memory, no slots, no queue, no zombie, never a binding.
    assert_eq!(all.object(), None);
    assert!(all.same_object(&read) && !all.same_object(&Cap::IrqControl));
    assert!(!all.has_slots() && !all.has_queue() && !all.is_binding());
    assert_eq!(all.zombie(), None);
    // It copies unchanged, with or without children.
    assert_eq!(derive(&read, true), Ok(read));
}

#[test]
fn the_boot_framebuffer_round_trips_with_its_rights_and_is_one_object() {
    // C24's kind: tag 19 and four bits of rights, and nothing else.
    for rights in all_rights() {
        let c = Cap::BootFramebuffer { rights };
        round_trip(c);
        let w0 = 19 | (rights.bits() as u64) << 5;
        assert_eq!(c.encode(), [w0, 0]);
        for bit in 9..64 {
            assert_eq!(Cap::decode([w0 | 1 << bit, 0]), None, "{c:x?} bit {bit}");
        }
        for bit in 0..64 {
            assert_eq!(Cap::decode([w0, 1 << bit]), None, "{c:x?} word 1 {bit}");
        }
        assert!(c.is_valid());
        assert_eq!(
            kcap::ops::identify(&c),
            (Kind::BootFramebuffer, rights),
            "{c:x?}"
        );
        for mask in all_rights() {
            let masked = Cap::BootFramebuffer {
                rights: rights.mask(mask),
            };
            assert_eq!(c.masked(mask), masked);
            // There is one, whatever the rights.
            assert!(c.same_object(&masked) && masked.same_object(&c));
        }
        // It copies unchanged, with or without children.
        assert_eq!(derive(&c, true), Ok(c));
        assert_eq!(derive(&c, false), Ok(c));
        // No memory, no slots, no queue, no zombie, never a binding.
        assert_eq!((c.object(), c.zombie()), (None, None));
        assert!(!c.has_slots() && !c.has_queue() && !c.is_binding());
        let ring = Cap::LogRing { rights, badge: 0 };
        assert!(!c.same_object(&ring) && !ring.same_object(&c));
        assert!(!c.same_object(&Cap::IrqControl));
    }
}

#[test]
fn kind_codes_are_the_tags() {
    // The private ABI's kind codes are the tags (C17a; K75): each kind's
    // code is the tag in its capability's word 0, and a zombie or an
    // empty slot is 0.
    let r = Rights::ALL;
    let caps = [
        Cap::Null,
        Cap::Untyped {
            base: 0,
            bits: 12,
            device: false,
            watermark: 0,
            job: 0,
            piece: None,
        },
        Cap::CNode {
            ptr: 0,
            radix: 1,
            guard_size: 0,
            guard: 0,
        },
        Cap::Frame {
            base: 0,
            size: FrameSize::Small,
            device: false,
            rights: r,
            binding: None,
        },
        Cap::AddressSpace { base: 0, rights: r },
        Cap::Endpoint {
            ptr: 0,
            rights: r,
            badge: 0,
            binding: None,
        },
        Cap::Thread { ptr: 0, rights: r },
        Cap::SchedContext {
            ptr: 0,
            bits: 8,
            binding: None,
        },
        Cap::SchedControl { core: 0 },
        Cap::Reply { ptr: 0, rights: r },
        Cap::Eventcount {
            ptr: 0,
            rights: r,
            binding: None,
            set_bits: 0,
        },
        Cap::WaitSet {
            ptr: 0,
            bits: 7,
            rights: r,
        },
        Cap::MemoryObject {
            ptr: 0,
            rights: r,
            binding: None,
            page: 0,
        },
        Cap::Pager { ptr: 0, rights: r },
        Cap::DeviceMemory {
            base: 0,
            bits: 12,
            rights: r,
            non_cacheable: false,
            pages: 0,
            binding: None,
        },
        Cap::Job { ptr: 0, rights: r },
        Cap::JobMemory { ptr: 0 },
        Cap::LogRing {
            rights: r,
            badge: 0,
        },
        Cap::IrqControl,
        Cap::IrqHandler { ptr: 0 },
        Cap::ItsDevice { ptr: 0, bits: 9 },
        Cap::DeviceControl { first: 0, last: 0 },
        Cap::Device { ptr: 0, bits: 13 },
        Cap::BootFramebuffer { rights: r },
        Cap::Power,
    ];
    let mut codes = Vec::new();
    for c in caps {
        let code = c.kind().code();
        assert_eq!(u64::from(code), c.encode()[0] & 31, "{c:x?}");
        codes.push(code);
    }
    codes.sort_unstable();
    codes.dedup();
    assert_eq!(codes.len(), caps.len(), "two kinds share a code");
    let zombie = Cap::Zombie {
        kind: ZombieKind::Thread,
        ptr: 0,
        n: 0,
    };
    assert_eq!(zombie.kind().code(), 0);
}
