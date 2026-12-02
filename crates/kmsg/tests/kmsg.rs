// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The kernel's messages follow their IDL (C15, C16; ADR 0056, rule 3;
//! ADR 0058, rule 6; ADR 0064, rule 9): each fault, page request and
//! memory request the encoders write decodes
//! with the generated decoders, matches the generated grammar of its
//! method's request, and carries the kernel's header.

use std::fs;
use std::path::{Path, PathBuf};

use abnf::{Grammar, Kind, LoadOptions};
use aspis_interfaces::aspis::kernel::fault::v1 as fault_v1;
use kmsg::{
    Access, CapProblem, DeadlineCause, DebugEvent, Fault, HEADER, Key, MAX_LEN, MemoryCause,
    MemoryNeed, MemoryRequest, MemoryUse, PageRequest, Site,
};

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// A generated wire grammar, loaded strictly, with `; uses:` names from
/// `grammars/`, as the catalog loads a publisher's.
fn grammar(rel: &str) -> Grammar {
    let path = repo().join(rel);
    let text = fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let mut shared = |name: &str| fs::read(repo().join(format!("grammars/{name}.abnf"))).ok();
    let opts = LoadOptions {
        kind: Kind::Strict,
        ..LoadOptions::default()
    };
    Grammar::load("v1.0", &text, &mut shared, &opts)
        .unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// Whether `body` matches the request rule of `method` in `g`.
fn matches(g: &Grammar, method: &str, body: &[u8]) -> bool {
    let rule = format!("m-{}--req", method.replace('_', "-"));
    let r = g.rule(&rule).unwrap_or_else(|| panic!("no rule {rule}"));
    g.matches_constrained(r, body, &abnf::Context::default())
        .unwrap_or_else(|e| panic!("{rule}: {e:?}"))
}

/// A key of some pager's interface.
fn pager_key(code: u16) -> Key {
    let mut interface = [0u8; 32];
    interface[0] = 0x5a;
    interface[31] = 7;
    Key {
        interface,
        major: 3,
        code,
    }
}

/// One of every fault kind, at extreme values, with each one's method name.
fn every_fault() -> Vec<(&'static str, Fault)> {
    vec![
        (
            "capability",
            Fault::Capability {
                address: u64::MAX,
                problem: CapProblem::MissingRight,
            },
        ),
        (
            "unmapped",
            Fault::Unmapped {
                address: 0xdead_0000,
                access: Access::Write,
            },
        ),
        (
            "page_unavailable",
            Fault::PageUnavailable {
                address: 0x40_1000,
                badge: u64::MAX,
                key: pager_key(u16::MAX),
            },
        ),
        (
            "page_unavailable",
            Fault::PageUnavailable {
                address: 0,
                badge: 1,
                key: Key::ORIGINAL_DESTROYED,
            },
        ),
        (
            "page_deadline",
            Fault::PageDeadline {
                address: 0x7000,
                badge: 9,
                cause: DeadlineCause::Canceled,
            },
        ),
        (
            "memory",
            Fault::Memory {
                address: 0x8000,
                need: MemoryNeed::KernelMemory,
                cause: MemoryCause::NoRequest,
            },
        ),
        (
            "user_exception",
            Fault::UserException {
                class: 0x3f,
                iss: 0x1ff_ffff,
            },
        ),
        ("unknown_syscall", Fault::UnknownSyscall { number: 0xffff }),
        (
            "timeout",
            Fault::Timeout {
                badge: 0xbad,
                used: u64::MAX,
            },
        ),
        ("context_withdrawn", Fault::ContextWithdrawn { badge: 0 }),
        (
            "debug",
            Fault::Debug {
                event: DebugEvent::Breakpoint,
                address: 0x40_0000,
            },
        ),
    ]
}

/// A data abort with FnV clear, so `FAR_EL1` is defined.
const DABT: u64 = 0x24 << 26 | 0x47;
/// An undefined instruction: `FAR_EL1` is UNKNOWN.
const UNDEF: u64 = 0;

#[test]
fn fault_messages_follow_the_idl() {
    for (name, f) in every_fault() {
        for site in [
            Site::new(0x40_1000, DABT, 0xdead_0000),
            Site::new(u64::MAX, UNDEF, 0xdead_0000),
        ] {
            let mut out = [0u8; MAX_LEN];
            let n = kmsg::fault(&site, &f, &mut out);
            assert!(n > HEADER && n <= MAX_LEN, "{name}: {n} octets");
            assert_eq!(kmsg::method_of(&out[..n]), Some(f.method()), "{name}");
            // The generated decoders read back what was written.
            assert_eq!(kmsg::decode_fault(&out[..n]), Some((site, f)), "{name}");
            // The method number is the generated one for its name.
            let methods = fault_v1::META.methods;
            let m = methods.iter().find(|m| m.number == f.method()).unwrap();
            assert_eq!(m.name, name);
            assert!(
                n - HEADER <= m.request.max as usize,
                "{name}: past its maximum"
            );
        }
    }
}

#[test]
fn fault_messages_match_the_grammar() {
    let g = grammar("interfaces/aspis/kernel/fault/v1.0.abnf");
    for (name, f) in every_fault() {
        for site in [Site::new(1, DABT, 0x1000), Site::new(2, UNDEF, 0x1000)] {
            let mut out = [0u8; MAX_LEN];
            let n = kmsg::fault(&site, &f, &mut out);
            assert!(matches(&g, name, &out[HEADER..n]), "{name} {site:?}");
            // One octet less doesn't match: the length is exact.
            assert!(!matches(&g, name, &out[HEADER..n - 1]), "{name}");
        }
    }
}

#[test]
fn far_is_absent_when_undefined() {
    // Only an abort with FnV clear, a PC alignment fault and a watchpoint
    // define FAR_EL1 (K49).
    assert_eq!(Site::new(1, DABT, 0x1234).far, Some(0x1234));
    assert_eq!(Site::new(1, 0x20 << 26, 0x1234).far, Some(0x1234));
    assert_eq!(Site::new(1, DABT | 1 << 10, 0x1234).far, None, "FnV set");
    assert_eq!(Site::new(1, 0x22 << 26, 0x1234).far, Some(0x1234));
    assert_eq!(Site::new(1, 0x34 << 26, 0x1234).far, Some(0x1234));
    for ec in [0u64, 0x15, 0x3c, 0x26, 0x25] {
        assert_eq!(Site::new(1, ec << 26, 0x1234).far, None, "EC {ec:#x}");
    }
    // Absent, it costs the presence octet alone: the stale address never
    // reaches the handler.
    let f = Fault::UserException { class: 0, iss: 0 };
    let mut with = [0u8; MAX_LEN];
    let mut without = [0u8; MAX_LEN];
    let a = kmsg::fault(&Site::new(1, DABT, 0xdead_beef), &f, &mut with);
    let b = kmsg::fault(&Site::new(1, UNDEF, 0xdead_beef), &f, &mut without);
    assert_eq!(a, b + 8);
    assert!(
        !without[..b]
            .windows(4)
            .any(|w| w == [0xde, 0xad, 0xbe, 0xef])
    );
}

#[test]
fn page_request_follows_the_idl() {
    let g = grammar("interfaces/aspis/kernel/pager/v1.0.abnf");
    for p in [
        PageRequest {
            offset: 0,
            length: 1,
            access: Access::Read,
        },
        PageRequest {
            offset: (1u64 << 36) * 4096 - 4096,
            length: kmsg::MAX_SUGGESTED,
            access: Access::Execute,
        },
    ] {
        let mut out = [0u8; MAX_LEN];
        let n = kmsg::page_request(&p, &mut out);
        assert_eq!(kmsg::decode_page_request(&out[..n]), Some(p));
        assert!(matches(&g, "page_request", &out[HEADER..n]));
        assert_eq!(kmsg::method_of(&out[..n]), Some(1));
        // A page request's body doesn't decode as method 1 of the faults.
        assert_eq!(kmsg::decode_fault(&out[..n]), None);
    }
    assert_eq!(kmsg::MAX_SUGGESTED, 64);
}

#[test]
fn memory_request_follows_the_idl() {
    let g = grammar("interfaces/aspis/kernel/memory_request/v1.0.abnf");
    for r in [
        MemoryRequest {
            seq: 1,
            pages: 1,
            usage: MemoryUse::Frame,
            limit_badge: 0,
            limit_up: kmsg::NO_LIMIT,
        },
        MemoryRequest {
            seq: u32::MAX,
            pages: 3,
            usage: MemoryUse::Table,
            limit_badge: u64::MAX,
            limit_up: 0,
        },
        MemoryRequest {
            seq: 0x8000_0001,
            pages: u32::MAX,
            usage: MemoryUse::KernelRecord,
            limit_badge: 0xb0b,
            limit_up: 32,
        },
    ] {
        let mut out = [0u8; MAX_LEN];
        let n = kmsg::memory_request(&r, &mut out);
        assert_eq!(kmsg::decode_memory_request(&out[..n]), Some(r));
        assert!(matches(&g, "memory_request", &out[HEADER..n]));
        assert_eq!(kmsg::method_of(&out[..n]), Some(1));
        // A memory request's body doesn't decode as method 1 of the
        // faults. The interface is the endpoint's, not the message's.
        assert_eq!(kmsg::decode_fault(&out[..n]), None);
    }
    // A use the kernel doesn't send is refused.
    let mut out = [0u8; MAX_LEN];
    let n = kmsg::memory_request(
        &MemoryRequest {
            seq: 1,
            pages: 1,
            usage: MemoryUse::Frame,
            limit_badge: 0,
            limit_up: 0,
        },
        &mut out,
    );
    out[HEADER + 8] = 4;
    assert_eq!(kmsg::decode_memory_request(&out[..n]), None);
    assert_eq!(kmsg::NO_LIMIT, 255);
}

#[test]
fn header_is_the_kernels() {
    let f = Fault::Unmapped {
        address: 0x1000,
        access: Access::Read,
    };
    let mut out = [0xffu8; MAX_LEN];
    let n = kmsg::fault(&Site::new(0, DABT, 0x1000), &f, &mut out);
    // Octet 0 the version, 1 the type, 2-3 the flags, 4-5 the method, 6
    // the header's words, 7 reserved; then a deadline of 0 and an all-zero
    // request ID.
    assert_eq!(&out[..8], &[1, 1, 0, 0, 0, 2, 4, 0]);
    assert!(out[8..HEADER].iter().all(|&b| b == 0));
    assert_eq!(
        kmsg::word0(2),
        u64::from_be_bytes(out[..8].try_into().unwrap())
    );
    let regs = kmsg::register_words(&out);
    assert_eq!(regs, [kmsg::word0(2), 0, 0, 0]);
    // A header another sender could write isn't the kernel's.
    for (i, v) in [(1usize, 2u8), (3, 1), (6, 5), (8, 1), (31, 1)] {
        let mut m = out;
        m[i] = v;
        assert_eq!(kmsg::method_of(&m[..n]), None, "octet {i}");
        assert_eq!(kmsg::decode_fault(&m[..n]), None, "octet {i}");
    }
}

#[test]
fn key_codes_are_nonzero() {
    // The kernel's keys are errors of aspis.kernel.fault/1, with the
    // generated codes.
    use fault_v1::errors::Error;
    let od = Error::OriginalDestroyed(fault_v1::errors::detail::OriginalDestroyed {
        unknown_: Default::default(),
    });
    let np = Error::NoPager(fault_v1::errors::detail::NoPager {
        unknown_: Default::default(),
    });
    assert_eq!(od.code(), Key::ORIGINAL_DESTROYED.code);
    assert_eq!(np.code(), Key::NO_PAGER.code);
    assert!(Key::ORIGINAL_DESTROYED.is_kernels() && Key::NO_PAGER.is_kernels());
    assert!(!pager_key(1).is_kernels());
    assert_eq!(Key::NO_PAGER.interface, fault_v1::ID);
    // The wire form round-trips; a code of 0 is no key.
    let k = pager_key(0x1234);
    let o = k.to_octets();
    assert_eq!(&o[32..], &[0, 3, 0x12, 0x34]);
    assert_eq!(Key::from_octets(&o), Some(k));
    let mut z = o;
    z[34] = 0;
    z[35] = 0;
    assert_eq!(Key::from_octets(&z), None);
    // A key with code 0 can't be encoded: the message is the header
    // alone, which no handler decodes as a fault.
    let mut out = [0u8; MAX_LEN];
    let n = kmsg::fault(
        &Site::new(0, 0, 0),
        &Fault::PageUnavailable {
            address: 0,
            badge: 0,
            key: Key {
                code: 0,
                ..pager_key(1)
            },
        },
        &mut out,
    );
    assert_eq!(n, HEADER);
    assert_eq!(kmsg::decode_fault(&out[..n]), None);
}

#[test]
fn syndrome_helpers_decode_the_fields() {
    assert_eq!(kmsg::exception_class(0x24 << 26 | 0x47), 0x24);
    assert_eq!(kmsg::iss(u64::MAX), 0x1ff_ffff);
    assert_eq!(kmsg::access_of(0x20 << 26), Access::Execute);
    assert_eq!(kmsg::access_of(0x24 << 26 | 1 << 6), Access::Write);
    assert_eq!(kmsg::access_of(0x24 << 26), Access::Read);
    // A cache maintenance instruction's abort sets WnR, but reads.
    assert_eq!(kmsg::access_of(0x24 << 26 | 1 << 8 | 1 << 6), Access::Read);
    // ISS2 (bits 55:32) isn't part of the class.
    const ISS2: u64 = 1 << 32;
    assert_eq!(kmsg::exception_class(ISS2 | 0x24 << 26), 0x24);
    assert_eq!(kmsg::access_of(ISS2 | 0x20 << 26), Access::Execute);
    assert!(kmsg::far_defined(ISS2 | 0x24 << 26));
    assert!(kmsg::far_defined(ISS2 | 0x20 << 26));
    assert!(!kmsg::far_defined(ISS2 | 0x24 << 26 | 1 << 10));
}
