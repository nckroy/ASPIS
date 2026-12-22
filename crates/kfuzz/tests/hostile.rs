// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A global call that a program makes is always refused: exactly one operand
//! isn't the supervisor's own, and the kernel's own checks refuse what it
//! holds. Were one legal, a program could take the supervisor's interrupt,
//! or give away its memory.

mod common;

use aspis_kfuzz::hostile::{Break, Own, breaks};
use aspis_kfuzz::pool::Window;
use aspis_kfuzz::program::{Choice, Env, MAX_BYTES, Program, Record, SUPERVISOR};
use aspis_kfuzz::rng::Rng;
use aspis_kfuzz::rows::{self, Class};
use aspis_kfuzz::table::{METHODS, Method, MethodId, Type, kind};
use common::{noise_bytes, records_mut};

/// The supervisor, with a legal value for each number and a mark for each
/// slot.
struct Supervisor;
const GOOD_SLOT: u64 = 0x600d;
const OWN: u64 = 0xbad0;

impl Env for Supervisor {
    fn page(&self, _: Window, _: u64) -> u64 {
        panic!("a global call aims at no window")
    }

    fn deadline(&self, _: u64) -> u64 {
        panic!("a global call doesn't wait")
    }

    fn own(&self, o: Own) -> u64 {
        OWN + o as u64
    }

    fn good(&self, m: &Method, i: usize) -> u64 {
        let (name, ty) = m.operand(i).unwrap();
        if matches!(ty, Type::Slot { .. }) || name == "destination" {
            return GOOD_SLOT;
        }
        match (m.name, name) {
            ("make_device_memory", "size_bits") => 12,
            ("map", "address") => 0x40_0000,
            ("map", "pages") => 1,
            ("map", "offset") => 0,
            ("map", "rights") => 3,
            ("map", "fetch_timeout") => 0,
            ("get", "intid") => 40,
            ("get", "mode") => 0x100,
            ("msi_alloc", "requester") => 8,
            ("msi_alloc", "count") => 1 << 32 | 1,
            ("make_device", "requester") => 8,
            ("make_device", "bits") => 15,
            ("narrow", "first" | "last") => 8,
            ("system_off" | "system_reset", "reason") => 0,
            _ => panic!("{}: {name}: a new operand?", m.name),
        }
    }
}

/// Whether the kernel refuses this call for what it says of the numbers,
/// whatever the capabilities are.
fn numbers_refused(m: &Method, w: &[u64; 7]) -> bool {
    use kirq::handler::Reserved;
    match m.name {
        "make_device_memory" => {
            let i = m.operand_of("size_bits").unwrap() - 1;
            // An untyped of the whole physical space, so only the number
            // itself can be wrong.
            kvm::args::device_object(w[i], 48).is_err()
        }
        "map" => {
            // `space` is the first word.
            let [_, va, offset, pages, rights, timeout, _] = *w;
            kvm::args::address_range(va, pages).is_err()
                || kvm::args::object_range(offset, pages, 1 << 36).is_err()
                || kvm::args::map_rights(rights).is_err()
                || kvm::args::fetch_timeout(timeout).is_err()
        }
        "get" => match kirq::abi::decode_get(w[0], w[1]) {
            Err(_) => true,
            Ok(a) => Reserved {
                lines: 1020,
                v2m: &[],
                uart: None,
            }
            .is_reserved(a.intid),
        },
        "msi_alloc" => kirq::abi::decode_msi_alloc(w[0], w[1]).is_err(),
        // `kernel/src/smmu/syscall.rs`: a requester of 32 bits, a size of 8.
        "make_device" => {
            u32::try_from(w[0]).is_err()
                || !u8::try_from(w[2]).is_ok_and(|b| kvm::dma::bits_fit(b, false))
        }
        "narrow" => {
            let (first, last) = (u32::try_from(w[0]), u32::try_from(w[1]));
            !matches!((first, last), (Ok(f), Ok(l)) if f <= l)
        }
        // `kernel/src/power.rs`: a reason of 32 bits. No break is of it.
        "system_off" | "system_reset" => u32::try_from(w[0]).is_err(),
        "give_device" | "give_root" | "its_setup" | "setup" | "claim" | "retire" => false,
        n => panic!("{n} is a new global method"),
    }
}

/// Why the capability in `o`, at operand `i`, is refused.
fn slot_refused(m: &Method, i: usize, o: Own) -> bool {
    let (name, ty) = m.operand(i).unwrap();
    match ty {
        // It must be empty, and no slot of these is.
        _ if name == "destination" => true,
        Type::Slot { kind, .. } if o.kind() != kind => true,
        // RAM where a device's memory goes, a job that isn't the root, and
        // a page for the SMMU's tables.
        Type::Slot { kind, .. } => matches!(
            (m.name, name, kind),
            ("make_device_memory", "target", kind::UNTYPED)
                | ("give_device", "device", kind::UNTYPED)
                | ("give_root", "target", kind::JOB)
                | ("setup", "memory", kind::UNTYPED)
        ),
        _ => false,
    }
}

fn check(r: &Record) {
    let m = r.method().unwrap();
    assert_eq!(r.actor, SUPERVISOR);
    let used = || (0..8).filter(|i| m.operand(*i).is_some());
    let wrong: Vec<_> = used()
        .filter(|i| r.operands[*i].choice != Choice::Good)
        .collect();
    let [i] = wrong[..] else {
        panic!("{r}: {} operands are wrong, not one", wrong.len());
    };
    let o = r.operands[i];
    match o.choice {
        Choice::Own => assert!(slot_refused(m, i, Own::ALL[o.pick as usize]), "{r}"),
        Choice::Raw => assert!(numbers_refused(m, &r.words(&Supervisor)), "{r}"),
        c => panic!("{r}: {c:?} is the pool's, which a program can change"),
    }
}

/// The supervisor's values above are ones the kernel takes, or a refusal
/// would prove nothing.
#[test]
fn the_good_values_are_good() {
    for m in METHODS.iter().filter(|m| rows::class(m) == Class::Global) {
        let w = core::array::from_fn(|i| match m.operand(i + 1) {
            Some(_) => Supervisor.good(m, i + 1),
            None => 0,
        });
        assert!(!numbers_refused(m, &w), "{}", m.name);
    }
}

/// Every global method has breaks, each names an operand it has, and no
/// other method has any.
#[test]
fn every_global_method_has_breaks() {
    for m in METHODS {
        let b = breaks(m);
        assert_eq!(!b.is_empty(), rows::class(m) == Class::Global, "{}", m.name);
        for (name, b) in b {
            assert!(m.operand_of(name).is_some(), "{}: no {name}", m.name);
            if let Break::Outside(lo, hi) = b {
                assert!(lo <= hi);
            }
        }
    }
}

/// Whatever the octets, the call has exactly one thing wrong and the kernel
/// refuses it. Each break is reached with many words.
#[test]
fn a_hostile_global_call_always_has_something_wrong() {
    let mut rng = Rng::new(9);
    let mut checked = 0;
    for m in MethodId::all().filter(|m| rows::class(m.get()) == Class::Global) {
        let mut reached = vec![0; breaks(m.get()).len()];
        for _ in 0..200 {
            let mut b = noise_bytes(&mut rng, MAX_BYTES);
            for r in records_mut(&mut b) {
                r[2] = m.get().interface as u8;
                r[3] = m.get().major as u8;
                r[4] = m.get().index as u8;
                // Small words and limits too, not only noise.
                for w in r[32..].as_chunks_mut::<8>().0 {
                    *w = aspis_kfuzz::rng::interesting(&mut rng).to_le_bytes();
                }
            }
            for r in Program::decode(&b).records() {
                check(r);
                reached[r.fill_seed as usize] += 1;
                checked += 1;
            }
        }
        assert!(reached.iter().all(|n| *n > 100), "{reached:?}");
    }
    assert_eq!(checked, 15 * 200 * 64);
}

/// The generator's are too.
#[test]
fn generated_global_calls_are_refused() {
    let mut p = Program::new();
    let mut n = 0;
    for i in 0..2000 {
        aspis_kfuzz::generate::generate(9, i, &mut p);
        for r in p.records() {
            if r.method().is_some_and(|m| rows::class(m) == Class::Global) {
                check(r);
                n += 1;
            }
        }
    }
    assert!(n > 2000, "{n}");
}
