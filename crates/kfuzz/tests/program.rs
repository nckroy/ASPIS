// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The program format: any octets are a program, a program's octets give it
//! back, and no octets can make a call that stops the fuzzer.

mod common;

use aspis_kfuzz::pool::{self, Window};
use aspis_kfuzz::program::{
    Choice, Env, Fill, HEADER_BYTES, MAX_BYTES, MAX_LENT, MAX_RECORDS, OPERANDS, Op, Program,
    RECORD_BYTES, Record, SUPERVISOR, SUPERVISOR_OPS, Stale, VERSION,
};
use aspis_kfuzz::rng::Rng;
use aspis_kfuzz::rows::{self, Class};
use aspis_kfuzz::sandbox::{MAX_EXECUTORS, MAX_STEP_INTERVAL, SOON_US};
use aspis_kfuzz::table::{METHODS, MethodId, Type};
use common::{At, NOW, encoded, noise_bytes, records_mut};

/// Octets that name method `m` in every record, and are noise otherwise.
fn all_calling(rng: &mut Rng, m: MethodId) -> Vec<u8> {
    let mut b = noise_bytes(rng, MAX_BYTES);
    for r in records_mut(&mut b) {
        r[2] = m.get().interface as u8;
        r[3] = m.get().major as u8;
        r[4] = m.get().index as u8;
    }
    b
}

/// Any octets decode, to the same program twice, whose own octets give it
/// back.
#[test]
fn any_octets_are_a_program() {
    let mut rng = Rng::new(1);
    for i in 0..4000u64 {
        // Every length, past the longest program's too.
        let len = match i {
            0..200 => i as usize,
            _ => rng.below(MAX_BYTES as u64 + 300) as usize,
        };
        let b = noise_bytes(&mut rng, len);
        let p = Program::decode(&b);
        assert_eq!(p, Program::decode(&b));
        let records = len.saturating_sub(HEADER_BYTES).div_ceil(RECORD_BYTES);
        assert_eq!(p.records().len(), records.min(MAX_RECORDS));
        let e = encoded(&p);
        assert_eq!(e.len(), p.encoded_len());
        assert_eq!(Program::decode(&e), p);
        assert_eq!(Program::read_exact(&e), Ok(p));
    }
}

/// Nothing a program says makes the decoder or a record's words fail,
/// whatever single octet of a right program changes.
#[test]
fn any_changed_octet_is_a_program() {
    let mut rng = Rng::new(2);
    let mut p = Program::new();
    aspis_kfuzz::generate::generate(2, 0, &mut p);
    let good = encoded(&p);
    for at in 0..good.len().min(40 * RECORD_BYTES) {
        let mut b = good.clone();
        b[at] = rng.word() as u8;
        let q = Program::decode(&b);
        assert_eq!(Program::decode(&encoded(&q)), q);
        // The octets are the program's own, or they are refused: never
        // silently another program's.
        match Program::read_exact(&b) {
            Ok(r) => assert_eq!(encoded(&r), b, "octet {at}"),
            Err(_) => assert_ne!(encoded(&q), b, "octet {at}"),
        }
    }
}

/// A program kept by another build is refused where it means something
/// else now.
#[test]
fn a_stale_program_is_refused() {
    let mut p = Program::new();
    for _ in 0..3 {
        p.push(Record::new(MethodId::named("eventcount", "read").unwrap()));
    }
    let good = encoded(&p);
    assert_eq!(Program::read_exact(&good), Ok(p));
    let with = |at: usize, v: u8| {
        let mut b = good.clone();
        b[at] = v;
        Program::read_exact(&b)
    };
    let second = HEADER_BYTES + RECORD_BYTES;
    assert_eq!(with(0, VERSION + 1), Err(Stale::Version(VERSION + 1)));
    assert_eq!(with(1, 9), Err(Stale::Header));
    assert_eq!(with(7, 1), Err(Stale::Header));
    // A method number and an interface nobody has, and a later major.
    assert_eq!(with(second + 4, 99), Err(Stale::Record(1)));
    assert_eq!(with(second + 2, 0x7f), Err(Stale::Record(1)));
    assert_eq!(with(second + 3, 2), Err(Stale::Record(1)));
    // A word the method hasn't got.
    assert_eq!(with(second + 90, 1), Err(Stale::Record(1)));
    assert_eq!(
        Program::read_exact(&good[..good.len() - 1]),
        Err(Stale::Length(good.len() - 1))
    );
    assert_eq!(Program::read_exact(&[]), Err(Stale::Length(0)));
    let long = vec![VERSION; HEADER_BYTES + (MAX_RECORDS + 1) * RECORD_BYTES];
    assert_eq!(Program::read_exact(&long), Err(Stale::Length(long.len())));
    // Each reads as a sentence.
    assert!(format!("{}", Stale::Record(1)).contains("record 1"));
}

/// Who makes each call, whatever the octets say: a global method's is the
/// supervisor's, a lend may be, and no other is. Executors are among those
/// the header has, and a method with no call yet is never called.
#[test]
fn the_actor_may_make_the_call() {
    let mut rng = Rng::new(3);
    for m in MethodId::all() {
        for _ in 0..4 {
            let p = Program::decode(&all_calling(&mut rng, m));
            assert!((1..=MAX_EXECUTORS).contains(&p.header().executors));
            for r in p.records() {
                let called = r.method().unwrap();
                assert_ne!(rows::class(called), Class::Unbuilt);
                if rows::class(m.get()) != Class::Unbuilt {
                    assert!(std::ptr::eq(called, m.get()));
                }
                match rows::class(called) {
                    Class::Global => assert_eq!(r.actor, SUPERVISOR),
                    _ if rows::is_lending(called) => {}
                    _ => assert_ne!(r.actor, SUPERVISOR, "{r}"),
                }
                assert!(r.actor <= p.header().executors);
                // Only the supervisor has values of its own to give.
                if r.actor != SUPERVISOR {
                    assert!(r.operands.iter().all(|o| o.choice != Choice::Good));
                }
            }
        }
    }
}

/// Every step interval is below the bound, whatever the octets say.
#[test]
fn step_intervals_are_bounded() {
    let m = MethodId::named("thread", "configure_single_stepping").unwrap();
    let mut rng = Rng::new(4);
    let mut seen = 0;
    for _ in 0..200 {
        for r in Program::decode(&all_calling(&mut rng, m)).records() {
            let n = r.words(&At)[0];
            assert!(n < MAX_STEP_INTERVAL, "{r}: {n}");
            seen = seen.max(n);
        }
    }
    assert!(seen > MAX_STEP_INTERVAL / 2, "the bound is reachable");
}

/// Every wait ends: its deadline has passed or is at most 5 ms away, or it
/// has none and the record says so.
#[test]
fn every_wait_ends() {
    let mut rng = Rng::new(5);
    let mut waits = 0;
    for m in MethodId::all() {
        let Some(w) = m.get().words.iter().position(|w| w.ty == Type::Deadline) else {
            continue;
        };
        waits += 1;
        let mut kinds = [false; 3];
        for _ in 0..20 {
            for r in Program::decode(&all_calling(&mut rng, m)).records() {
                let d = r.words(&At)[w];
                assert_eq!(r.waits_for_ever(), d == 0, "{r}");
                match d {
                    0 => kinds[0] = true,
                    1 => kinds[1] = true,
                    _ => {
                        kinds[2] = true;
                        assert!((NOW..=NOW + SOON_US).contains(&d), "{r}: {d}");
                    }
                }
            }
        }
        assert_eq!(kinds, [true; 3], "each way to wait is reachable");
    }
    assert_eq!(waits, 8, "a new call that waits: is it bounded?");
}

/// A lend gives a bounded number of pages to one of the pool's own jobs,
/// and nothing else.
#[test]
fn the_supervisors_lends_are_bounded() {
    let mut rng = Rng::new(6);
    let mut lends = 0;
    for m in MethodId::all().filter(|m| rows::is_lending(m.get())) {
        for _ in 0..20 {
            let mut b = all_calling(&mut rng, m);
            for r in records_mut(&mut b) {
                r[1] = SUPERVISOR;
            }
            for r in Program::decode(&b).records() {
                assert_eq!(r.actor, SUPERVISOR);
                lends += 1;
                let m = r.method().unwrap();
                let operand = |n| &r.operands[m.operand_of(n).unwrap()];
                assert!(operand("amount").raw <= MAX_LENT);
                assert_eq!(operand("unit").raw, 0, "pages");
                let taking = m.name == "take_back";
                assert_eq!(r.operands[0].choice == Choice::Good, !taking);
                // The borrower: the target of a take-back, and the word
                // called target of a lend.
                let borrower = if taking { 0 } else { 1 };
                assert_eq!(r.operands[borrower].choice, Choice::Seed);
                if !taking {
                    assert_eq!(operand("destination").raw, 0);
                }
            }
        }
    }
    assert!(lends > 1000);
}

/// The supervisor's own operations take no operands.
#[test]
fn an_interrupt_is_the_supervisors() {
    let mut rng = Rng::new(7);
    let mut b = noise_bytes(&mut rng, MAX_BYTES);
    for (i, r) in records_mut(&mut b).iter_mut().enumerate() {
        r[2] = SUPERVISOR_OPS;
        r[4] = i as u8;
    }
    let p = Program::decode(&b);
    for (i, r) in p.records().iter().enumerate() {
        assert_eq!(
            r.op,
            if i % 2 == 0 {
                Op::RaiseSpi
            } else {
                Op::RaiseMsi
            }
        );
        assert_eq!(r.actor, SUPERVISOR);
        assert_eq!(r.words(&At), [0; 7]);
        assert_eq!(r.method(), None);
    }
    assert_eq!(Program::decode(&encoded(&p)), p);
}

/// Each choice gives the address or the number it names.
#[test]
fn operands_resolve() {
    let mut r = Record::new(MethodId::named("cnode", "mint").unwrap());
    let o = |choice, pick, raw| aspis_kfuzz::program::Operand { choice, pick, raw };
    r.operands = [
        o(Choice::PoolCnode, 0, 0),
        o(Choice::Made, 7, 2),
        o(Choice::Raw, 0, 99),
        o(Choice::Seed, pool::Seed::Reply as u8, 0),
        o(Choice::Run, 3, 1),
        o(Choice::Page, Window::Code as u8, 0x24),
        o(Choice::Soon, 0, 10),
        o(Choice::Past, 0, 0),
    ];
    assert_eq!(r.target(&At), pool::POOL_CNODE);
    assert_eq!(
        r.words(&At),
        [
            pool::made(7, 2),
            99,
            pool::Seed::Reply.slot(),
            pool::window(3, 1),
            At.page(Window::Code, 0x24),
            NOW + 10,
            1,
        ]
    );
}

/// The pool's parts don't overlap, and leave slot 0 empty.
#[test]
fn the_pools_slots_are_apart() {
    let mut used = vec![false; pool::SLOTS as usize];
    used[0] = true;
    let seeds = pool::Seed::ALL.iter().map(|s| s.slot());
    let made = (0..MAX_RECORDS as u8).flat_map(|id| (0..pool::PER_RECORD).map(move |k| (id, k)));
    let runs = (0..pool::WINDOWS as u8).flat_map(|w| (0..pool::PER_WINDOW).map(move |k| (w, k)));
    for s in seeds
        .chain(made.map(|(id, k)| pool::made(id, k)))
        .chain(runs.map(|(w, k)| pool::window(w, k)))
    {
        assert!(!std::mem::replace(&mut used[s as usize], true), "slot {s}");
    }
}

/// Every record prints as one line that names its method and each operand.
#[test]
fn every_record_dumps() {
    let mut rng = Rng::new(8);
    let mut named = vec![false; METHODS.len()];
    for m in MethodId::all() {
        let p = Program::decode(&all_calling(&mut rng, m));
        let text = p.to_string();
        assert!(text.is_ascii());
        assert_eq!(text.lines().count(), 1 + p.records().len());
        for (line, r) in text.lines().skip(1).zip(p.records()) {
            let m = r.method().unwrap();
            assert!(line.contains(&format!(" {}/{}(", m.interface_name, m.name)));
            assert_eq!(line.contains("(on "), !m.is_static, "{line}");
            for (name, _) in (1..OPERANDS).filter_map(|i| m.operand(i)) {
                assert!(line.contains(&format!("{name} ")), "{line}: no {name}");
            }
            assert_eq!(line.contains(" buffer "), r.fill != Fill::Stale);
            let Op::Call(id) = r.op else { unreachable!() };
            named[id.place()] = true;
        }
    }
    for (m, n) in METHODS.iter().zip(named) {
        assert_eq!(n, rows::class(m) != Class::Unbuilt, "{}", m.name);
    }
}
