// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The generator: the same program from the same numbers, every call
//! reached, mostly right operands, and IPC buffers that the kernel's own
//! codecs read.

mod common;

use std::collections::{BTreeMap, BTreeSet};

use aspis_interfaces::aspis::kernel as api;
use aspis_kfuzz::fill::fill;
use aspis_kfuzz::generate::{FLAG_IN, SUPERVISOR_IN, generate};
use aspis_kfuzz::pool::{self, Seed};
use aspis_kfuzz::program::{
    Choice, Fill, Flags, MAX_RECORDS, Mode, Op, Program, Record, SUPERVISOR,
};
use aspis_kfuzz::rows::{self, Class};
use aspis_kfuzz::table::{METHODS, MethodId, Type};
use common::{At, encoded};
use idl_rt::kernel::{Bounded, Bytes, Text, Words, buffer, decode_span};

fn programs(seed: u64, n: u64) -> impl Iterator<Item = Program> {
    (0..n).map(move |i| {
        let mut p = Program::new();
        generate(seed, i, &mut p);
        p
    })
}

/// Two numbers give one program, whatever was in its place before, and it
/// is in its normal form.
#[test]
fn the_same_numbers_give_the_same_program() {
    let mut again = Program::new();
    let mut all = BTreeSet::new();
    for seed in [0, 1, u64::MAX] {
        for (i, p) in programs(seed, 300).enumerate() {
            generate(seed, i as u64, &mut again);
            assert_eq!(p, again);
            let e = encoded(&p);
            assert_eq!(Program::read_exact(&e), Ok(p));
            assert!((1..=MAX_RECORDS).contains(&p.records().len()));
            for (k, r) in p.records().iter().enumerate() {
                assert_eq!(r.id as usize, k);
            }
            assert!(all.insert(e), "two indexes gave one program");
        }
    }
}

/// FNV-1a, for a value to compare.
fn hash(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325, |h, b| {
        (h ^ u64::from(*b)).wrapping_mul(0x100_0000_01b3)
    })
}

const GOLDEN_SEED: u64 = 0xa5b1;
const GOLDEN_INDEX: u64 = 28;
const GOLDEN: &str = "\
2 executors, 2 victims (bad-calls, bad-calls), victim seed 0xf5ce2c810cdfe857
r0 x2 endpoint/send(on endpoint-fault, msg_info 0x10035b, deadline never) buffer typed 0xc08e936ba849aa10
r1 supervisor interrupt_control/msi_alloc(on own-eventcount, requester good, count good, table good, destination good) must be refused
r2 x2 job/list_children(on job-child, cursor 0, children run 4.0) buffer one-wrong 0xaabe7b394b6544a3
r3 x2 thread/set_watchpoint(on victim-0, number 1, address data+0xc9a0, size 2, access both)
r4 supervisor job_memory/lend(on good, target job, unit pages, amount 31, destination 0)
r5 supervisor job/lend_memory(on good, target job-memory, unit pages, amount 54, destination 0)
r6 x1 eventcount/wait(on eventcount-waited, target 0, deadline past)
r7 x2 interrupt_handler/ack(on interrupt-spi)
r8 x2 job/list_children(on run 4.1, cursor 0, children 0) buffer typed 0xf92c292a343becc7
r9 x1 untyped/make_pager(on untyped, endpoint endpoint-memory, pages 9, fetch_timeout 0x9d72e, flags 0, destination r9.0)
r10 x1 eventcount/advance(on 65)
r11 x2 untyped/retype(on untyped-other, type untyped, size_bits 13, root pool, node_index 0, node_depth 0x5fe5612972a73a0, offset r11.0, count 4)
r12 supervisor job_memory/take_back(on job-memory, unit pages, amount 8)
r13 x1 cnode/move(on cnode-full, index r13.0, depth 10, source_cnode pool, source_index r11.0, source_depth 10)
r14 x1 device/map(on device, memory memory, io_address 0x104000, offset 11, pages 3, access 3)
";
const GOLDEN_HASH: u64 = 0x1b79_7429_40e4_7fa3;

/// A golden seed gives a golden program. A finding's report holds a seed
/// and an index, so a change here means that older reports no longer give
/// the programs they were about. When the change is meant, such as a new
/// row, copy what the failure prints.
#[test]
fn a_golden_seed_gives_a_golden_program() {
    let mut p = Program::new();
    generate(GOLDEN_SEED, GOLDEN_INDEX, &mut p);
    let text = p.to_string();
    assert!(text == GOLDEN, "GOLDEN should be:\n{text}");
    // Full programs too, in a number.
    let h = programs(GOLDEN_SEED, 64).fold(0, |h, p| h ^ hash(&encoded(&p)).rotate_left(1));
    assert_eq!(h, GOLDEN_HASH, "GOLDEN_HASH should be {h:#x}");
}

/// Every call is made, by its weight, with right operands and wrong ones.
/// Every seed is named, every way of choosing is used, and every mode, flag
/// and fill comes up.
#[test]
fn every_call_comes_up() {
    let mut calls = vec![0u64; METHODS.len()];
    let mut seeds = BTreeSet::new();
    let mut choices = BTreeSet::new();
    let (mut modes, mut flags) = (BTreeSet::new(), [0u64; 2]);
    let (mut interrupts, mut supervised, mut all) = (0, 0, 0);
    const PROGRAMS: u64 = 1500;
    for p in programs(3, PROGRAMS) {
        let h = p.header();
        modes.extend(h.modes.map(|m| m as u8));
        for (n, (f, _)) in flags.iter_mut().zip(Flags::ALL) {
            *n += u64::from(h.flags.has(f));
        }
        for r in p.records() {
            all += 1;
            supervised += u64::from(r.actor == SUPERVISOR);
            match r.op {
                Op::Call(m) => calls[m.place()] += 1,
                _ => interrupts += 1,
            }
            for o in r.operands {
                choices.insert(o.choice as u8);
                if o.choice == Choice::Seed {
                    seeds.insert(o.pick);
                }
            }
        }
    }
    let total: u64 = rows::ROWS.iter().map(|r| u64::from(r.weight)).sum();
    for (m, n) in METHODS.iter().zip(&calls) {
        let row = rows::of(m).unwrap();
        let least = match row.class {
            Class::Unbuilt => 0,
            Class::Global => 200,
            _ if row.late => all * u64::from(row.weight) / total / 8,
            _ => all * u64::from(row.weight) / total / 2,
        };
        let at = format!("{}/{}", m.interface_name, m.name);
        assert!(
            *n >= least.max(u64::from(row.class != Class::Unbuilt)),
            "{at}: {n} of {least}"
        );
        assert!(row.class != Class::Unbuilt || *n == 0, "{at}: {n}");
    }
    assert_eq!(seeds.len(), Seed::ALL.len());
    assert_eq!(choices.len(), Choice::ALL.len());
    assert_eq!(modes.len(), Mode::ALL.len());
    assert!(interrupts > 100);
    // Within a fifth of the odds they are written with.
    let near = |n: u64, of: u64| (of * 4 / 5..of * 6 / 5).contains(&n);
    assert!(
        near(supervised, all / SUPERVISOR_IN),
        "{supervised} of {all}"
    );
    for n in flags {
        assert!(near(n, PROGRAMS / FLAG_IN), "{n}");
    }
}

/// What an operand's slot holds if the program so far did what it was
/// written to.
fn holds(made: &BTreeMap<u64, u16>, o: &aspis_kfuzz::program::Operand) -> Option<u16> {
    match o.choice {
        Choice::Seed => Some(Seed::ALL[o.pick as usize].kind()),
        Choice::Made => made.get(&pool::made(o.pick, o.raw)).copied(),
        Choice::PoolCnode => Some(aspis_kfuzz::table::kind::CNODE),
        _ => None,
    }
}

/// Most records name a capability of the kind they need, some of them one
/// that an earlier record made; and some name a wrong one. Random words
/// alone would never get past the first check.
#[test]
fn most_operands_are_of_the_right_kind() {
    let (mut right, mut wrong, mut of_made) = (0u64, 0u64, 0u64);
    for p in programs(4, 1000) {
        let mut made = BTreeMap::new();
        for r in p.records().iter().filter(|r| r.actor != SUPERVISOR) {
            let m = r.method().unwrap();
            let mut ok = true;
            for (i, o) in r.operands.iter().enumerate() {
                let Some((_, Type::Slot { kind, optional, .. })) = m.operand(i) else {
                    continue;
                };
                let none = optional && o.raw == 0 && o.choice == Choice::Raw;
                let listed = o.choice == Choice::Run;
                let fits = holds(&made, o) == Some(kind);
                of_made += u64::from(fits && o.choice == Choice::Made);
                ok &= fits || none || listed;
            }
            if ok {
                right += 1;
            } else {
                wrong += 1;
            }
            if m.name == "retype" {
                for k in 0..r.operands[6].raw.min(pool::PER_RECORD) {
                    made.insert(pool::made(r.id, k), r.operands[1].raw as u16);
                }
            } else if let rows::Makes::One(k) = rows::of(m).unwrap().makes {
                made.insert(pool::made(r.id, 0), k);
            }
        }
    }
    let share = 100 * right / (right + wrong);
    assert!((70..90).contains(&share), "{share} % right");
    assert!(
        of_made * 15 > right,
        "{of_made} of {right} use what was made"
    );
}

/// The calls that end much come late, and take what the rest needs only
/// then.
#[test]
fn what_ends_much_comes_late() {
    let (mut early, mut late) = (0, 0);
    for p in programs(5, 1500) {
        for r in p.records() {
            if r.method().and_then(rows::of).is_some_and(|w| w.late) {
                match r.id as usize * 4 >= p.records().len() * 3 {
                    true => late += 1,
                    false => early += 1,
                }
            }
        }
    }
    assert!(early > 0 && late > 3 * early, "{early} early, {late} late");
}

/// The buffer after `r` filled it: its octets, and which were written.
fn filled(r: &Record) -> (Vec<u8>, Vec<bool>) {
    let mut page = vec![0xEE; buffer::SIZE];
    let mut put = vec![false; buffer::SIZE];
    fill(r, &At, &mut |at, v| {
        assert_eq!(at % 8, 0);
        assert!(!put[at], "{r}: octet {at:#x} twice");
        page[at..at + 8].copy_from_slice(&v.to_le_bytes());
        put[at..at + 8].fill(true);
    });
    assert!(
        !put[buffer::USER_DATA..buffer::USER_DATA + 8].contains(&true),
        "{r}: the runtime's own word"
    );
    (page, put)
}

/// `m`'s value, as `T`, is whole in the buffer, and nothing else is.
fn decodes<T: Words>(r: &Record, page: &[u8], put: &[bool]) {
    let at = buffer::BUFFER_WORDS;
    let (_, n) = decode_span::<T>(&page[at..]).unwrap_or_else(|_| panic!("{r}: malformed"));
    let first = put.iter().position(|p| *p);
    assert_eq!(first, Some(at), "{r}");
    assert_eq!(put.iter().filter(|p| **p).count(), n, "{r}");
}

/// What a typed fill puts in the buffer is what the method takes: the
/// generated codec reads exactly that, or the message, its three
/// capabilities and the receive slots are where the kernel looks.
#[test]
fn a_typed_fill_is_what_the_method_takes() {
    let mut seen = BTreeSet::new();
    let mut texts = (0u64, 0u64);
    for p in programs(6, 4000) {
        for r in p.records().iter().filter(|r| r.fill == Fill::Typed) {
            let m = r.method().unwrap();
            let (page, put) = filled(r);
            seen.insert((m.interface_name, m.name));
            match m.name {
                "write_registers" => decodes::<api::thread::v1::plain::Registers>(r, &page, &put),
                "write_fp_registers" => {
                    decodes::<api::thread::v1::plain::FpRegisters>(r, &page, &put)
                }
                "copy_table" => {
                    decodes::<Bounded<api::cnode::v1::plain::CnodeLayout, 16>>(r, &page, &put)
                }
                "write_memory" => decodes::<Bytes<512>>(r, &page, &put),
                "write" => {
                    decodes::<Text<512>>(r, &page, &put);
                    let at = buffer::BUFFER_WORDS;
                    let n = u64::from_le_bytes(page[at..at + 8].try_into().unwrap()) as usize;
                    texts.0 += 1;
                    texts.1 += u64::from(klog::user_text(&page[at + 8..at + 8 + n]).is_some());
                }
                "list_threads" | "list_children" => decodes::<Bounded<u64, 32>>(r, &page, &put),
                _ => {
                    assert!(m.message || m.receive, "{r}: what does it take?");
                    let written = |at: usize, n: usize| !put[at..at + n].contains(&false);
                    let info = (m.words.iter().zip(r.words(&At)))
                        .find(|(w, _)| w.ty == Type::Info)
                        .map(|(_, v)| v & 0x3ff);
                    let len = info.map_or(0, |n| (n as usize).min(buffer::MSG_LEN));
                    assert!(written(buffer::MSG, len));
                    assert_eq!(written(buffer::CAPS, 24), m.message);
                    assert_eq!(written(buffer::RECV_SLOTS, 72), m.receive);
                    let words =
                        len.div_ceil(8) + 3 * usize::from(m.message) + 9 * usize::from(m.receive);
                    assert_eq!(put.iter().filter(|p| **p).count(), 8 * words, "{r}");
                }
            }
        }
    }
    // Most texts are ones `log_ring/write` takes, and some aren't.
    let (all, taken) = texts;
    assert!(
        taken * 8 > all * 6 && taken * 20 < all * 19,
        "{taken} of {all} texts are a user record's"
    );
    let takes = METHODS.iter().filter(|m| m.buffer_in()).count();
    assert_eq!(seen.len(), takes, "{seen:?}");
}

/// Many of `log_ring/read`'s calls name a position it can read from, not
/// one in a hundred: 0, whether or not the call says it names one.
#[test]
fn log_reads_can_work() {
    let (mut all, mut can) = (0u64, 0u64);
    for p in programs(8, 4000) {
        for r in p.records() {
            let Some(m) = r.method() else { continue };
            if (m.interface_name, m.name) != ("log_ring", "read") {
                continue;
            }
            let word = |name| {
                let i = m.words.iter().position(|w| w.name == name).unwrap();
                r.words(&At)[i]
            };
            all += 1;
            can += u64::from(word("after") == 0 && word("after_present") <= 1);
        }
    }
    assert!(all > 100 && can * 5 > all, "{can} of {all}");
}

/// One wrong word is one wrong word; noise writes where a typed fill may;
/// and a fill depends on nothing but its record.
#[test]
fn a_wrong_fill_stays_in_its_place() {
    let mut differ = 0;
    let mut all = 0;
    for p in programs(7, 1500) {
        for r in p.records() {
            assert_eq!(filled(r), filled(r));
            let is_stale = r.fill == Fill::Stale;
            assert_eq!(filled(r).1.contains(&true), !is_stale, "{r}");
            if r.fill != Fill::OneWrong {
                continue;
            }
            let right = Record {
                fill: Fill::Typed,
                ..*r
            };
            let (a, b) = (filled(r), filled(&right));
            let first = (0..buffer::SIZE / 8).find(|i| a.0[8 * i..][..8] != b.0[8 * i..][..8]);
            all += 1;
            differ += u64::from(first.is_some());
        }
    }
    // The wrong word is sometimes the right one.
    assert!(all > 100 && differ * 10 > all * 8, "{differ} of {all}");
}

/// Whatever words a record carries, its fill stays where it may write.
#[test]
fn any_record_fills_within_the_page() {
    let mut rng = aspis_kfuzz::rng::Rng::new(11);
    for m in MethodId::all().filter(|m| m.get().buffer_in()) {
        for n in 0..300 {
            let mut p = Program::new();
            let mut r = Record::new(m);
            r.fill = Fill::ALL[1 + n % 3];
            r.fill_seed = rng.word();
            for o in &mut r.operands {
                o.raw = aspis_kfuzz::rng::interesting(&mut rng);
            }
            p.push(r);
            filled(&p.records()[0]);
        }
    }
}
