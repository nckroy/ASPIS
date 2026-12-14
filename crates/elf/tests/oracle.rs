// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The fuzz oracle's refusal half (K79): `fuzz::check`, given the plan of
//! the canonical program and a file that differs from it in one refused
//! field, panics. So a planner that stopped refusing any of them would be
//! caught by the fuzz target on any input, not only by the refusal seeds.

use std::panic;

use aspis_elf::writer::Writer;
use aspis_elf::*;

/// The panic message of `fuzz::check(plan, data)`, or `None` if it
/// passed.
fn oracle_panic(plan: &Plan, data: &[u8]) -> Option<String> {
    let r = panic::catch_unwind(|| fuzz::check(plan, data));
    match r {
        Ok(()) => None,
        Err(e) => Some(
            e.downcast_ref::<String>()
                .cloned()
                .or_else(|| e.downcast_ref::<&str>().map(|s| s.to_string()))
                .unwrap_or_default(),
        ),
    }
}

/// Checks that the oracle refuses the canonical program changed by
/// `change`, with a message containing `want`.
fn caught(what: &str, want: &str, change: impl FnOnce(&mut Writer)) {
    let good = Writer::program();
    let plan = fuzz::load_plan(&good.build()).expect("the canonical program");
    let mut bad = Writer::program();
    change(&mut bad);
    let file = bad.build();
    // The planner itself refuses it.
    assert!(plan_of(&file).is_err(), "{what}: the planner accepted it");
    match oracle_panic(&plan, &file) {
        Some(m) => assert!(m.contains(want), "{what}: the oracle said {m:?}"),
        None => panic!("{what}: the oracle let it through"),
    }
}

fn plan_of(file: &[u8]) -> Result<Plan, Error> {
    aspis_elf::plan(file)
}

#[test]
fn the_oracle_passes_the_canonical_program() {
    let file = Writer::program().build();
    let plan = aspis_elf::plan(&file).expect("the canonical program");
    assert_eq!(oracle_panic(&plan, &file), None);
}

#[test]
fn the_oracle_catches_each_refused_segment() {
    caught("an executable stack", "executable stack", |w| {
        w.find(PT_GNU_STACK).flags |= PF_X;
    });
    caught("PT_INTERP", "segment type 0x3", |w| {
        w.find(PT_GNU_STACK).kind = PT_INTERP;
    });
    caught("PT_SHLIB", "segment type 0x5", |w| {
        w.find(PT_GNU_STACK).kind = PT_SHLIB;
    });
    caught("two stacks", "two segments", |w| {
        w.find(PT_GNU_RELRO).kind = PT_GNU_STACK;
    });
}

#[test]
fn the_oracle_catches_each_refused_tag() {
    for (what, tag) in [
        ("DT_TEXTREL", DT_TEXTREL),
        ("DT_REL", DT_REL),
        ("DT_RELSZ", DT_RELSZ),
        ("DT_RELENT", DT_RELENT),
        ("DT_RELR", DT_RELR),
        ("DT_RELRSZ", DT_RELRSZ),
        ("DT_RELRENT", DT_RELRENT),
        ("DT_JMPREL", DT_JMPREL),
        ("DT_PLTREL", DT_PLTREL),
        ("DT_PLTRELSZ", DT_PLTRELSZ),
        ("DT_NEEDED", DT_NEEDED),
        ("an unknown tag", 0x1234),
    ] {
        caught(what, "dynamic tag", |w| {
            w.remove_tag(DT_DEBUG);
            w.set_tag(tag, 0);
        });
    }
    caught("DF_TEXTREL", "DF_TEXTREL", |w| {
        w.set_tag(DT_FLAGS, DF_TEXTREL)
    });
    caught("DF_1_NOW", "DT_FLAGS_1", |w| {
        w.set_tag(DT_FLAGS_1, DF_1_PIE | 1)
    });
}

/// A load's p_align outside 4096 to [`MAX_ALIGN`] (K79).
#[test]
fn the_oracle_catches_a_refused_alignment() {
    caught("p_align above MAX_ALIGN", "p_align", |w| {
        w.load(1).align = MAX_ALIGN << 1
    });
    caught("p_align below a page", "p_align", |w| {
        w.load(1).align = 2048
    });
}

#[test]
fn the_oracle_catches_a_refused_header() {
    caught("another machine", "not AArch64", |w| w.machine = 62);
    caught("ET_EXEC", "not ET_DYN", |w| w.kind = 2);
}
