// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Debug exceptions from EL0 and single steps (`aspis_kdebug::step`;
//! kernel specification K70, "Fault delivery"): the event and address of
//! each class, spurious exceptions for each class and state, the step
//! count, and the step table, one test per row.

use aspis_kdebug::counts::Counts;
use aspis_kdebug::regs::ec;
use aspis_kdebug::state::ThreadDebug;
use aspis_kdebug::step::{Case, Event, Outcome, event_of, is_spurious, on_exception, ss_after};

const ALL: Counts = Counts {
    breakpoints: 6,
    watchpoints: 4,
};
const PC: u64 = 0x40_1000;
const FAR: u64 = 0x80_2003;

#[test]
fn events_of_each_class() {
    assert_eq!(event_of(ec::BREAKPOINT_LOWER), Some(Event::Breakpoint));
    assert_eq!(event_of(ec::SOFTWARE_STEP_LOWER), Some(Event::SingleStep));
    assert_eq!(event_of(ec::WATCHPOINT_LOWER), Some(Event::Watchpoint));
    assert_eq!(event_of(ec::BRK64), Some(Event::Breakpoint));
    // The same-level classes, which EL1 never takes (KDE is 0), and
    // others, aren't EL0's debug exceptions.
    for c in [
        0x00, 0x15, 0x18, 0x24, 0x31, 0x33, 0x35, 0x38, 0x3a, 0x3d, 0x3f,
    ] {
        assert_eq!(event_of(c), None, "class {c:#x}");
    }
    // The numbers are `aspis.kernel.fault/1`'s `debug_event`.
    assert_eq!(Event::Breakpoint as u8, 1);
    assert_eq!(Event::Watchpoint as u8, 2);
    assert_eq!(Event::SingleStep as u8, 3);
}

#[test]
fn spurious_for_each_class_and_state() {
    let none = ThreadDebug::NONE;
    let mut bp = ThreadDebug::NONE;
    bp.set_breakpoint(ALL, 3, PC).unwrap();
    let mut wp = ThreadDebug::NONE;
    wp.set_watchpoint(ALL, 0, 0x80_2000, 8, 3).unwrap();
    let mut step = ThreadDebug::NONE;
    step.configure_stepping(1);
    // A breakpoint: spurious unless an enabled slot holds the PC.
    assert!(is_spurious(ec::BREAKPOINT_LOWER, &none, PC));
    assert!(!is_spurious(ec::BREAKPOINT_LOWER, &bp, PC));
    assert!(is_spurious(ec::BREAKPOINT_LOWER, &bp, PC + 4));
    assert!(is_spurious(ec::BREAKPOINT_LOWER, &wp, PC));
    // A step: spurious unless stepping.
    assert!(is_spurious(ec::SOFTWARE_STEP_LOWER, &none, PC));
    assert!(is_spurious(ec::SOFTWARE_STEP_LOWER, &bp, PC));
    assert!(!is_spurious(ec::SOFTWARE_STEP_LOWER, &step, PC));
    // A watchpoint: spurious unless a watchpoint slot is enabled, by kind,
    // not address.
    assert!(is_spurious(ec::WATCHPOINT_LOWER, &none, PC));
    assert!(is_spurious(ec::WATCHPOINT_LOWER, &bp, PC));
    assert!(!is_spurious(ec::WATCHPOINT_LOWER, &wp, PC));
    // A `BRK`, and anything else, never.
    for d in [&none, &bp, &wp, &step] {
        assert!(!is_spurious(ec::BRK64, d, PC));
        assert!(!is_spurious(0x15, d, PC));
    }
    // A breakpoint slot unset after it fired: spurious.
    let mut gone = bp;
    gone.unset(ALL, 1, 3).unwrap();
    assert!(is_spurious(ec::BREAKPOINT_LOWER, &gone, PC));
}

#[test]
fn outcomes_name_their_event_and_address() {
    let mut bp = ThreadDebug::NONE;
    bp.set_breakpoint(ALL, 0, PC).unwrap();
    assert_eq!(
        on_exception(ec::BREAKPOINT_LOWER, &mut bp, PC, FAR),
        Some(Outcome::Fault {
            event: Event::Breakpoint,
            address: PC
        })
    );
    let mut wp = ThreadDebug::NONE;
    wp.set_watchpoint(ALL, 1, 0x80_2000, 4, 2).unwrap();
    assert_eq!(
        on_exception(ec::WATCHPOINT_LOWER, &mut wp, PC, FAR),
        Some(Outcome::Fault {
            event: Event::Watchpoint,
            address: FAR
        })
    );
    let mut none = ThreadDebug::NONE;
    assert_eq!(
        on_exception(ec::BRK64, &mut none, PC, FAR),
        Some(Outcome::Fault {
            event: Event::Breakpoint,
            address: PC
        })
    );
    for c in [
        ec::BREAKPOINT_LOWER,
        ec::SOFTWARE_STEP_LOWER,
        ec::WATCHPOINT_LOWER,
    ] {
        assert_eq!(on_exception(c, &mut none, PC, FAR), Some(Outcome::Spurious));
    }
    assert_eq!(on_exception(0x15, &mut none, PC, FAR), None);
    assert_eq!(
        none,
        ThreadDebug::NONE,
        "a spurious exception changed the state"
    );
}

#[test]
fn the_step_count() {
    // Interval 1: every step is a fault.
    let mut d = ThreadDebug::NONE;
    d.configure_stepping(1);
    for i in 0..5 {
        let pc = PC + 4 * i;
        assert_eq!(
            on_exception(ec::SOFTWARE_STEP_LOWER, &mut d, pc, 0),
            Some(Outcome::Fault {
                event: Event::SingleStep,
                address: pc
            })
        );
        assert_eq!(d.steps_left, 1);
    }
    // Interval 3: a fault every third step, the count restarting.
    d.configure_stepping(3);
    let outcomes: Vec<_> = (0..9)
        .map(|i| on_exception(ec::SOFTWARE_STEP_LOWER, &mut d, PC + 4 * i, 0).unwrap())
        .collect();
    for (i, o) in outcomes.iter().enumerate() {
        if i % 3 == 2 {
            assert!(
                matches!(
                    o,
                    Outcome::Fault {
                        event: Event::SingleStep,
                        ..
                    }
                ),
                "step {i}"
            );
        } else {
            assert_eq!(*o, Outcome::Counted, "step {i}");
        }
    }
    assert_eq!(d.steps_left, 3);
    // Reconfiguring restarts the count.
    on_exception(ec::SOFTWARE_STEP_LOWER, &mut d, PC, 0);
    assert_eq!(d.steps_left, 2);
    d.configure_stepping(3);
    assert_eq!(d.steps_left, 3);
    // Turned off: the next step is spurious.
    d.configure_stepping(0);
    assert_eq!(
        on_exception(ec::SOFTWARE_STEP_LOWER, &mut d, PC, 0),
        Some(Outcome::Spurious)
    );
}

// The step table, a row each. `ss_after(case, stepping, saved)`.

#[test]
fn row_not_stepping_always_clears() {
    for case in [
        Case::Exit,
        Case::SteppingConfigured,
        Case::RegistersWritten,
        Case::Rewound,
        Case::Stepped,
        Case::StepDropped,
    ] {
        for saved in [false, true] {
            assert!(!ss_after(case, false, saved), "{case:?}, saved {saved}");
        }
    }
}

#[test]
fn row_a_stepping_threads_entry_keeps_the_saved_bit() {
    assert!(!ss_after(Case::Exit, true, false));
    assert!(ss_after(Case::Exit, true, true));
}

#[test]
fn row_stepping_configured_sets_it() {
    for saved in [false, true] {
        assert!(ss_after(Case::SteppingConfigured, true, saved));
    }
}

#[test]
fn row_registers_written_sets_it() {
    for saved in [false, true] {
        assert!(ss_after(Case::RegistersWritten, true, saved));
    }
}

#[test]
fn row_a_rewound_svc_sets_it() {
    for saved in [false, true] {
        assert!(ss_after(Case::Rewound, true, saved));
    }
}

#[test]
fn row_a_step_counted_or_delivered_sets_it() {
    for saved in [false, true] {
        assert!(ss_after(Case::Stepped, true, saved));
    }
}

#[test]
fn row_a_step_dropped_by_a_stall_keeps_it_clear() {
    assert!(!ss_after(Case::StepDropped, true, false));
}
