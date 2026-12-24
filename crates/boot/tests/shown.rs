// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What B shows of an entry: the word, and its text.

use std::collections::HashSet;

use aspis_boot::cells::Fault;
use aspis_boot::env::MAX_RUN;
use aspis_boot::plan::{How, On, State, Step, View, Why};
use aspis_boot::shown::{Now, Shown};

/// Every state that there is something of its own to show for, with its
/// text.
fn all() -> Vec<(Now, &'static str)> {
    vec![
        (Now::NotItsTurn, "its turn hasn't come"),
        (Now::OnRequest, "starts on request"),
        (Now::Waiting(None), "waiting to start"),
        (
            Now::Waiting(Some(On::Ready(1))),
            "waiting to start, for store to be ready",
        ),
        (
            Now::Waiting(Some(On::Condition(0))),
            "waiting to start, for the condition gate-open",
        ),
        (Now::Starting, "starting"),
        (Now::Running, "running, not ready yet"),
        (Now::Late, "running, not ready in time"),
        (Now::Ready, "running and ready"),
        (Now::Ending, "ending"),
        (Now::Exited(101), "ended: exit status 101"),
        (Now::Faulted(2), "ended: fault 2"),
        (Now::Stopped, "stopped"),
        (Now::Unanswering, "ended: it didn't answer in time"),
        (Now::Without(On::Ready(1)), "not started, for want of store"),
        (
            Now::Without(On::Condition(0)),
            "not started, for want of the condition gate-open",
        ),
        (Now::Failed, "not started: the start failed"),
        (
            Now::RunsUsedUp,
            "not started: it has had every run there is",
        ),
        (Now::NoMoreStarts, "not started: nothing starts any more"),
        (Now::SaidFailed(3), "ended: it failed, detail 3"),
        (Now::CutOff, "ended: the memory server cut it off"),
        (
            Now::Ungranted(1),
            "ended: store never gave it its grants again",
        ),
        (
            Now::TooFewCores(2),
            "not started: it needs 2 cores, and this node has fewer",
        ),
    ]
}

#[test]
fn every_state_has_a_word_and_a_text_of_its_own() {
    let mut words = HashSet::new();
    for (now, text) in all() {
        for run in [0, 7, MAX_RUN] {
            let shown = Shown { run, now };
            assert_eq!(Shown::of_word(shown.word()), Some(shown));
            assert!(words.insert(shown.word()), "{shown:?}");
            assert_eq!(
                shown.text(&["gate", "store"], &["gate-open"]).to_string(),
                format!("run {run}, {text}")
            );
        }
    }
    // Nothing shown, and what no state's word is.
    assert_eq!(Shown::of_word(0), None);
    assert_eq!(Shown::of_word(5), None);
    assert_eq!(Shown::of_word(0xff << 16), None);
    assert_eq!(Shown::of_word(0x101 << 16), None);
    // A place without a name.
    let shown = Shown {
        run: 1,
        now: Now::Waiting(Some(On::Ready(9))),
    };
    assert_eq!(
        shown.text(&[], &[]).to_string(),
        "run 1, waiting to start, for ? to be ready"
    );
}

#[test]
fn a_view_of_the_plan_is_shown() {
    let view = View {
        state: State::Idle,
        run: 3,
        up: false,
        late: false,
        on_request: false,
        waits_on: None,
    };
    let now = |v: View| {
        let shown = Shown::from(v);
        assert_eq!(shown.run, 3);
        shown.now
    };
    let stopped = |how| {
        now(View {
            state: State::Stopped(how),
            ..view
        })
    };
    assert_eq!(now(view), Now::NotItsTurn);
    let on = Some(On::Ready(1));
    // A late entry holds its turn back.
    assert_eq!(
        now(View {
            waits_on: on,
            ..view
        }),
        Now::Waiting(on)
    );
    let on_request = View {
        on_request: true,
        ..view
    };
    assert_eq!(now(on_request), Now::OnRequest);
    let waiting = View {
        state: State::Waiting,
        waits_on: on,
        ..on_request
    };
    assert_eq!(now(waiting), Now::Waiting(on));
    let running = View {
        state: State::Running,
        ..view
    };
    assert_eq!(now(running), Now::Running);
    assert_eq!(
        now(View {
            late: true,
            ..running
        }),
        Now::Late
    );
    assert_eq!(
        now(View {
            up: true,
            ..running
        }),
        Now::Ready
    );
    assert_eq!(stopped(How::Exit(101)), Now::Exited(101));
    assert_eq!(stopped(How::Exit(1 << 40)), Now::Exited(u32::MAX));
    let fault = Fault {
        kind: 5,
        pc: 1,
        esr: 2,
    };
    assert_eq!(stopped(How::Fault(fault)), Now::Faulted(5));
    assert_eq!(stopped(How::Ungranted(2)), Now::Ungranted(2));
    assert_eq!(
        stopped(How::NotStarted(Why::Manager(2))),
        Now::Without(On::Ready(2))
    );
    let check = Step::Check { entry: 0 };
    for why in [Why::Step(check, 1), Why::NoAnswer(check)] {
        assert_eq!(stopped(How::NotStarted(why)), Now::Failed);
    }
}
