// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The most that the service took so far, in a test build: of its heap, of its
//! stack and of its time. **Each is held to a bound after every round,** and one
//! that is over it ends the process with a panic, whatever boot test this is.
//! The boot test `pdp-sizes` has everything at its limits (ADR 0090, rule 11).
//!
//! The stack is measured as in [`limits`](crate::limits).

use std::{fmt, time::Duration};

use aspis_pdp::{cost::QUESTION, serve::Counts};
use aspis_rt::testing::stack_used;

use crate::{COUNTED, HEAP};

/// What has to stay free of the heap, and of the stack of 1 MiB. **If more is
/// needed, a limit shrinks, never this margin.**
const HEAP_LEFT: usize = 2 << 20;
const STACK: u64 = (1 << 20) / 2;
/// The longest turn: a call, and a step of the server's own after it. A quarter
/// of the time in which the entry's row has it answer the root server
/// (`tools/boot-manifest/src/entries/pdp.rs`). Where a question may take longer
/// than [`QUESTION`], a turn may take as much more.
const TURN: Duration = Duration::from_secs(10);

/// How long nothing has to grow before the log gets a line, and how often the
/// stack is measured.
const STILL: Duration = Duration::from_secs(1);

#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct Most {
    heap: usize,
    call: Duration,
    step: Duration,
    /// As of the last look at it, which reads the stack to its end.
    stack: u64,
}

pub struct Peaks {
    turn: Duration,
    most: Most,
    since: Duration,
    /// When the stack was measured.
    measured: Duration,
    is_said: bool,
}

impl Peaks {
    /// Of a service in which one question alone may take so long.
    pub fn new(question: Duration) -> Self {
        Self {
            turn: TURN + question.saturating_sub(QUESTION),
            most: Most::default(),
            since: Duration::ZERO,
            measured: Duration::ZERO,
            is_said: false,
        }
    }

    /// Looks at all of them, some time after the node began to count. `say`
    /// tells whether the log took the line.
    pub fn look(
        &mut self,
        counts: &Counts,
        now: Duration,
        say: impl FnOnce(fmt::Arguments<'_>) -> bool,
    ) {
        let mut most = Most {
            heap: COUNTED.inner().most(),
            call: counts.longest_call,
            step: counts.longest_step,
            ..self.most
        };
        if now.saturating_sub(self.measured) >= STILL {
            self.measured = now;
            most.stack = stack_used().expect("the main thread").max(most.stack);
        }
        let turn = most.call + most.step;
        assert!(
            most.heap <= HEAP - HEAP_LEFT,
            "{} octets of heap",
            most.heap
        );
        assert!(most.stack <= STACK, "{} octets of stack", most.stack);
        assert!(turn <= self.turn, "a turn of {turn:?}");
        if most != self.most {
            (self.most, self.since, self.is_said) = (most, now, false);
        }
        if self.is_said || now.saturating_sub(self.since) < STILL {
            return;
        }
        self.is_said = say(format_args!(
            "at most {} octets of heap, {} of stack, {} ms for a call and {} ms for a step",
            most.heap,
            most.stack,
            most.call.as_millis(),
            most.step.as_millis()
        ));
    }
}
