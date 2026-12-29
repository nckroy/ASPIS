// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The entropy service's target (C21; ADR 0068, rules 1, 4 and 5; ADR 0076,
//! rules 2 to 11; docs/design/call-language.md, "Trust-boundary parsers").
//!
//! **`entropy-core`** runs [`aspis_entropy::fuzz::run`]: the service's logic
//! by a script of what its sources, its clients, the clock and restores do,
//! against a model that keeps every octet it was given. That module's own
//! text describes the input and the properties. There is no grammar: what a
//! source hands in is noise, and may be anything.

use aspis_entropy::fuzz::{Event, INPUT, flags, op, run, shape};

/// The longest input that is read in full.
pub const ENTROPY_INPUT: usize = INPUT;

kinds! {
    /// The kinds `entropy-core` reaches: what a script met.
    pub const ENTROPY_KINDS = [];
    fn event_kind(e: Event) {
        Event::Taken => "taken",
        Event::Enough => "enough",
        Event::NotWanted => "not-wanted",
        Event::Stopped => "stopped",
        Event::Healthy => "healthy",
        Event::Alarm => "alarm",
        Event::Output => "output",
        Event::Physical => "physical",
        Event::Child => "child",
        Event::BadLength => "bad-length",
        Event::WaitsForGate => "waits-for-gate",
        Event::WaitsForPhysical => "waits-for-physical",
        Event::WaitsForReseed => "waits-for-reseed",
        Event::Resumed => "resumed",
        Event::NewMachine => "new-machine",
        Event::Dead => "dead",
        Event::Ended => "ended",
    }
}

/// The `entropy-core` target's entry.
pub fn entropy_core(data: &[u8]) {
    run(data);
}

/// The kinds an input reaches.
pub fn entropy_core_kinds(data: &[u8]) -> Vec<&'static str> {
    run(data).into_iter().map(event_kind).collect()
}

/// Places in [`aspis_entropy::fuzz::KINDS`].
const VIRTIO: u8 = 0;
const RNDRRS: u8 = 1;
const JITTER: u8 = 2;
const PERSISTED: u8 = 3;
const OPERATOR: u8 = 4;
const PI4: u8 = 5;

type Step = [u8; aspis_entropy::fuzz::STEP];

/// `times` submissions, of the length at this place of
/// [`aspis_entropy::fuzz::LENGTHS`].
fn submit(times: u8, source: u8, session: u8, how: u8, length: u8) -> Step {
    let what = op::SUBMIT | (times - 1) << 4;
    [what, source | session << 3, how << 4 | length, 0x5a]
}

/// The clock moves on by so many times 1,024 ms.
fn tick(times: u8) -> Step {
    [op::TICK, 0, times, 2]
}

/// The generated seeds: a boot that goes well, and one for each way that one
/// goes wrong.
pub fn entropy_core_seeds() -> Vec<(String, Vec<u8>)> {
    let draw: Step = [op::GENERATE, 32, 0, 0];
    let physical: Step = [op::GENERATE_PR, 32, 0, 0];
    let child: Step = [op::CHILD, 0, 0, 0];
    let status: Step = [op::STATUS, 0, 0, 0];
    let resume: Step = [op::RESUME, 0, 0, 0];
    let machine = |id: u8| -> Step { [op::MACHINE, id, 0, 0] };
    let fresh = |times: u8, source: u8| submit(times, source, 0, shape::FRESH, 0);
    let opens = fresh(3, VIRTIO);
    let script = |head: u8, steps: &[Step]| [&[head][..], &steps.concat()].concat();
    let alarms = |source: u8| submit(3, source, 0, shape::CONSTANT, 0);
    vec![
        (
            "boot",
            script(
                flags::FIRMWARE,
                &[
                    draw,
                    fresh(1, PERSISTED),
                    fresh(2, JITTER),
                    opens,
                    draw,
                    child,
                    tick(1),
                    draw,
                    fresh(1, VIRTIO),
                    fresh(1, VIRTIO),
                    draw,
                    status,
                ],
            ),
        ),
        (
            "physical",
            script(
                0,
                &[
                    opens,
                    physical,
                    submit(5, VIRTIO, 0, shape::FRESH, 3),
                    physical,
                    physical,
                    tick(60),
                    draw,
                    fresh(1, VIRTIO),
                    tick(6),
                    draw,
                    physical,
                ],
            ),
        ),
        (
            "resume",
            script(0, &[opens, draw, resume, draw, fresh(3, VIRTIO), draw]),
        ),
        (
            "new-machine",
            script(
                flags::MACHINE,
                &[
                    machine(1),
                    opens,
                    machine(2),
                    status,
                    physical,
                    fresh(2, VIRTIO),
                    resume,
                    fresh(3, VIRTIO),
                    child,
                ],
            ),
        ),
        (
            "alarms",
            script(
                0,
                &[
                    fresh(2, RNDRRS),
                    submit(1, RNDRRS, 0, shape::HEAVY, 0),
                    submit(1, RNDRRS, 0, shape::AGAIN, 0),
                    fresh(3, RNDRRS),
                    draw,
                ],
            ),
        ),
        (
            "starts-over",
            script(
                0,
                &[
                    opens,
                    submit(1, VIRTIO, 1, shape::FROM_THE_START, 0),
                    fresh(1, VIRTIO),
                    fresh(3, RNDRRS),
                ],
            ),
        ),
        (
            "dead",
            script(
                0,
                &[alarms(VIRTIO), alarms(PI4), alarms(RNDRRS), draw, status],
            ),
        ),
        (
            "no-credit",
            script(
                flags::FIRMWARE,
                &[
                    fresh(16, JITTER),
                    fresh(16, OPERATOR),
                    fresh(2, PERSISTED),
                    fresh(1, PI4),
                    alarms(JITTER),
                    draw,
                ],
            ),
        ),
        (
            "short-answers",
            script(
                0,
                &[
                    submit(16, VIRTIO, 0, shape::FRESH, 5),
                    submit(16, VIRTIO, 0, shape::FRESH, 6),
                    submit(1, VIRTIO, 0, shape::FRESH, 7),
                    submit(16, VIRTIO, 0, shape::FRESH, 4),
                    submit(3, VIRTIO, 1, shape::SHORT, 0),
                ],
            ),
        ),
        (
            "bad-lengths",
            script(
                0,
                &[
                    opens,
                    [op::GENERATE, 0, 0, 0],
                    [op::GENERATE, 1, 2, 0],
                    [op::GENERATE, 0, 2, 0],
                    [op::GENERATE_PR, 0, 3, 0],
                ],
            ),
        ),
        (
            "ended",
            script(
                0,
                &[
                    opens,
                    draw,
                    physical,
                    [op::STOP, 0, 0, 0],
                    status,
                    draw,
                    physical,
                    child,
                    fresh(3, VIRTIO),
                    resume,
                    fresh(3, RNDRRS),
                    draw,
                    [op::STOP, 0, 0, 0],
                    tick(60),
                    draw,
                ],
            ),
        ),
        ("max-len", {
            let life = [fresh(3, VIRTIO), draw, resume, tick(2)];
            let steps: Vec<Step> = life
                .into_iter()
                .cycle()
                .take(aspis_entropy::fuzz::STEPS)
                .collect();
            script(0, &steps)
        }),
    ]
    .into_iter()
    .map(|(name, octets)| (name.to_string(), octets))
    .collect()
}
