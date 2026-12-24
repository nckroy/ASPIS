// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The root server's events: each line reads back as what was written, and
//! nothing else reads as one.

use aspis_log::events::{BOOT, COPIED, ENDED, ENDING, Event, Next};

#[test]
fn an_event_reads_back() {
    let entry = "storage";
    let ended = |next, what| Event::Ended {
        entry,
        run: 2,
        next,
        what,
    };
    for (event, line) in [
        (
            Event::Boot { unsettled: 0 },
            "boot: 0 starts in a row did not settle",
        ),
        (
            ended(Next::Again, "panic at src/main.rs:10"),
            "ended storage run 2, starts again: panic at src/main.rs:10",
        ),
        (
            ended(Next::GivenUp, "a, b: c run 9"),
            "ended storage run 2, given up: a, b: c run 9",
        ),
        (
            ended(Next::Reboot, ""),
            "ended storage run 2, the node starts again: ",
        ),
        (
            Event::Ending {
                what: "power-off, the power button",
            },
            "ending: power-off, the power button",
        ),
        (
            Event::Copied {
                entry,
                run: 65_535,
                what: "copy 5 kept",
            },
            "copied storage run 65535: copy 5 kept",
        ),
    ] {
        assert_eq!(event.to_string(), line);
        assert_eq!(Event::read(event.number(), line), Some(event));
        for other in [0, BOOT, ENDED, ENDING, COPIED, 5] {
            if other != event.number() {
                assert_eq!(Event::read(other, line), None, "{other}: {line}");
            }
        }
    }
}

#[test]
fn a_line_that_is_none_is_refused() {
    for (number, line) in [
        (BOOT, "boot: 02 starts in a row did not settle"),
        (BOOT, "boot: 4294967296 starts in a row did not settle"),
        (BOOT, "boot: 1 starts in a row did not settle."),
        (ENDED, "ended two words run 2, given up: x"),
        (ENDED, "ended  run 2, given up: x"),
        (ENDED, "ended a run 65536, given up: x"),
        (ENDED, "ended a run +1, given up: x"),
        (ENDED, "ended a run 1, forgotten: x"),
        (
            ENDED,
            "ended a-name-that-is-longer-than-any-server run 1, given up: x",
        ),
        (COPIED, "copied a run : x"),
        (ENDING, "ending"),
    ] {
        assert_eq!(Event::read(number, line), None, "{line}");
    }
}
