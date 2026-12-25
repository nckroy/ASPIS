// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a pipe keeps, which nobody sees from outside.

use super::*;

/// However much goes through it, a pipe keeps at most twice what may wait, and
/// one line.
#[test]
fn a_pipe_stays_small() {
    let record = Record::again(&"a".repeat(100)).expect("memory");
    let mut pipe = Pipe::new();
    assert_eq!(pipe.put(&record), Ok(Put::Taken));
    let mut most = 0;
    // One line always waits, so the pipe is never empty.
    for _ in 0..WAITING / 10 {
        assert_eq!(pipe.put(&record), Ok(Put::Taken));
        most = most.max(pipe.text.len());
        assert_eq!(pipe.take(), Ok(Taken::Record(record.clone())));
    }
    assert!(most > WAITING, "nothing was ever taken: {most}");
    assert!(most <= 2 * WAITING + ROW, "{most}");
}
