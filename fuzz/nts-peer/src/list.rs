// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The time servers of the boot tests, as the test build of
//! `programs/network-time` has them, and the files of their roots.

use crate::issue;

#[path = "../../../programs/network-time/src/test_servers.rs"]
#[allow(dead_code)]
mod test_servers;

pub use test_servers::SERVERS;

/// From 2025 to the end of 2049, the last year of this form of a date. They
/// never change, or each image would.
const DATES: issue::Dates = (1_735_689_600, 2_524_521_600);

/// The files of `programs/network-time/roots`: each one's name, and what is in
/// it.
pub fn roots() -> [(&'static str, Vec<u8>); 3] {
    [
        ("test-a.der", "Test root A"),
        ("test-b.der", "Test root B"),
        ("test-c.der", "Test root C"),
    ]
    .map(|(file, name)| (file, issue::root(name, DATES)))
}
