// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The time servers of the boot tests, in place of the real ones: a program
//! that has these has no code that asks another. No name server on the
//! internet knows their names (RFC 6761), and `fuzz/nts-peer` stands for them.
//!
//! **Three roots vouch for two, two and one of them,** so three that agree
//! always have two roots, whichever two are missing. In the real list one
//! root vouches for three.
//!
//! The roots are files with fixed dates, so that an image doesn't change with
//! them. Their key is the one that `crates/public-cert/tests/data` has, which
//! is public. `fuzz/nts-peer` makes the files and compares them, and has this
//! list from here.

use aspis_public_cert::Root;
use aspis_public_cert::servers::{COUNT, Server};

/// Which no production image may have (`cargo xtask check-production`).
pub const MARKER: &str = "ASPIS-TEST-TIME-SERVERS";

const A: Root<'static> = Root::new("Test root A", include_bytes!("../roots/test-a.der"));
const B: Root<'static> = Root::new("Test root B", include_bytes!("../roots/test-b.der"));
const C: Root<'static> = Root::new("Test root C", include_bytes!("../roots/test-c.der"));

const fn server(name: &'static str, root: Root<'static>) -> Server<'static> {
    let operator = "a boot test";
    Server {
        name,
        operator,
        root,
    }
}

/// The list.
pub static SERVERS: [Server<'static>; COUNT] = [
    server("one.example.test", A),
    server("two.example.test", A),
    server("three.example.test", B),
    server("four.example.test", B),
    server("five.example.test", C),
];
