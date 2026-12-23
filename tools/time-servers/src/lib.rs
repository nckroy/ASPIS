// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Looks after the list of public time servers (C34c), behind
//! `cargo xtask time-servers`. Whoever makes a release runs it by hand. It
//! is no part of CI, whose result mustn't depend on other people's machines.
//!
//! - It always checks the list of `aspis_public_cert::servers`, and prints
//!   it with each root's dates.
//! - `--certdata FILE` compares the three roots with a copy of Mozilla's
//!   `certdata.txt`, which the caller has fetched ([`certdata`]).
//! - **`--ask-real-servers` asks each server on the list** for its
//!   certificates, its group and its ciphers ([`ask`]), prints them as a
//!   table and compares them with [`expected`]. **Without it, nothing here
//!   opens a connection to anybody.**
//!
//! A difference is a failure, and says what to look at.
//!
//! TLS is the `openssl` program's: [`ask::NEEDS`] says which version. This
//! crate checks what it hands on with `aspis_public_cert`, as a node does.

pub mod ask;
pub mod certdata;
pub mod expected;
pub mod ke;
pub mod run;

use aspis_public_cert::roots::ALL;
use aspis_public_cert::servers::SERVERS;
use aspis_public_cert::{Root, UnixTime};

/// The date of `time`, as `2026-12-22`.
pub fn day(time: UnixTime) -> String {
    // Days since 0000-03-01, in the proleptic Gregorian calendar, whose
    // cycle is 146,097 days. A year that starts in March ends with the
    // leap day.
    let days = time.seconds() / 86_400 + 719_468;
    let (cycle, day) = (days / 146_097, days % 146_097);
    let year = (day - day / 1_460 + day / 36_524 - day / 146_096) / 365;
    let day = day - (365 * year + year / 4 - year / 100);
    let month = (5 * day + 2) / 153;
    let date = day - (153 * month + 2) / 5 + 1;
    let (month, next) = if month < 10 {
        (month + 3, 0)
    } else {
        (month - 9, 1)
    };
    format!("{:04}-{month:02}-{date:02}", 400 * cycle + year + next)
}

/// Prints the list, and gives what is wrong with it as of `now`.
pub fn list(now: UnixTime) -> Vec<String> {
    let mut wrong = Vec::new();
    println!("| Server | Operator | Public root | The root ends |");
    println!("|---|---|---|---|");
    for server in SERVERS {
        let ends = server
            .root
            .span()
            .map_or("can't be read".into(), |span| day(span.not_after()));
        println!(
            "| `{}` | {} | {} | {ends} |",
            server.name,
            server.operator,
            server.root.name()
        );
        if expected::of(server.name).is_none() {
            wrong.push(format!("{}: the tool expects nothing of it", server.name));
        }
    }
    for root in ALL {
        match root.span() {
            Ok(span) if span.contains(now) => {}
            Ok(_) => wrong.push(format!("{}: isn't valid today", root.name())),
            Err(e) => wrong.push(format!("{}: {e}", root.name())),
        }
    }
    wrong
}

/// Compares the roots with a copy of Mozilla's list, and gives what differs.
pub fn compare(text: &str, roots: &[Root<'_>]) -> Vec<String> {
    let list = match certdata::read(text) {
        Ok(list) => list,
        Err(e) => return vec![format!("certdata.txt: {e}")],
    };
    println!("\nMozilla's list has {} certificates.", list.len());
    let mut wrong = Vec::new();
    for root in roots {
        match certdata::judge(&list, root) {
            Ok(()) => println!("- {}: unchanged, and trusted for TLS servers", root.name()),
            Err(why) => wrong.push(format!("{}: {why}", root.name())),
        }
    }
    wrong
}
