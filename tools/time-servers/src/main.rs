// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! `cargo xtask time-servers`. The library's documentation says what it
//! does.

use std::fs;
use std::process::exit;
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use aspis_public_cert::UnixTime;
use aspis_public_cert::roots::ALL;
use aspis_public_cert::servers::SERVERS;
use time_servers::ask::{self, NEEDS, PAUSE, PORT, Place};
use time_servers::{certdata, compare, expected, list};

const USAGE: &str = "\
usage: cargo xtask time-servers [--certdata FILE] [--ask-real-servers] [--openssl PROGRAM]

Checks the list of public time servers. It opens no connection to anybody,
unless --ask-real-servers is given.

--certdata FILE      compares the public roots with FILE, a copy of Mozilla's
                     certdata.txt
--ask-real-servers   asks each server on the list, over the network, for its
                     certificates and ciphers. Each sees this machine's address
--openssl PROGRAM    the openssl program to ask them with (default: openssl)";

struct Options {
    certdata: Option<String>,
    ask: bool,
    openssl: String,
}

fn options(args: impl Iterator<Item = String>) -> Result<Options, String> {
    let mut o = Options {
        certdata: None,
        ask: false,
        openssl: "openssl".into(),
    };
    let mut args = args;
    while let Some(arg) = args.next() {
        let mut value = || args.next().ok_or(format!("{arg} needs a value"));
        match arg.as_str() {
            "--certdata" => o.certdata = Some(value()?),
            "--openssl" => o.openssl = value()?,
            "--ask-real-servers" => o.ask = true,
            _ => return Err(format!("unknown option {arg}")),
        }
    }
    Ok(o)
}

fn main() {
    let o = options(std::env::args().skip(1)).unwrap_or_else(|e| {
        eprintln!("time-servers: {e}\n\n{USAGE}, {NEEDS}");
        exit(2)
    });
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
        .and_then(|s| UnixTime::new(s).ok())
        .unwrap_or_else(|| {
            eprintln!("time-servers: this machine's clock is wrong");
            exit(1)
        });

    let mut wrong = list(now);
    match &o.certdata {
        Some(path) => wrong.extend(match read(path) {
            Ok(text) => compare(&text, &ALL),
            Err(e) => vec![format!("{path}: {e}")],
        }),
        None => println!("\nThe roots weren't compared: --certdata FILE does that."),
    }
    if o.ask {
        wrong.extend(ask_all(&o.openssl, now));
    } else {
        println!("\nNo server was asked: --ask-real-servers does that.");
    }
    if wrong.is_empty() {
        println!("\nNothing has changed.");
        return;
    }
    eprintln!("\ntime-servers: look at these:");
    for line in wrong {
        eprintln!("- {line}");
    }
    exit(1)
}

/// The file at `path`, if it is short enough.
fn read(path: &str) -> Result<String, String> {
    let len = fs::metadata(path).map_err(|e| e.to_string())?.len();
    if len > certdata::MAX_FILE {
        return Err(format!("{len} octets are too many"));
    }
    fs::read_to_string(path).map_err(|e| e.to_string())
}

/// Asks every server on the list, and gives what has changed.
fn ask_all(openssl: &str, now: UnixTime) -> Vec<String> {
    match ask::version(openssl) {
        Ok(version) => println!("\nAsked on {}, with {version}:\n", time_servers::day(now)),
        Err(e) => return vec![e],
    }
    println!("{}", ask::HEAD);
    let (mut wrong, mut missed) = (Vec::new(), Vec::new());
    for server in SERVERS {
        let connect = format!("{}:{PORT}", server.name);
        // ASPIS speaks IPv6 alone (ADR 0089, rule 2). IPv4 is for a network
        // that has nothing else, and the table says which it was.
        let place = Place {
            connect: &connect,
            families: &["-6", "-4"],
        };
        let changes = match (
            ask::ask(openssl, server.name, place, PAUSE),
            expected::of(server.name),
        ) {
            (Ok(seen), Some(facts)) => {
                let (span, changes) = ask::judge(&server, &seen, facts, now);
                println!("{}", ask::row(&server, &seen, span));
                let line = |m: &String| format!("- {}: {m}", server.name);
                missed.extend(seen.missed.iter().map(line));
                changes
            }
            (Err(e), _) => vec![e],
            // `list` has said so.
            (Ok(_), None) => Vec::new(),
        };
        wrong.extend(changes.iter().map(|c| format!("{}: {c}", server.name)));
        thread::sleep(PAUSE);
    }
    // No change of a server, but a node has IPv6 alone.
    if !missed.is_empty() {
        println!("\nThese failed, and another family took their place:\n");
        println!("{}", missed.join("\n"));
    }
    wrong
}
