// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The peer's command (crate docs):
//!
//! - `rpc-peer issue --built SECONDS --to DIR` writes the test realm's files
//!   ([`rpc_peer::realm::issue`]) into DIR, which is there already.
//! - `rpc-peer run --realm DIR --who NAME --date SECONDS --does call --calls N`
//!   is that node of the realm. Its first line has its port on `::1` and its
//!   node ID. The next one says that all went well and what it counted. Then
//!   it still answers, until its standard input ends.
//!
//! **It can't outlive its test.** It ends when its standard input does, and
//! fails once it has run for [`TIME`] or holds [`MEMORY`].

use std::io::{self, Read, Write};
use std::path::Path;
use std::process::{self, Command, ExitCode};
use std::time::{Duration, Instant};
use std::{env, fs, thread};

use aspis_rpc_trial::Pace;
use rpc_peer::peer::{Does, Options, Peer};
use rpc_peer::realm::{self, GUEST, NODES};

const TIME: Duration = Duration::from_secs(200);
/// In KiB: 1 GiB.
const MEMORY: u64 = 1 << 20;

const USAGE: &str = "usage: rpc-peer issue --built SECONDS --to DIR
       rpc-peer run --realm DIR --who NAME --date SECONDS --does call --calls N";

fn number<T: std::str::FromStr<Err: std::fmt::Display>>(what: &str, n: &str) -> Result<T, String> {
    n.parse().map_err(|e| format!("{what} {n}: {e}"))
}

fn issue(built: &str, to: &str) -> Result<(), String> {
    let built = number("--built", built)?;
    for (name, octets) in realm::issue(built) {
        let file = Path::new(to).join(name);
        // Whoever builds with it builds again when it is written.
        if fs::read(&file).is_ok_and(|was| was == octets) {
            continue;
        }
        fs::write(&file, octets).map_err(|e| format!("{}: {e}", file.display()))?;
    }
    Ok(())
}

/// Ends the process with a word about why.
fn ends(why: &str) -> ! {
    eprintln!("rpc-peer: {why}");
    process::exit(1);
}

/// The memory that this process holds, in KiB, as the system's `ps` says:
/// there is no way to ask without it but in unsafe code.
fn holds() -> Option<u64> {
    let of = ["-o", "rss=", "-p", &process::id().to_string()];
    let out = Command::new("ps").args(of).output().ok()?;
    String::from_utf8(out.stdout).ok()?.trim().parse().ok()
}

fn limits() {
    let start = Instant::now();
    thread::spawn(|| {
        // Nothing is said to it. It hears only of the end.
        let _ = io::stdin().read_to_end(&mut Vec::new());
        process::exit(0);
    });
    thread::spawn(move || {
        loop {
            thread::sleep(Duration::from_secs(1));
            if start.elapsed() > TIME {
                ends(&format!("has run for {TIME:?}"));
            }
            match holds() {
                Some(kib) if kib < MEMORY => {}
                Some(kib) => ends(&format!("holds {kib} KiB of memory")),
                None => ends("can't tell how much memory it holds"),
            }
        }
    });
}

fn says(line: &str) -> Result<(), String> {
    let mut out = io::stdout().lock();
    writeln!(out, "rpc-peer: {line}")
        .and_then(|()| out.flush())
        .map_err(|e| format!("its standard output: {e}"))
}

fn run(realm: &str, who: &str, date: &str, calls: &str) -> Result<(), String> {
    limits();
    let who = NODES.into_iter().find(|n| n.name == who).ok_or(who);
    let who = who.map_err(|w| format!("--who {w}: no node of the realm"))?;
    let does = Does::Call {
        calls: number("--calls", calls)?,
    };
    let mut peer = Peer::new(&Options {
        realm: Path::new(realm),
        who,
        date: number("--date", date)?,
        other: None,
        pace: Pace::default(),
        far: 0,
    })?;
    says(&format!("port {} node {}", peer.port(), who.id()))?;
    let r = peer.follow(does, GUEST.id());
    says(&format!(
        "all is right: {calls} calls in ms: median {}, longest {}; the bind {}; refused after {} \
         with {} ms to wait; {} connection, {} datagrams sent and {} received; nothing left",
        r.went.calls.median,
        r.went.calls.longest,
        r.went.bind,
        r.went.refused.after,
        r.went.refused.wait / 1_000_000,
        r.connections,
        r.sent,
        r.came,
    ))?;
    loop {
        peer.runs(100);
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let done = match args[..] {
        ["issue", "--built", built, "--to", to] => issue(built, to),
        [
            "run",
            "--realm",
            realm,
            "--who",
            who,
            "--date",
            date,
            "--does",
            "call",
            "--calls",
            calls,
        ] => run(realm, who, date, calls),
        _ => Err(USAGE.into()),
    };
    match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("rpc-peer: {e}");
            ExitCode::FAILURE
        }
    }
}
