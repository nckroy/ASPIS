// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Two peers on this host, each in a thread, with real certificates, real
//! TLS and real sockets between them. It is what the boot test does with one
//! of them and a node in QEMU.

use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::time::{Duration, Instant};
use std::{fs, thread};

use aspis_rpc_trial::{Pace, Went};
use rpc_peer::peer::{Does, Options, Peer};
use rpc_peer::realm::{self, GUEST, Node, PEER};

/// 2026-12-24 00:00:00 UTC.
const BUILT: i64 = 1_798_070_400;
const CALLS: u32 = 5;
const DOES: Does = Does::Call { calls: CALLS };

/// The realm's files, in a directory of the test's own.
struct Files(PathBuf);

impl Files {
    fn new(of: &str) -> Files {
        let to = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("rpc-peer-{of}"));
        fs::create_dir_all(&to).unwrap();
        for (name, octets) in realm::issue(BUILT) {
            fs::write(to.join(name), octets).unwrap();
        }
        Files(to)
    }
}

impl Drop for Files {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Goes on until the other one is through too, which may need an answer yet.
fn both_end(peer: &Peer, tell: &Sender<()>, hear: &Receiver<()>) {
    tell.send(()).unwrap();
    while hear.try_recv() == Err(std::sync::mpsc::TryRecvError::Empty) {
        peer.runs(20);
    }
    peer.runs(200);
}

fn who(realm: &Path, who: Node, pace: Pace) -> Options<'_> {
    Options {
        realm,
        who,
        date: BUILT + 3_600,
        other: None,
        pace,
        far: 0,
    }
}

/// A run of the two, in which `GUEST` dials. Each has its own pace, and a
/// datagram takes `far` ms more on its way.
fn both(files: &Files, [follows, dials]: [Pace; 2], far: u64) -> [Went; 2] {
    let (tell_a, hear_a) = channel();
    let (tell_b, hear_b) = channel();
    let (port, at) = channel();
    let to = files.0.clone();
    let one = thread::spawn(move || {
        let there = Options {
            far,
            ..who(&to, PEER, follows)
        };
        let mut peer = Peer::new(&there).unwrap();
        port.send(peer.port()).unwrap();
        let went = peer.follow(DOES, GUEST.id());
        both_end(&peer, &tell_a, &hear_b);
        went
    });
    let to = files.0.clone();
    let two = thread::spawn(move || {
        let mut there = who(&to, GUEST, dials);
        let at = at.recv().unwrap();
        there.far = far;
        there.other = Some((PEER.id(), ([0u16, 0, 0, 0, 0, 0, 0, 1], at).into()));
        let mut peer = Peer::new(&there).unwrap();
        let went = peer.dials(DOES, PEER.id());
        both_end(&peer, &tell_b, &hear_a);
        went
    });
    let went = [one.join().unwrap(), two.join().unwrap()];
    println!("{went:?}");
    went.map(|r| {
        assert_eq!(r.connections, 1);
        assert!(r.went.refused.wait > 0);
        r.went
    })
}

/// A call that hangs ends the test soon.
const PACE: Pace = Pace {
    bind: 60_000,
    call: 10_000,
    before_give: 0,
    before_adds: 0,
};

#[test]
fn two_nodes_call_each_other_on_one_connection() {
    let files = Files::new("calls");
    for r in both(&files, [PACE; 2], 0) {
        assert_eq!(r.refused.after, 14);
    }
}

/// Each manager calls the other one while it serves a `give`. So the two may
/// never be at it at once. That took two clients whose `give`s crossed on
/// their way, so here the way is long, and one node is behind the other by as
/// much as a few of them. Some of these would cross.
#[test]
fn two_gives_never_wait_for_each_other() {
    const FAR: u64 = 30;
    let files = Files::new("gives");
    thread::scope(|s| {
        for ways in 0..6 {
            let late = Pace {
                before_give: ways * FAR,
                ..PACE
            };
            let files = &files;
            s.spawn(move || both(files, [PACE, late], FAR));
        }
    });
}

/// On a slow host the bind's answer isn't kept any more when the last calls
/// come, so one more of them finds a place.
#[test]
fn a_run_that_takes_longer_than_an_answer_is_kept() {
    let files = Files::new("slow");
    let slow = Pace {
        bind: 3_000,
        before_adds: 5_000,
        ..PACE
    };
    for r in both(&files, [slow; 2], 0) {
        assert_eq!(r.refused.after, 15);
    }
}

#[test]
fn the_command_ends_with_its_input() {
    let files = Files::new("command");
    let mut c = Command::new(env!("CARGO_BIN_EXE_rpc-peer"));
    c.arg("run").arg("--realm").arg(&files.0);
    c.args(["--who", "peer", "--date", &BUILT.to_string()]);
    c.args(["--does", "call", "--calls", "5"]);
    c.stdin(Stdio::piped()).stdout(Stdio::piped());
    let mut child = c.spawn().unwrap();
    let mut line = String::new();
    let mut out = BufReader::new(child.stdout.take().unwrap());
    out.read_line(&mut line).unwrap();
    let words: Vec<&str> = line.split_whitespace().collect();
    let ["rpc-peer:", "port", port, "node", node] = words[..] else {
        panic!("{line}");
    };
    assert!(port.parse::<u16>().is_ok_and(|p| p != 0));
    assert_eq!(node, PEER.id().to_string());
    drop(child.stdin.take());
    let start = Instant::now();
    let status = loop {
        if let Some(s) = child.try_wait().unwrap() {
            break s;
        }
        if start.elapsed() > Duration::from_secs(30) {
            child.kill().unwrap();
            panic!("it still runs");
        }
        thread::sleep(Duration::from_millis(20));
    };
    assert!(status.success(), "{status}");
}
