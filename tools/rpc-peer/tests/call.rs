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

use rpc_peer::peer::{Does, Options, Peer};
use rpc_peer::realm::{self, GUEST, Node, PEER};

/// 2026-12-24 00:00:00 UTC.
const BUILT: i64 = 1_798_070_400;
const DOES: Does = Does::Call { calls: 5 };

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

fn who(realm: &Path, who: Node) -> Options<'_> {
    Options {
        realm,
        who,
        date: BUILT + 3_600,
        other: None,
    }
}

#[test]
fn two_nodes_call_each_other_on_one_connection() {
    let files = Files::new("calls");
    let (tell_a, hear_a) = channel();
    let (tell_b, hear_b) = channel();
    let (port, at) = channel();
    let to = files.0.clone();
    let one = thread::spawn(move || {
        let mut peer = Peer::new(&who(&to, PEER)).unwrap();
        port.send(peer.port()).unwrap();
        let went = peer.follow(DOES, GUEST.id());
        both_end(&peer, &tell_a, &hear_b);
        went
    });
    let to = files.0.clone();
    let two = thread::spawn(move || {
        let mut there = who(&to, GUEST);
        let at = at.recv().unwrap();
        there.other = Some((PEER.id(), ([0u16, 0, 0, 0, 0, 0, 0, 1], at).into()));
        let mut peer = Peer::new(&there).unwrap();
        let went = peer.dials(DOES, PEER.id());
        both_end(&peer, &tell_b, &hear_a);
        went
    });
    let (one, two) = (one.join().unwrap(), two.join().unwrap());
    println!("{one:?}\n{two:?}");
    for r in [&one, &two] {
        assert_eq!((r.connections, r.went.refused.after), (1, 14));
        assert!(r.went.refused.wait > 0);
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
