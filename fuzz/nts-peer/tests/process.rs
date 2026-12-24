// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The program `nts-peer` as `cargo xtask` has it: a child with packets on its
//! standard input and output. Each wait here has an end, since the child is
//! killed after [`MOST`].

use std::io::{Read, Write};
use std::net::Ipv6Addr;
use std::process::{Child, Command, Output, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::thread;
use std::time::Duration;

use nts_peer::halves::dns_addresses;
use nts_peer::list::SERVERS;
use nts_peer::places::{PACKET_MAX, RESOLVER, SCENE, address, is_place};

const MOST: Duration = Duration::from_secs(60);
const TRUTH: &str = "1800000000";
const NODE: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 9);

struct Peer(Child);

impl Drop for Peer {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn peer(arguments: &[&str]) -> Peer {
    let mut c = Command::new(env!("CARGO_BIN_EXE_nts-peer"));
    c.args(arguments).stdin(Stdio::piped());
    c.stdout(Stdio::piped()).stderr(Stdio::piped());
    Peer(c.spawn().unwrap())
}

fn first() -> Peer {
    plays("first")
}

fn plays(scene: &str) -> Peer {
    peer(&["--scene", scene, "--truth", TRUTH])
}

/// Its packets, from a thread that ends with its output.
fn packets(p: &mut Peer) -> Receiver<Vec<u8>> {
    let mut out = p.0.stdout.take().unwrap();
    let (to, all) = channel();
    thread::spawn(move || {
        let mut length = [0; 2];
        while out.read_exact(&mut length).is_ok() {
            let mut packet = vec![0; usize::from(u16::from_be_bytes(length))];
            if out.read_exact(&mut packet).is_err() || to.send(packet).is_err() {
                return;
            }
        }
    });
    all
}

/// Waits for its end, for so long at most: its status and what it logged.
fn end(mut p: Peer) -> (Option<i32>, String) {
    drop(p.0.stdin.take());
    let mut log = p.0.stderr.take().unwrap();
    for _ in 0..MOST.as_millis() / 20 {
        if let Some(status) = p.0.try_wait().unwrap() {
            let mut said = String::new();
            log.read_to_string(&mut said).unwrap();
            return (status.code(), said);
        }
        thread::sleep(Duration::from_millis(20));
    }
    panic!("it doesn't end");
}

fn give(p: &mut Peer, packet: &[u8]) {
    let input = p.0.stdin.as_mut().unwrap();
    let length = (packet.len() as u16).to_be_bytes();
    input.write_all(&[&length[..], packet].concat()).unwrap();
    input.flush().unwrap();
}

/// A question for the addresses of `name`, as a packet. Its checksum isn't
/// looked at.
fn question(name: &str) -> Vec<u8> {
    let mut data = vec![0, 7, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.') {
        data.push(label.len() as u8);
        data.extend(label.as_bytes());
    }
    data.extend([0, 0, 28, 0, 1]);
    let length = 8 + data.len() as u16;
    let mut packet = vec![0x60, 0, 0, 0];
    packet.extend(length.to_be_bytes());
    packet.extend([17, 64]);
    packet.extend(NODE.octets());
    packet.extend(RESOLVER.octets());
    for part in [50_000, 53, length, 0] {
        packet.extend(u16::to_be_bytes(part));
    }
    packet.extend(data);
    packet
}

#[test]
fn it_answers_for_a_name_and_ends_with_its_input() {
    let mut p = first();
    let all = packets(&mut p);
    for n in [3, 1, 4] {
        let name = SERVERS[n].name;
        give(&mut p, &question(name));
        let answer = all.recv_timeout(MOST).unwrap();
        assert_eq!(answer[8..24], RESOLVER.octets());
        assert_eq!(answer[24..40], NODE.octets());
        let at = address(n as u16);
        assert!(is_place(at));
        assert_eq!(answer[48..], dns_addresses(7, name, &[at]));
        // The words of the pseudo-header and the datagram add up.
        let pseudo = [&answer[8..40], &[0, 0, answer[4], answer[5], 0, 0, 0, 17]].concat();
        let words = pseudo.chunks(2).chain(answer[40..].chunks(2));
        let word = |c: &[u8]| u32::from(c[0]) << 8 | u32::from(*c.get(1).unwrap_or(&0));
        let sum: u32 = words.map(word).sum();
        assert_eq!((sum & 0xffff) + (sum >> 16), 0xffff);
    }
    let (status, said) = end(p);
    assert_eq!(status, Some(0), "{said}");
    // The places are those of the order in which it was asked.
    for line in [
        "four.example.test lies by an hour",
        "two.example.test is silent",
        "five.example.test is right and slow",
        "3 packets came: ",
    ] {
        assert!(said.contains(line), "{line}: {said}");
    }
}

/// Each scene gives the servers their parts anew, in the order in which their
/// names are asked for then.
#[test]
fn one_scene_after_the_other() {
    let mut p = plays("refused");
    let all = packets(&mut p);
    let ask = |p: &mut Peer, order: [usize; 5]| {
        for n in order {
            give(p, &question(SERVERS[n].name));
            all.recv_timeout(MOST).unwrap();
        }
    };
    ask(&mut p, [4, 3, 2, 1, 0]);
    for scene in ["disagree", "honest"] {
        give(&mut p, &[&[SCENE], scene.as_bytes()].concat());
        ask(&mut p, [1, 0, 2, 3, 4]);
    }
    let (status, said) = end(p);
    assert_eq!(status, Some(0), "{said}");
    let lines = said.lines().filter_map(|l| l.strip_prefix("nts-peer: "));
    let lines: Vec<_> = lines.filter(|l| !l.contains("packets came")).collect();
    assert_eq!(
        lines,
        [
            "five.example.test lies by an hour",
            "four.example.test is right",
            "three.example.test is late",
            "two.example.test has another's certificate",
            "one.example.test is under another root",
            "the scene disagree begins",
            "two.example.test is right",
            "one.example.test is right",
            "three.example.test lies by an hour",
            "four.example.test lies by an hour",
            "five.example.test is an hour behind",
            "the scene honest begins",
            "two.example.test is right",
            "one.example.test is right",
            "three.example.test is right",
            "four.example.test is right",
            "five.example.test is right",
        ]
    );
}

#[test]
fn what_no_guest_sends_ends_it_with_an_error() {
    let long = vec![0x60; PACKET_MAX + 1];
    let mut elsewhere = question(SERVERS[0].name);
    elsewhere[39] ^= 1;
    for (packet, why) in [
        (long, "a packet of 1501 octets"),
        (vec![0x60; 12], "12 octets that are no packet"),
        (elsewhere, "a datagram to 2001:db8::52 port 53"),
        (question("nts.example"), "it asks for the name nts.example"),
        ([&[SCENE], &b"none"[..]].concat(), "there is no scene none"),
    ] {
        let mut p = first();
        give(&mut p, &packet);
        let (status, said) = end(p);
        assert_eq!(status, Some(1), "{said}");
        assert!(said.contains(why), "{why}: {said}");
    }
}

#[test]
fn it_wants_a_scene_and_a_time() {
    for arguments in [&[][..], &["--scene", "none", "--truth", TRUTH]] {
        let mut c = Command::new(env!("CARGO_BIN_EXE_nts-peer"));
        let Output { status, .. } = c.args(arguments).stdin(Stdio::null()).output().unwrap();
        assert_eq!(status.code(), Some(2));
    }
}
