// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The time servers behind the announced router, for the runs that have some
//! (C34c): `fuzz/nts-peer`, a program of its own. It has the server's half of
//! rustls and turns on `aspis-crypto/outside`, so xtask doesn't link it.
//!
//! It is a child of this process, and packets go through its standard input
//! and output, each after its length in two octets. **Neither has a socket for
//! them,** so a guest that asks for the time never reaches this machine's
//! network. What the child logs joins the run's lines.
//!
//! The child ends with its input. It is killed only if it doesn't, by the
//! handle that started it.

use std::io::{BufRead, BufReader, Read, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use super::places::PACKET_MAX;
use crate::{fuzz, qemu, run_cmd};

/// How long after the end of its input it may take to end.
const ENDS: Duration = Duration::from_secs(5);
const LOOKS_EVERY: Duration = Duration::from_millis(50);

/// What a run's time servers are like.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Servers {
    /// `nts_peer::outside::Scene`, by its name.
    pub scene: &'static str,
    /// The true time at the start, in seconds after the build's date. It never
    /// is this machine's date, so a test's result doesn't depend on that.
    pub ahead: i64,
}

/// Builds the program, before a run's time counts.
pub fn build() {
    run_cmd(
        fuzz::cargo()
            .args(["build", "--locked", "--manifest-path", fuzz::MANIFEST])
            .args(["-p", "nts-peer", "--bin", "nts-peer", "--target-dir"])
            .arg(fuzz::host_target_dir()),
    );
}

fn program() -> PathBuf {
    fuzz::host_target_dir().join("debug/nts-peer")
}

/// What comes from the child.
pub enum Came {
    Packet(Vec<u8>),
    Line(String),
    /// It closed its output, or sent no packet.
    Over,
}

pub struct Outside {
    child: Child,
    to: Option<ChildStdin>,
    came: Receiver<Came>,
    readers: Vec<JoinHandle<()>>,
}

impl Outside {
    /// Starts the program that [`build`] built.
    pub fn start(servers: Servers) -> Result<Outside, String> {
        let truth = qemu::from_build(servers.ahead);
        let mut c = Command::new(program());
        c.args(["--scene", servers.scene, "--truth", &truth.to_string()]);
        Outside::of(c)
    }

    fn of(mut c: Command) -> Result<Outside, String> {
        c.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = c.spawn().map_err(|e| format!("nts-peer: {e}"))?;
        let to = child.stdin.take();
        let (packets, lines) = (child.stdout.take(), child.stderr.take());
        let (send, came) = channel();
        let mut readers = Vec::new();
        // Both end with the child's outputs.
        if let Some(packets) = packets {
            let send = send.clone();
            readers.push(thread::spawn(move || read(packets, &send)));
        }
        if let Some(lines) = lines {
            readers.push(thread::spawn(move || {
                for line in BufReader::new(lines).lines().map_while(Result::ok) {
                    let _ = send.send(Came::Line(line));
                }
            }));
        }
        Ok(Outside {
            child,
            to,
            came,
            readers,
        })
    }

    /// Hands it a packet of the node's. Whether it took it.
    pub fn send(&mut self, packet: &[u8]) -> bool {
        let Some(to) = &mut self.to else { return false };
        let Ok(length) = u16::try_from(packet.len()) else {
            return false;
        };
        let all = [&length.to_be_bytes()[..], packet].concat();
        to.write_all(&all).and_then(|()| to.flush()).is_ok()
    }

    /// What came by now, if anything did.
    pub fn came(&self) -> Option<Came> {
        self.came.try_recv().ok()
    }

    /// Ends it, and gives its last lines. It fails unless it ended well by
    /// itself.
    pub fn end(mut self) -> (Vec<String>, Result<(), String>) {
        let status = self.stop();
        for r in self.readers.drain(..) {
            let _ = r.join();
        }
        let lines = self.came.try_iter().filter_map(|c| match c {
            Came::Line(line) => Some(line),
            _ => None,
        });
        (lines.collect(), status)
    }

    fn stop(&mut self) -> Result<(), String> {
        drop(self.to.take());
        for _ in 0..ENDS.as_millis() / LOOKS_EVERY.as_millis() {
            match self.child.try_wait() {
                Ok(Some(status)) if status.success() => return Ok(()),
                Ok(Some(status)) => return Err(format!("nts-peer ended with {status}")),
                Ok(None) => thread::sleep(LOOKS_EVERY),
                Err(e) => return Err(format!("nts-peer: {e}")),
            }
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
        Err("nts-peer didn't end with its input".into())
    }
}

impl Drop for Outside {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

fn read(from: impl Read, to: &Sender<Came>) {
    let mut from = BufReader::new(from);
    let mut length = [0; 2];
    while from.read_exact(&mut length).is_ok() {
        let mut packet = vec![0; usize::from(u16::from_be_bytes(length))];
        if packet.len() > PACKET_MAX || from.read_exact(&mut packet).is_err() {
            break;
        }
        if to.send(Came::Packet(packet)).is_err() {
            return;
        }
    }
    let _ = to.send(Came::Over);
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use super::*;

    /// A child that gives back what it gets, and has a line for its log. The
    /// real one is another workspace's, and has tests there.
    fn echo(script: &str) -> Outside {
        let mut c = Command::new("sh");
        c.args(["-c", script]);
        Outside::of(c).unwrap()
    }

    fn next(o: &Outside) -> Came {
        o.came.recv_timeout(Duration::from_secs(30)).unwrap()
    }

    #[test]
    fn packets_and_lines_come_apart() {
        let mut o = echo("echo 'a line' >&2; exec cat");
        for n in [0, 1, 40, PACKET_MAX] {
            assert!(o.send(&vec![n as u8; n]));
        }
        let (mut sizes, mut lines) = (Vec::new(), Vec::new());
        while sizes.len() < 4 || lines.is_empty() {
            match next(&o) {
                Came::Packet(p) => sizes.push(p.len()),
                Came::Line(l) => lines.push(l),
                Came::Over => panic!("it is over"),
            }
        }
        assert_eq!(sizes, [0, 1, 40, PACKET_MAX]);
        assert_eq!(lines, ["a line"]);
        assert_eq!(o.end(), (Vec::new(), Ok(())));
    }

    #[test]
    fn its_end_is_seen_and_a_bad_one_fails() {
        // A length over the longest packet's.
        let o = echo("printf '\\377\\377'; cat > /dev/null; echo last >&2; exit 3");
        assert!(matches!(next(&o), Came::Over));
        let (lines, status) = o.end();
        assert_eq!(lines, ["last"]);
        assert!(status.unwrap_err().contains("ended with"));
    }

    #[test]
    fn one_that_goes_on_is_killed() {
        let start = Instant::now();
        let (_, status) = echo("exec sleep 60").end();
        assert!(status.unwrap_err().contains("didn't end"));
        assert!(start.elapsed() < Duration::from_secs(30));
    }
}
