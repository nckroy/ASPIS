// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The other node of the boot test's calls between two nodes (C29):
//! `tools/rpc-peer`, a program of its own. It turns on `aspis-crypto/quic`, so
//! xtask doesn't link it.
//!
//! - [`issue`] has it issue the test realm's certificates, for each build of a
//!   network server with a test identity;
//! - [`Peer`] is a run of it beside QEMU. The guest reaches `::1` of this
//!   machine at `fec0::2`, by QEMU's user network.

use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::OnceLock;
use std::sync::mpsc::{Receiver, channel};
use std::time::Duration;
use std::{env, fs, thread};

use crate::{build_dir, fail, root, run_cmd, source_date_epoch};

/// The variable in which the network server's build finds the directory with
/// the certificates.
pub const DIR: &str = "ASPIS_TEST_IDENTITY_DIR";

/// How long the peer may take to say where it is. It is built by then.
const STARTS: Duration = Duration::from_secs(60);
/// How long after the end of QEMU it may take to say that all was right. The
/// guest said so already, and stayed for a while.
const ENDS: Duration = Duration::from_secs(5);

/// How the last line of a peer begins that found nothing wrong.
const RIGHT: &str = "rpc-peer: all is right: ";

/// A command of the tool's.
fn tool(command: &str) -> Command {
    let mut c = Command::new(env::var("CARGO").unwrap_or_else(|_| "cargo".into()));
    c.current_dir(root())
        .args(["run", "--locked", "--quiet", "-p", "rpc-peer", "--"])
        .arg(command);
    c
}

/// Issues the certificates, dated from the build's date, once for each run of
/// xtask, and says where they are. Files that are the same already aren't
/// written again, so that nothing is built again for them.
pub fn issue() -> PathBuf {
    static ISSUED: OnceLock<PathBuf> = OnceLock::new();
    let issued = ISSUED.get_or_init(|| {
        let dir = build_dir().join("test-identity");
        fs::create_dir_all(&dir).unwrap_or_else(|e| fail(format!("{}: {e}", dir.display())));
        let mut issue = tool("issue");
        issue.args(["--built", &source_date_epoch(), "--to"]);
        run_cmd(issue.arg(&dir));
        dir
    });
    issued.clone()
}

/// A peer that runs. It ends when this is dropped, or its xtask ends: its
/// standard input ends then.
pub struct Peer {
    child: Child,
    lines: Receiver<String>,
    port: u16,
    node: String,
}

impl Peer {
    /// Starts the realm's node `peer`, whose clock shows `date` now, with this
    /// many `[readonly]` calls each way.
    pub fn start(date: i64, calls: u32) -> Result<Peer, String> {
        let mut c = tool("run");
        c.arg("--realm").arg(issue());
        c.args(["--who", "peer", "--date", &date.to_string()]);
        c.args(["--does", "call", "--calls", &calls.to_string()]);
        c.stdin(Stdio::piped()).stdout(Stdio::piped());
        let mut child = c.spawn().map_err(|e| format!("tools/rpc-peer: {e}"))?;
        let out = child.stdout.take().ok_or("rpc-peer has no output")?;
        let (to, lines) = channel();
        // It ends with the peer's output.
        thread::spawn(move || {
            for line in BufReader::new(out).lines().map_while(Result::ok) {
                eprintln!("{line}");
                let _ = to.send(line);
            }
        });
        let mut peer = Peer {
            child,
            lines,
            port: 0,
            node: String::new(),
        };
        let first = peer.lines.recv_timeout(STARTS);
        let first = first.map_err(|_| "rpc-peer didn't say where it is")?;
        (peer.port, peer.node) = place(&first).ok_or(format!("rpc-peer said: {first}"))?;
        Ok(peer)
    }

    /// What the kernel's command line tells the guest of it.
    pub fn args(&self, calls: u32) -> String {
        let Peer { port, node, .. } = self;
        format!(
            " root.network-server.peer=[fec0::2]:{port},{node} root.t-rpc-client.node={node} \
             root.t-rpc-client.calls={calls} root.t-rpc-server.calls={calls}"
        )
    }

    /// Hears whether it found nothing wrong, and ends it.
    pub fn end(self) -> Result<(), String> {
        match self.lines.recv_timeout(ENDS) {
            Ok(line) if line.starts_with(RIGHT) => Ok(()),
            Ok(line) => Err(format!("rpc-peer said: {line}")),
            Err(_) => Err("rpc-peer didn't say that all is right".into()),
        }
    }
}

/// The port and the node ID in its first line.
fn place(line: &str) -> Option<(u16, String)> {
    let rest = line.strip_prefix("rpc-peer: port ")?;
    let (port, node) = rest.split_once(" node ")?;
    Some((port.parse().ok()?, node.into()))
}

impl Drop for Peer {
    fn drop(&mut self) {
        // It ends by itself with its input, but it may be busy.
        drop(self.child.stdin.take());
        for _ in 0..50 {
            if !matches!(self.child.try_wait(), Ok(None)) {
                return;
            }
            thread::sleep(Duration::from_millis(100));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_first_line_says_where_it_is() {
        let line = "rpc-peer: port 51234 node 0e8a-1";
        assert_eq!(place(line), Some((51234, "0e8a-1".into())));
        for bad in ["", "rpc-peer: port x node 1", "rpc-peer: all is right: "] {
            assert_eq!(place(bad), None, "{bad}");
        }
        // The tool really writes both lines so.
        let tool = include_str!("../../tools/rpc-peer/src/main.rs");
        for text in [
            "rpc-peer: {line}",
            "\"port {} node {}\"",
            "\"all is right: ",
        ] {
            assert!(tool.contains(text), "{text}");
        }
    }
}
