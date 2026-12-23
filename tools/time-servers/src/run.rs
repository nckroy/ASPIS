// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Runs a program for a limited time. Nothing here waits without an end.

use std::io::{Read, Write};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
use std::thread;
use std::time::{Duration, Instant};

/// The most octets taken from a program. A server decides how much it sends.
const MAX_OUTPUT: usize = 1 << 20;

/// What a program wrote, and how it ended.
#[derive(Debug)]
pub struct Output {
    pub out: Vec<u8>,
    pub err: Vec<u8>,
    /// Whether it ended by itself, and well. A program that was ended
    /// because `enough` had come counts as well.
    pub success: bool,
}

/// A child process that is ended when this is dropped, so none outlives the
/// tool, whatever happens.
pub struct Ended(pub Child);

impl Drop for Ended {
    fn drop(&mut self) {
        // Both fail only if it has already ended.
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Reads `from` in a thread of its own, until it ends or has given too much.
pub fn pieces(mut from: impl Read + Send + 'static) -> Receiver<Vec<u8>> {
    let (send, receive) = channel();
    thread::spawn(move || {
        let mut piece = [0; 4096];
        let mut total = 0;
        while let Ok(n @ 1..) = from.read(&mut piece) {
            total += n;
            // The piece that is too much goes on, so that the reader knows.
            if send.send(piece[..n].to_vec()).is_err() || total > MAX_OUTPUT {
                break;
            }
        }
    });
    receive
}

/// Runs `command` with `input`, for at most `limit`. As soon as `enough` is
/// true of what it wrote, it is ended. Its input stays open until then if
/// `hold` is set, for a program that would otherwise end with its input.
pub fn run(
    command: &mut Command,
    input: &[u8],
    hold: bool,
    limit: Duration,
    enough: impl Fn(&[u8]) -> bool,
) -> Result<Output, String> {
    let until = Instant::now() + limit;
    let name = command.get_program().to_string_lossy().into_owned();
    let child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("{name}: {e}"))?;
    let mut child = Ended(child);
    // The input is short enough for the pipe's buffer, so this can't wait.
    assert!(input.len() <= 512);
    let mut stdin = child.0.stdin.take();
    if let Some(pipe) = &mut stdin {
        // A program that has ended already says why on its own.
        let _ = pipe.write_all(input);
    }
    if !hold {
        drop(stdin.take());
    }
    let out = pieces(child.0.stdout.take().ok_or("no output")?);
    let err = pieces(child.0.stderr.take().ok_or("no error output")?);

    let mut written = Vec::new();
    let left = |until: Instant| until.saturating_duration_since(Instant::now());
    let success = 'ended: loop {
        if enough(&written) {
            break true;
        }
        match out.recv_timeout(left(until)) {
            Ok(piece) => written.extend(piece),
            Err(RecvTimeoutError::Timeout) => {
                return Err(format!("{name}: no answer in {} s", limit.as_secs()));
            }
            // It has closed its output, so it is about to end.
            Err(RecvTimeoutError::Disconnected) => loop {
                match child.0.try_wait() {
                    Ok(Some(status)) => break 'ended status.success(),
                    Ok(None) if left(until).is_zero() => {
                        return Err(format!("{name}: it didn't end in {} s", limit.as_secs()));
                    }
                    Ok(None) => thread::sleep(Duration::from_millis(5)),
                    Err(e) => return Err(format!("{name}: {e}")),
                }
            },
        }
        if written.len() > MAX_OUTPUT {
            return Err(format!("{name}: too much output"));
        }
    };
    drop(child);
    // The process is gone, so its error output has an end. Another that it
    // started could still hold it, so this has a limit too.
    let mut errors = Vec::new();
    while let Ok(piece) = err.recv_timeout(Duration::from_secs(1)) {
        errors.extend(piece);
    }
    Ok(Output {
        out: written,
        err: errors,
        success,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sh(script: &str, input: &[u8], hold: bool, limit: u64) -> Result<Output, String> {
        let mut command = Command::new("sh");
        command.args(["-c", script]);
        let limit = Duration::from_millis(limit);
        run(&mut command, input, hold, limit, |o| o.ends_with(b"enough"))
    }

    #[test]
    fn a_program_ends_by_itself_or_is_ended() {
        let o = sh("cat; echo no >&2", b"text", false, 30_000).unwrap();
        assert_eq!(
            (&o.out[..], &o.err[..], o.success),
            (&b"text"[..], &b"no\n"[..], true)
        );
        assert!(!sh("exit 3", b"", false, 30_000).unwrap().success);
        // It has said enough, and would go on for a minute.
        let start = Instant::now();
        let o = sh("printf enough; exec sleep 60", b"", true, 30_000).unwrap();
        assert!(o.success && start.elapsed() < Duration::from_secs(30));
    }

    #[test]
    fn no_wait_is_without_end() {
        let start = Instant::now();
        // It is silent; it holds its input, which stays open; it closes its
        // output and stays; it never stops talking.
        for (script, why) in [
            ("exec sleep 60", "no answer"),
            ("cat", "no answer"),
            ("exec >&- 2>&-; exec sleep 60", "didn't end"),
        ] {
            let e = sh(script, b"", true, 300).unwrap_err();
            assert!(e.contains(why), "{script}: {e}");
        }
        let e = sh("while :; do echo talk; done", b"", true, 60_000);
        assert_eq!(e.err(), Some("sh: too much output".into()));
        assert!(start.elapsed() < Duration::from_secs(60));
    }

    #[test]
    fn a_program_that_is_missing() {
        let mut none = Command::new("/nonexistent/openssl");
        let e = run(&mut none, b"", false, Duration::from_secs(1), |_| false);
        assert!(e.unwrap_err().starts_with("/nonexistent/openssl: "));
    }
}
