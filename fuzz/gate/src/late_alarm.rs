// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Timeout artifacts that an alarm wrote after the exit line of the
//! libFuzzer process it went off in (docs/design/call-language.md, "The
//! harness").
//!
//! The harness's stop can hang a libFuzzer process in its exit: its
//! handler of the SIGINT says [`RUN_INTERRUPTED`] and then waits for the C
//! library's allocator, whose lock the interrupted input holds. That input
//! gets no further, but libFuzzer's alarm still counts its time. So with a
//! timeout of 1 s the alarm goes off about a second later, reports the
//! input and saves it as `timeout-<SHA-1>`. The alarm's handler allocates
//! too. It opens the file, hangs before it has written an octet, and never
//! gets to its `ERROR: libFuzzer: timeout`. The nightly of 2026-12-23 ended
//! so, with an empty file as its finding.
//!
//! Such a file says nothing of the input's own time, so it isn't a finding
//! by itself. But the input may have been a slow one that the stop
//! interrupted. So the harness runs it once more by itself, when it has it
//! ([`Late::Input`]), and that decides ([`replay_is_clean`]).

use std::time::SystemTime;

use crate::{
    Target,
    harness::{self, RUN_INTERRUPTED},
};

/// A new file in a run's artifacts directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Artifact {
    pub name: String,
    pub octets: Vec<u8>,
    /// When it was last written, if that and its octets could be read.
    pub modified: Option<SystemTime>,
}

/// The log of a libFuzzer process that the harness's stop left running.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Log {
    pub text: String,
    /// A file that the process's late alarm wrote can't be older than
    /// this. For a fork-mode job it is when its log was last written: the
    /// alarm's handler opens the file after the last line it prints, and a
    /// process that hangs there prints no more. With one worker,
    /// `/usr/bin/time` adds its lines to the log at the end, so it is when
    /// the harness read the exit line. `None` if it isn't known, and then
    /// the log explains no file by its time.
    pub since: Option<SystemTime>,
}

/// What an artifact that a late alarm wrote holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Late {
    /// The whole input, from the log or from the file. Its SHA-1 is the
    /// one in the file's name.
    Input(Vec<u8>),
    /// Nothing: the file is empty, and the input was over the 256 octets
    /// that libFuzzer prints (`kMaxUnitSizeToPrint` in `FuzzerLoop.cpp`).
    Lost,
}

/// What a log shows of the alarm that went off after its exit line.
struct Dump {
    /// The input, as the hexadecimal line gives it.
    printed: Option<Vec<u8>>,
    /// The name of the file it says it wrote.
    written: Option<String>,
    /// Whether it named the input's base unit and then printed neither the
    /// input nor a file's name.
    cut: bool,
}

/// The alarm's report after a log's exit line, if there is one.
fn dump(log: &str) -> Option<Dump> {
    let mut lines = log.lines().map(str::trim_end);
    lines.find(|l| l.ends_with(RUN_INTERRUPTED))?;
    lines.find(|l| l.starts_with("ALARM: working on the last Unit"))?;
    lines.find(|l| l.contains("; base unit: "))?;
    let rest: Vec<&str> = lines.collect();
    let hex = rest.first().filter(|l| l.starts_with("0x"));
    let written = rest
        .iter()
        .find_map(|l| l.split_once("; Test unit written to "))
        .map(|(_, path)| path.rsplit('/').next().unwrap_or(path).to_string());
    Some(Dump {
        printed: hex.and_then(|l| octets(l)),
        cut: hex.is_none() && written.is_none(),
        written,
    })
}

/// The octets of libFuzzer's hexadecimal line, `0x6f,0x72,0xa,`.
fn octets(line: &str) -> Option<Vec<u8>> {
    line.strip_suffix(',')?
        .split(',')
        .map(|o| u8::from_str_radix(o.strip_prefix("0x")?, 16).ok())
        .collect()
}

/// The SHA-1 in a timeout artifact's name, `timeout-<40 hex digits>`.
fn timeout_sha1(name: &str) -> Option<&str> {
    name.strip_prefix("timeout-")
        .filter(|h| h.len() == 40 && h.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// For each of a run's new artifacts, what it holds if an alarm wrote it
/// after the exit line of its process, and `None` if it counts as it is.
///
/// `logs` are the logs of the processes that the harness's stop left
/// running: the run's own with one worker, and in fork mode those of the
/// jobs that the parent still waited for. The harness asks only of a run
/// that it killed after its stop, and whose logs report no finding
/// ([`harness::killed_after_stop_cleanly`]). If one does, every artifact
/// counts here too.
///
/// Only a timeout's can be a late alarm's. A crash or an out-of-memory is
/// one whenever it happens. The log ties it to the alarm in one of three
/// ways:
///
/// - The log prints the input, and the name has its SHA-1. The nightly's
///   artifact is one.
/// - The log says that it wrote this file, and the name has the SHA-1 of
///   what the file holds.
/// - The input was too long to print, and the file is empty. Then the log
///   has no name for it, so other things must rule out that anything else
///   wrote it. It is no older than the log's last line ([`Log::since`]),
///   and there are no more such files than logs whose alarm was cut short
///   so. A libFuzzer process that isn't stuck leaves a timeout's file empty
///   only if the stop's SIGINT cuts its write short, so before any late
///   alarm. And one that is stuck still has its log here, since the
///   fork-mode parent deletes a job's log only once the job has ended.
///
/// The time of a fork-mode parent's own exit line plays no part. The parent
/// says it when it takes up the interrupted job, after it has merged the
/// jobs that ended before, and by then a late alarm may have gone off.
pub fn explain(artifacts: &[Artifact], logs: &[Log]) -> Vec<Option<Late>> {
    if logs.iter().any(|l| harness::worker_log_is_finding(&l.text)) {
        return vec![None; artifacts.len()];
    }
    let dumps: Vec<Dump> = logs.iter().filter_map(|l| dump(&l.text)).collect();
    let mut late: Vec<Option<Late>> = artifacts
        .iter()
        .map(|a| {
            let sha1 = timeout_sha1(&a.name)?;
            dumps.iter().find_map(|d| {
                let input = match &d.printed {
                    Some(printed) => printed,
                    None if d.written.as_ref() == Some(&a.name) => &a.octets,
                    None => return None,
                };
                (sha1_hex(input) == sha1).then(|| Late::Input(input.clone()))
            })
        })
        .collect();
    // The empty files, and the alarms that could have written one, each by
    // time. Every file needs an alarm of its own that is no later, so the
    // first file goes with the first alarm, and so on.
    let mut lost: Vec<(SystemTime, usize)> = artifacts
        .iter()
        .enumerate()
        .filter(|(i, a)| {
            late[*i].is_none() && timeout_sha1(&a.name).is_some() && a.octets.is_empty()
        })
        .filter_map(|(i, a)| Some((a.modified?, i)))
        .collect();
    let mut cut: Vec<SystemTime> = logs
        .iter()
        .filter(|l| dump(&l.text).is_some_and(|d| d.cut))
        .filter_map(|l| l.since)
        .collect();
    lost.sort();
    cut.sort();
    if lost.len() <= cut.len() && lost.iter().zip(&cut).all(|((at, _), since)| at >= since) {
        for (_, i) in lost {
            late[i] = Some(Late::Lost);
        }
    }
    late
}

/// How long the harness lets one input's replay take in all, in seconds.
/// libFuzzer's own `-timeout` comes first, at most half of it and a second
/// late. But the alarm that reports a slow input can hang as the late one
/// did, and then only this ends the replay.
pub fn replay_limit_s(t: &Target) -> u64 {
    2 * u64::from(t.timeout_s) + harness::WORKER_STOP_GRACE_S
}

/// Whether the replay of one input, which exited with 0 or not
/// (`success`), shows that it is no finding: it ran to its end in less
/// than the target's timeout, by the time that libFuzzer prints. The alarm
/// isn't enough for that. It goes off once in half the timeout and a
/// second, whenever the input began, and rounds the input's time down. So
/// with a timeout of 1 s, an input of nearly 2 s can end before it.
pub fn replay_is_clean(t: &Target, success: bool, log: &str) -> bool {
    success && executed_ms(log).is_some_and(|ms| ms < 1000 * u64::from(t.timeout_s))
}

/// The milliseconds in `Executed <file> in <n> ms`, which libFuzzer prints
/// after it has run a file (`FuzzerDriver.cpp`).
pub fn executed_ms(log: &str) -> Option<u64> {
    log.lines().find_map(|l| {
        let (_, n) = l.strip_prefix("Executed ")?.rsplit_once(" in ")?;
        n.trim_end().strip_suffix(" ms")?.parse().ok()
    })
}

/// SHA-1 (FIPS 180-4) in hexadecimal, as libFuzzer names an artifact. It
/// only matches a file with a log.
pub fn sha1_hex(data: &[u8]) -> String {
    let mut h: [u32; 5] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0];
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&((data.len() as u64).wrapping_mul(8)).to_be_bytes());
    for block in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for (i, word) in block.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*word);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, x) in w.iter().enumerate() {
            let (f, k) = match i {
                0..20 => ((b & c) | (!b & d), 0x5a827999),
                20..40 => (b ^ c ^ d, 0x6ed9eba1),
                40..60 => ((b & c) | (b & d) | (c & d), 0x8f1bbcdc),
                _ => (b ^ c ^ d, 0xca62c1d6),
            };
            let t = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(*x);
            (e, d, c, b, a) = (d, c, b.rotate_left(30), a, t);
        }
        for (x, y) in h.iter_mut().zip([a, b, c, d, e]) {
            *x = x.wrapping_add(y);
        }
    }
    h.iter().map(|x| format!("{x:08x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha1_vectors() {
        // FIPS 180-4's examples, and the empty string.
        assert_eq!(sha1_hex(b""), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
        assert_eq!(sha1_hex(b"abc"), "a9993e364706816aba3e25717850c26c9cd0d89d");
        assert_eq!(
            sha1_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "84983e441c3bd26ebaae4aa1f95129e5e54670f1"
        );
    }

    #[test]
    fn hexadecimal_lines() {
        assert_eq!(octets("0x6f,0x0,0xa,"), Some(vec![0x6f, 0, 0x0a]));
        // Cut short, or no such line.
        for bad in ["0x6f,0x0", "0x6f,0x", "0x6f,,", "6f,", "0x100,", ""] {
            assert_eq!(octets(bad), None, "{bad}");
        }
    }
}
