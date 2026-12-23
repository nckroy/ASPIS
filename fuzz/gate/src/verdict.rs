// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a fuzzing run's end comes to: whether it ended cleanly, and which
//! of the files it wrote are findings (docs/design/call-language.md, "The
//! harness"). `run` takes both from [`judge`] alone, and `tests/verdict.rs`
//! runs it on a nightly's own logs.

use std::{
    ffi::OsString,
    fs,
    path::{Path, PathBuf},
    time::SystemTime,
};

use crate::{
    harness::{self, InnerLog},
    late_alarm::{self, Artifact, Late, Log},
};

/// A run that has ended, as the harness saw it.
#[derive(Debug, Clone)]
pub struct Ended<'a> {
    /// libFuzzer's exit status, or `None` if a signal ended it.
    pub exit: Option<i32>,
    /// Whether the harness had stopped it at the end of its time.
    pub interrupted: bool,
    /// Whether it ran in fork mode.
    pub fork: bool,
    pub inner: InnerLog,
    /// Whether the harness killed it because it hung after it said that it
    /// was exiting ([`harness::stop_grace_s`]).
    pub stop_killed: bool,
    /// Whether the harness killed it past its backstop
    /// ([`harness::BACKSTOP_GRACE_S`]).
    pub overran: bool,
    /// When the harness read that libFuzzer was exiting on the stop.
    pub exiting: Option<SystemTime>,
    /// Its log, with what `/usr/bin/time` prints at its end.
    pub log: &'a str,
    /// The logs of the jobs that a killed fork-mode parent still waited
    /// for ([`keep_job_logs`]).
    pub job_logs: &'a [Log],
}

/// What a run's end comes to.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Verdict {
    /// Whether libFuzzer ended cleanly, for
    /// [`RunRecord::clean`](harness::RunRecord::clean).
    pub clean: bool,
    /// The names of the files in the artifacts directory that are
    /// findings, for [`RunRecord::artifacts`](harness::RunRecord::artifacts).
    pub findings: Vec<String>,
    /// What to tell of each file that a late alarm wrote.
    pub notes: Vec<String>,
}

/// Judges a run that has ended. It ended cleanly if libFuzzer exited so
/// ([`harness::ended_cleanly`]), or hung after the stop with no finding in
/// its logs and was killed ([`harness::killed_after_stop_cleanly`]).
///
/// `new` are the names of the files that it wrote into `artifacts`. Each is
/// a finding, but for a timeout's that an alarm wrote after the exit line
/// of a process that hung ([`late_alarm::explain`]). If its input is known,
/// `replay` first runs it once, and it stays a finding unless that shows it
/// to be clean. Either way the file, which the alarm may have left empty,
/// then holds the input.
///
/// A file that is no finding moves to `<prefix>-late-<name>`. That leaves
/// its name free, so a run that later finds the same input slow still
/// writes a new file. A file that can't be moved, or written, stays a
/// finding.
///
/// `replay` takes the input's file and a path for its log, and gives the
/// input's milliseconds, or why it isn't clean.
pub fn judge(
    run: &Ended,
    new: Vec<String>,
    artifacts: &Path,
    prefix: &Path,
    mut replay: impl FnMut(&Path, &Path) -> Result<u64, String>,
) -> Verdict {
    let texts: Vec<String> = run.job_logs.iter().map(|l| l.text.clone()).collect();
    let hung = run.stop_killed
        && !run.overran
        && harness::killed_after_stop_cleanly(
            run.interrupted,
            run.fork,
            run.inner,
            run.log,
            &texts,
        );
    let clean =
        hung || harness::ended_cleanly(run.exit, run.interrupted, run.fork, run.inner, run.log);
    let mut verdict = Verdict {
        clean,
        ..Verdict::default()
    };
    if !hung {
        verdict.findings = new;
        return verdict;
    }
    let own = [Log {
        text: run.log.into(),
        since: run.exiting,
    }];
    let left = if run.fork { run.job_logs } else { &own };
    let files: Vec<Artifact> = new
        .into_iter()
        .map(|name| artifact(artifacts, name))
        .collect();
    let late = late_alarm::explain(&files, left);
    for (Artifact { name, .. }, late) in files.into_iter().zip(late) {
        let Some(late) = late else {
            verdict.findings.push(name);
            continue;
        };
        let path = artifacts.join(&name);
        match set_aside(late, &path, &with_suffix(prefix, &name), &mut replay) {
            Ok(note) => verdict.notes.push(format!(
                "no finding: an alarm wrote {name} after libFuzzer's exit line, and {note}"
            )),
            Err(why) => {
                verdict.notes.push(format!(
                    "an alarm wrote {name} after libFuzzer's exit line, but it is a finding: {why}"
                ));
                verdict.findings.push(name);
            }
        }
    }
    verdict
}

/// The new file `name` in `dir`. One that can't be read has no time, so
/// nothing explains it as an empty file.
fn artifact(dir: &Path, name: String) -> Artifact {
    let path = dir.join(&name);
    let read = fs::read(&path).and_then(|o| Ok((o, fs::metadata(&path)?.modified()?)));
    let (octets, modified) = match read {
        Ok((octets, at)) => (octets, Some(at)),
        Err(_) => (vec![], None),
    };
    Artifact {
        name,
        octets,
        modified,
    }
}

/// `<prefix>-late-<name>`.
fn with_suffix(prefix: &Path, name: &str) -> PathBuf {
    let mut p = OsString::from(prefix);
    p.push(format!("-late-{name}"));
    p.into()
}

/// Moves the file at `path`, which a late alarm wrote, to `aside`, once its
/// input has run clean if it is known. It gives what to tell of it, or why
/// it stays.
fn set_aside(
    late: Late,
    path: &Path,
    aside: &Path,
    replay: &mut impl FnMut(&Path, &Path) -> Result<u64, String>,
) -> Result<String, String> {
    let what = match late {
        Late::Input(input) => {
            fs::write(path, &input).map_err(|e| format!("{}: {e}", path.display()))?;
            let ms = replay(path, &aside.with_extension("log"))?;
            format!("its input of {} octets runs clean in {ms} ms", input.len())
        }
        Late::Lost => "its input was too long for the log".into(),
    };
    fs::rename(path, aside).map_err(|e| format!("{}: {e}", aside.display()))?;
    Ok(format!("{what}: moved to {}", aside.display()))
}

/// The logs a killed fork-mode parent left in its temporary directory
/// `dir`, one a job it was still waiting for: copied into `logs` as
/// `<run>-job-<file>`, where CI uploads them, and returned. One that can't
/// be read is returned as an `ERROR:`, which counts as a finding. The
/// directory is removed.
pub fn keep_job_logs(dir: &Path, logs: &Path, run: &str) -> Vec<Log> {
    let mut kept = vec![];
    let Ok(entries) = fs::read_dir(dir) else {
        return kept;
    };
    for e in entries.flatten() {
        let p = e.path();
        if p.extension().is_some_and(|x| x == "log") {
            let since = fs::metadata(&p).and_then(|m| m.modified()).ok();
            let text = match fs::read(&p) {
                Ok(b) => String::from_utf8_lossy(&b).into_owned(),
                Err(e) => format!("ERROR: {}: {e}\n", p.display()),
            };
            let file = p.file_name().unwrap().to_string_lossy();
            let to = logs.join(format!("{run}-job-{file}"));
            let _ = fs::write(&to, &text);
            eprintln!("xtask fuzz: run {run}: kept a job's log: {}", to.display());
            kept.push(Log { text, since });
        }
    }
    let _ = fs::remove_dir_all(dir);
    kept
}
