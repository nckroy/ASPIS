// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The verdict on a whole run, on the logs and the empty artifact of the
//! nightly of 2026-12-23 (run 51346997123, `idl-generated` with four
//! workers), and on what must still make such a run a finding.

use std::{
    fs,
    path::{Path, PathBuf},
    time::{Duration, SystemTime},
};

use fuzz_gate::{
    harness::{self, InnerLog, RunRecord},
    late_alarm,
    verdict::{self, Ended, Verdict},
};

const PARENT: &str = include_str!("data/late-alarm.log");
const JOB_67: &str = include_str!("data/late-alarm-job-67.log");
const JOB_68: &str = include_str!("data/late-alarm-job-68.log");
const JOB_69: &str = include_str!("data/late-alarm-job-69.log");
const NAME: &str = "timeout-34dcaca7bd1767c7da43475b7a771468fe976a61";
const EXIT: &str = "==7851== libFuzzer: run interrupted; exiting\n";

/// The run that the harness killed after its stop, and what it left on
/// disk. Each test changes what it is about.
struct Run {
    dir: PathBuf,
    /// The jobs' logs, `None` if one can't be read.
    jobs: Vec<(&'static str, Option<String>)>,
    /// The new artifacts, each with its octets and the seconds from the
    /// last line of job 67's log to its last write.
    files: Vec<(String, Vec<u8>, i64)>,
    fork: bool,
    exit: Option<i32>,
    inner: InnerLog,
    stop_killed: bool,
    overran: bool,
    log: String,
    /// Seconds from job 67's last line to the harness's reading the run's
    /// exit line.
    exiting: i64,
    /// What the replay gives.
    replay: Result<u64, String>,
}

/// What came of a run: the verdict, whether its record is a finding, and
/// the inputs that were replayed.
struct End {
    verdict: Verdict,
    finding: bool,
    replayed: Vec<Vec<u8>>,
}

impl Run {
    /// The nightly's: the parent said that it was exiting a second before
    /// job 67's alarm, and two minutes later the harness killed it.
    fn nightly(test: &str) -> Run {
        Run {
            dir: Path::new(env!("CARGO_TARGET_TMPDIR"))
                .join("verdict")
                .join(test),
            jobs: vec![
                ("67.log", Some(JOB_67.into())),
                ("68.log", Some(JOB_68.into())),
                ("69.log", Some(JOB_69.into())),
            ],
            files: vec![(NAME.into(), vec![], 0)],
            fork: true,
            exit: None,
            inner: InnerLog::Absent,
            stop_killed: true,
            overran: false,
            log: PARENT.into(),
            exiting: -1,
            replay: Ok(28),
        }
    }

    fn artifacts(&self) -> PathBuf {
        self.dir.join("artifacts")
    }

    /// Where a file that is no finding goes.
    fn aside(&self, name: &str) -> PathBuf {
        self.dir.join(format!("logs/idl-generated-29-late-{name}"))
    }

    /// Puts the run's files on disk and judges it, as `run` does.
    fn end(&self) -> End {
        let _ = fs::remove_dir_all(&self.dir);
        let (jobs, logs) = (self.dir.join("jobs"), self.dir.join("logs"));
        for d in [&jobs, &logs, &self.artifacts()] {
            fs::create_dir_all(d).unwrap();
        }
        let alarm = SystemTime::now() - Duration::from_secs(1000);
        let time = |s: i64| {
            if s < 0 {
                alarm - Duration::from_secs(s.unsigned_abs())
            } else {
                alarm + Duration::from_secs(s.unsigned_abs())
            }
        };
        let write = |path: PathBuf, octets: &[u8], at: SystemTime| {
            fs::write(&path, octets).unwrap();
            let f = fs::File::options().write(true).open(&path).unwrap();
            f.set_modified(at).unwrap();
        };
        for (name, text) in &self.jobs {
            match text {
                Some(text) => write(jobs.join(name), text.as_bytes(), time(0)),
                // A directory can't be read as a file.
                None => fs::create_dir(jobs.join(name)).unwrap(),
            }
        }
        for (name, octets, at) in &self.files {
            write(self.artifacts().join(name), octets, time(*at));
        }
        let job_logs = if self.fork {
            verdict::keep_job_logs(&jobs, &logs, "idl-generated-29")
        } else {
            vec![]
        };
        assert_eq!(jobs.exists(), !self.fork);

        let mut replayed = vec![];
        let verdict = verdict::judge(
            &Ended {
                exit: self.exit,
                interrupted: true,
                fork: self.fork,
                inner: self.inner,
                stop_killed: self.stop_killed,
                overran: self.overran,
                exiting: Some(time(self.exiting)),
                log: &self.log,
                job_logs: &job_logs,
            },
            self.files.iter().map(|(name, ..)| name.clone()).collect(),
            &self.artifacts(),
            &logs.join("idl-generated-29"),
            |input, log| {
                // The file is the input when it runs, and the log has a
                // place beside the run's.
                replayed.push(fs::read(input).unwrap());
                assert_eq!(log.parent(), Some(logs.as_path()));
                assert_eq!(log.extension().unwrap(), "log");
                self.replay.clone()
            },
        );
        // Every file is a finding still in its place, or was moved.
        for (name, ..) in &self.files {
            let finding = verdict.findings.contains(name);
            assert_eq!(self.artifacts().join(name).exists(), finding, "{name}");
            assert_eq!(self.aside(name).exists(), !finding, "{name}");
        }
        let (cpu_s, wall_s) = harness::time_p(&self.log).unwrap_or_default();
        let record = RunRecord {
            utc: String::new(),
            build: String::new(),
            commit: String::new(),
            dirty: false,
            rustc: String::new(),
            cargo_fuzz: String::new(),
            seed: 29,
            workers: if self.fork { 4 } else { 1 },
            wall_s,
            fuzz_s: 600.0,
            fuzz_execs: harness::fuzz_execs(&self.log),
            cpu_s,
            status: harness::last_status(&self.log),
            artifacts: verdict.findings.len() as u64,
            clean: verdict.clean,
        };
        End {
            finding: record.finding(),
            verdict,
            replayed,
        }
    }

    /// Ends the run, which must be a finding, with these files as findings.
    fn finds(&self, files: &[&str]) -> End {
        let end = self.end();
        assert!(end.finding, "no finding: {:?}", end.verdict);
        assert_eq!(end.verdict.findings, files);
        end
    }
}

/// Job 67's log with an input over 256 octets, which libFuzzer doesn't
/// print.
fn job_67_unprinted() -> String {
    JOB_67.split_once("0x6f,0x72,").unwrap().0.into()
}

#[test]
fn the_nightlys_run_is_no_finding() {
    let run = Run::nightly("nightly");
    let end = run.end();
    assert!(!end.finding, "{:?}", end.verdict);
    assert!(end.verdict.clean);
    assert_eq!(end.verdict.findings, [""; 0]);
    // Its input ran once more, and is kept.
    let [input] = &end.replayed[..] else {
        panic!("{} replays", end.replayed.len());
    };
    assert_eq!(format!("timeout-{}", late_alarm::sha1_hex(input)), NAME);
    assert_eq!(&fs::read(run.aside(NAME)).unwrap(), input);
    let [note] = &end.verdict.notes[..] else {
        panic!("{:?}", end.verdict.notes);
    };
    assert!(note.contains(NAME) && note.contains("170 octets runs clean in 28 ms"));
    // The jobs' logs are kept beside the run's.
    for (job, text) in [("67", JOB_67), ("68", JOB_68), ("69", JOB_69)] {
        let kept = run.dir.join(format!("logs/idl-generated-29-job-{job}.log"));
        assert_eq!(fs::read_to_string(kept).unwrap(), text);
    }
}

#[test]
fn an_input_that_doesnt_replay_clean_is_a_finding() {
    let mut run = Run::nightly("slow");
    run.replay = Err("its replay ended after 1500 ms".into());
    let end = run.finds(&[NAME]);
    assert_eq!(end.replayed.len(), 1);
    // The empty file now holds the input, for `tmin`.
    let file = run.artifacts().join(NAME);
    assert_eq!(fs::read(file).unwrap(), end.replayed[0]);
    assert!(end.verdict.notes[0].contains("1500 ms"));
}

#[test]
fn an_artifact_that_no_jobs_log_explains_is_a_finding() {
    // Job 67's log is missing, or can't be read, or no log was left.
    let mut run = Run::nightly("missing");
    run.jobs.remove(0);
    assert!(run.finds(&[NAME]).replayed.is_empty());
    run.jobs.clear();
    assert!(run.finds(&[NAME]).replayed.is_empty());
    let mut run = Run::nightly("unreadable");
    run.jobs[0].1 = None;
    assert!(!run.finds(&[NAME]).verdict.clean);

    // Another file beside the late alarm's.
    let mut run = Run::nightly("beside");
    let crash = NAME.replace("timeout-", "crash-");
    run.files.push((crash.clone(), b"abc".to_vec(), 0));
    run.finds(&[&crash]);
}

#[test]
fn a_finding_in_a_log_makes_the_run_one() {
    // A panic in the log of a job beside job 67.
    let mut run = Run::nightly("panic");
    let panic = "thread '<unnamed>' (7852) panicked at crates/idl-rt/src/lib.rs:7:5:\n";
    run.jobs[1].1 = Some(format!("{JOB_68}{panic}"));
    let end = run.finds(&[NAME]);
    assert!(!end.verdict.clean && end.replayed.is_empty());

    // Job 67's alarm before its exit line.
    let mut run = Run::nightly("early");
    let (before, after) = JOB_67.split_once(EXIT).unwrap();
    run.jobs[0].1 = Some(format!("{before}{after}{EXIT}"));
    let end = run.finds(&[NAME]);
    assert!(!end.verdict.clean && end.replayed.is_empty());
}

#[test]
fn only_a_run_killed_after_its_stop_has_a_late_alarm() {
    // It ran past its backstop.
    let mut run = Run::nightly("overran");
    run.overran = true;
    assert!(!run.finds(&[NAME]).verdict.clean);
    // It exited, cleanly or not.
    let mut run = Run::nightly("exited");
    run.stop_killed = false;
    run.exit = Some(harness::INTERRUPTED);
    assert!(run.finds(&[NAME]).verdict.clean);
    run.exit = Some(70);
    assert!(!run.finds(&[NAME]).verdict.clean);
    // The parent printed a job's log before the stop.
    let mut run = Run::nightly("inner");
    run.inner = InnerLog::BeforeStop;
    assert!(!run.finds(&[NAME]).verdict.clean);
    // A run that exited on the stop and wrote nothing is clean.
    let mut run = Run::nightly("clean");
    run.stop_killed = false;
    run.exit = Some(harness::INTERRUPTED);
    run.files.clear();
    assert!(!run.end().finding);
}

#[test]
fn an_empty_file_of_an_unprinted_input_goes_by_its_time() {
    let mut run = Run::nightly("unprinted");
    run.jobs[0].1 = Some(job_67_unprinted());
    let end = run.end();
    assert!(!end.finding && end.replayed.is_empty());
    // The parent was merging another job at the stop, so it said that it
    // was exiting only after the alarm.
    run.exiting = 5;
    assert!(!run.end().finding);
    // The file is older than the alarm, whatever the parent said.
    run.files[0].2 = -1;
    for exiting in [-5, 5] {
        run.exiting = exiting;
        run.finds(&[NAME]);
    }
}

#[test]
fn a_run_with_one_worker_goes_by_its_own_log() {
    let mut run = Run::nightly("worker");
    run.fork = false;
    let time = "real 26.10\nuser 14.01\nsys 0.10\n";
    run.log = format!("{JOB_67}{time}");
    let end = run.end();
    assert!(!end.finding, "{:?}", end.verdict);
    assert_eq!(end.replayed.len(), 1);
    run.replay = Err("its replay still ran".into());
    run.finds(&[NAME]);
    // An input it didn't print: the file is newer than the exit line, or
    // it isn't.
    run.log = format!("{}{time}", job_67_unprinted());
    assert!(!run.end().finding);
    run.files[0].2 = -2;
    run.finds(&[NAME]);
}
