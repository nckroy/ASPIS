// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The boot test (C19; ADR 0073): boots the real root server, built with
//! the test builds' flags, on a test kernel in boot mode (`test.boot`,
//! `kernel/src/testing/boot.rs`), and reads what it logs.
//!
//! **The runs are a table,** [`RUNS`]: a chunk that adds an entry to the
//! boot adds rows here, and no code. Each row names the images it boots, a
//! machine, and the lines it must or must not see. The kernel is a test
//! build in every run, so a panic ends QEMU with status 101.
//!
//! **The images** go in `build/boot-test/<images>/`: the test build's
//! `aspis.efi`, and an initial image of [`programs::BOOT_TEST`] with a
//! manifest of its own. A test build's stub waives the whole image's
//! digest, so an image can be changed after the build. Each run has its own
//! directory, `build/boot-test/run-<name>/`.
//!
//! `cargo xtask test` runs the rows of every change, and `cargo xtask
//! matrix`, nightly, the others. `cargo xtask boot-test [NAME...]` builds
//! and runs the rows named, or all of them.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;
use std::{env, fs};

use crate::{Flavor, build, build_dir, fail, initfs, programs, qemu, read_boot_manifest, root};

/// The images of a run, by what their boot manifest is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Images {
    /// No entries: the test build's own manifest.
    Empty,
    /// The same, with one octet of the manifest's recorded digest flipped.
    WrongDigest,
    /// A manifest with an entry whose executable isn't in the image, which
    /// `tools/boot-manifest` writes unchecked.
    Broken,
}

impl Images {
    /// Its directory's name under `build/boot-test/`.
    fn name(self) -> &'static str {
        match self {
            Images::Empty => "empty",
            Images::WrongDigest => "wrong-digest",
            Images::Broken => "broken",
        }
    }
}

/// How a run ends.
#[derive(Clone, Copy, Debug)]
enum End {
    /// The UART shows this line, and no panic before it.
    Line(&'static str),
    /// The node stops with a panic, status 101. Its reason is one of the
    /// run's `require`.
    Panic,
}

/// When a run is made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum When {
    Change,
    Nightly,
}

/// One boot.
#[derive(Clone, Copy, Debug)]
struct Run {
    name: &'static str,
    images: Images,
    config: &'static str,
    smp: u32,
    when: When,
    /// More kernel arguments, after `test.boot`.
    args: &'static str,
    /// Lines the UART must show before the end.
    require: &'static [&'static str],
    end: End,
}

/// What most rows change little of.
const EMPTY: Run = Run {
    name: "empty",
    images: Images::Empty,
    config: "a72-v2",
    smp: 4,
    when: When::Change,
    args: "",
    require: &[],
    end: End::Line(BOOTED),
};

/// The root server's line at the end of a boot with no entries.
pub const BOOTED: &str = "boot complete: 0 entries";

/// The runs, in order.
const RUNS: &[Run] = &[
    // Arguments of the root server's: a scale, and two that it warns of.
    Run {
        name: "empty-a72-v2",
        args: "root.deadline-scale=3 root.nobody.level=1",
        require: &["unknown argument root.nobody.level"],
        ..EMPTY
    },
    Run {
        name: "empty-max-v3",
        config: "max-v3",
        args: "root.deadline-scale=0",
        require: &["root.deadline-scale isn't a whole number from 1"],
        ..EMPTY
    },
    // One core shows a wakeup that is lost, or a thread that starves, best.
    Run {
        name: "empty-1-core",
        smp: 1,
        ..EMPTY
    },
    Run {
        name: "empty-8-cores",
        config: "max-v3",
        smp: 8,
        when: When::Nightly,
        ..EMPTY
    },
    Run {
        name: "wrong-digest",
        images: Images::WrongDigest,
        require: &["panic: the boot manifest's digest doesn't match"],
        end: End::Panic,
        ..EMPTY
    },
    Run {
        name: "broken-manifest",
        images: Images::Broken,
        require: &[
            "panic: the boot manifest: the entry broken names an executable that the image \
             doesn't have",
        ],
        end: End::Panic,
        ..EMPTY
    },
];

/// The most seconds a run may take.
const LIMIT: u64 = 180;

/// Where the images and the runs are.
fn out() -> PathBuf {
    build_dir().join("boot-test")
}

/// `cargo xtask boot-test [NAME...]`.
pub fn run(names: &[String]) {
    if let Some(n) = names.iter().find(|n| RUNS.iter().all(|r| r.name != **n)) {
        let known: Vec<&str> = RUNS.iter().map(|r| r.name).collect();
        fail(format!("no run named {n}; there are {}", known.join(", ")));
    }
    build(Flavor::Test);
    let failed = boot_all(|r| names.is_empty() || names.iter().any(|n| n == r.name));
    if !failed.is_empty() {
        fail(format!("failed: {}", failed.join(", ")));
    }
    eprintln!("xtask: the boot test passed");
}

/// The rows of every change, for `cargo xtask test`, after a test build.
/// Returns what failed.
pub fn for_test() -> Vec<String> {
    boot_all(|r| r.when == When::Change)
}

/// The other rows, for `cargo xtask matrix`, after a test build.
pub fn for_matrix() -> Vec<String> {
    boot_all(|r| r.when == When::Nightly)
}

/// Builds the images of the runs that `which` picks, boots each run, and
/// returns what failed.
fn boot_all(which: impl Fn(&Run) -> bool) -> Vec<String> {
    let runs: Vec<&Run> = RUNS.iter().filter(|r| which(r)).collect();
    let built = programs::build(Flavor::Test, programs::BOOT_TEST);
    let mut images: Vec<Images> = runs.iter().map(|r| r.images).collect();
    images.sort_unstable();
    images.dedup();
    for i in images {
        make(i, &built);
    }
    let mut failed = Vec::new();
    for r in runs {
        eprintln!("xtask: boot test {}", r.name);
        let start = Instant::now();
        match boot(r) {
            Ok(()) => eprintln!(
                "xtask: boot test {} passed in {:.1} s",
                r.name,
                start.elapsed().as_secs_f32()
            ),
            Err(e) => {
                eprintln!("xtask: boot test {}: {e}", r.name);
                failed.push(format!("boot test {}", r.name));
            }
        }
    }
    failed
}

/// Puts one set of images in its directory.
fn make(images: Images, built: &[programs::Built]) {
    let dir = out().join(images.name());
    fs::create_dir_all(&dir).unwrap();
    fs::copy(Flavor::Test.out().join("aspis.efi"), dir.join("aspis.efi"))
        .unwrap_or_else(|e| fail(format!("no test build's aspis.efi: {e}")));
    let manifest = match images {
        Images::Empty | Images::WrongDigest => read_boot_manifest(Flavor::Test),
        Images::Broken => broken_manifest(&dir),
    };
    let mut img = initfs(&dir, Flavor::Test, manifest, built, None);
    if images == Images::WrongDigest {
        flip_manifest_digest(&mut img).unwrap_or_else(|e| fail(e));
        fs::write(dir.join("initfs.img"), img).unwrap();
    }
}

/// The record that `tools/boot-manifest --broken` writes.
fn broken_manifest(dir: &Path) -> Vec<u8> {
    let file = dir.join("boot-manifest.bin");
    crate::run_cmd(
        Command::new(env::var("CARGO").unwrap_or_else(|_| "cargo".into()))
            .current_dir(root())
            .args(["run", "--locked", "--quiet", "--release"])
            .args(["-p", "boot-manifest", "--", "--broken", "--test", "--out"])
            .arg(&file),
    );
    fs::read(&file).unwrap_or_else(|e| fail(format!("{}: {e}", file.display())))
}

/// Flips one octet of the manifest's digest in the initial image `img`: the
/// table still parses, and the manifest doesn't match it.
fn flip_manifest_digest(img: &mut [u8]) -> Result<(), String> {
    let parse = |img: &[u8]| -> Result<(usize, bool), String> {
        let image = initfs::Image::parse(img).map_err(|e| format!("the initial image: {e}"))?;
        let m = image.manifest();
        let at = m.digest.as_ptr() as usize - img.as_ptr() as usize;
        Ok((at, m.verify()))
    };
    let (at, good) = parse(img)?;
    if !good {
        return Err("the manifest didn't match its digest to begin with".into());
    }
    img[at] ^= 0xff;
    match parse(img)? {
        (_, false) => Ok(()),
        (_, true) => Err("the manifest still matches its digest".into()),
    }
}

/// What [`qemu`] is asked for a run.
fn options(r: &Run) -> qemu::Options {
    let o = qemu::Options {
        flavor: Flavor::Test,
        config: r.config.into(),
        smp: r.smp,
        args: format!("test.boot {}", r.args).trim_end().into(),
        images: Some(out().join(r.images.name())),
        work: Some(format!("boot-test/run-{}", r.name)),
        timeout: Some(LIMIT),
        ..qemu::Options::default()
    };
    match r.end {
        End::Line(line) => qemu::Options {
            expect: Some(line.into()),
            require: r.require.iter().map(|&l| l.into()).collect(),
            reject: Some("KERNEL PANIC".into()),
            ..o
        },
        // The panic ends QEMU, so the whole report is seen first.
        End::Panic => qemu::Options {
            reject: Some("boot complete".into()),
            ..o
        },
    }
}

/// Boots one run.
fn boot(r: &Run) -> Result<(), String> {
    let (status, seen) = qemu::run_capturing(&options(r));
    judge(r, status, &seen)
}

/// Whether a run that ended with `status` and showed `seen` passed.
fn judge(r: &Run, status: i32, seen: &str) -> Result<(), String> {
    let want = match r.end {
        End::Line(_) => 0,
        End::Panic => 101,
    };
    if status != want {
        return Err(format!("status {status}, not {want}"));
    }
    if matches!(r.end, End::Panic) && !seen.contains("KERNEL PANIC") {
        return Err("no \"KERNEL PANIC\"".into());
    }
    match r.require.iter().find(|&&l| !seen.contains(l)) {
        Some(l) => Err(format!("no \"{l}\"")),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_run_has_a_name_of_its_own() {
        let mut names: Vec<&str> = RUNS.iter().map(|r| r.name).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), RUNS.len());
        for r in RUNS {
            assert!(["a72-v2", "a72-v3", "max-v2", "max-v3"].contains(&r.config));
            assert!(options(r).args.starts_with("test.boot"), "{}", r.name);
            // A panic's row says which.
            assert!(!matches!(r.end, End::Panic) || !r.require.is_empty());
        }
    }

    #[test]
    fn a_run_is_judged_by_its_lines_and_its_status() {
        let line = Run {
            require: &["a warning"],
            ..EMPTY
        };
        let booted = "a warning\nboot complete: 0 entries\n";
        assert_eq!(judge(&line, 0, booted), Ok(()));
        assert!(judge(&line, 0, "boot complete: 0 entries").is_err());
        assert!(judge(&line, 101, booted).is_err());
        assert!(judge(&line, 124, booted).is_err());

        let panic = Run {
            require: &["the reason"],
            end: End::Panic,
            ..EMPTY
        };
        let seen = "panic: the reason\nKERNEL PANIC: a fault\n";
        assert_eq!(judge(&panic, 101, seen), Ok(()));
        assert!(judge(&panic, 0, seen).is_err());
        assert!(judge(&panic, 101, "KERNEL PANIC: another").is_err());
        assert!(judge(&panic, 101, "the reason").is_err());
    }

    #[test]
    fn a_flipped_digest_no_longer_matches() {
        let mut b = initfs::Builder::new(initfs::MIN_ALIGNMENT);
        b.manifest(b"a manifest".to_vec());
        let mut img = b.build().unwrap();
        assert_eq!(flip_manifest_digest(&mut img), Ok(()));
        // Twice is refused, not undone.
        assert!(flip_manifest_digest(&mut img).is_err());
        assert!(flip_manifest_digest(&mut [0; 16]).is_err());
    }
}
