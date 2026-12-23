// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Rust's `std` for the programs that need it (C26a), and the guards that
//! keep it, and the compiler's unstable features, to those: Cedar's two,
//! [`STD_PROGRAMS`](super::programs::STD_PROGRAMS).
//!
//! [`sysroot`] makes a private sysroot, in `build/std/<key>/`:
//!
//! 1. It checks the toolchain's own `library/`, from the component
//!    `rust-src`, against `third_party/rust-std/PIN`. It never changes it.
//! 2. It copies `library/`, applies `std.patch` exactly, and adds the files
//!    of `third_party/rust-std/aspis/`.
//! 3. It builds `std` there, offline. **This one child process has the
//!    switch that lets a stable compiler use unstable features,**
//!    [`SWITCH`]. The programs themselves are built without it, with the
//!    stable compiler and `--sysroot` (`programs::build`).
//! 4. It compares what was built with the lists in `third_party/rust-std/`:
//!    the crates with their licenses, and what `std` picks for the target
//!    ([`choices`](super::std_choices)). A new one is a decision.
//!
//! The key is a hash of all that goes in, so a finished one is used again. The folder keeps one.
//!
//! **The guards.** [`refuse_switch`] ends an xtask that was started with the
//! switch, so none of its other children has it. This module's tests look
//! for the switch, and for other ways to the same, in every file that can
//! change a build. This file alone may name them.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;
use std::{env, fs};

use aspis_crypto::hash::sha3_256;

use super::{build_dir, fail, root, std_choices};

/// With this environment variable a stable compiler takes unstable code.
const SWITCH: &str = "RUSTC_BOOTSTRAP";

/// Where ASPIS's part is.
const OURS: &str = "third_party/rust-std";

/// The target of every user program.
const TARGET: &str = "aarch64-unknown-none";

/// ASPIS's own files for `std`, and their places in `library/`.
const FILES: [(&str, &str); 6] = [
    ("alloc.rs", "std/src/sys/alloc/aspis.rs"),
    ("futex.rs", "std/src/sys/sync/futex/aspis.rs"),
    ("pal.rs", "std/src/sys/pal/aspis.rs"),
    ("random.rs", "std/src/sys/random/aspis.rs"),
    ("thread.rs", "std/src/sys/thread/aspis.rs"),
    ("time.rs", "std/src/sys/time/aspis.rs"),
];

/// The compiler's flags for `std`, but for the remapped paths. The build
/// folder is outside the repository on some machines, behind a link, so
/// cargo doesn't find `.cargo/config.toml` from there: all flags are here.
///
/// Position-independent, as the programs are; with its bitcode, so that
/// link-time optimization compiles it again with them; and, as Rust's own
/// build has it, with every item unstable that says nothing else.
const FLAGS: [&str; 5] = [
    "-Crelocation-model=pie",
    "-Cembed-bitcode=yes",
    "-Cpanic=abort",
    "-Ccodegen-units=1",
    "-Zforce-unstable-if-unmarked",
];

/// The rest of the command line. The one feature gives `memcpy` and its
/// like. Without the default ones there are no backtraces.
const CARGO: [&str; 10] = [
    "build",
    "--package=std",
    "--release",
    "--locked",
    "--offline",
    "--target",
    TARGET,
    "--features",
    "compiler-builtins-mem",
    "--quiet",
];

/// Ends the process if it was started with [`SWITCH`]: every cargo that it
/// starts would have it. `main` calls this before anything else.
pub fn refuse_switch() {
    if let Err(e) = check_switch(env::var_os(SWITCH).as_deref()) {
        fail(e);
    }
}

fn check_switch(value: Option<&OsStr>) -> Result<(), String> {
    match value {
        None => Ok(()),
        Some(_) => Err(format!(
            "{SWITCH} is set. It would let every program use unstable features, and only the \
             build of `std` may (ADR 0035, rule 1). Unset it"
        )),
    }
}

/// The flag that gives a build this `std`, for `programs` alone.
pub fn flag(sysroot: &Path) -> String {
    format!("--sysroot={}", sysroot.display())
}

/// What `PIN` says: the toolchain that the patch is for.
#[derive(Debug, PartialEq, Eq)]
struct Pin {
    release: String,
    commit: String,
    files: usize,
    hash: String,
}

impl Pin {
    fn parse(text: &str) -> Result<Self, String> {
        let get = |name: &str| {
            text.lines()
                .find_map(|l| l.strip_prefix(name)?.strip_prefix(": "))
                .map(|v| v.trim().to_string())
                .ok_or_else(|| format!("{OURS}/PIN has no line `{name}: `"))
        };
        Ok(Self {
            release: get("release")?,
            commit: get("commit-hash")?,
            files: get("files")?.parse().map_err(|e| format!("PIN: {e}"))?,
            hash: get("sha3-256")?,
        })
    }

    /// Holds the compiler and its `library/` to the pin.
    fn check(&self, version: &str, files: usize, hash: &str) -> Result<(), String> {
        let line = |name| version.lines().find_map(|l: &str| l.strip_prefix(name));
        let (release, commit) = (line("release: "), line("commit-hash: "));
        if release != Some(&self.release) || commit != Some(&self.commit) {
            return Err(format!(
                "the compiler is {} ({}), and {OURS}/PIN is for {} ({}). How to move it: \
                 {OURS}/PATCHES.md",
                release.unwrap_or("unknown"),
                commit.unwrap_or("unknown"),
                self.release,
                self.commit
            ));
        }
        if (files, hash) != (self.files, self.hash.as_str()) {
            return Err(format!(
                "the toolchain's library/ isn't the one in {OURS}/PIN: {files} files with the \
                 hash {hash}, not {} with {}",
                self.files, self.hash
            ));
        }
        Ok(())
    }
}

/// Every file below `dir`, sorted, relative to it and with `/`.
fn files_below(dir: &Path) -> Result<Vec<String>, String> {
    let mut found = Vec::new();
    let mut left = vec![dir.to_path_buf()];
    while let Some(d) = left.pop() {
        let entries = fs::read_dir(&d).map_err(|e| format!("{}: {e}", d.display()))?;
        for e in entries {
            let e = e.map_err(|e| format!("{}: {e}", d.display()))?;
            let path = e.path();
            let kind = e
                .file_type()
                .map_err(|e| format!("{}: {e}", path.display()))?;
            if kind.is_dir() {
                left.push(path);
            } else if kind.is_file() {
                let name = path.strip_prefix(dir).ok().and_then(Path::to_str);
                let name = name.ok_or_else(|| format!("{}: its name", path.display()))?;
                found.push(name.to_string());
            } else {
                return Err(format!("{}: not a file or a folder", path.display()));
            }
        }
    }
    found.sort_unstable();
    Ok(found)
}

/// The number of files below `dir`, and one hash over all: SHA3-256 over
/// each file's path, a zero octet, its length in 8 octets, big-endian, and
/// its content, in the order of the paths.
fn hash_of(dir: &Path) -> Result<(usize, String), String> {
    let files = files_below(dir)?;
    let mut all = Vec::new();
    for f in &files {
        let content = fs::read(dir.join(f)).map_err(|e| format!("{f}: {e}"))?;
        add(&mut all, f, &content);
    }
    Ok((files.len(), hex(&sha3_256(&all))))
}

fn add(all: &mut Vec<u8>, name: &str, content: &[u8]) {
    all.extend_from_slice(name.as_bytes());
    all.push(0);
    all.extend_from_slice(&(content.len() as u64).to_be_bytes());
    all.extend_from_slice(content);
}

fn hex(octets: &[u8]) -> String {
    octets.iter().map(|o| format!("{o:02x}")).collect()
}

/// Applies a patch in `git diff`'s form to the files below `dir`. Every line
/// that it names has to be where it says, and no file is made or removed.
fn apply(patch: &str, dir: &Path) -> Result<usize, String> {
    let mut lines = patch.lines().peekable();
    let mut files = 0;
    while let Some(line) = lines.next() {
        let Some(name) = line.strip_prefix("--- a/") else {
            continue;
        };
        if lines.next().and_then(|l| l.strip_prefix("+++ b/")) != Some(name) {
            return Err(format!("{name}: the patch gives it another name"));
        }
        let path = dir.join(name);
        let old = fs::read_to_string(&path).map_err(|e| format!("{name}: {e}"))?;
        let old: Vec<&str> = old.split_inclusive('\n').collect();
        let mut new = String::new();
        // How many of `old`'s lines are done.
        let mut done = 0;
        while let Some(head) = lines.next_if(|l| l.starts_with("@@ ")) {
            let wrong = || format!("{name}: a hunk's head isn't readable: {head}");
            let (start, mut minus, mut plus) = hunk(head).ok_or_else(wrong)?;
            let kept = old.get(done..start).ok_or_else(wrong)?;
            new.extend(kept.iter().copied());
            done = start;
            while minus > 0 || plus > 0 {
                let line = lines.next().unwrap_or("");
                let (sign, text) = line.split_at_checked(1).ok_or_else(wrong)?;
                if sign == " " || sign == "-" {
                    if old.get(done).map(|l| l.trim_end_matches('\n')) != Some(text) {
                        return Err(format!(
                            "{name}: the patch doesn't fit at line {}: it has `{text}`",
                            done + 1
                        ));
                    }
                    done += 1;
                    minus = minus.checked_sub(1).ok_or_else(wrong)?;
                }
                match sign {
                    " " | "+" => {
                        new.push_str(text);
                        new.push('\n');
                        plus = plus.checked_sub(1).ok_or_else(wrong)?;
                    }
                    "-" => {}
                    _ => return Err(wrong()),
                }
            }
        }
        new.extend(old[done..].iter().copied());
        fs::write(&path, new).map_err(|e| format!("{name}: {e}"))?;
        files += 1;
    }
    if files == 0 {
        return Err("the patch changes nothing".into());
    }
    Ok(files)
}

/// The lines before a hunk, and how many it has of the old and the new file,
/// from `@@ -12,3 +12,4 @@`.
fn hunk(head: &str) -> Option<(usize, usize, usize)> {
    let mut words = head.split(' ').skip(1);
    let mut pair = |sign| {
        let (at, n) = words.next()?.strip_prefix(sign)?.split_once(',')?;
        Some((at.parse::<usize>().ok()?, n.parse::<usize>().ok()?))
    };
    let ((at, minus), (_, plus)) = (pair('-')?, pair('+')?);
    Some((at.checked_sub(1)?, minus, plus))
}

/// One crate of `third_party/rust-std/crates.txt`.
struct Listed<'a> {
    name: &'a str,
    #[cfg_attr(not(test), expect(dead_code, reason = "a test compares it"))]
    folder: &'a str,
    #[cfg_attr(not(test), expect(dead_code, reason = "a test compares it"))]
    license: &'a str,
}

fn listed(text: &str) -> Result<Vec<Listed<'_>>, String> {
    let lines = text
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty());
    lines
        .map(|l| {
            let mut parts = l.split(" | ");
            match (parts.next(), parts.next(), parts.next(), parts.next()) {
                (Some(name), Some(folder), Some(license), None) => Ok(Listed {
                    name,
                    folder,
                    license,
                }),
                _ => Err(format!("{OURS}/crates.txt: `{l}`")),
            }
        })
        .collect()
}

/// Whether exactly the listed crates were built. `built` has the names of the
/// library files.
fn check_crates(list: &[Listed<'_>], built: &[String]) -> Result<(), String> {
    let mut made: Vec<&str> = built
        .iter()
        .filter_map(|f| f.strip_prefix("lib")?.strip_suffix(".rlib"))
        .map(|f| f.split('-').next().unwrap_or(f))
        .collect();
    made.sort_unstable();
    let mut want: Vec<String> = list.iter().map(|c| c.name.replace('-', "_")).collect();
    want.sort_unstable();
    if made == want {
        return Ok(());
    }
    let new: Vec<_> = made
        .iter()
        .filter(|m| !want.iter().any(|w| w == *m))
        .collect();
    let gone: Vec<_> = want
        .iter()
        .filter(|w| !made.contains(&w.as_str()))
        .collect();
    Err(format!(
        "`std` was built from other crates than {OURS}/crates.txt lists: new {new:?}, gone \
         {gone:?}. Each needs a license that ADR 0008 allows"
    ))
}

/// The pinned toolchain, by the paths of its own programs: outside the
/// repository, `cargo` alone could be another.
struct Toolchain {
    sysroot: PathBuf,
    version: String,
}

impl Toolchain {
    fn find() -> Result<Self, String> {
        let rustc = env::var("RUSTC").unwrap_or_else(|_| "rustc".into());
        let ask = |argument: &[&str]| {
            let out = Command::new(&rustc)
                .args(argument)
                .current_dir(root())
                .output();
            let out = out.map_err(|e| format!("{rustc}: {e}"))?;
            match String::from_utf8(out.stdout) {
                Ok(s) if out.status.success() => Ok(s.trim().to_string()),
                _ => Err(format!("{rustc} {argument:?} failed")),
            }
        };
        Ok(Self {
            sysroot: ask(&["--print", "sysroot"])?.into(),
            version: ask(&["-vV"])?,
        })
    }

    fn library(&self) -> PathBuf {
        self.sysroot.join("lib/rustlib/src/rust/library")
    }

    fn program(&self, name: &str) -> PathBuf {
        self.sysroot.join("bin").join(name)
    }
}

/// The private sysroot, built if it isn't there. With `write`, the lists in
/// `third_party/rust-std/` are written anew, for a change that somebody then
/// looks at. Ends the process if anything isn't as it should be.
pub fn sysroot(write: bool) -> PathBuf {
    make(write).unwrap_or_else(|e| fail(format!("std: {e}")))
}

fn make(write: bool) -> Result<PathBuf, String> {
    let read = |name: &str| {
        let path = root().join(OURS).join(name);
        fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))
    };
    let tools = Toolchain::find()?;
    let library = tools.library();
    let (files, hash) = hash_of(&library)
        .map_err(|e| format!("{e}. Is the component `rust-src` of the toolchain there?"))?;
    let pin = Pin::parse(&read("PIN")?)?;
    pin.check(&tools.version, files, &hash)?;

    let patch = read("std.patch")?;
    let mut key = Vec::new();
    add(&mut key, "library", hash.as_bytes());
    add(&mut key, "patch", patch.as_bytes());
    add(&mut key, "compiler", tools.version.as_bytes());
    for f in FLAGS.iter().chain(&CARGO) {
        add(&mut key, "flag", f.as_bytes());
    }
    let mut ours = Vec::new();
    for (from, to) in FILES {
        let text = read(&format!("aspis/{from}"))?;
        add(&mut key, to, text.as_bytes());
        ours.push((to, text));
    }
    let key = hex(&sha3_256(&key));
    let all = build_dir().join("std");
    fs::create_dir_all(&all).map_err(|e| format!("{}: {e}", all.display()))?;
    // The real path, since the compiler writes that one.
    let all = fs::canonicalize(&all).map_err(|e| format!("{}: {e}", all.display()))?;
    let home = all.join(&key[..16]);
    let (sysroot, done) = (home.join("sysroot"), home.join("done"));
    if !done.exists() {
        eprintln!("xtask: std: building it, in {}", home.display());
        let start = Instant::now();
        // What was made for other sources, 400 MB each, or left half made.
        fs::remove_dir_all(&all)
            .and_then(|()| fs::create_dir_all(&home))
            .map_err(|e| format!("{}: {e}", all.display()))?;
        let source = home.join("src");
        copy(&library, &source)?;
        apply(&patch, &source).map_err(|e| format!("{OURS}/std.patch: {e}"))?;
        for (to, text) in &ours {
            let to = source.join(to);
            if to.exists() {
                return Err(format!("{} is there already", to.display()));
            }
            fs::write(&to, text).map_err(|e| format!("{}: {e}", to.display()))?;
        }
        compile(&tools, &pin, &home)?;
        gather(&home, &sysroot)?;
        eprintln!(
            "xtask: std: built in {:.1} s",
            start.elapsed().as_secs_f32()
        );
    }

    // Each time, since the lists can have changed since the build.
    let built = files_below(&sysroot.join("lib/rustlib").join(TARGET).join("lib"))?;
    check_crates(&listed(&read("crates.txt")?)?, &built)?;
    let choices = std_choices::of(&home.join("src/std/src"), &compiled(&home)?, &tools.cfgs()?)?;
    let list = root().join(OURS).join("choices.txt");
    if write {
        fs::write(&list, &choices).map_err(|e| format!("{}: {e}", list.display()))?;
    } else if choices != read("choices.txt")? {
        let new = home.join("choices.txt");
        fs::write(&new, &choices).map_err(|e| format!("{}: {e}", new.display()))?;
        return Err(format!(
            "`std` picks other parts of itself than {OURS}/choices.txt lists. Compare it with \
             {}, decide on each, and then: cargo xtask std-programs --write",
            new.display()
        ));
    }
    fs::write(&done, "").map_err(|e| format!("{}: {e}", done.display()))?;
    Ok(sysroot)
}

fn copy(from: &Path, to: &Path) -> Result<(), String> {
    for f in files_below(from)? {
        let (from, to) = (from.join(&f), to.join(&f));
        let dir = to.parent().unwrap_or(&to);
        let content = fs::read(&from).map_err(|e| format!("{}: {e}", from.display()))?;
        fs::create_dir_all(dir)
            .and_then(|()| fs::write(&to, content))
            .map_err(|e| format!("{}: {e}", to.display()))?;
    }
    Ok(())
}

/// Builds `std` from `home`'s `src`. **The one place that sets [`SWITCH`],**
/// for one child process, which gets no other variable but those that find
/// the tools.
fn compile(tools: &Toolchain, pin: &Pin, home: &Path) -> Result<(), String> {
    let mut flags: Vec<String> = FLAGS.iter().map(ToString::to_string).collect();
    // Rust's own names for them, so the program is the same wherever it is
    // built.
    let source = home.join("src");
    for (from, to) in [
        (home.join("target"), "/aspis-std"),
        (source.clone(), "/rustc"),
    ] {
        let to = match to {
            "/rustc" => format!("/rustc/{}/library", pin.commit),
            other => other.to_string(),
        };
        flags.push(format!("--remap-path-prefix={}={to}", from.display()));
    }
    let mut cargo = Command::new(tools.program("cargo"));
    cargo.current_dir(&source).args(CARGO).env_clear();
    for name in [
        "PATH",
        "HOME",
        "TMPDIR",
        "CARGO_HOME",
        "CARGO_BUILD_JOBS",
        "DEVELOPER_DIR",
        "SDKROOT",
    ] {
        if let Some(value) = env::var_os(name) {
            cargo.env(name, value);
        }
    }
    let out = cargo
        .env("RUSTC", tools.program("rustc"))
        // Nothing in it takes the time of a commit.
        .env("SOURCE_DATE_EPOCH", "0")
        .env("CARGO_INCREMENTAL", "0")
        .env("CARGO_TARGET_DIR", home.join("target"))
        // Between flags, so that a path may have a space.
        .env("CARGO_ENCODED_RUSTFLAGS", flags.join("\x1f"))
        .env(SWITCH, "1")
        .output()
        .map_err(|e| format!("cargo: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "it doesn't compile:\n{}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    Ok(())
}

/// Copies the libraries that cargo made into a sysroot: both files of each
/// crate, since the compiler looks for the `.rmeta` of all but `std` itself.
fn gather(home: &Path, sysroot: &Path) -> Result<(), String> {
    let made = home.join("target").join(TARGET).join("release/build");
    let to = sysroot.join("lib/rustlib").join(TARGET).join("lib");
    fs::create_dir_all(&to).map_err(|e| format!("{}: {e}", to.display()))?;
    for f in files_below(&made)? {
        let name = f.rsplit('/').next().unwrap_or(&f);
        if name.starts_with("lib") && (name.ends_with(".rlib") || name.ends_with(".rmeta")) {
            fs::copy(made.join(&f), to.join(name)).map_err(|e| format!("{f}: {e}"))?;
        }
    }
    Ok(())
}

/// The files of `std/src` that were compiled, from the list that the
/// compiler makes for cargo.
fn compiled(home: &Path) -> Result<Vec<String>, String> {
    let list = home.join("target").join(TARGET).join("release/libstd.d");
    let text = fs::read_to_string(&list).map_err(|e| format!("{}: {e}", list.display()))?;
    let source = format!("{}/", home.join("src/std/src").display());
    let mut files: Vec<String> = text
        .split([' ', '\n'])
        .filter_map(|w| w.strip_prefix(&source))
        .map(|w| w.trim_end_matches(':').to_string())
        .collect();
    files.sort_unstable();
    files.dedup();
    if files.is_empty() {
        return Err(format!("{} names no file of std", list.display()));
    }
    Ok(files)
}

impl Toolchain {
    /// The conditions that hold for the target, as the compiler prints them.
    fn cfgs(&self) -> Result<Vec<String>, String> {
        let out = Command::new(self.program("rustc"))
            .args(["--print", "cfg", "--target", TARGET, "-Cpanic=abort"])
            .output()
            .map_err(|e| format!("rustc: {e}"))?;
        let text = String::from_utf8_lossy(&out.stdout);
        Ok(text.lines().map(str::to_string).collect())
    }
}

/// Whether a line of a file gives the switch or a flag that does as much:
/// the switch's name anywhere, another sysroot, or an unstable option of the
/// compiler or of cargo, which is `-Z` where an argument can begin, with a
/// letter after it or alone in quotation marks.
#[cfg(test)]
fn opens_a_way(line: &str) -> bool {
    let option = |at: usize| {
        let before = line[..at].chars().next_back();
        let after = line[at + 2..].chars().next();
        let begins = before.is_none_or(|c| c.is_whitespace() || "\"'`=,([".contains(c));
        begins && after.is_some_and(|c| c.is_ascii_alphabetic() || c == '"' || c == '\'')
    };
    line.contains(SWITCH)
        || line.contains("--sysroot")
        || line.match_indices("-Z").any(|(at, _)| option(at))
}

/// Whether a file of the repository can change how a program is built.
#[cfg(test)]
fn changes_a_build(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    let extension = name.rsplit_once('.').map_or("", |(_, e)| e);
    [
        "Cargo.toml",
        "build.rs",
        "rust-toolchain.toml",
        "clippy.toml",
    ]
    .contains(&name)
        || path.starts_with(".cargo/")
        || path.contains("/.cargo/")
        || path.starts_with(".github/")
        || name.contains("Dockerfile")
        || name.contains("akefile")
        || ["sh", "py", "js", "yml", "yaml"].contains(&extension)
        || extension == "rs" && (path.starts_with("xtask/") || path.starts_with("fuzz/gate/"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// This file, the only one that may name the switch.
    const HERE: &str = "xtask/src/std_lib.rs";

    /// An xtask with the switch ends, before it starts anything.
    #[test]
    fn xtask_refuses_the_switch() {
        assert_eq!(check_switch(None), Ok(()));
        for value in ["1", "0", "", "aspis_pdp"] {
            let e = check_switch(Some(OsStr::new(value))).unwrap_err();
            assert!(e.contains(SWITCH), "{e}");
        }
        let main = fs::read_to_string(root().join("xtask/src/main.rs")).unwrap();
        let start = "\nfn main() {\n    std_lib::refuse_switch();\n";
        assert!(main.contains(start), "main() doesn't begin with the check");
    }

    #[test]
    fn what_opens_a_way() {
        for line in [
            "RUSTC_BOOTSTRAP: 1",
            "RUSTC_BOOTSTRAP = \"1\"",
            "    println!(\"cargo:rustc-env=RUSTC_BOOTSTRAP=1\");",
            "# RUSTC_BOOTSTRAP",
            "rustflags = [\"--sysroot\", \"x\"]",
            "        \"-Zbuild-std\",",
            "        \"-Z\", \"build-std\",",
            "run: cargo build -Zbuild-std",
            "-Zshare-generics=y",
            "RUSTFLAGS='-Zthreads=8'",
            "RUSTFLAGS=-Zthreads=8",
        ] {
            assert!(opens_a_way(line), "{line}");
        }
        for line in [
            // The linker's options, and what a comment says of the compiler's.
            "\"-zmax-page-size=4096\",",
            "\"-ztext\",",
            "/// coverage needs an unstable `-Z` option, so it isn't counted.",
            "//! unstable `-Z` option, so it isn't.",
            "[A-Za-z0-9]",
            "A-Z",
            "rustc --print sysroot",
        ] {
            assert!(!opens_a_way(line), "{line}");
        }
    }

    #[test]
    fn which_files_change_a_build() {
        for path in [
            ".cargo/config.toml",
            "std-programs/.cargo/config.toml",
            "Cargo.toml",
            "crates/rt/Cargo.toml",
            "programs/pcie/build.rs",
            "rust-toolchain.toml",
            ".github/workflows/ci.yml",
            ".github/actions/setup/action.yml",
            "tools/grub/Dockerfile",
            "tools/ci/reproducible.sh",
            "xtask/src/main.rs",
            "fuzz/gate/src/main.rs",
        ] {
            assert!(changes_a_build(path), "{path}");
        }
        assert!(!changes_a_build("docs/decisions/0035-x.md"));
        assert!(!changes_a_build("crates/rt/src/lib.rs"));
    }

    /// No file that can change a build has the switch, another sysroot or an
    /// unstable option, but this one. New files count before they are
    /// committed.
    #[test]
    fn nothing_else_opens_a_way() {
        let out = Command::new("git")
            .args(["ls-files", "-z", "-co", "--exclude-standard"])
            .current_dir(root())
            .output()
            .unwrap();
        assert!(out.status.success());
        let list = String::from_utf8(out.stdout).unwrap();
        let (mut seen, mut found) = (0, Vec::new());
        for path in list.split('\0').filter(|p| changes_a_build(p)) {
            // A file that was deleted and not yet committed is on the list.
            let Ok(text) = fs::read(root().join(path)) else {
                continue;
            };
            seen += 1;
            let text = String::from_utf8_lossy(&text);
            for (n, line) in text.lines().enumerate() {
                if opens_a_way(line) {
                    found.push(format!("{path}:{}", n + 1));
                }
            }
        }
        assert!(seen > 100, "only {seen} files");
        // It does find what is there: this file's own lines.
        assert!(found.iter().any(|f| f.starts_with(HERE)));
        found.retain(|f| !f.starts_with(HERE));
        assert!(found.is_empty(), "only {HERE} may name these: {found:?}");
    }

    /// A small tree in a folder of its own.
    fn tree(name: &str) -> PathBuf {
        let dir = build_dir().join("std-tests").join(name);
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("a/b")).unwrap();
        fs::write(dir.join("a/b/c.rs"), "one\ntwo\nthree\nfour\nfive\n").unwrap();
        fs::write(dir.join("a/d.rs"), "x\n").unwrap();
        dir
    }

    #[test]
    fn one_hash_over_a_tree() {
        let dir = tree("hash");
        let (n, first) = hash_of(&dir).unwrap();
        assert_eq!((n, first.len()), (2, 64));
        assert_eq!(files_below(&dir).unwrap(), ["a/b/c.rs", "a/d.rs"]);
        // One octet, one name and one more file each change it.
        fs::write(dir.join("a/d.rs"), "y\n").unwrap();
        let second = hash_of(&dir).unwrap().1;
        fs::rename(dir.join("a/d.rs"), dir.join("a/e.rs")).unwrap();
        let third = hash_of(&dir).unwrap().1;
        fs::write(dir.join("a/f.rs"), "").unwrap();
        let (n, fourth) = hash_of(&dir).unwrap();
        assert_eq!(n, 3);
        let all = [&first, &second, &third, &fourth];
        for (i, a) in all.iter().enumerate() {
            assert!(!all[i + 1..].contains(a));
        }
    }

    #[test]
    fn another_toolchain_ends_the_build() {
        let text = "# x\nrelease: 1.2.3\ncommit-hash: abc\nfiles: 2\nsha3-256: 77\n";
        let pin = Pin::parse(text).unwrap();
        let version = "rustc 1.2.3 (abc 2026)\ncommit-hash: abc\nhost: x\nrelease: 1.2.3";
        assert_eq!(pin.check(version, 2, "77"), Ok(()));
        for (version, files, hash, says) in [
            (version, 2, "78", "library/ isn't the one"),
            (version, 3, "77", "library/ isn't the one"),
            ("commit-hash: abc\nrelease: 1.2.4", 2, "77", "is 1.2.4"),
            ("commit-hash: abd\nrelease: 1.2.3", 2, "77", "(abd)"),
            ("", 2, "77", "unknown"),
        ] {
            let e = pin.check(version, files, hash).unwrap_err();
            assert!(e.contains(says) && e.contains("PIN"), "{e}");
        }
        let short = text.replace("files", "file");
        assert!(Pin::parse(&short).unwrap_err().contains("files"));
    }

    const PATCH: &str = "diff --git a/a/b/c.rs b/a/b/c.rs
index 1..2 100644
--- a/a/b/c.rs
+++ b/a/b/c.rs
@@ -1,3 +1,4 @@
 one
+one and a half
 two
 three
@@ -4,2 +5,2 @@ fn x() {
-four
+4
 five
--- a/a/d.rs
+++ b/a/d.rs
@@ -1,1 +1,2 @@
 x
+y
";

    #[test]
    fn a_patch_that_fits() {
        let dir = tree("patch");
        assert_eq!(apply(PATCH, &dir), Ok(2));
        let text = fs::read_to_string(dir.join("a/b/c.rs")).unwrap();
        assert_eq!(text, "one\none and a half\ntwo\nthree\n4\nfive\n");
        assert_eq!(fs::read_to_string(dir.join("a/d.rs")).unwrap(), "x\ny\n");
        // It doesn't fit a second time.
        assert!(apply(PATCH, &dir).unwrap_err().starts_with("a/b/c.rs"));
    }

    /// No line may be anywhere else than the patch says, and the message
    /// names the file.
    #[test]
    fn a_patch_that_doesnt_fit_ends_the_build() {
        for (n, (from, to)) in [
            ("\n two\n", "\n too\n"),
            ("-four", "-for"),
            // One line further down, where `patch` would still find it.
            ("@@ -4,2 +5,2 @@", "@@ -5,1 +6,1 @@"),
            ("@@ -4,2 +5,2 @@", "@@ -1,2 +5,2 @@"),
            ("@@ -4,2 +5,2 @@", "@@ -9,2 +5,2 @@"),
            ("@@ -4,2 +5,2 @@", "@@ 4 @@"),
            ("+++ b/a/b/c.rs", "+++ b/a/b/x.rs"),
            ("--- a/a/b/c.rs", "--- a/a/b/none.rs"),
        ]
        .into_iter()
        .enumerate()
        {
            assert!(PATCH.contains(from));
            let dir = tree(&format!("patch-{n}"));
            let e = apply(&PATCH.replacen(from, to, 1), &dir).unwrap_err();
            assert!(e.starts_with("a/b/"), "{e}");
        }
        assert!(apply("", &tree("patch-none")).is_err());
    }

    /// Every listed crate has the version and the license that its own
    /// manifest says, and a license that ASPIS may use. `compiler_builtins`
    /// is the one exception, by name: parts of it are under the Apache
    /// license with LLVM's exception, and it is in every Rust program.
    #[test]
    fn the_crates_and_their_licenses() {
        let text = fs::read_to_string(root().join(OURS).join("crates.txt")).unwrap();
        let list = listed(&text).unwrap();
        let library = Toolchain::find().unwrap().library();
        for c in &list {
            let path = library.join(c.folder).join("Cargo.toml");
            // One of them has its strings in single quotes.
            let own = fs::read_to_string(&path).unwrap().replace('\'', "\"");
            let has = |line: String| own.lines().any(|l| l.trim() == line);
            assert!(has(format!("name = \"{}\"", c.name)), "{}", c.name);
            assert!(has(format!("license = \"{}\"", c.license)), "{}", c.name);
            let free = ["MIT OR Apache-2.0", "MIT/Apache-2.0"].contains(&c.license);
            assert!(
                free != (c.name == "compiler_builtins"),
                "{}: {}",
                c.name,
                c.license
            );
        }
        assert!(list.iter().any(|c| c.name == "compiler_builtins"));
        assert!(listed("std | std").is_err());
    }

    #[test]
    fn a_crate_that_isnt_listed_ends_the_build() {
        let list = listed("# x\nstd | std | MIT\ncfg-if | vendor/cfg-if | MIT\n").unwrap();
        let built =
            |names: &[&str]| -> Vec<String> { names.iter().map(ToString::to_string).collect() };
        let both = ["libstd.rlib", "libcfg_if-12ab.rlib", "libcfg_if-12ab.rmeta"];
        assert_eq!(check_crates(&list, &built(&both)), Ok(()));
        let more = [&both[..], &["libaddr2line-1.rlib"]].concat();
        let e = check_crates(&list, &built(&more)).unwrap_err();
        assert!(e.contains("addr2line"), "{e}");
        let e = check_crates(&list, &built(&both[..1])).unwrap_err();
        assert!(e.contains("cfg_if"), "{e}");
    }
}
