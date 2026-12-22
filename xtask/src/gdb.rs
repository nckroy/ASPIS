// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! `cargo xtask run --gdb`: QEMU's gdbstub, the files that attach a
//! debugger to it, and the test that attaches LLDB (ADR 0061, rule 1).
//!
//! `--gdb` starts QEMU stopped, before the firmware's first instruction,
//! with QEMU's gdbstub listening on 127.0.0.1, port 1234 or the one
//! `--gdb-port` names (which implies `--gdb`). It boots exactly the images
//! `cargo xtask build` makes: there is no debug-only build. The run has no
//! deadline unless `--timeout` gives one, and it refuses `--expect`,
//! `--require`, `--reject` and `--screenshot`, which are for unattended
//! runs. Before QEMU starts, xtask checks that it can bind the port, writes
//! two command files into the run directory, and prints how to use them:
//!
//! - `attach.lldb` loads `kernel.elf` at its link address (`target modules
//!   load --slide 0`; without that line LLDB never places the static PIE,
//!   a position-independent executable, and no breakpoint resolves) and
//!   connects;
//! - `attach.gdb` does the same for GDB. It is untested: CI runs LLDB.
//!
//! The kernel's symbols are at its link address once its MMU is on: the
//! stub relocates it to `KERNEL_VIRTUAL_BASE`, which equals the link base
//! until C78 decides on randomizing it (ADR 0035, rule 4). Before that,
//! its first instructions run at the physical address the stub prints.
//!
//! `cargo xtask test` runs [`lldb_case`]: a production boot through the
//! same path, with LLDB in batch mode breaking at `kernel_main`.
//! CONTRIBUTING.md's "Debugging" section is the how-to.

use std::{
    net::TcpListener,
    path::Path,
    process::{Child, Command, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

use crate::{Flavor, qemu};

/// The gdbstub's port without `--gdb-port`: QEMU's `-s` and GDB's habit.
pub const DEFAULT_PORT: u16 = 1234;

/// The gdbstub listens on the loopback address alone. QEMU's gdbstub has
/// no authentication, and a client can run any code in the guest, so
/// xtask never passes QEMU's `-s`, which listens on every interface.
pub const HOST: &str = "127.0.0.1";

/// The command files, in the run directory.
pub const LLDB_FILE: &str = "attach.lldb";
pub const GDB_FILE: &str = "attach.gdb";

/// The LLDB case's limit, from QEMU's start to its exit. A local run takes
/// a few seconds; this is sized for a CI runner two to three times slower
/// than a laptop, with a third of it left free.
const LLDB_LIMIT: Duration = Duration::from_secs(60);

/// Fails clearly when the port can't be bound on [`HOST`], as when
/// another run's gdbstub holds it. The listener is released at once, for
/// QEMU to bind.
pub fn check_port(port: u16) -> Result<(), String> {
    TcpListener::bind((HOST, port)).map(drop).map_err(|e| {
        format!("can't listen on {HOST}:{port} for the gdbstub ({e}); is another run using it? Pass --gdb-port <port>")
    })
}

/// A port on [`HOST`] that was free a moment ago.
fn free_port() -> Result<u16, String> {
    TcpListener::bind((HOST, 0))
        .and_then(|l| l.local_addr())
        .map(|a| a.port())
        .map_err(|e| format!("no free port on {HOST}: {e}"))
}

/// `path` in double quotes, for a debugger's command file. A path that
/// holds a character either debugger would read specially inside quotes
/// is refused, not escaped: LLDB and GDB escape differently, and a
/// checkout's path never needs one.
fn quoted(path: &Path) -> Result<String, String> {
    let s = path
        .to_str()
        .ok_or_else(|| format!("{} isn't UTF-8", path.display()))?;
    if s.contains(['"', '\\', '`', '\n', '\r']) {
        return Err(format!(
            "{s} holds a quote, backslash, backquote or line break, which a debugger's command file can't name"
        ));
    }
    Ok(format!("\"{s}\""))
}

/// `attach.lldb`: create the target from the absolute path of `elf`, place
/// it at its link address, and connect to the gdbstub.
pub fn attach_lldb(elf: &Path, port: u16) -> Result<String, String> {
    let name = elf
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("{} has no file name", elf.display()))?;
    Ok(format!(
        "target create {}\ntarget modules load --file {name} --slide 0\ngdb-remote {HOST}:{port}\n",
        quoted(elf)?
    ))
}

/// `attach.gdb`, untested: GDB places a static PIE at its link addresses
/// when the remote reports no offsets. `extended-remote` costs nothing on
/// QEMU's one-cluster `virt` board, and is QEMU's advice for others.
pub fn attach_gdb(elf: &Path, port: u16) -> Result<String, String> {
    Ok(format!(
        "file {}\ntarget extended-remote {HOST}:{port}\n",
        quoted(elf)?
    ))
}

/// `path` as a shell word: bare when it holds only characters a shell
/// leaves alone, else in single quotes.
fn shell_word(path: &Path) -> String {
    let s = path.display().to_string();
    if s.chars()
        .all(|c| c.is_ascii_alphanumeric() || "/._-+,:@%".contains(c))
    {
        s
    } else {
        format!("'{}'", s.replace('\'', "'\\''"))
    }
}

/// What `--gdb` prints on standard error before QEMU starts, so the UART
/// keeps standard output to itself.
pub fn instructions(work: &Path, port: u16) -> String {
    let lldb = shell_word(&work.join(LLDB_FILE));
    let gdb = shell_word(&work.join(GDB_FILE));
    [
        "QEMU starts stopped, before the firmware's first instruction, and waits".into(),
        format!("for a debugger on {HOST}:{port}. Nothing reaches the UART until the"),
        "debugger continues. To attach, in another terminal:".into(),
        String::new(),
        format!("  LLDB:  lldb -s {lldb}"),
        format!("  GDB:   gdb -x {gdb}"),
        "         (untested; on macOS: brew install aarch64-elf-gdb, then".into(),
        "         aarch64-elf-gdb -x with the same file)".into(),
        String::new(),
        "The kernel's symbols are at its link address, where it runs once its MMU".into(),
        "is on. Its first instructions run at the physical address the stub prints".into(),
        "(\"kernel at 0x...\"): break there by address. Each core is a thread.".into(),
        "CONTRIBUTING.md's \"Debugging\" section has more. Ctrl-C here stops QEMU.".into(),
    ]
    .iter()
    .map(|l| {
        if l.is_empty() {
            "xtask:\n".to_string()
        } else {
            format!("xtask: {l}\n")
        }
    })
    .collect()
}

/// The LLDB commands after `attach.lldb`. A hardware breakpoint, since
/// QEMU's are its own under TCG and write no guest memory.
const LLDB_COMMANDS: [&str; 4] = [
    "breakpoint set -H -n kernel_main",
    "continue",
    "register read pc",
    "process kill",
];

/// Checks LLDB's standard output from the case's commands, and returns
/// the breakpoint's address. It passes on three lines, in order:
/// `Breakpoint N: ... address = 0x…`, then `stop reason = breakpoint N.1`,
/// then `pc = ` with that address. It never matches `kernel_main`, which
/// batch mode echoes with each command, nor the stop's frame text, which
/// names the function inlined at the breakpoint and differs between
/// LLDB's builds.
pub fn check_lldb(stdout: &str) -> Result<u64, String> {
    let mut lines = stdout.lines();
    let (n, address) = lines
        .by_ref()
        .find_map(|l| {
            let rest = l.strip_prefix("Breakpoint ")?;
            let (n, rest) = rest.split_once(": ")?;
            let n: u32 = n.parse().ok()?;
            let (_, at) = rest.split_once("address = ")?;
            Some((n, hex(at)?))
        })
        .ok_or("LLDB set no breakpoint with an address")?;
    let stop = format!("stop reason = breakpoint {n}.1");
    lines
        .by_ref()
        .find(|l| {
            l.find(&stop)
                .is_some_and(|i| !l[i + stop.len()..].starts_with(|c: char| c.is_ascii_digit()))
        })
        .ok_or(format!(
            "LLDB never stopped at breakpoint {n} ({address:#x}): no \"{stop}\""
        ))?;
    let pc = lines
        .find_map(|l| hex(l.trim_start().strip_prefix("pc = ")?))
        .ok_or("LLDB read no pc after the stop")?;
    if pc != address {
        return Err(format!(
            "LLDB stopped with pc {pc:#x}, not at the breakpoint's {address:#x}"
        ));
    }
    Ok(address)
}

/// The number in `0x…` at the start of `s`, up to its first character
/// that isn't a hex digit.
fn hex(s: &str) -> Option<u64> {
    let digits = s.strip_prefix("0x")?;
    let end = digits
        .find(|c: char| !c.is_ascii_hexdigit())
        .unwrap_or(digits.len());
    u64::from_str_radix(&digits[..end], 16).ok()
}

/// A child process killed and reaped when dropped, on every exit path.
struct Killed(Child);

impl Drop for Killed {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Reads all of a child's pipe on a thread of its own, so neither pipe
/// fills while the other is read. The text arrives on the channel when the
/// pipe closes.
fn collect(mut pipe: impl std::io::Read + Send + 'static) -> mpsc::Receiver<String> {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut out = Vec::new();
        let _ = pipe.read_to_end(&mut out);
        let _ = tx.send(String::from_utf8_lossy(&out).into_owned());
    });
    rx
}

/// A pipe's text, once its writer is gone. A process LLDB started could
/// keep the pipe open after LLDB is killed, so this waits a few seconds at
/// most, and the case's limit still holds.
fn collected(rx: &mpsc::Receiver<String>) -> String {
    rx.recv_timeout(Duration::from_secs(5))
        .unwrap_or_else(|_| "(not read: the pipe stayed open)".into())
}

/// `cargo xtask test`'s debugger case (ADR 0061, rule 1): a production
/// `a72-v2` boot through `--gdb`'s code path on a free port, then LLDB in
/// batch mode with `attach.lldb` and [`LLDB_COMMANDS`]. It passes when
/// [`check_lldb`] does and QEMU then exits, all within [`LLDB_LIMIT`].
/// LLDB reads its commands from the arguments alone, with standard input
/// `/dev/null`, so a batch run that returns to the prompt ends; only its
/// standard output is checked, and its standard error (warnings, such as a
/// missing Python plugin) is printed on failure. Both processes are killed
/// on every exit path. Without `lldb` on `PATH` the case is skipped, except
/// in CI (`CI` set), where it fails.
pub fn lldb_case() -> Result<(), String> {
    let Some(lldb) = which("lldb") else {
        if std::env::var_os("CI").is_some() {
            return Err("lldb isn't on PATH, and CI needs it".into());
        }
        eprintln!("xtask: lldb isn't on PATH, so the debugger case is skipped");
        return Ok(());
    };
    let port = free_port()?;
    let opts = qemu::Options {
        flavor: Flavor::Production,
        config: "a72-v2".into(),
        gdb: Some(port),
        timeout: None,
        ..qemu::Options::default()
    };
    let mut q = qemu::start(&opts);
    let deadline = Instant::now() + LLDB_LIMIT;
    q.wait_ready(deadline)?;

    let mut cmd = Command::new(&lldb);
    cmd.args(["--no-lldbinit", "--batch", "-s"])
        .arg(q.work.join(LLDB_FILE));
    for c in LLDB_COMMANDS {
        cmd.args(["-o", c]);
    }
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("{lldb}: {e}"))?;
    let stdout = collect(child.stdout.take().unwrap());
    let stderr = collect(child.stderr.take().unwrap());
    let mut child = Killed(child);
    let finished = loop {
        if child.0.try_wait().map_err(|e| e.to_string())?.is_some() {
            break true;
        }
        if Instant::now() > deadline {
            break false;
        }
        thread::sleep(Duration::from_millis(50));
    };
    // Killing LLDB, if it still runs, closes its pipes.
    drop(child);
    let stdout = collected(&stdout);
    let stderr = collected(&stderr);
    let output = || format!("LLDB's output:\n{stdout}\nLLDB's standard error:\n{stderr}");
    if !finished {
        return Err(format!(
            "LLDB didn't finish in {} s\n{}",
            LLDB_LIMIT.as_secs(),
            output()
        ));
    }
    let address = check_lldb(&stdout).map_err(|e| format!("{e}\n{}", output()))?;
    // `process kill` ends QEMU too.
    loop {
        if q.exited().is_some() {
            break;
        }
        if Instant::now() > deadline {
            return Err(format!(
                "QEMU still ran {} s after it started, though LLDB killed the process",
                LLDB_LIMIT.as_secs()
            ));
        }
        thread::sleep(Duration::from_millis(50));
    }
    eprintln!("xtask: LLDB stopped at kernel_main's breakpoint, {address:#x}, and QEMU exited");
    Ok(())
}

/// A program's path on `PATH`, as the shell finds it.
fn which(program: &str) -> Option<String> {
    Command::new("sh")
        .args(["-c", &format!("command -v {program}")])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn args(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn gdb_takes_port_1234_and_no_deadline() {
        let o = qemu::Options::try_parse(&args(&["--gdb"])).unwrap();
        assert_eq!(o.gdb, Some(1234));
        assert_eq!(o.timeout, None);
        // Without --gdb, the default deadline stays.
        let o = qemu::Options::try_parse(&args(&["--smp", "1"])).unwrap();
        assert_eq!(o.gdb, None);
        assert_eq!(o.timeout, Some(120));
    }

    #[test]
    fn gdb_port_implies_gdb_in_either_order() {
        for a in [
            &["--gdb-port", "4321"][..],
            &["--gdb", "--gdb-port", "4321"],
            &["--gdb-port", "4321", "--gdb"],
        ] {
            let o = qemu::Options::try_parse(&args(a)).unwrap();
            assert_eq!(o.gdb, Some(4321), "{a:?}");
            assert_eq!(o.timeout, None, "{a:?}");
        }
    }

    #[test]
    fn an_explicit_timeout_still_applies() {
        for a in [
            &["--gdb", "--timeout", "30"][..],
            &["--timeout", "30", "--gdb"],
        ] {
            let o = qemu::Options::try_parse(&args(a)).unwrap();
            assert_eq!(o.timeout, Some(30), "{a:?}");
        }
    }

    #[test]
    fn gdb_works_with_the_other_run_options() {
        let o = qemu::Options::try_parse(&args(&[
            "--gdb",
            "--test-build",
            "--config",
            "max-v3",
            "--smp",
            "1",
            "--virtualization",
            "--no-iommu",
            "--direct",
            "--window",
        ]))
        .unwrap();
        assert_eq!(o.gdb, Some(DEFAULT_PORT));
        assert_eq!(o.flavor, Flavor::Test);
        assert!(o.virtualization && !o.iommu && o.direct && o.window);
    }

    #[test]
    fn gdb_refuses_the_unattended_options() {
        for (extra, name) in [
            (&["--expect", "x"][..], "--expect"),
            (&["--require", "x"], "--require"),
            (&["--reject", "x"], "--reject"),
            (&["--screenshot", "s.png"], "--screenshot"),
        ] {
            for gdb in [&["--gdb"][..], &["--gdb-port", "4000"]] {
                let mut a = gdb.to_vec();
                a.extend_from_slice(extra);
                let e = qemu::Options::try_parse(&args(&a)).unwrap_err();
                assert!(e.contains(name), "{a:?}: {e}");
                // After or before, the same refusal.
                let mut b = extra.to_vec();
                b.extend_from_slice(gdb);
                assert_eq!(qemu::Options::try_parse(&args(&b)).unwrap_err(), e);
            }
        }
    }

    #[test]
    fn bad_ports_are_refused() {
        for p in ["0", "65536", "-1", "port", ""] {
            let e = qemu::Options::try_parse(&args(&["--gdb-port", p])).unwrap_err();
            assert!(e.contains("bad --gdb-port"), "{p}: {e}");
        }
        assert!(
            qemu::Options::try_parse(&args(&["--gdb-port"]))
                .unwrap_err()
                .contains("needs a value")
        );
    }

    #[test]
    fn a_port_in_use_is_refused_and_a_free_one_accepted() {
        let held = TcpListener::bind((HOST, 0)).unwrap();
        let port = held.local_addr().unwrap().port();
        let e = check_port(port).unwrap_err();
        assert!(e.contains(&format!("{HOST}:{port}")), "{e}");
        assert!(e.contains("--gdb-port"), "{e}");
        drop(held);
        let port = free_port().unwrap();
        check_port(port).unwrap();
    }

    #[test]
    fn the_lldb_file_names_the_absolute_elf_the_port_and_slide_0() {
        let elf = PathBuf::from("/src/aspis/build/production/kernel.elf");
        assert_eq!(
            attach_lldb(&elf, 4321).unwrap(),
            "target create \"/src/aspis/build/production/kernel.elf\"\n\
             target modules load --file kernel.elf --slide 0\n\
             gdb-remote 127.0.0.1:4321\n"
        );
        assert_eq!(
            attach_gdb(&elf, 4321).unwrap(),
            "file \"/src/aspis/build/production/kernel.elf\"\n\
             target extended-remote 127.0.0.1:4321\n"
        );
    }

    #[test]
    fn paths_with_spaces_are_quoted_and_odd_ones_refused() {
        let elf = PathBuf::from("/Users/x/Mobile Documents/aspis/build/test/kernel.elf");
        assert!(attach_lldb(&elf, 1234).unwrap().starts_with(
            "target create \"/Users/x/Mobile Documents/aspis/build/test/kernel.elf\"\n"
        ));
        for odd in [
            "/a\"b/kernel.elf",
            "/a\\b/kernel.elf",
            "/a`b/kernel.elf",
            "/a\nb/kernel.elf",
        ] {
            assert!(attach_lldb(Path::new(odd), 1234).is_err(), "{odd:?}");
            assert!(attach_gdb(Path::new(odd), 1234).is_err(), "{odd:?}");
        }
    }

    #[test]
    fn the_instructions_name_both_files_and_the_port() {
        let text = instructions(Path::new("/src/build/run-production-a72-v2-4c-1G"), 4321);
        assert!(text.contains("lldb -s /src/build/run-production-a72-v2-4c-1G/attach.lldb\n"));
        assert!(text.contains("gdb -x /src/build/run-production-a72-v2-4c-1G/attach.gdb\n"));
        assert!(text.contains("127.0.0.1:4321"));
        assert!(text.contains("brew install aarch64-elf-gdb"));
        assert!(text.contains("\"kernel at 0x...\""));
        assert!(text.contains("Each core is a thread"));
        assert!(text.lines().all(|l| l.starts_with("xtask:")), "{text}");
        let spaced = instructions(Path::new("/a b/run"), 1234);
        assert!(
            spaced.contains("lldb -s '/a b/run/attach.lldb'\n"),
            "{spaced}"
        );
    }

    /// Apple LLDB (lldb-2103) against QEMU 11.1's gdbstub, from C70's
    /// research run, cut to the case's commands. The breakpoint resolves
    /// to an inlined callee, as a prologue's breakpoint does.
    const APPLE_LLDB: &str = "\
(lldb) command source -s 0 '/x/attach.lldb'
Executing commands in '/x/attach.lldb'.
(lldb) target create \"/x/build/production/kernel.elf\"
Current executable set to '/x/build/production/kernel.elf' (aarch64).
(lldb) target modules load --file kernel.elf --slide 0
(lldb) gdb-remote 127.0.0.1:12345
Process 1 stopped
* thread #1, stop reason = signal SIGTRAP
       frame #0: 0x0000000000000000
->  0x0: b      0x1000
    0x4: <unknown>
Target 0: (kernel.elf) stopped.
(lldb) breakpoint set -H -n kernel_main
Breakpoint 1: where = kernel.elf`kernel_main + 32 [inlined] aspis_kernel::exceptions::install at exceptions.rs:334:9, address = 0xffff80000003ede4
(lldb) continue
Process 1 resuming
Process 1 stopped
* thread #1, stop reason = breakpoint 1.1
       frame #0: 0xffff80000003ede4 kernel.elf`aspis_kernel::exceptions::install at exceptions.rs:334:9 [inlined]
Target 0: (kernel.elf) stopped.
(lldb) register read pc
      pc = 0xffff80000003ede4  kernel.elf`kernel_main + 32 [inlined] aspis_kernel::exceptions::install at exceptions.rs:334:9
(lldb) process kill
error: Failed to send k packet
";

    #[test]
    fn apple_lldbs_output_passes() {
        assert_eq!(check_lldb(APPLE_LLDB), Ok(0xffff_8000_0003_ede4));
    }

    #[test]
    fn a_breakpoint_number_other_than_1_is_followed() {
        // As in research run 3, where a first breakpoint was deleted.
        let out = APPLE_LLDB
            .replace("Breakpoint 1:", "Breakpoint 2:")
            .replace("breakpoint 1.1", "breakpoint 2.1");
        assert_eq!(check_lldb(&out), Ok(0xffff_8000_0003_ede4));
        // A stop at another breakpoint doesn't count.
        let out = APPLE_LLDB.replace("breakpoint 1.1", "breakpoint 1.12");
        assert!(check_lldb(&out).unwrap_err().contains("never stopped"));
    }

    #[test]
    fn an_unresolved_breakpoint_fails() {
        // Research run 1: without `--slide 0` the breakpoint never
        // resolves, and `continue` runs on with no stop. LLDB still prints
        // the file address.
        let out = APPLE_LLDB
            .replace("* thread #1, stop reason = breakpoint 1.1\n", "")
            .replace(
                "      pc = 0xffff80000003ede4",
                "      pc = 0x0000000040001234",
            );
        assert!(check_lldb(&out).unwrap_err().contains("never stopped"));
        // A pending breakpoint has no address at all.
        let out = APPLE_LLDB.replace(
            "Breakpoint 1: where = kernel.elf`kernel_main + 32 [inlined] aspis_kernel::exceptions::install at exceptions.rs:334:9, address = 0xffff80000003ede4",
            "Breakpoint 1: no locations (pending).",
        );
        assert!(check_lldb(&out).unwrap_err().contains("no breakpoint"));
    }

    #[test]
    fn a_stop_elsewhere_or_no_pc_fails() {
        let out = APPLE_LLDB.replace(
            "      pc = 0xffff80000003ede4",
            "      pc = 0xffff80000003ede8",
        );
        assert!(
            check_lldb(&out)
                .unwrap_err()
                .contains("not at the breakpoint")
        );
        let out = APPLE_LLDB.replace("      pc = 0xffff80000003ede4", "error: no process");
        assert!(check_lldb(&out).unwrap_err().contains("no pc"));
        // The pc read before the stop doesn't count.
        let out = format!(
            "      pc = 0xffff80000003ede4\n{}",
            APPLE_LLDB.replace("      pc = 0xffff80000003ede4", "")
        );
        assert!(check_lldb(&out).is_err());
    }

    #[test]
    fn echoed_commands_never_match() {
        // Batch mode echoes each command with its `kernel_main`; the echo
        // alone, with no breakpoint line or stop, fails.
        let echo: String = LLDB_COMMANDS
            .iter()
            .map(|c| format!("(lldb) {c}\n"))
            .collect();
        assert!(check_lldb(&echo).is_err());
    }

    /// LLDB 18.1.3, Ubuntu 24.04's `lldb` package, as CI's runner installs
    /// it, against QEMU's gdbstub: C70's run in an arm64 `ubuntu:24.04`
    /// container, as an unprivileged user, with the case's attach file and
    /// commands (the paths and host rewritten for the container). Its
    /// `register read pc` prints the inlined frames after the `pc` line.
    const UBUNTU_LLDB_18: &str = "\
(lldb) command source -s 0 '/s/attach-docker.lldb'
Executing commands in '/s/attach-docker.lldb'.
(lldb) target create \"/w/build/production/kernel.elf\"
Current executable set to '/w/build/production/kernel.elf' (aarch64).
(lldb) target modules load --file kernel.elf --slide 0
(lldb) gdb-remote host.docker.internal:47123
Process 1 stopped
* thread #1, stop reason = signal SIGTRAP
    frame #0: 0x0000000000000000
->  0x0: b      0x1000
    0x4: .long  0xffffffff                ; unknown opcode
    0x8: .long  0xffffffff                ; unknown opcode
    0xc: .long  0xffffffff                ; unknown opcode
(lldb) breakpoint set -H -n kernel_main
Breakpoint 1: where = kernel.elf`kernel_main + 36 [inlined] aspis_kernel::exceptions::install at exceptions.rs:335:9, address = 0xffff800000043e50
(lldb) continue
Process 1 resuming
Process 1 stopped
* thread #1, stop reason = breakpoint 1.1
    frame #0: 0xffff800000043e50 kernel.elf`kernel_main [inlined] aspis_kernel::exceptions::install at exceptions.rs:335:9
(lldb) register read pc
      pc = 0xffff800000043e50 kernel.elf`kernel_main + 36 [inlined] aspis_kernel::exceptions::install at exceptions.rs:335:9
kernel.elf`kernel_main + 36 at main.rs:175:5  kernel.elf`kernel_main + 36 [inlined] aspis_kernel::exceptions::install at exceptions.rs:335:9
kernel.elf`kernel_main + 36 at main.rs:175:5
(lldb) process kill
Process 1 exited with status = 6 (0x00000006) failed to send k packet
";

    #[test]
    fn ubuntu_lldb_18s_output_passes() {
        assert_eq!(check_lldb(UBUNTU_LLDB_18), Ok(0xffff_8000_0004_3e50));
    }

    /// The same LLDB run as root: LLDB 18 on Linux takes the gdbstub's
    /// process ID, 1, for a host process, and replaces the target with
    /// `/proc/1/exe`, so the breakpoint finds no `kernel_main`. The case
    /// fails it clearly; CI's runner and a developer's shell aren't root.
    const UBUNTU_LLDB_18_AS_ROOT: &str = "\
(lldb) gdb-remote host.docker.internal:47123
Process 1 stopped
* thread #1, stop reason = signal SIGTRAP
    frame #0: 0x0000000000000000
error: 0xffffffffffffffff can't be resolved
(lldb) breakpoint set -H -n kernel_main
Breakpoint 1: no locations (pending).
WARNING:  Unable to resolve breakpoint to any actual locations.
(lldb) continue
Process 1 resuming
Process 1 exited with status = -1 (0xffffffff) lost connection
(lldb) register read pc
";

    #[test]
    fn ubuntu_lldb_18_as_root_fails_clearly() {
        let e = check_lldb(UBUNTU_LLDB_18_AS_ROOT).unwrap_err();
        assert!(e.contains("no breakpoint with an address"), "{e}");
    }
}
