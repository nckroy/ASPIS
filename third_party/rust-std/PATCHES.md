<!-- SPDX-FileCopyrightText: 2026 Nicole Roy -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# Rust's `std`, and what ASPIS changes in it

*2026-12-23, C26a. This is the `std` of Rust 1.100.0 with 16 changed files, about 45 new lines, and six new files. Only Cedar's two programs are linked with it: the policy decision point, and later the policy service. Nothing here was sent upstream.*

## Where it comes from

- **The source** isn't in this folder. It is the toolchain's own, `lib/rustlib/src/rust/library/`, from the component `rust-src` that `rust-toolchain.toml` names. `PIN` has the version and one hash over its 3,658 files. The build checks both, copies the source and changes the copy. It never changes the toolchain.
- **License:** MIT or Apache-2.0, at the user's choice (`LICENSE-MIT`, `LICENSE-APACHE`), © The Rust Project Developers. `std.patch` is under the same two. `compiler_builtins` has parts under the Apache license with LLVM's exception (`LICENSE-compiler-builtins`). It is in every Rust program anyway.
- **`aspis/`** has ASPIS's own files, under MPL-2.0. They hold no code of Rust's.
- **The build** is `xtask/src/std_lib.rs`. Its module text says how it goes, and why no other program gets this `std`.

## What `std.patch` changes

Each change adds the case `target_os = "none"`, which is ASPIS's target. For every other system the files stay as they were.

| File in `std/` | Change |
|---|---|
| `build.rs` | The target is one that `std` knows, so `std` isn't marked as unstable for it |
| `src/sys/pal/mod.rs` | `aspis/pal.rs`: the nine functions that `aspis-std-glue` defines, `abort` among them. It also has the marker `ASPIS-STD-1`, by which the build finds this `std` in a program |
| `src/sys/alloc/mod.rs` | `aspis/alloc.rs`: `System` is the program's own heap |
| `src/sys/sync/futex/mod.rs` | `aspis/futex.rs`: waits and wakes on a word of 32 bits |
| `src/sys/sync/{mutex,condvar,rwlock,once,thread_parking}/mod.rs` | Rust's own locks over those. The other choice is a lock for one thread, which does nothing |
| `src/sys/random/mod.rs` | `aspis/random.rs`: the secret key of hash maps comes from the program. The other choice is a fixed key |
| `src/sys/time/mod.rs` | `aspis/time.rs`: `Instant` works. `SystemTime::now` ends the process |
| `src/sys/thread/mod.rs` | `aspis/thread.rs`: `sleep` works. Starting a thread stays unsupported |
| `src/sys/thread_local/mod.rs`, `src/thread/current.rs` | A value for each thread, in the ELF file's own thread-local storage. The other choice is one value for all threads. Nothing runs at a thread's end |
| `src/sys/exit.rs` | `process::exit` ends the process with its status. The other choice drops the status |
| `src/sys/io/error/mod.rs` | Rust's plain error codes |

Files, sockets, processes, the environment, and standard input and output are Rust's own "unsupported" parts, unchanged.

## The lists

- **`crates.txt`:** what is compiled, with licenses.
- **`choices.txt`:** what `std` picks for the target, and every file of `std/src/sys/` that is compiled. It has every choice of a compiled file that asks for the system: each `cfg_select!`, with the part it picks, and each `#[cfg]`, `#[cfg_attr]` and `cfg!`, with whether its condition holds. A choice by the processor or by a feature is there only if it is a `cfg_select!`. The list doesn't say what the code in a chosen part does.

The build ends if either differs from what it finds.

## Moving to another toolchain

All in one commit:

1. Change `rust-toolchain.toml`. The build stops, and names the release, the hash and the number of files for `PIN`.
2. Build with `cargo xtask std-programs`. Where the patch doesn't fit, the build names the file and the line. Read what changed there, and do it again by hand: apply the change to a copy of the new `library/` in a Git repository, and take `git diff`.
3. If `choices.txt` differs, look at each new choice, and at each that holds now and didn't, or the other way round. A part for "unsupported" systems is sometimes a stub that isn't safe with two threads, or a fixed key. When all are right: `cargo xtask std-programs --write`.
4. If `crates.txt` differs, look at the license of each new crate first.
5. Run `cargo xtask test --host`, and compare two builds in different folders with `tools/ci/reproducible.sh`.
6. Look for advisories on `std`'s vendored crates.
