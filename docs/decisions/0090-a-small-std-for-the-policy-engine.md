<!-- SPDX-FileCopyrightText: 2026 Nicole Roy -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# 0090. A small std for the policy engine

- **Status:** Proposed
- **Date:** 2026-12-23

## Context

Cedar is the realm's policy engine ([0018](0018-cedar-policy-language.md)). It is written in Rust and needs Rust's standard library, `std`. ASPIS's programs have only the parts below it, `core` and `alloc`. Two programs will hold Cedar: the policy decision point (PDP, C32), which answers whether somebody may do something, and the policy service (C33), which checks a policy before it is signed.

**The project owner decided on 2026-12-22** that these two programs, and no others, may be built with unstable Rust features, on the pinned stable compiler, and that the build checks this ([0035](0035-toolchain-image-linkage-and-esp-layout.md), rule 1). The same day the owner allowed the licenses 0BSD, Zlib and Unicode-3.0 ([0008](0008-mpl-2.0-license.md), rule 4).

**Everything else here is Claude's default,** and Claude drafted this record. Merging it accepts it.

**This record says of each rule whether it is built.** C26a builds it, in four steps. Steps 1 and 2 are done: `std`, its guards, the limits, and a trial on QEMU. **Steps 3 and 4 aren't:** they bring a marker in every program that has this `std`, the wait for the entropy gate, a fuzz target, sizes measured at the limits on QEMU, secret keys from the entropy service, and what happens after a restore.

Facts checked on 2026-12-23, with Rust 1.100.0 and `cedar-policy` 4.16.0:

- **`std` doesn't compile for `aarch64-unknown-none`.** Its locks stop with an error, and its heap has no case for the target. Where it does compile, parts would be wrong: hash maps would have a fixed key, and `process::exit` would drop the status.
- **The target can have thread-local storage,** as ordinary ELF storage, which a spawner already sets up.
- **A decision by Cedar needs little of `std`:** a heap, hash maps with a secret key, locks, one-time cells, thread-local storage, errors and panics. No file, no network, no clock and no second thread.
- **Cedar sets no limit by default.** While it reads a policy, one word can cost it over 3,000 octets of memory. Reading, evaluating and dropping a policy recurse. Its `like` takes as long as the text times the pattern. A single long word can be a pattern of many thousand characters.
- **Cedar asks the crate `stacker` how much stack is left.** On a system that `stacker` doesn't know, the answer is "don't know", and Cedar takes that for "enough".

Options weighed:

- **A patched `std` of Rust's own** (chosen). The patch is small, and all else stays Rust's.
- **A crate of our own named `std`,** as `crates/quic-std` is for `quinn-proto`. It needs no unstable feature, but at least seven crates by other people would have to be patched and kept up, Cedar's three among them.
- **Cargo's `-Zbuild-std`.** It can't take a patched source in a supported way, it refuses this target, and it turns the unstable features on for Cedar's crates and ours too.

## Decision

1. **ASPIS patches Rust's own `std`.** *Built.*
   - `third_party/rust-std` has the patch, of about 45 lines in 16 files, and six new files. The patch is under Rust's licenses, MIT or Apache-2.0. The new files are ASPIS's own, under MPL-2.0. Nothing was offered to the Rust project.
   - The source is the pinned toolchain's own, from its component `rust-src`. One hash over its 3,658 files is committed, and the build ends if it differs, or if the patch doesn't fit exactly.
   - Two lists are committed: the crates that are compiled, with their licenses, and what `std` picks for the target. The second has each choice that a compiled file of `std` makes with `cfg_select!`, and each `#[cfg]`, `#[cfg_attr]` or `cfg!` whose condition asks for the system. Each build of `std` compares both lists. So a new Rust release can't make another of these choices unseen. What the code in a chosen part does, and choices by the processor or by a feature, are for whoever moves the patch to read.
   - The target stays `aarch64-unknown-none`. A public name, such as `aarch64-unknown-aspis`, is left to C26b.
2. **Only `std` itself is compiled with unstable features.** *Built.*
   - `cargo xtask std-programs` works in two stages. The first builds `std` into a private sysroot, with `RUSTC_BOOTSTRAP=1` for that one child process. The second builds the programs with the stable compiler, without that setting, against the private sysroot.
   - So Cedar's crates and ASPIS's code stay on stable Rust. This is narrower than what the project owner allowed.
3. **No other program gets it.** *Built, but for the last point.*
   - One list, `STD_PROGRAMS`, names the programs. A test holds it to the PDP and the policy service.
   - `std` isn't in the ordinary sysroot, so any other program that uses it doesn't compile.
   - `xtask` ends at once if it was started with the setting, so no other child of it has it. It also ends if its environment, or any configuration that Cargo reads for the build, the user's own too, puts another program in the compiler's place or around it, or names another toolchain, another sysroot or an unstable option. A wrapper that only caches, such as `sccache`, is refused with the rest: nothing tells it from another.
   - A test looks for the setting, and for these other ways to the same, in every file that can change a build. Every script counts, and every file that can be started, whatever its name. One file may name them, `xtask/src/std_lib.rs`.
   - Another test looks at the result: no source of ASPIS's asks for an unstable feature.
   - **What these don't see:** a `cargo` that somebody starts by hand, a changed toolchain on the build machine, and whatever another project's build script does there.
   - *Step 3:* a marker in `std` itself. `cargo xtask check-production` will look for it in every program of an image, and refuse one that has it and isn't listed, or that is listed and lacks it.
4. **The programs are in a Cargo workspace of their own,** `std-programs/`, with its own lock file. *Built.*
   - The lock file that every other program is built from still names no Cedar crate.
   - Crates that are in more than one of the three lock files have the same version, but for `arrayvec`, of which Cedar needs an older one too. A test compares them. `cargo xtask fuzz build` checks licenses and sources for all three.
   - The product's crates are reached through a link, `std-programs/product`. Cargo puts the path of a crate outside the workspace into the program, and then two folders would give two programs.
5. **Two builds give the same octets,** in different folders and offline ([0038](0038-reproducible-builds-and-provenance.md), rule 1). *Built.* `tools/ci/reproducible.sh` compares the PDP too: its test build, until a production build has Cedar in it.
6. **`compiler_builtins` is the one exception to [0008](0008-mpl-2.0-license.md), rule 4,** for that crate alone. Parts of it are under Apache-2.0 with the LLVM exception, a license that the rule doesn't list. It is Rust's own support library, and is in every Rust program already, the kernel included. The exception only takes conditions of the Apache license away. The project owner hasn't been asked about it.
7. **What this `std` does.** *Built.* It calls nine functions that the crate `aspis-std-glue` defines over `aspis-rt`. A program that has one without the other doesn't link.

   | Part | What it does |
   |---|---|
   | Heap | The program's own, of a fixed size, which clears each block that is freed. One thread uses it. When it is full, the process ends |
   | Locks and one-time cells | Rust's own, over the kernel's word waits ([0053](0053-eventcounts.md), rule 6) |
   | Thread-local storage | A value for each thread. No destructor runs when a thread ends |
   | `Instant` and `sleep` | They work |
   | `SystemTime::now` | It ends the process. A wrong date would be worse, and its signature has no error |
   | Panic, abort | The process ends with status 101. For a panic, its manager can read the place and the text. Nothing is caught |
   | `process::exit` | The process ends with that status |
   | Files, network, processes, starting a thread | An error, `Unsupported` |
   | Printed text | It is dropped. There is no log for programs before C76 |

8. **Hash maps have a secret key, or there are none.** *Built, but for the key itself.*
   - Whoever knows the key can choose names that collide, and so make a decision very slow. A hash map that is made before there is a key ends the process.
   - `serde_json` keeps its feature `std`, or its maps would have a hash that anybody can make collide. A test holds it on.
   - **A test build has a key that everybody knows,** so that a run repeats. It carries a marker, which `check-production` refuses in an image. **A production build has no key yet, so it ends at once,** with status 3. *Step 4:* the key comes from the process's own generator, which the entropy service seeds ([0076](0076-the-entropy-service.md), rule 8).
   - *Step 4:* after a restore, two machines would have the same key. So the program will give no answer, end, and be started again.
9. **One crate hands Cedar a policy's text, and it has limits.** *Built:* `std-programs/policy-load`, for both programs. `Policies::load` takes a new policy, and `Policies::replace` a new version of one. So no policy is signed that a PDP would refuse. Clippy forbids Cedar's own functions, which have no limit.

   | Limit | One policy | All together |
   |---|---|---|
   | Octets | 49,152, as [0084](0084-the-authorization-trees-format.md) has it | 262,144 |
   | Words and signs | 2,000 | 16,000 |
   | Depth of the expression | 64 | |
   | Characters and stars in the patterns of `like` | 1,024 | 8,192 |
   | Octets of one string in the expression | 4,096 | |
   | Number of policies and templates | | 512 |

   - **Words and signs are counted before Cedar's parser runs,** in strings and comments too. So the count is never below what the parser gets, and nobody can hide anything from it. A policy that names about 120 methods one by one is at the limit, and should name groups instead. The two policies that ship today have 103 and 88.
   - The policy itself takes 2 of the 64 levels, so a chain of "or" can have 62 parts.
   - **A new version takes the old one's place only once it was accepted.** If it is refused, the old one stays. Otherwise a mistake in the next version of a `forbid` would allow what it forbade.
   - **Patterns are counted in the tree that Cedar made,** before the policy counts as accepted, so no way of writing one hides it. With the limit on strings, all patterns together cost one decision at most about 8,192 times 4,096 steps.
   - **A context** is a JSON text of at most 65,536 octets, with at most 2,560 values, lists and objects included, 9 levels, and 4,096 octets in one string or name. All of that is checked before anything is made of the text. 9 levels are an object and, in it, attributes that nest 8 deep ([0085](0085-cedar-schemas-and-the-authzen-profile.md), rule 6). The limits for a whole request come with C32, and with an edit of that rule. C32 also bounds the strings of entities' attributes, since a pattern can be matched against them too.
   - **The rest of an evaluation has no bound in time that is proven.** A policy can compare large values of a request again and again. The slowest that was found is under Consequences. C32 plans with that, since one thread answers for everybody.
   - **Reading a broken policy isn't linear in its length,** which [0068](0068-the-fuzzing-and-differential-testing-gate.md), rule 5 asks of a parser. After an error Cedar's grows with the square of the number of words. The count bounds it instead.
10. **ASPIS has its own `stacker`,** with the two functions that Cedar calls. *Built.* It knows the real stack, so Cedar's check works. When there isn't enough, the process ends, and it never makes a second stack. It also saves a C compiler, assembly by others, and a crate under a license that rule 4 of 0008 doesn't list.
11. **Sizes.** *To begin with, until step 3 has measured on QEMU:* a heap of 24 MiB, a stack of 1 MiB, a program of at most 6 MiB in the file, and at most 8,192 pages, 32 MiB, for the process. If the limits of rule 9 need more, the limits shrink.
12. **A newer Rust release is one commit,** and `third_party/rust-std/PATCHES.md` says how. If the patch can't be moved at once, all of ASPIS stays on the older compiler until it can. There is never a second compiler.

## Consequences

- **Cedar runs on ASPIS.** On 2026-12-23 the PDP's test build ran on QEMU, on a Cortex-A72 with 4 cores. It allowed one question, denied one, and refused a policy that was too deep, each for the right reason. It did so five times in a row. `cargo xtask test` runs this boot on every change. It hasn't run on CI yet.
- **First numbers from QEMU, for information.** One decision over two policies took 18 to 30 microseconds, as the shortest of 50. Loading, the three answers and logging them took 0.12 to 0.18 seconds. The heap held 382,528 octets at most. The file is 2,120 KiB. **Nothing on QEMU was near the limits yet, and the stack wasn't measured.**
- **On the development Mac the worst inputs stay inside their bounds,** after one limit had to shrink. They were searched for, not proven to be the worst.
  - **Reading a policy:** at most 9,238,400 octets of heap, against 11.1 MB that were worked out. The slowest text took 202 milliseconds to refuse.
  - **A request:** at most 5,840,256 octets, against 6.2 MB. Objects inside one another cost most, about 2,200 octets each. The first search had missed them. With 4,096 values, the limit until then, they took 8.9 MB, so the limit is 2,560.
  - **One decision** with every policy at the limits: 17 milliseconds with patterns alone, and about 220 with 4,000 comparisons of large values. Before patterns had a limit, five policies took more than a second. **On QEMU it is slower, and that isn't measured.**
- **43 crates by other people are in a program that decides on access,** and 102 take part in its build. 14 of those run a build script and 10 are procedural macros, on the build machine and with its user's rights. Cedar brings them, not `std`.
- **Each Rust release costs work,** and each clean build has to build `std`: 9 to 12 seconds on the development Mac, and the PDP with Cedar about a minute and a half. CI does it twice in its comparison. How long that takes there isn't measured.
- **A policy has a second limit, which its writer can meet.**
- **No production image has a program with this `std`** before C32.
- **C32 and C33 can build on it.** They load policies through rule 9's crate alone. C33 also runs Cedar's validator, whose memory and stack nobody has measured.
- **Files, processes, networking, async, and threads from `std` are C26b's.** It may drop this `std` for its own.
- **License notices inside an image** are missing for every crate by other people, not only here. That is still to be built.

## References

- [0008](0008-mpl-2.0-license.md), [0018](0018-cedar-policy-language.md), [0035](0035-toolchain-image-linkage-and-esp-layout.md), [0038](0038-reproducible-builds-and-provenance.md), [0053](0053-eventcounts.md), [0068](0068-the-fuzzing-and-differential-testing-gate.md), [0069](0069-cryptography-libraries.md), [0076](0076-the-entropy-service.md), [0084](0084-the-authorization-trees-format.md), [0085](0085-cedar-schemas-and-the-authzen-profile.md)
- [What the patch changes, and how to move it](../../third_party/rust-std/PATCHES.md)
- [`cedar-policy` 4.16.0](https://docs.rs/cedar-policy/4.16.0/cedar_policy/); [Cargo's unstable features, `build-std`](https://doc.rust-lang.org/cargo/reference/unstable.html#build-std)
