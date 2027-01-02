<!-- SPDX-FileCopyrightText: 2026-2027 Nicole Roy -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# 0090. A small std for the policy engine

- **Status:** Accepted
- **Date:** 2026-12-23, updated 2027-01-02

## Context

Cedar is the realm's policy engine ([0018](0018-cedar-policy-language.md)). It is written in Rust and needs Rust's standard library, `std`. ASPIS's programs have only the parts below it, `core` and `alloc`. Two programs will hold Cedar: the policy decision point (PDP, C32), which answers whether somebody may do something, and the policy service (C33), which checks a policy before it is signed.

**The project owner decided on 2026-12-22** that these two programs, and no others, may be built with unstable Rust features, on the pinned stable compiler, and that the build checks this ([0035](0035-toolchain-image-linkage-and-esp-layout.md), rule 1). The same day the owner allowed the licenses 0BSD, Zlib and Unicode-3.0 ([0008](0008-mpl-2.0-license.md), rule 4), and on 2026-12-24 one library beside that list, `compiler_builtins` (rule 6). On 2026-12-24 they also decided that an end after a restore doesn't count as a crash (rule 8), and on 2026-12-31 that the code by other people in this program is accepted as it is (Consequences).

**Everything else here is Claude's default.** Claude drafted this record, and the project owner accepted it on 2026-12-31.

**This record says of each rule whether it is built.** C26a built it, in four steps, and C32 put the PDP's service on it. Two things are not there yet:

- **The policy service's program.** That service is a library so far, tested on the host (C33).
- **The fuzz targets' hour of processor time** (Consequences).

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
3. **No other program gets it, and none starts without randomness.** *Built.*
   - One list, `STD_PROGRAMS`, names the programs. A test holds it to the PDP and the policy service.
   - `std` isn't in the ordinary sysroot, so any other program that uses it doesn't compile.
   - `xtask` ends at once if it was started with the setting, so no other child of it has it. It also ends if its environment, or any configuration that Cargo reads for the build, the user's own too, puts another program in the compiler's place or around it, or names another toolchain, another sysroot or an unstable option. A wrapper that only caches, such as `sccache`, is refused with the rest: nothing tells it from another.
   - A test looks for the setting, and for these other ways to the same, in every file that can change a build. Every script counts, and every file that can be started, whatever its name. One file may name them, `xtask/src/std_lib.rs`.
   - Another test looks at the result: no source of ASPIS's asks for an unstable feature.
   - **What these don't see:** a `cargo` that somebody starts by hand, a changed toolchain on the build machine, and whatever another project's build script does there.
   - **A marker is in `std` itself,** `ASPIS-STD-1`, so every program with this `std` has it. `cargo xtask check-production` looks for it in every part of an image. It refuses a program that has it and isn't listed, and one that is listed and lacks it. So the check can't go blind. The build of a listed program looks for it too.
   - **A program with the marker waits for the entropy gate,** the condition `gate` of the entropy service ([0076](0076-the-entropy-service.md)). `tools/boot-manifest`, which writes the boot manifest, reads each program's file and refuses an entry that doesn't wait. The root server can't check that: it sees names and digests, not what is in a program. One exception is in test builds alone: a program with the fixed key of rule 8, in a manifest without the entropy service.
4. **The programs are in a Cargo workspace of their own,** `std-programs/`, with its own lock file. *Built.*
   - The lock file that every other program is built from still names no Cedar crate.
   - Crates that are in more than one of the three lock files have the same version, but for `arrayvec` and `unicode-width`, of which Cedar needs an older one too. A test compares them. `cargo xtask fuzz build` checks licenses and sources for all three.
   - The product's crates are reached through a link, `std-programs/product`. Cargo puts the path of a crate outside the workspace into the program, and then two folders would give two programs.
5. **Two builds give the same octets,** in different folders and offline ([0038](0038-reproducible-builds-and-provenance.md), rule 1). *Built.* `tools/ci/reproducible.sh` compares the PDP's production build too, though no production image has it yet.
6. **`compiler_builtins` is the one exception to [0008](0008-mpl-2.0-license.md), rule 4 among what ships,** for that crate alone. One tool that only a test's build needs has the same license, and the project owner allowed that on 2026-12-31 ([0085](0085-cedar-schemas-and-the-authzen-profile.md), rule 12). The project owner allowed it on 2026-12-24. Parts of it are under Apache-2.0 with the LLVM exception, a license that the rule doesn't list. It is Rust's own support library, and is in every Rust program already, the kernel included. The LLVM exception only takes conditions of the Apache license away.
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

8. **Hash maps have a secret key, or there are none.** *Built.*
   - Whoever knows the key can choose names that collide, and so make a decision very slow. A hash map that is made before there is a key ends the process.
   - **The key is 128 bits from the process's own generator,** which the entropy service seeds ([0076](0076-the-entropy-service.md), rule 8). The program draws it before anything makes a hash map, and clears its copies. The one that `std` uses stays in memory.
   - `serde_json` keeps its feature `std`, or its maps would have a hash that anybody can make collide. A test holds it on.
   - **After a restore, two machines have the same key.** So a key lasts until the next one:
     - The program reads the count of restores before it draws the key. It compares that count before a decision, and again before the answer is given out. The count from before the draw is the one that counts, or a restore between the draw and the first decision would go unseen.
     - If the count moved, there is no answer, and the process ends. The same holds if the entropy service is gone, since nobody would then see a restore. The count outlives the service, so the program also looks at the page with the service's generation. The kernel reads that page for it, and says when it is gone, where a read of its own would be a fault. A resume from sleep moves the same count and ends it too, because a saved state that is resumed twice gives two machines. MH's power management (D164) looks at that again when it brings suspend.
     - Whoever starts the process again gives it a new key, new maps and policies that are read afresh.
   - **The root server starts it again,** by its entry's restart class, `restart` ([0082](0082-supervision-of-system-servers.md), rules 1 and 2). An end after a restore doesn't count toward the bound (the project owner, 2026-12-24). In a boot test each new run answers with another key. No production manifest has the entry yet, since no production image has the authorization service. While a PDP is down, or stays down past its bound on restarts, nothing is permitted.
   - **Nothing else random is kept.** If C32 keeps other octets from the generator, they need the same care.
   - **A test build has a key that everybody knows** where its entry has no grant for the entropy service, so that a run repeats. It carries a marker, which `check-production` refuses in an image.
   - **The process says by its status why it ended:**

   | Status | Why |
   |---|---|
   | 3 | The tree in memory is damaged ([0092](0092-the-node-pdp-and-the-policy-service.md), rule 12) |
   | 4 | It got no key: none within 30 seconds, a refusal, or no count of restores to begin with |
   | 5 | The machine was restored or resumed since the key was drawn, or nobody can say, because the entropy service is gone |
   | 101 | A panic, an abort, or no memory (rule 7). Also an entry that lacks a grant which the program needs |

9. **One crate hands Cedar all text, and it has limits.** *Built:* `std-programs/policy-load`, for both programs: policies, templates, schema fragments, and what a request says. `Policies::load` takes a new policy, and `Policies::replace` a new version of one. So no policy is signed that a PDP would refuse. Clippy forbids Cedar's own functions, which have no limit.

   | Limit | One policy | All together |
   |---|---|---|
   | Octets | 49,152, as [0084](0084-the-authorization-trees-format.md) has it | 262,144 |
   | Words and signs | 1,000 | 16,000 |
   | Depth of the expression | 32 | |
   | Parts of the expression, each as often as it is evaluated | 1,000 | 8,000 |
   | Characters and stars in the patterns of `like` | 1,024 | 8,192 |
   | Octets of one string in the expression | 4,096 | |
   | `principal`, `action`, `resource` and `context` inside lists | 32 | 256 |
   | Number of policies and templates | | 512 |

   - **These limits hold for the set of static policies.** The templates of grants are a second set, with half of what the last column says ([0092](0092-the-node-pdp-and-the-policy-service.md), rule 5). Neither can take room from the other. What one policy may have is below a half, so any template fits an empty set. *Built.*
   - **Words and signs are counted before Cedar's parser runs,** in strings and comments too. So the count is never below what the parser gets, and nobody can hide anything from it. A policy that names about 60 methods one by one is at the limit, and should name groups instead. The ten policies that shipped then ([0092](0092-the-node-pdp-and-the-policy-service.md), rule 11) had between 80 and about 250, counted by the same rule on 2026-12-31. The two about settings came later that day, and weren't counted. All twelve load. **The limit was 2,000 until C32 measured it** (2026-12-24): Cedar takes 0.21 s to refuse the worst text of 2,000 words that is known, on the development Mac alone, and 0.04 s for 1,000. In that time a PDP answers nobody. In QEMU, in one run of `pdp-limits`, 1,000 took 337 ms.
   - **The depth follows from the stack.** With 64 levels, brackets inside one another took 79 % of the stack on QEMU, and the aim is at most half (rule 11). The policy itself takes 2 of the 32 levels, so a chain of "or" can have 30 parts. The first two policies that shipped were 4 and 9 levels deep. The ten of today weren't measured, but all of them load within the limit.
   - **Parts are counted because Cedar evaluates some twice.** A part is an operator, a variable, a value, an attribute, a list or an object. Cedar makes `e is T in f` into `e is T && e in f`, and so evaluates `e` twice. Six of these inside one another, which 32 levels allow, evaluate the innermost one 64 times, in a policy of few words more. That made one decision take over 5 seconds on the development Mac. Each part counts as often as Cedar's tree names it, and the count ends at the limit. An ordinary policy has about half as many parts as words, so it meets the limit on words first. One that is little else than comparisons of numbers meets this one, but at 1,000 words only with something that counts twice.
   - **A new version takes the old one's place only once it was accepted.** If it is refused, the old one stays. Otherwise a mistake in the next version of a `forbid` would allow what it forbade.
   - **Patterns are counted in the tree that Cedar made,** before the policy counts as accepted, so no way of writing one hides it. With the limit on strings, all patterns together cost one decision at most about 8,192 times 4,096 steps.
   - **Whole requests inside lists are counted there too.** Cedar sorts a list's members, and `context` is one word for up to 65,536 octets that a sort compares again and again. Without this limit one decision took 720 milliseconds on the development Mac. A name counts once for each list around it.
   - **Schema fragments have limits of their own.** *Built, for C32 and C33.* All fragments of a realm are given at once, and joined:

     | Limit | One fragment | All together |
     |---|---|---|
     | Octets | 49,152, as [0085](0085-cedar-schemas-and-the-authzen-profile.md), rule 1 has it | 196,608 |
     | Words, signs and strings | 4,000 | 8,000 |
     | Brackets inside one another | 11 | |
     | Number of fragments | | 256 |
     | What each type and each action is in, at every level, added up | | 8,192 |
     | How often Cedar's validator would go over a template that names no action | | 4,096 |
     | Parts of the context's type | 64 | |

     - All but the last three are checked before Cedar gets a text, and these three before it joins them. A string in a fragment holds names and numbers alone, so one with a bracket, a backslash, two slashes or the end of a line is refused. Then nothing can hide from the count.
     - 11 levels are what the IDL compiler writes at most. What is committed today has 54 fragments, 42,251 octets and 4,175 words. **The compiler can write a fragment of over 4,000 words, which is refused here.** It doesn't say so.
     - **A form that the compiler doesn't write is refused, with the name of the declaration and the reason.** A method may only be in groups of its own interface and major, and a value's name has at most 63 octets.
     - **Strict validation of a policy** goes through this crate too, and stops at the first error. A type, an action or an attribute's name that can't be right is refused before Cedar sees it: Cedar looks for the known name that is most like it, in a table of 8 octets for each pair of letters. For two names of 24,000 octets that is 4.6 GB.
   - **A context** is a JSON text of at most 65,536 octets, with at most 2,560 values, lists and objects included, 9 levels, and 4,096 octets in one string or name. All of that is checked before anything is made of the text. 9 levels are an object and, in it, attributes that nest 8 deep. The limits on values and on a string hold for a whole request ([0085](0085-cedar-schemas-and-the-authzen-profile.md), rule 6), and `aspis-authzen` refuses to write one over them. `aspis-policy`, which reads a PDP's requests, checks them again.
   - **An object's attributes** become Cedar's values one by one, by the schema. Together they may have as many as a request, 2,560, after numbers have become names: `"@18446744073709551615"` can be 64 of them. *Built.*
   - **An evaluation has no proven bound in time.** The limits took away the three worst shapes that were found, but a policy can still compare large values of a request thousands of times, and nobody has shown that there is nothing worse. Cedar has no deadline and no count of steps, so a decision that has begun can't be ended but with the process. Rule 12 says what the PDP does about it.
   - **Reading a broken policy isn't linear in its length,** which [0068](0068-the-fuzzing-and-differential-testing-gate.md), rule 5 asks of a parser. After an error the time that Cedar's takes grows a little faster than the square of the number of words, with about the power 2.2. The count bounds it instead. **The fuzz target `policy-text`** runs this crate, with Cedar behind it, on policies, templates, new versions and contexts, and holds the time to the power two and a half ([the call-language note](../design/call-language.md#trust-boundary-parsers)).
10. **ASPIS has its own `stacker`,** with the two functions that Cedar calls. *Built.* It knows the real stack, so Cedar's check works: in an evaluation Cedar asks how much is left, and gives an error when it is too little. Where Cedar asks for more stack instead, there is none, and the process ends. It never makes a second stack. It also saves a C compiler, assembly by others, and a crate under a license that rule 4 of 0008 doesn't list.
11. **Sizes.** *Built, and measured on QEMU at the limits (Consequences).*
    - **For the PDP:** a heap of 48 MiB, a stack of 1 MiB, a program of at most 6 MiB in the file, and at most 14,336 pages, 56 MiB, for the process. 1,024 pages are reserved. An ordinary realm needs no more: with a small one the heap has 0.9 MB in use at most.
    - **At all limits at once the heap has 45.0 MB in use, of 50.3.** At least 2 MiB have to stay free. A tree may have 8 MiB of records and 32,768 nodes. That is the largest whole number of MiB, up to 8, that leaves so much. A larger limit of anything needs a smaller one elsewhere, or a decision on the heap.
    - **The stack stays below half at every limit of rule 9.** If the limits need more, the limits shrink, never the margin.
    - **A test build of the PDP holds itself to this,** whatever boot it is in: it ends with a panic when less than 2 MiB of its heap were free, or more than half of its stack was used.
    - **The policy service has the same sizes,** by plan. Nobody measured it: it tries a set of changes beside the tree that it has (C33).
12. **What a decision may cost in time.** *Built by C32.* [0092](0092-the-node-pdp-and-the-policy-service.md), rule 12 has all of it. This is what C32 chose where this rule had left a choice:
    - **Whose budget pays:** the PDP's own. It is an active server and not a passive one, because it takes long messages and calls other servers, which no passive server can. On its caller's budget, by default 1 millisecond in 20, a long decision would never have been answered. The PDP has 8 ms in 20, which is 40 % of a core. So that its callers can't use all of it, all of them together have at most half of the PDP's time, in equal parts. If each had half for itself, two would have all of it.
    - **How many questions one call may ask:** 64, as [0085](0085-cedar-schemas-and-the-authzen-profile.md), rule 6 allows. The number says little, since 64 ordinary questions take 7 ms on the development Mac and 64 of the worst took 9 s. So the clock is the limit: 4 seconds for one question, and 2 for a batch. Past it the call gets `bad_request`, with the fault `limit`.
    - **What a caller with a deadline gets:** an error at its deadline, and never a part of an answer. The PDP looks at the deadline between two pieces of work, and leaves the rest undone. A piece is one policy at most, since the PDP hands Cedar one at a time. The count of restores is looked at before and after each call.
    - **Who waits:** one thread decides for everybody, so a slow decision holds up every other caller, for at most 4 seconds and one piece. Whoever may write policies can slow a node down, and no policy is refused for being slow. An administrator's way to change policies stays fast.
    - **Strings of entities' attributes:** at most 4,096 octets each. Patterns are matched against them too. `aspis-policy-load` checks that as it makes the entities (*built*).
    - **One policy still has no proven bound.** That needs a count of what a policy compares, or a limit on steps inside Cedar. Neither is planned. The slowest static policy found that strict validation accepts takes 10 to 13 ms on the development Mac. The worst decision of the Consequences is slower, and strict validation, which the policy service runs (C33), refuses most of what makes it so.
13. **A newer Rust release is one commit,** and `third_party/rust-std/PATCHES.md` says how. If the patch can't be moved at once, all of ASPIS stays on the older compiler until it can. There is never a second compiler.

## Consequences

- **Cedar runs on ASPIS, and answers there.** Boot tests show it on QEMU, on the development Mac ([0036](0036-qemu-configuration-and-test-builds.md), rule 5). The times are from the start of QEMU, with other builds beside it:

  | Run | What it shows | When | Time |
  |---|---|---|---|
  | `pdp-serves` | Every kind of question, to a service with a small realm's tree | Each change; 1 and 8 cores nightly | 25 to 31 s |
  | `pdp-restore` | Five restores within a minute, four in the middle of a decision, and a new key after each | The same | 35 to 41 s |
  | `pdp-ends` | An allow, a deny, a policy that is too deep, two threads over `std`'s locks, and each end of rule 7 | Each change | 12 to 15 s |
  | `pdp-sizes` | Everything at its limits at once, held to rule 11's bounds | Nightly, on 1, 4 and 8 cores | 74 to 90 s, and up to 173 on a busy machine |
  | `pdp-limits` | The worst inputs known, one by one | Nightly | 76 s |
  | `pdp-times` | The slowest questions known, and the validation of templates | Nightly | 59 s |
  | `pdp-production` | The production build, which has no tree to decide from | Nightly | 32 to 37 s |

  **CI has run them on `main`,** `pdp-serves`, `pdp-restore` and `pdp-ends` on a change and the others in a nightly run. All passed on 2026-12-31. Most took about twice as long as in the table, `pdp-sizes` 176 to 192 s.
- **Each policy, request and text measured alone at its limits, on QEMU,** 2026-12-23 and 24, on an emulated Cortex-A72 on an Apple M5 Max. The program had 66 % of a core, all that the root server leaves in a test build with one core, and the times are the clock's. At the 40 % that the PDP has, they were 1.2 to 2.4 times as long:

  | What | Most found | Of |
  |---|---|---|
  | Heap, in all | 10.6 MB | 25.2 MB |
  | Heap, for reading one policy | 9.2 MB | 11.1 MB, worked out |
  | Heap, for one request | 5.8 MB | 6.2 MB, worked out |
  | Stack | 428,360 octets | 1,048,576, and the aim is half |
  | Reading or refusing one policy | 1.9 s | |
  | **One decision** | **3.2 s** | |

- **The worst decision found takes 2.6 to 3.6 s on QEMU, and 132 to 141 ms on the development Mac itself.** At 40 % of a core it took 4.8 s. Every policy is at its limits. It matches patterns, sorts lists, and asks with `containsAll` whether a list with one large member has all of itself, inside a part that Cedar evaluates twice. That comparison was the slowest of 135 that were tried, nine expressions over 15 kinds of value. **64 such questions in one call take 64 times that,** some 210 s on QEMU and 9 s on the Mac. On a budget of 1 ms in 20 it would be never (rule 12).
- **All of it together, in the PDP's service** (`pdp-sizes`, 40 % of a core): 44,998,592 octets of heap, and 301,816 of stack. The largest question took 2.0 to 3.9 s, and the longest turn 5.0 s. A turn is a call and one step of the service's own. On a busier machine the question ended at its limit of 4 s, and the turn took 6.2. **A question that is cut off doesn't show the most of the heap:** such runs had 42.3 to 43.8 MB. So the boot gives a question 20 s, and fails if one isn't decided to its end. The host had said 44.7 MB.
- **An ordinary decision is short.** With 1, 16 and 128 short policies the shortest of 100 took 54, 76 and 258 microseconds on QEMU. A client's small question to the service took 2.2 ms there and back at best, and up to 50 ms, when the client's own share was used up.
- **The worst inputs were searched for, not proven to be the worst.** The bounds of the heap are worked out from Cedar's types. The stack is measured down to the lowest word that was written, so a deep frame that writes nothing isn't seen. No real processor was measured.
- **Two limits shrank for what was measured,** and a third one later, the words of one policy (rule 9). A request may hold 2,560 values, since 4,096 took 8.9 MB. A policy may be 32 levels deep, since 64 took 828,632 octets of stack.
- **`policy-text` still owes its hour of processor time** and its coverage review ([0068](0068-the-fuzzing-and-differential-testing-gate.md), rule 5), and so does `schema-text`, which C33 brought and which gives this crate schema fragments. Only runs of seconds were made, without a finding.
- **74 crates by other people are linked with a program that decides on access,** and 124 take part in its build. 14 of those run a build script and 11 are procedural macros, on the build machine and with its user's rights. Cedar brings 43 of the 74. The rest are ASPIS's cryptography and its reader of certificates, which other programs have too: they come with the key, and with the replica of the authorization tree. None comes from `std`. **The project owner decided on 2026-12-31 to accept that as it is.** Nothing is added for release builds: they aren't shut in, and nobody reads the packages first. Licenses and sources are checked, and two builds are compared (rules 4 and 5). What stays open to a bad package: it would be in both builds, and its script could reach whatever the build machine holds.
- **A restore costs the PDP a restart,** which doesn't count toward the bound of [0082](0082-supervision-of-system-servers.md), rule 1. So will each resume, once something detects one. Nothing does yet.
- **Each Rust release costs work,** and each clean build has to build `std`: 9 to 12 seconds on the development Mac, and the PDP with Cedar about a minute and a half. CI does it twice in its comparison. How long that takes there isn't measured. The PDP's production program is 3,617 KiB in the file.
- **A policy has a second limit, which its writer can meet.**
- **No production image has a program with this `std`** before a node has an authorization service.
- **C33 can build on it as C32 did.** The PDP's service gives each answer through the type that looks at the count of restores. Both services load policies through rule 9's crate alone. C33 also runs Cedar's validator. On the host it took at most 0.8 MB, and 160 KiB of stack were enough. The slowest text took 344 to 438 ms there, a template that the validator goes over 4,096 times.
- **Files, processes, networking, async, and threads from `std` are C26b's.** It may drop this `std` for its own.
- **License notices inside an image** are missing for every crate by other people, not only here. That is still to be built.

## References

- [0008](0008-mpl-2.0-license.md), [0018](0018-cedar-policy-language.md), [0035](0035-toolchain-image-linkage-and-esp-layout.md), [0038](0038-reproducible-builds-and-provenance.md), [0051](0051-scheduling-timers-and-deadlines.md), [0053](0053-eventcounts.md), [0068](0068-the-fuzzing-and-differential-testing-gate.md), [0069](0069-cryptography-libraries.md), [0071](0071-the-call-runtime.md), [0076](0076-the-entropy-service.md), [0082](0082-supervision-of-system-servers.md), [0084](0084-the-authorization-trees-format.md), [0085](0085-cedar-schemas-and-the-authzen-profile.md)
- [What the patch changes, and how to move it](../../third_party/rust-std/PATCHES.md)
- [`cedar-policy` 4.16.0](https://docs.rs/cedar-policy/4.16.0/cedar_policy/); [Cargo's unstable features, `build-std`](https://doc.rust-lang.org/cargo/reference/unstable.html#build-std)
