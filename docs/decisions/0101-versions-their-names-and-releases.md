<!-- SPDX-FileCopyrightText: 2026-2027 Nicole Roy -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# 0101. Versions, their names, and what makes a release

- **Status:** Accepted
- **Date:** 2026-12-24, updated 2027-01-01

## Context

ASPIS has made no release. Until this record its packages said 0.1.0, and the console's title and the first log record showed that number.

**What the project owner decided on 2026-12-24,** in these words:

> The first prerelease of ASPIS should use the following versioning: "ASPIS SR β1.0", the first production release should be "ASPIS SR 1.0" and we should use semantic versioning for all releases. The version legend should be displayed at boot, in the top bar in dm, and in the pads when they are opened.

SR is Apollo's word for a software release, as in Domain/OS SR10.4.

**On 2026-12-31 the project owner accepted this record.** They left the promises of rules 5 to 7 as they are written, and decided what the first prerelease and several later releases wait for (rule 9).

**Everything else in this record is Claude's default.** That covers the names of other versions, what counts as ASPIS's public interface, how a tag is written, and the ASCII form.

Facts:

- [Semantic Versioning 2.0.0](https://semver.org/) is the newest version, read on 2026-12-24. It wants a declared public interface (item 1), and a minor step for whatever in it is marked as deprecated (item 7). It orders `1.0.0-beta.1` before `1.0.0-beta.2`, and both before `1.0.0` (items 9 and 11). The contents of a released version never change (item 3).
- Cargo takes such a version for each package, and hands it to the compiler as `CARGO_PKG_VERSION`.
- Each ASPIS interface has a version of its own already ([0014](0014-versioned-object-apis.md), rule 3).
- The repository has three Cargo workspaces, each with its own lock file: the product, `std-programs/` ([0090](0090-a-small-std-for-the-policy-engine.md)) and `fuzz/` ([0068](0068-the-fuzzing-and-differential-testing-gate.md), rule 3).

**Each rule says what is built and what is planned.**

## Decision

1. **ASPIS has one version, a Semantic Versioning 2.0.0 version, and its place is the root `Cargo.toml`.** *Built.*
   - It is `1.0.0-beta.1` now.
   - The other two workspaces have the same one, and so has every package of ours. A test in `xtask` compares the three manifests and the three lock files. A vendored or replaced crate keeps the version of the published one.
   - The boot stub's own version, which the boot information carries, isn't ASPIS's version ([0041](0041-boot-abi.md), rule 3), and neither is that of an interface or a format.
2. **Two forms of version have a name. Any other fails the build.** *Built.*

   | Version | Name | In ASCII |
   |---|---|---|
   | `1.0.0-beta.1` | ASPIS SR β1.0 | ASPIS SR beta 1.0 |
   | `1.0.0-beta.2` | ASPIS SR β1.0-2 | ASPIS SR beta 1.0-2 |
   | `1.0.0` | ASPIS SR 1.0 | the same |
   | `1.0.1` | ASPIS SR 1.0.1 | the same |
   | `1.1.0-beta.1` | ASPIS SR β1.1 | ASPIS SR beta 1.1 |
   | `1.1.0` | ASPIS SR 1.1 | the same |

   - The project owner's words settle the first row and the third. The others follow from them by Claude's default: a patch number of 0 isn't shown, and neither is the number of a first beta.
   - `MAJOR.MINOR.PATCH` and `MAJOR.MINOR.PATCH-beta.N` have names, with MAJOR and N from 1 on. Major 0, `alpha`, `rc`, a `beta` without a number and build metadata (`+…`) have none.
   - Two versions never have the same name. The β is U+03B2, a Greek letter, in UTF-8.
   - Versions are compared as Semantic Versioning orders them, never by their names.
3. **One library makes the name, while it is compiled:** `aspis-version`, in `crates/version`. *Built.*
   - It has the version, the name, the ASCII form, the copyright line, and the rights legend in the words that the project owner accepted on 2026-12-24. It lays them out for a given width.
   - Nothing else reads `CARGO_PKG_VERSION`, which a test checks. So two places can't show different versions.
   - The copyright line's years are those of all the code's notices ([0023](0023-copyright-notices.md), rule 5), which a test in `xtask` checks. No clock is asked, since builds are reproducible ([0038](0038-reproducible-builds-and-provenance.md), rule 1).
4. **Who shows the name:**

   | Where | State |
   |---|---|
   | The kernel: the console's title, and its first log record, on the serial port and the screen | Built |
   | The kernel: the name again, with the copyright line and the rights legend ([0023](0023-copyright-notices.md), rule 5), on the serial port and the screen, after its own first lines and before any server's | Built |
   | dm: at the left of the bar at the top | Built, in test images |
   | dm: the first line of each pad, when it is opened | The same |
   | The login's first pad: the whole notice, before the first prompt, in place of the plain first line | Built, in test images (C46a, step L9) |

   - The kernel's log and the serial port carry UTF-8 ([0042](0042-log-ring-and-panic-path.md), rule 2), and the console's fonts have the β.
   - The ASCII form is for places that can't show a β, such as the firmware's console, kernel arguments and file names. Nothing uses it yet: the boot stub doesn't print ASPIS's version.
   - At boot the notice comes last of the kernel's own lines, because a screen of 640 by 480 pixels has room for 23 lines of the log. Right after the logo it would scroll away before anybody could read it. The console's title, with the name, never scrolls.
   - Each line of the notice is a record of level Notice. So the kernel arguments `console` and `log.level` can keep it off an output, as they can any record, and with `console.cell` the letters can be made so large that its first lines scroll away on a small screen.
   - `cargo xtask test` reads the notice on the serial line, and from a picture of the screen, letter by letter. One boot has a console of 45 columns, and there the serial line must have the notice laid out for that width.
   - A panic report names the build by its build ID, which is exact, and not by the version ([0061](0061-debugging.md), rule 2).
5. **What the version promises: ASPIS's public interface.** It is what programs, disks, other nodes and administrators rely on:
   - the published minors of ASPIS's own interfaces, whose hashes their lock files hold ([0067](0067-the-aspis-idl.md), rule 7), those of the kernel interface library among them ([0059](0059-the-kernel-interface-library.md), rule 1);
   - what a native program is loaded and started by: the library's entry table, the message layout that `aspis.kernel.endpoint` and `aspis.kernel.reply` freeze ([0059](0059-the-kernel-interface-library.md), rules 2 and 5), the executable format and the startup block ([0060](0060-processes-native-spawn-and-elf.md));
   - what a node keeps on its disk: the object store's format ([0077](0077-the-object-store-and-the-storage-servers.md), rule 10) and the records in it;
   - what nodes and clients say to each other: the call header and the wire encoding ([0064](0064-the-call-header-and-wire-encoding.md)), and secure RPC ([0093](0093-the-secure-rpc-transport.md));
   - what an administrator sets: the kernel arguments that a production image takes ([0041](0041-boot-abi.md), rule 5) and the places of the files on the EFI system partition ([0035](0035-toolchain-image-linkage-and-esp-layout.md));
   - later, the commands and their options ([0105](0105-the-command-language.md)), which only test images have so far, and the POSIX layer, which doesn't exist yet.

   **It doesn't include:** the raw system-call ABI, which "may change in any release" ([0059](0059-the-kernel-interface-library.md), rule 2); interfaces that aren't published; the boot information, and the boot manifest ([0073](0073-the-root-server-and-the-boot-manifest.md)), which pass between parts that are released together; the Rust interfaces of the crates, none of which is published as a crate; the words of log records and panic reports; the look of the screen; and anything that only a test build has.
6. **Which number changes:**

   | Step | When |
   |---|---|
   | Major, 1.4.2 to 2.0.0 | Something in the public interface that worked no longer does. An interface's major is taken away, a disk can't be read any more, or an argument means something else |
   | Minor, 1.4.2 to 1.5.0 | Something is added: a new interface, a new minor or a new major beside the old one, an argument, a command. Or something in the public interface is marked as deprecated, though it still works. Programs and disks of earlier releases with the same major go on working |
   | Patch, 1.4.2 to 1.4.3 | Faults are repaired, and nothing is published, added or marked as deprecated |

   - **An interface's version and ASPIS's version are two things.** An interface has its own major and minor, and a client binds to those ([0014](0014-versioned-object-apis.md), rules 3 and 4). No program asks for ASPIS's version to find out what it can call.
   - **They meet where an interface's major goes away.** The support period says the earliest day on which it may go ([0014](0014-versioned-object-apis.md), rule 7). This rule says in which release: a new major one. So a release of ASPIS may raise several interfaces' majors and still be a minor release, as long as the old majors are served beside them.
   - A repair that must break something, for security, is still a major step.
   - **One such step can be seen coming.** The number that names ASPIS's kind of signature in calls between nodes is a stopgap, until a draft standard is final ([0093](0093-the-secure-rpc-transport.md), rule 2). Then it changes, and nodes with the old and the new number can't connect. After `1.0.0` that is a new major version.
   - A release reads what earlier releases with the same major have stored. The other direction isn't promised: a minor release may store what an older one can't read, and its notes have to say so.
7. **A beta promises nothing.** What `1.0.0-beta.1` stores or offers may be gone in `1.0.0-beta.2`, and no disk has to be readable across that step. The promises of rules 5 and 6 begin with `1.0.0`. An interface that is published before then keeps its own promise, by its lock. **So do the columns that a command always shows:** from the first beta on none is renamed, moved or taken away ([0105](0105-the-command-language.md), rule 7; the project owner, 2026-12-30).
8. **A tag makes a release.** *Planned. Nothing is tagged or released.*
   - The tag is `v` and the version, such as `v1.0.0-beta.1`, on a commit of `main`. **The tag's version must be the tree's version.** The workflow that releases has to refuse any other.
   - **Before the tag of any release that others can install, a beta too,** each operator of the five public time servers must have agreed, since the servers' names go into the images ([0088](0088-time-on-a-node-and-between-nodes.md), rule 11). Nobody has been asked yet, and asking is the project owner's to do.
   - A tag that is out stays where it is. A mistake in a release gets a new version.
   - What [0038](0038-reproducible-builds-and-provenance.md) asks of a release hangs on the tag: the two images are built from its commit, with the commit's time as their date (rule 1). The SBOM names each ASPIS crate with this version (rule 2), the provenance names the commit (rule 3), both are signed (rule 4), and the images' hashes are the known-good values for measured boot (rule 5).
   - After a release, the version in the tree is raised before anything else is merged, so that a later build doesn't call itself by the released name.
9. **What a release waits for.** The project owner decided each of these, on 2026-12-31 where no other day is given. *Decided. None of them is done in a production image.* Other rows of the [build plan](../design/build-plan.md) can hold a release up too. The record named says more.

   | Release | It waits for | Record | Chunk |
   |---|---|---|---|
   | The first prerelease, ASPIS SR β1.0 | A login that works in production: a node that can be installed, asks for the disk's passphrase, founds a realm, lets a person log in, and has windows and a shell | [0094](0094-the-realm-ceremony-on-one-node.md), [0099](0099-the-token-profile-and-login.md), [0106](0106-dm-pads-and-keys.md) | M6, stage 1, with the chunks of M4 that it needs |
   | The same | A way for a person to change their own login passphrase. A realm of the beta has one person | [0099](0099-the-token-profile-and-login.md), rule 17 | C38a, C46a |
   | The same, and any production image with a login | A logout that ends all programs of that login at once, by the process manager. It works in test images (C49a), and no production image has the login or the process manager yet | [0106](0106-dm-pads-and-keys.md), rule 16, and [0113](0113-the-process-manager-and-a-logins-programs.md), rule 9 (both proposed) | C49a |
   | The first in which nodes call each other | A finished release of rustls, and an outside review of ASPIS's changes to quinn-proto and of how the parts are joined | [0093](0093-the-secure-rpc-transport.md), rule 1 | No chunk (MH) |
   | The first production release, ASPIS SR 1.0 | A review by somebody outside ASPIS: of the seal of a node's own keys (2026-12-25), of the root key's file, of the hand-over of a ceremony's secrets, and of how copies of crashed servers are encrypted. **The beta doesn't wait for it** | [0086](0086-key-records-and-the-key-service.md), rule 18; [0098](0098-encrypted-copies-of-crashed-servers.md) | No chunk ([MH](../design/build-plan.md#mh-hardware-and-hardening)) |
   | The same | A finished release of rustls in the program that asks public time servers. **The beta doesn't wait for it** | [0088](0088-time-on-a-node-and-between-nodes.md), rule 11 | C34c |
   | The same | A way back for a realm's only administrator who forgot the passphrase, and for a first node whose disk is lost, with the unlocking of a restored first node's keys | [0099](0099-the-token-profile-and-login.md), rule 19; [0087](0087-restores-copies-and-a-nodes-new-authority.md), rule 6 | C88 for the passphrase, C36 for the disk and the keys |
   | The same | Renewal of the root's certificate revocation list (CRL), of the tree-signing key's certificate, and of both issuing certificate authorities' certificates | [0094](0094-the-realm-ceremony-on-one-node.md), rule 10 | C35 |
   | The same | An administrator can log in at a locked screen, which ends the other person's login | [0106](0106-dm-pads-and-keys.md), rule 15 (proposed) | C46a |
   | The same | A person can choose the size of the letters | [0106](0106-dm-pads-and-keys.md), rule 1 (proposed) | C46a |
   | ASPIS SR 1.0 for real machines | Secure Boot, where the machine has it | [0097](0097-a-nodes-keys-and-disk-are-sealed-under-a-passphrase.md), Consequences | C64 |
   | The first for real machines | A realm can be founded on the node's own screen | [0094](0094-the-realm-ceremony-on-one-node.md), rule 10 | C88 |
   | The first for a real machine that needs it | A shorter timeout of the watchdog, by what its hardware takes | [0082](0082-supervision-of-system-servers.md), rule 7 | No chunk (MH) |
   | The first production release on a Raspberry Pi | Protection against starting an older system (2026-12-30) | None yet | C63 |

   - The first beta is what stage 1 of M6 in the build plan leads to, with the two rows that follow it here. It isn't the end of M6.
   - **The notes of each beta say two things plainly,** for as long as they are true: nobody outside ASPIS has checked how it protects keys, and the program that asks the time servers uses a version of rustls from before its release.
   - **The interfaces of the login, the windows and the rights are published only once 256 windows and the mouse are in,** since publishing can't be undone. That is a condition for publishing them, and not for a release. So a beta may have a login whose interfaces aren't published yet.

**Open:**

- **What a build between two releases calls itself.** For now it has the name of the release that it leads to, and only its build ID tells it apart. So a build of today says `ASPIS SR β1.0`, though that isn't released. A mark for such builds would need a third form of name.
- **The release workflow.** None exists: nothing in the repository makes an SBOM, provenance, a signature or a published image yet (C69 in the [build plan](../design/build-plan.md#m1-first-light)). Whether tags are signed, and with which key, is open with it.
- **How long a release gets repairs,** and how long an interface's major is supported ([design backlog, D115](../design/design-backlog.md#m7-workloads-and-discovery)).
- **Whether nodes with different releases can be in one realm,** and in which order they are updated (C79). Rule 6 helps, since interfaces negotiate their own versions, but nothing has tested it.

## Consequences

- **Whoever sees a screen, a serial log or a pad knows which release it is,** and all of them say the same.
- **Raising the version is a small change in many lines:** three manifests by hand, and the lock files by Cargo. Every program is built again, and its octets can change, since Cargo puts a package's version into the names of its symbols.
- **A branch that adds a crate needs care when it is merged.** Its lock files may have the old version. The test names each such package and says what to do.
- **A release candidate can't be named `rc`.** A further beta takes its place, or rule 2 gets another row.
- **1.0.0 is a promise.** Before it, somebody has to look at every published interface, at the store's format and at the kernel arguments, and take back what shouldn't last.
- **Other records count from the first release:** findings of the fuzzers are then handled in private ([0068](0068-the-fuzzing-and-differential-testing-gate.md), rule 13), but that record doesn't say whether a beta counts. The operators of the public time servers must have agreed before the first release that others can install, and there a beta counts (rule 8). For the outside review it doesn't. Rule 9 has the other conditions. [SECURITY.md](../../SECURITY.md) says that no release exists, which is still true.

## References

- [Semantic Versioning 2.0.0](https://semver.org/), read 2026-12-24.
- [0014](0014-versioned-object-apis.md), rules 3, 4, 6 and 7: versions of interfaces; [0059](0059-the-kernel-interface-library.md), rules 1, 2, 5 and 6; [0067](0067-the-aspis-idl.md), rules 6 and 7; [0065](0065-typed-errors-and-minor-versions-on-the-wire.md), rules 10 and 13: what a minor may add.
- [0023](0023-copyright-notices.md) and [0033](0033-contributions-docs-license-and-notice-years.md): notices and their years; [0008](0008-mpl-2.0-license.md): the license that the legend names.
- [0038](0038-reproducible-builds-and-provenance.md): reproducible builds, SBOMs and provenance; [0042](0042-log-ring-and-panic-path.md): the log and the panic path.
- [0088](0088-time-on-a-node-and-between-nodes.md), rule 11: the public time servers, and what their operators have to agree to.
- `crates/version`, and `versions.rs`, `years.rs` and `notice.rs` in `xtask/src`.
- [Research notes on Domain/OS](../research/aegis-domain-os.md): the names SR10 to SR10.4.
