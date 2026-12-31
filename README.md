<!-- SPDX-FileCopyrightText: 2026 Nicole Roy -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

<img src="assets/logo/aspis-boot.svg" width="480" alt="The ASPIS logo, white on black: a hoplite in a crested Corinthian helmet lunging forward behind his round shield, the aspis, with a spear behind it and his head thrown back, shouting at the sky; beside him, the word &quot;aspis&quot; in lowercase geometric letters, in the style of the Apollo wordmark.">

# ASPIS

> In Greek myth the *aegis* was the shield of the gods: Zeus's, carried by Athena and, in the *Iliad*, by Apollo. The *aspis* was the shield of mortals, the round shield each hoplite carried in the phalanx to cover both themselves and the soldier beside them. Apollo's AEGIS was one company's operating system; ASPIS is the open one that anyone can carry.

ASPIS is an open-source operating system: a capability microkernel written in Rust for ARM64, booted by GRUB as a UEFI image ([0006](docs/decisions/0006-uefi-boot-image.md)). It is modeled on Apollo AEGIS / Domain/OS, and keeps its single-level store, its typed objects, its network-wide namespace and its display manager ([research notes](docs/research/aegis-domain-os.md)).

What sets it apart is what its design changes and adds. Most of that isn't running yet ([Status](#status)). Every object is named by an ID with no clock in it ([0001](docs/decisions/0001-object-identifiers.md)), and reached through versioned interfaces that work the same on a local or a remote object ([0004](docs/decisions/0004-network-transparency-and-failure.md), [0014](docs/decisions/0014-versioned-object-apis.md)). RPC is secured with hybrid post-quantum cryptography, and each realm is its own certificate authority ([0003](docs/decisions/0003-hybrid-post-quantum-cryptography.md), [0020](docs/decisions/0020-realm-certificate-authority.md)). Permissions live in a signed authorization tree that revokes by branch, with Cedar policies and AuthZEN decisions ([0016](docs/decisions/0016-authorization-sparse-merkle-tree.md), [0018](docs/decisions/0018-cedar-policy-language.md), [0019](docs/decisions/0019-authzen-decision-protocol.md)). And a realm, the nodes that run ASPIS together with the realm's own services, acts as a virtual cloud provider for twelve-factor apps ([0026](docs/decisions/0026-realm-as-cloud-provider.md)).

![A mockup of dm: a black screen with three flat, overlapping pads in Apollo's colors, a bar at the top with ASPIS's version, the realm, the node, the person and the time, a command line at the bottom and a small red arrow as the pointer. The yellow pad0000 shows the copyright line and the rights legend after a login. The green pad0001 shows a graphic in its transcript, with bars for each process's share of the processor and for disk and network traffic, and the command date below it. The orange pad0002 shows the commands ld, pst, fpat, logs, netstat and crd with their output](docs/mockups/dm.svg)

*A mockup. The dm that is built looks much like it, and runs in test images. Its bar doesn't show the realm and the node yet.* The login has [a pad of its own look](docs/mockups/login.svg). The look follows Apollo's Display Manager, drawn anew. The bar at the top is ASPIS's own: no window can cover it. The first pad after a login shows the rights legend, and a pad's transcript mixes text with the graphics that programs draw ([0010](docs/decisions/0010-svg-core-primitive.md), [0011](docs/decisions/0011-dm-window-system.md)). [Using ASPIS](docs/guide/using-aspis.md) describes the commands and keys. All names and numbers are made up.

## Status

*As of 2026-12-31.*

**ASPIS is being built, and isn't ready for use.** It boots on QEMU, and only there so far. **A login, windows and commands are there to try, in a test image:** `cargo xtask run --window --login` starts one on a Mac ([Using ASPIS](docs/guide/using-aspis.md#try-it-first)). No ordinary image has them yet. The decisions came first. Now the code follows them, milestone by milestone ([build plan](docs/design/build-plan.md)).

| Milestone | Outcome | State |
|---|---|---|
| [M1](docs/design/build-plan.md#m1-first-light) | It boots, and prints to its text-as-graphics console | Done, but for the tools that publish a release |
| [M2](docs/design/build-plan.md#m2-kernel-objects) | User processes run on the kernel's objects | Done |
| [M3](docs/design/build-plan.md#m3-node-user-space-and-the-entropy-gate) | The root server starts the node's servers, and the entropy gate opens | Built. Some of its interfaces are still to be published, and its last fuzzing campaigns to be run |
| [M4](docs/design/build-plan.md#m4-a-founding-node-with-an-identity) | A ceremony creates a realm with one node, which holds its certificate | Under way. A test build can found a realm with one node. Its certificate isn't renewed yet, and no other node can join |
| [M6](docs/design/build-plan.md#m6-a-console-you-can-log-in-to), stage 1 | Log in on one node, in a pad of dm's | Built, in test images |
| The rest of M6, then [M7](docs/design/build-plan.md#m7-workloads-and-discovery), [M5](docs/design/build-plan.md#m5-two-nodes-one-realm), [M8](docs/design/build-plan.md#m8-twelve-factor-apps-on-a-multi-node-realm) and [M9](docs/design/build-plan.md#m9-federation-and-extension) | Life on one node, workloads, two nodes in one realm, apps and federation | Not started |
| [MH](docs/design/build-plan.md#mh-hardware-and-hardening) | Real hardware and hardening | Not started |

- **What runs today.** A production image boots to its first user process, the root server. It starts the entropy service, the memory server, the device manager, the storage server, the name service, the time service and the IP server, and the drivers of QEMU's PCIe bus, disk, network device, random number device, clock, watchdog, power key and framebuffer. On a node with two cores or more it also starts the network server, which waits for an identity that nothing gives it yet. It starts most of them again when they end, and some when they hang, and a watchdog resets a node that hangs.
- **The disk's passphrase.** A node whose disk has a store partition encrypts it, and asks for its passphrase at each start. A forgotten passphrase loses everything on that disk ([A forgotten passphrase](docs/design/a-forgotten-passphrase.md)). A node without such a partition asks nothing, and runs without storage.
- **The power key.** A press turns the node off in order: each server finishes its work first. A second press cuts the power at once.
- **What runs in test images only.** The name service keeps its names on the disk, and the key service makes a node's identity and signs with it. It stores the node's keys sealed under the disk's passphrase, and holds a realm's root key for as long as a test program needs it. The authorization service keeps a realm's authorization tree there, in a realm that the test founds, and has each new root signed. The policy decision point reads that tree, and answers a test program that checks people's tokens. Two nodes have called each other's servers over an encrypted connection, one of them ASPIS on QEMU and the other a program on the development machine. The display server draws whole pictures of the screen, with overlapping windows and the kernel's console in them, and what is typed and clicked on QEMU's virtio keyboard and tablet reaches the right one. **People log in at the screen,** with a name and a passphrase, and get windows with shells from `dm`, the window manager. They can lock the screen, log out and shut the node down, each by their own rights. In each window is a shell that runs the first commands, such as `ld` and `pst`. The node manager says what the node knows of itself, to whoever may know it. **A person can found a realm for trials** with `cargo xtask found --test-build`, on a new disk for QEMU ([Founding a realm](docs/design/founding-a-realm.md)). Nobody can log in to such a realm yet, but for the one that `--login` makes.
- **What doesn't yet.** In a production image only the storage server keeps anything on the disk so far. So a restart of the name service begins with no names, and a node that starts again has forgotten the date. A production build can't found a realm, because ASPIS has no enterprise number of its own yet. No node can join a realm, of either build. The realm's certificate authorities are libraries, tested on the host, and no production image has the authorization service.
- **Version.** A build calls itself ASPIS SR β1.0, on the screen and on the serial line, with a rights legend. That is the name that the first prerelease will have. Nothing has been released yet ([0101](docs/decisions/0101-versions-their-names-and-releases.md)).
- **Security.** Nobody outside the project has reviewed ASPIS, its cryptography included. The long fuzzing campaigns of the newest code are still to be run. Don't trust it with anything you need to protect.
- **Building.** `cargo xtask build` builds `aspis.efi` and `initfs.img`; `cargo xtask run` boots them on QEMU through GRUB; `cargo xtask test` runs the host tests and the QEMU tests, and `cargo xtask boot-test` the root server's alone; `cargo xtask image` writes a disk image with a partition table. It needs Rust (the version in `rust-toolchain.toml`), QEMU, mtools, and Docker to build GRUB. CI runs the tests on every change to code, and the full QEMU matrix nightly.
- **Decisions.** The architecture decision records (ADRs) 0001 to 0082 are settled. [0033](docs/decisions/0033-contributions-docs-license-and-notice-years.md) to [0042](docs/decisions/0042-log-ring-and-panic-path.md) settle the licensing questions and what the first milestone needs to build and boot, and [0046](docs/decisions/0046-fallback-fonts-for-wgl4-symbols.md) adds what building it showed. Four records are superseded: [0030](docs/decisions/0030-bind-tokens-sessions-and-group-memberships.md), [0043](docs/decisions/0043-qemu-boots-with-acpi-off.md), [0044](docs/decisions/0044-stub-undoes-grubs-command-line.md) and [0045](docs/decisions/0045-linking-the-kernel-and-stub-on-stable-rust.md). Their rules are now part of the records they changed. [0047](docs/decisions/0047-the-kernel-follows-sel4.md) to [0061](docs/decisions/0061-debugging.md) settle the kernel, and [0062](docs/decisions/0062-core-rules-big-endian-fixed-width.md) to [0068](docs/decisions/0068-the-fuzzing-and-differential-testing-gate.md) the call language, for the second milestone. [0069](docs/decisions/0069-cryptography-libraries.md) settles the cryptography libraries, and [0070](docs/decisions/0070-the-object-id-format.md) the object ID format. [0071](docs/decisions/0071-the-call-runtime.md) to [0082](docs/decisions/0082-supervision-of-system-servers.md) settle the node's user space and the entropy gate, for the third milestone. The records from [0083](docs/decisions/0083-the-certificate-profile-and-its-library.md) to [0108](docs/decisions/0108-virtio-gpu-and-the-screen-that-a-person-sees.md), for the fourth milestone and the login, were accepted on 2026-12-31, but for one: [0106](docs/decisions/0106-dm-pads-and-keys.md), on the window manager, is proposed. The [decision index](docs/decisions/README.md) gives each record's status.
- **Design.** Zooming in from the system context, there are views of a realm, a node and the kernel, and thirteen key flows.
- **Still open.** Many decisions of the later milestones are still to be made, such as the coherence protocol for shared remote objects. The [design backlog](docs/design/design-backlog.md) lists them, and each record says what it leaves open.
- **Targets.** QEMU `virt` with EDK2 firmware comes first, for development and CI. The Raspberry Pi 4 will be the first real hardware ([0007](docs/decisions/0007-initial-hardware-targets.md)).
- **Scope.** The architecture assumes many realms federated across the internet. The first implementation is a single realm on one LAN ([0004](docs/decisions/0004-network-transparency-and-failure.md)).

## Key ideas

These describe the design. [Status](#status) says what is built.

- **Objects, IDs and capabilities.** Files, processes and every other OS fixture programs touch are objects. Their 256-bit IDs carry the minting node's UUID and a per-node sequence number. Unlike AEGIS's UIDs, they hold no clock. An ID is only a name: access comes from kernel capabilities, with seL4 as the reference model ([0001](docs/decisions/0001-object-identifiers.md), [0002](docs/decisions/0002-capability-security-model.md)).
- **Network transparency, with visible failure.** Naming and invocation are the same for local and remote objects. Every call that may cross the network has a deadline, and its outcome tells success, an application error, *unreachable* and *indeterminate* apart ([0004](docs/decisions/0004-network-transparency-and-failure.md)).
- **Single-level store.** Mapping an object into an address space is the main way to reach its data. Pagers run in user space and serve page faults from local storage or from remote nodes ([0005](docs/decisions/0005-single-level-store.md)).
- **Hybrid post-quantum cryptography.** Key exchange pairs X25519 with ML-KEM-768, and signatures pair RSA-3072 with ML-DSA-65. Each realm runs its own certificate authority with hybrid certificates, and RPC runs over TLS 1.3 on QUIC ([0003](docs/decisions/0003-hybrid-post-quantum-cryptography.md), [0020](docs/decisions/0020-realm-certificate-authority.md)).
- **Versioned interfaces, IDL and ABNF.** Every interaction with an object goes through one of its interfaces, versioned major.minor under DCE RPC's rule. Interfaces are written in the ASPIS IDL. The IDL compiler generates each interface's ABNF, which is normative for every RPC and IPC call on the wire ([0013](docs/decisions/0013-abnf-for-protocols-and-calls.md), [0014](docs/decisions/0014-versioned-object-apis.md)).
- **Tokens and OpenID Connect identity.** A client presents a JWT when it binds to an interface. The manager checks it once and returns a kernel capability or a session; the kernel never parses tokens. Each realm runs an OpenID Provider for its users and workloads ([0015](docs/decisions/0015-jwt-tokens-and-oidc-identity.md)).
- **The authorization tree, Cedar and AuthZEN.** Every grant lives in the realm's authorization tree, a sparse Merkle tree whose roots the realm signs and every node replicates. Revoking a branch revokes everything under it. Policies are written in Cedar and kept in the tree, and object managers ask a decision point on their own node through AuthZEN ([0016](docs/decisions/0016-authorization-sparse-merkle-tree.md), [0018](docs/decisions/0018-cedar-policy-language.md), [0019](docs/decisions/0019-authzen-decision-protocol.md)).
- **Federation and workload identity.** A realm can join one or more OpenID Federation topologies, and accepts and issues user and workload identities through them. Workload identities conform to SPIFFE and WIMSE ([0017](docs/decisions/0017-openid-federation-membership.md), [0022](docs/decisions/0022-spiffe-and-wimse-workload-identity.md)).
- **Entropy before keys.** A node serves no randomness until its generator is seeded with at least 384 bits of credited min-entropy. Requests wait rather than get weaker output. Long-lived keys also need a physical source, and creating a realm is an explicit ceremony ([0021](docs/decisions/0021-entropy-before-keys.md)).
- **Text as graphics, SVG and dm.** The console is text drawn as graphics from the kernel's first message. SVG documents are first-class objects. Display SVG, a display server on the native SVG layer, puts them on screen, and the `dm` window system is built on it, with pads that mix text and graphics ([0009](docs/decisions/0009-text-as-graphics-console.md), [0010](docs/decisions/0010-svg-core-primitive.md), [0011](docs/decisions/0011-dm-window-system.md)).
- **A POSIX personality.** POSIX runs in user space on the ASPIS APIs, aiming at source compatibility with POSIX.1-2024. The kernel gains no POSIX-specific features ([0012](docs/decisions/0012-posix-compatibility-layer.md)).
- **Twelve-factor apps, with the realm as cloud provider.** Each part of the twelve-factor contract is a native interface, with a portable POSIX form. A realm pools its nodes and acts as a virtual cloud provider for these apps, with its own builder, scheduler, router and service broker ([0025](docs/decisions/0025-twelve-factor-app-contract.md), [0026](docs/decisions/0026-realm-as-cloud-provider.md)).
- **Applications extend the system.** A native application offers its functionality as objects with versioned interfaces, to the same standard as ASPIS's own. An application such as a relational database service can then look like a core OS function, although it was added later ([0027](docs/decisions/0027-applications-extend-the-system.md)).
- **Discovery and the realm catalog.** Every object describes its own interfaces, and every manager can enumerate its objects. The realm runs a catalog of interfaces, types and published objects, updated in real time ([0028](docs/decisions/0028-discovery-and-realm-catalog.md)).

## Documentation

Everything is in `docs/`, in four folders. Every diagram is Mermaid, and context diagrams use the C4 model ([0024](docs/decisions/0024-diagrams-mermaid-and-c4.md)). To start, read [ASPIS in context](docs/design/system-context.md), then the [founding requirements](docs/decisions/README.md#founding-requirements), then what ASPIS [keeps and changes from AEGIS](docs/research/aegis-domain-os.md#5-implications-for-aspis).

For people who will use it, [Using ASPIS](docs/guide/using-aspis.md) explains logging in, the windows and the commands. It describes what is being built, and says how to try the login, the windows and the commands.

### Research

[Apollo AEGIS / Domain/OS: research notes](docs/research/aegis-domain-os.md) covers AEGIS's history, architecture and failures, platform facts for ASPIS, and what ASPIS keeps or changes.

### Decisions

[The decision index](docs/decisions/README.md) lists the founding requirements and every ADR, with its status. Records are never renumbered. During the build phase, a record is edited in place, so it always says what is in force, and git history records each change. A record that no longer applies keeps its file, with its status changed to "Superseded".

### Design

[ASPIS in context](docs/design/system-context.md) is the C4 system context: a realm, the people who use it and the systems around it. Four views zoom in from there:

- [Inside a realm](docs/design/realm-containers.md): the realm's services, as C4 container views;
- [Inside a node](docs/design/node-components.md): the components on each node, as C4 component views;
- [Inside the kernel](docs/design/kernel-components.md): what the decisions put in the kernel, and what its specification must settle;
- [Key flows](docs/design/key-flows.md): thirteen sequence diagrams, from boot to discovery, a shutdown and the disk's passphrase.

[The object store](docs/design/object-store.md) gives the layout of a volume on a disk, and how the store changes it without losing a commit. [A forgotten passphrase](docs/design/a-forgotten-passphrase.md) is for whoever runs a node, and [Founding a realm](docs/design/founding-a-realm.md) for whoever founds a realm. Two notes are about networks, and nothing in them is built yet: [Reaching the realm from behind a router](docs/design/reaching-the-realm.md), by a tunnel to a hub, and [IPv4 beside IPv6](docs/design/ipv4.md).

The [build plan](docs/design/build-plan.md) divides the build into chunks and milestones, from the first boot on QEMU to a federated realm that hosts apps. The [design backlog](docs/design/design-backlog.md) lists the open design decisions, filed under the milestone each must be settled before.

Ten design notes came before the decisions. Each led to the records beside it:

| Design note | Decisions |
|---|---|
| [POSIX compatibility on ASPIS](docs/design/posix-compatibility.md) | [0012](docs/decisions/0012-posix-compatibility-layer.md) |
| [Security tokens and identity on ASPIS](docs/design/security-tokens.md) | [0015](docs/decisions/0015-jwt-tokens-and-oidc-identity.md) |
| [Authorization tree](docs/design/authorization-tree.md) | [0016](docs/decisions/0016-authorization-sparse-merkle-tree.md), [0084](docs/decisions/0084-the-authorization-trees-format.md) |
| [Joining OpenID Federation topologies](docs/design/openid-federation.md) | [0017](docs/decisions/0017-openid-federation-membership.md) |
| [Policy and decisions: Cedar and AuthZEN](docs/design/policy-and-decisions.md) | [0018](docs/decisions/0018-cedar-policy-language.md), [0019](docs/decisions/0019-authzen-decision-protocol.md) |
| [The realm as its own certificate authority](docs/design/realm-certificate-authority.md) | [0020](docs/decisions/0020-realm-certificate-authority.md) |
| [Entropy and the first keys](docs/design/entropy-and-first-keys.md) | [0021](docs/decisions/0021-entropy-before-keys.md) |
| [Workload identity: SPIFFE and WIMSE](docs/design/workload-identity.md) | [0022](docs/decisions/0022-spiffe-and-wimse-workload-identity.md) |
| [Twelve-factor apps, and the realm as their cloud](docs/design/twelve-factor-apps.md) | [0025](docs/decisions/0025-twelve-factor-app-contract.md), [0026](docs/decisions/0026-realm-as-cloud-provider.md) |
| [Applications that extend the system, and the catalog that finds them](docs/design/extensibility-and-discovery.md) | [0027](docs/decisions/0027-applications-extend-the-system.md), [0028](docs/decisions/0028-discovery-and-realm-catalog.md) |

## License

- ASPIS code (the kernel, servers, libraries and tools) is licensed under the Mozilla Public License 2.0. The text is in [LICENSE](LICENSE) ([0008](docs/decisions/0008-mpl-2.0-license.md)).
- ASPIS's documents are licensed under Creative Commons Attribution 4.0 International (CC BY 4.0): the research, the decision records, the design notes, this README and the other Markdown, with the diagrams they contain ([0033](docs/decisions/0033-contributions-docs-license-and-notice-years.md), rule 2). Anyone may copy and adapt them, with attribution.
- The license texts are in [LICENSES/](LICENSES), following REUSE ([0033](docs/decisions/0033-contributions-docs-license-and-notice-years.md), rule 3).
- Dependencies must be MPL-2.0 or permissively licensed (MIT, Apache-2.0, BSD, 0BSD, Zlib, Unicode-3.0). One library is an exception, by name: `compiler_builtins`, Rust's own support library. The kernel and core servers use no GPL-only dependencies ([0008](docs/decisions/0008-mpl-2.0-license.md), rule 4). Fonts may also be under the SIL Open Font License 1.1: the console uses Noto Sans Mono, with Noto Sans Math and Noto Sans Symbols for a few symbols it lacks, and the SVG layer uses Noto Sans Mono and Noto Sans ([0034](docs/decisions/0034-noto-fonts-under-ofl.md), [0046](docs/decisions/0046-fallback-fonts-for-wgl4-symbols.md)).
- ASPIS's own files carry two SPDX tags at the top, in the REUSE format ([0023](docs/decisions/0023-copyright-notices.md), [0033](docs/decisions/0033-contributions-docs-license-and-notice-years.md)). Source files carry `SPDX-FileCopyrightText: 2026 Nicole Roy` and `SPDX-License-Identifier: MPL-2.0`. Markdown documents carry the same copyright tag and `SPDX-License-Identifier: CC-BY-4.0`. The one exception is [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md), adapted from the Contributor Covenant 3.0, which keeps that work's license, CC BY-SA 4.0.
- A notice names its years as a range, from the year the holder first published the file to the latest year that holder changed it, such as `2026-2027 Nicole Roy` ([0033](docs/decisions/0033-contributions-docs-license-and-notice-years.md), rule 4).
- Third-party material keeps its own notices.

## Contributing

Contributions come under the Developer Certificate of Origin 1.1 ([0033](docs/decisions/0033-contributions-docs-license-and-notice-years.md), rule 1). Each commit carries a `Signed-off-by:` line with the contributor's name, and anonymous contributions aren't accepted. A contribution is licensed under the license of the files it changes or adds: MPL-2.0 for code, CC BY 4.0 for documents. Contributors keep their copyright. A contributor adds their own `SPDX-FileCopyrightText` line to a file when their change to it is copyrightable, and a file a contributor creates names them. ASPIS asks for no CLA and no assignment.

ASPIS accepts outside contributions. [CONTRIBUTING.md](CONTRIBUTING.md) says how the project works, how to build and test it, and what a pull request needs, and quotes the DCO; CI checks every commit in a pull request for a sign-off. Everyone who takes part follows the [code of conduct](CODE_OF_CONDUCT.md), the Contributor Covenant 3.0. Report security vulnerabilities privately, as [SECURITY.md](SECURITY.md) describes.

Copyright 2026 Nicole Roy.
