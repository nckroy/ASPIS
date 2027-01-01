<!-- SPDX-FileCopyrightText: 2026-2027 Nicole Roy -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# Key flows

*2026-11-24, updated 2027-01-01. The dynamic views: fourteen flows that show how the parts in [Inside a realm](realm-containers.md), [Inside a node](node-components.md) and [Inside the kernel](kernel-components.md) work together. For M3 they also follow [0071](../decisions/0071-the-call-runtime.md) to [0082](../decisions/0082-supervision-of-system-servers.md), and for the disk's passphrase [0097](../decisions/0097-a-nodes-keys-and-disk-are-sealed-under-a-passphrase.md).*

Each flow follows the accepted decisions it cites. Where a step depends on something not yet decided, the diagram says so in a note rather than guessing.

1. [Boot to the entropy gate](#1-boot-to-the-entropy-gate)
2. [First boot: genesis identity and enrollment](#2-first-boot-genesis-identity-and-enrollment)
3. [Realm-creation ceremony](#3-realm-creation-ceremony)
4. [Binding to an object on the same node](#4-binding-to-an-object-on-the-same-node)
5. [Binding and calling across nodes](#5-binding-and-calling-across-nodes)
6. [Mapping an object and taking a page fault](#6-mapping-an-object-and-taking-a-page-fault)
7. [Logging in at dm](#7-logging-in-at-dm)
8. [Revoking a branch](#8-revoking-a-branch)
9. [Deploying a change](#9-deploying-a-change)
10. [Finding a provider, binding and watching](#10-finding-a-provider-binding-and-watching)
11. [A fault that needs memory](#11-a-fault-that-needs-memory)
12. [Shutting down a node](#12-shutting-down-a-node)
13. [A first and a later start with a passphrase](#13-a-first-and-a-later-start-with-a-passphrase)
14. [A logout ends every program of the login](#14-a-logout-ends-every-program-of-the-login)

## 1. Boot to the entropy gate

This flow runs from power-on until the node's generator is seeded. Nothing on the node can get randomness before the entropy service opens its gate, and nothing that runs before then needs any, so no key is ever made from too little entropy ([0021](../decisions/0021-entropy-before-keys.md), rules 2 and 3).

```mermaid
---
config:
  sequence:
    messageAlign: left
    boxMargin: 16
---
sequenceDiagram
    autonumber
    participant FW as UEFI firmware
    participant GR as GRUB
    participant ST as Boot stub
    participant K as Kernel
    participant RS as Root server
    participant ES as Entropy service
    participant MS as Memory server
    participant DM as Device manager
    participant PD as PCIe driver
    participant RNG as RNG drivers
    participant BF as bootfb
    participant SS as Storage
    participant C as A consumer
    FW->>GR: start GRUB arm64-efi,<br/>/EFI/BOOT/BOOTAA64.EFI
    GR->>ST: linux /aspis/a/aspis.efi,<br/>UTF-16 command line
    GR->>ST: initfs.img through<br/>LoadFile2
    Note over GR,ST: chainloader or direct boot:<br/>the stub reads initfs.img<br/>at the initfs argument's<br/>path, or in its own directory
    ST->>ST: SHA-512 of initfs.img<br/>against the digest<br/>in signed aspis.efi
    break The digest doesn't match
        ST-->>GR: report it, return<br/>an error, enter<br/>no kernel
    end
    Note over ST: place the root-server entry:<br/>verify it, aspis-elf, relocate<br/>at 0x40_0000, record it
    opt A TPM, through<br/>EFI_TCG2_PROTOCOL
        ST->>FW: extend PCR 9<br/>with the image
    end
    ST->>FW: memory map,<br/>DT and/or ACPI,<br/>framebuffer, RNG seed
    ST->>FW: ExitBootServices
    ST->>K: enter at EL1 (from EL2<br/>if needed), x0 holds the<br/>boot information, the seed<br/>in a page of its own
    K->>K: console from<br/>the first message
    K->>RS: build its space and<br/>startup block, start it
    Note over K,RS: The kernel gives the seed's<br/>page to the root server,<br/>never maps it, keeps no copy
    RS->>RS: check each entry's<br/>SHA-512 before use
    RS->>ES: start first, with the<br/>seed's page, unread
    ES->>ES: absorb the seed,<br/>zero the page, delete<br/>its capability
    RS->>MS: start second, moving<br/>in the pool's<br/>RAM originals
    RS->>DM: start third, with<br/>the device tree
    DM->>RS: start the PCIe driver,<br/>then the RNG drivers
    RS->>PD: start
    RS->>RNG: start, each with<br/>a bind grant
    RS->>BF: start, with<br/>the framebuffer
    C->>ES: generate
    ES-->>C: refused at once,<br/>naming the gate's<br/>eventcount
    Note over C: The runtime waits<br/>on the eventcount
    loop Until 384 bits<br/>of min-entropy<br/>are credited
        RNG->>ES: samples, which the<br/>service health-tests
    end
    Note over ES: The gate opens
    ES-->>RS: the gate's<br/>eventcount advances
    ES-->>C: the gate's<br/>eventcount advances
    C->>ES: generate again
    ES-->>C: output
    RS->>SS: start the block driver,<br/>then storage
    SS->>ES: the persisted seed,<br/>mixed in uncredited
```

**Notes**

- **Steps 1–3.** The firmware starts GRUB arm64-efi from `/EFI/BOOT/BOOTAA64.EFI`, and GRUB reads its menu from `/aspis/grub.cfg`. The EFI system partition has two slots, `/aspis/a/` and `/aspis/b/`, each with room for an `aspis.efi` and an `initfs.img`. Slot `b` stays empty until updates exist ([0006](../decisions/0006-uefi-boot-image.md), rule 3; [0035](../decisions/0035-toolchain-image-linkage-and-esp-layout.md), rule 6). GRUB's `linux` command starts `/aspis/a/aspis.efi`, an AArch64 PE32+ image, with `LoadImage` and `StartImage`, and passes the command line as UTF-16 load options. `aspis.efi` is the boot stub, with the kernel's ELF in a `.kernel` section ([0035](../decisions/0035-toolchain-image-linkage-and-esp-layout.md), rule 3). The image's PE major image version is 1 or higher, so GRUB serves `initfs.img` through `EFI_LOAD_FILE2_PROTOCOL` ([0006](../decisions/0006-uefi-boot-image.md), Context and rules 1 and 3). The stub looks for the initial image through `LoadFile2` first, then at the ESP path in the `initfs` kernel argument, then as `initfs.img` in the directory that holds `aspis.efi`. So under `chainloader` or direct firmware boot each slot is self-contained, and if no image is found the stub doesn't enter the kernel ([0041](../decisions/0041-boot-abi.md), rule 6). U-Boot boards that implement UEFI boot the same image ([0006](../decisions/0006-uefi-boot-image.md), Consequences).
- **Steps 4–6.** The build places the SHA-512 of `initfs.img` in the stub's `.initfs` section before `aspis.efi` is signed, so Secure Boot's signature covers the digest. The stub computes the SHA-512 of the whole image, however it got it. On a mismatch it doesn't enter the kernel: it reports the failure on the GOP console and the UART, and returns an error to its caller, so GRUB or the firmware can try another entry. Only a test build can waive the check ([0040](../decisions/0040-the-stub-checks-the-initial-image.md), rules 1 and 2; [0036](../decisions/0036-qemu-configuration-and-test-builds.md), rule 6). Where the firmware offers `EFI_TCG2_PROTOCOL`, the stub also extends PCR 9 with the image, for attestation. That doesn't replace the check ([0040](../decisions/0040-the-stub-checks-the-initial-image.md), rule 3).
- **Steps 7–9.** The stub reads the command line and collects the memory map, the device tree and/or ACPI tables, the framebuffer and, where the firmware offers one, a seed from `EFI_RNG_PROTOCOL`. It loads the kernel's segments at a physical address aligned to 2 MiB and applies its relocations ([0035](../decisions/0035-toolchain-image-linkage-and-esp-layout.md), rule 3). It then exits boot services, leaves EL2 if the firmware handed over there, and enters the kernel at EL1 ([0006](../decisions/0006-uefi-boot-image.md), rule 4). It picks a GOP mode with a linear framebuffer and reserves that region in the memory map ([0009](../decisions/0009-text-as-graphics-console.md), rule 2). It uses the firmware's random numbers only for what it does itself ([0021](../decisions/0021-entropy-before-keys.md), rule 3). If the initial image has a storage server, the stub asks for the disk's passphrase before it places the kernel ([section 13](#13-a-first-and-a-later-start-with-a-passphrase)).
  - **Entry state.** The kernel is entered with the MMU and data cache off, all exceptions masked, and `x0` holding the boot information's physical address ([0041](../decisions/0041-boot-abi.md), rule 1).
  - **Boot information.** A header followed by tagged records: the command line, the memory map, the device tree, ACPI, the framebuffer, the initial image with its digest and whether the check ran or was waived, the seed, the kernel's placement and the stub's own facts. Only the memory map and the kernel placement are required, and a kernel skips records it doesn't know unless they are marked critical ([0041](../decisions/0041-boot-abi.md), rules 2 and 3; [0040](../decisions/0040-the-stub-checks-the-initial-image.md), rule 4).
  - **The seed.** The stub puts the seed bytes it hasn't used in a page of their own, and erases every other copy. The kernel never reads that page ([0041](../decisions/0041-boot-abi.md), rule 4).
  - **The root server.** Before it collects the memory map, the stub places the root server: the initial image's executable entry named `root-server`. It checks the entry's SHA-512, plans it with `aspis-elf`, the load policy every spawner uses, copies its segments into memory of its own, applies its relocations for base `0x40_0000`, and describes it in the boot information's root-server-image record. It refuses a root server with thread-local storage, a stack request over 256 KiB, or program headers outside a read-only segment, and then enters no kernel ([0041](../decisions/0041-boot-abi.md), rule 3; [0037](../decisions/0037-initial-image-format-and-contents.md), rules 3 and 7; [kernel specification K80](kernel-specification.md#k80-loading-the-root-servers-image)). An image without that entry boots no root server; test builds carry the test root program as `root-server`.
  - **No runtime services.** The stub doesn't call `SetVirtualAddressMap`, and the memory map marks the firmware's runtime regions as reserved. After `ExitBootServices`, no firmware code runs at ASPIS's request ([0039](../decisions/0039-no-uefi-runtime-services.md), rules 1 and 2).
- **Step 10.** From its first message, the kernel draws its console as text on the boot framebuffer, and also writes it to the serial UART and a log ring. Without a linear framebuffer, the console uses the UART until a display driver starts ([0009](../decisions/0009-text-as-graphics-console.md), rules 1–3). The ring keeps every level. The UART and the framebuffer show records at or above the `log.level` kernel argument. Reading the ring needs a capability, which the kernel gives only to the root server ([0042](../decisions/0042-log-ring-and-panic-path.md), rules 1, 4 and 5).
- **Steps 11–12.** The kernel builds the root server's address space, startup block and first thread from the placed image and boot memory, with one boot piece in the root job's store for its first page tables, and sets the first thread's registers ([kernel specification](kernel-specification.md#what-the-root-server-receives); [the entropy note](entropy-and-first-keys.md#3-where-the-first-keys-and-certificates-are-minted)). Once every core that will come online has, the kernel starts the thread (C19). The root server first takes its own share of its core and makes its other threads. It reads the manifest, checks the entry's digest and what the manifest says, gives the kernel's store its pages, sets up the interrupt controller's tables, and makes every entry's service job. If the manifest fails a check, it logs why and panics, since there is nothing to run without one. The kernel holds no generator and uses no randomness ([0021](../decisions/0021-entropy-before-keys.md), rules 1 and 3). The initial image is in an ASPIS format, with a SHA-512 digest for each entry and each file aligned so that executables are mapped in place. It carries everything the root server starts before storage is up: the root server and its boot manifest, the entropy service and the RNG drivers, the memory server, the device manager, `bootfb`, the key service, the drivers the storage and network servers need, and those servers ([0037](../decisions/0037-initial-image-format-and-contents.md), rules 1, 4 and 5). The manifest is an IDL-defined record that `cargo xtask` builds from a typed Rust table ([0037](../decisions/0037-initial-image-format-and-contents.md), rule 3; [0073](../decisions/0073-the-root-server-and-the-boot-manifest.md), rule 1). The root server checks each entry against its own digest before it starts or reads it ([0037](../decisions/0037-initial-image-format-and-contents.md), rule 7; [0040](../decisions/0040-the-stub-checks-the-initial-image.md), rule 5).
- **Steps 13–20.** The root server starts its boot manifest's entries in order, each once the one before reports ready or a named condition holds ([0073](../decisions/0073-the-root-server-and-the-boot-manifest.md), rules 3 and 4). [Inside a node, section 2](node-components.md#how-one-entry-starts) shows how one entry starts. The entropy service comes first ([0021](../decisions/0021-entropy-before-keys.md), rule 1). The root server copies its capability to the seed's page into the entropy service when it spawns it, and deletes its own copy without mapping the page. The service maps the page, absorbs the seed, overwrites the page with zeros, unmaps it and deletes the capability ([0076](../decisions/0076-the-entropy-service.md), rule 1). The memory server comes second, before any driver. It holds the node's pool of pages and pieces, which the root server held until then: pages of the kernel's store, and root-job untyped memory, which it splits into power-of-two pieces and reuses itself, as seL4's user-level allocators do ([0058](../decisions/0058-jobs-and-budgets.md), rule 4). The root server moves the pool's free RAM (random-access memory) originals into the memory server's keep capability node, never copying them ([0073](../decisions/0073-the-root-server-and-the-boot-manifest.md), rule 5; [0074](../decisions/0074-the-memory-server.md), rule 2). The device manager comes third, with the device tree, read-only. It finds the devices, and asks the root server, through `aspis.device_authority/1`, to start the PCIe (Peripheral Component Interconnect Express) driver and then the RNG drivers as manifest entries ([0075](../decisions/0075-the-device-manager-the-smmuv3-and-dma.md), rule 1). The RNG drivers read virtio-rng on QEMU, through the PCIe driver's session for its function, the Pi 4's SoC generator and `RNDRRS` where the CPU has FEAT_RNG. CPU timing jitter is a further, non-physical source ([0021](../decisions/0021-entropy-before-keys.md), rules 4 and 12). Each driver binds to `aspis.entropy.source/1` with the bind grant the root server gave it ([0072](../decisions/0072-the-bind-interface-and-bootstrap-binding.md), rule 4; [0076](../decisions/0076-the-entropy-service.md), rule 5). `bootfb` gets capabilities to the framebuffer's memory and to the boot framebuffer's kernel object, and holds both. On a machine without a framebuffer it starts with neither, and has no output. The kernel keeps drawing its console until Display SVG claims the display ([0009](../decisions/0009-text-as-graphics-console.md), rule 4). The kernel tracks the boot framebuffer's state: Kernel while the kernel draws its console, Claimed once Display SVG has claimed the display through `bootfb`, and Retired once a hardware display driver has taken over the scan-out. A panic is drawn on it until it is retired ([0042](../decisions/0042-log-ring-and-panic-path.md), rule 6; [0080](../decisions/0080-the-display-driver-interface-and-the-console-handoff.md), rule 6). The key service, the network server and anything that mints IDs start after the entropy service and the RNG drivers ([0021](../decisions/0021-entropy-before-keys.md), Consequences). Until a decision point runs, the capabilities and bind grants the root server hands out are the only authority ([0018](../decisions/0018-cedar-policy-language.md), rule 5). The only IDs used before the gate are reserved IDs, such as the entropy service's and the memory server's ([0021](../decisions/0021-entropy-before-keys.md), rule 3; [0001](../decisions/0001-object-identifiers.md), rule 7), and the per-boot processes stay unnamed until the node's ID allocator has a durable block ([0073](../decisions/0073-the-root-server-and-the-boot-manifest.md), rule 9).
- **Steps 21–27.** The service gives no random output until the root DRBG, HMAC_DRBG with SHA-512 at a security strength of 256 bits, has been instantiated with at least 384 bits of credited min-entropy. The service itself never waits: it refuses a request it can't answer yet at once, naming the eventcount to wait on, and the caller's runtime, `aspis-random`, waits there and calls again, so the caller still blocks. No request gets weaker output instead ([0021](../decisions/0021-entropy-before-keys.md), rules 1, 2 and 8; [0076](../decisions/0076-the-entropy-service.md), rule 4). The root server waits on the same gate for the entries whose condition is "gate open". Once it is open, the root server draws random request-ID prefixes for the processes that it starts, 64 at a time. Those it started before have numbers ([0071](../decisions/0071-the-call-runtime.md), rule 1). On a CPU with FEAT_RNG the service reads `RNDRRS` itself, and may open its gate before any driver runs. The service runs health tests modeled on SP 800-90B's on each source's conditioned output. Conditioned hardware sources are credited at a stated 1 bit per octet, the firmware's seed at 0, and jitter at 0 on QEMU and, on the Pi 4, at a third of the rate C63 measures ([0021](../decisions/0021-entropy-before-keys.md), rule 4; [0076](../decisions/0076-the-entropy-service.md), rules 2 and 3). After the gate, ordinary output pauses only after a detected restore, resume or VM (virtual machine) generation change, until a full reseed ([0021](../decisions/0021-entropy-before-keys.md), rule 9; [0076](../decisions/0076-the-entropy-service.md), rule 10). In a test build only, the entropy service also accepts a fixed seed from a kernel argument and credits it, so a test run can be replayed; with the hook set, nothing else is mixed in. A production build doesn't recognize that argument ([0036](../decisions/0036-qemu-configuration-and-test-builds.md), rules 6 and 7; [0076](../decisions/0076-the-entropy-service.md), rule 13).
- **Steps 28–29.** Storage starts after the gate: the block driver, then the storage server, then the name service ([0073](../decisions/0073-the-root-server-and-the-boot-manifest.md), rule 4). The system volume's root record holds the persisted seed. The storage server hands it to the entropy service, whose answer says that it is mixed in, uncredited. The storage server then draws 64 new octets and puts them in its place at once ([0076](../decisions/0076-the-entropy-service.md), rule 11; [0077](../decisions/0077-the-object-store-and-the-storage-servers.md), rule 4). On a first boot the storage server formats the disk's empty ASPIS partition instead ([0077](../decisions/0077-the-object-store-and-the-storage-servers.md), rule 9). A node without a disk, or without a store partition, goes on without these two steps ([0097](../decisions/0097-a-nodes-keys-and-disk-are-sealed-under-a-passphrase.md), rule 2).
The name service needs nothing of storage until C23b is complete, since production's names aren't stored ([0078](../decisions/0078-the-realm-namespace-and-path-resolution.md), rule 11). Production starts it after the gate, once storage has had its turn. After it come the time service, the driver of the hardware clock, the IP server, `network-time` and, last, the network server, which a node with one core leaves out ([0073](../decisions/0073-the-root-server-and-the-boot-manifest.md), rule 2). The boot is complete once the last of them is ready or its time is over. It goes on without the IP server, and without the network server, if they aren't ready in time.
The diagram ends here. The IP server starts after the gate too, once the network card's driver is ready, and is ready before its network works ([0089](../decisions/0089-node-networking.md), rules 1 and 9). `network-time` is ready before it has asked a time server, so the boot never waits for a date ([0088](../decisions/0088-time-on-a-node-and-between-nodes.md), rule 11).
- **Settled since this flow was first drawn.** The boot information's layout ([0041](../decisions/0041-boot-abi.md)), the initial image's format and contents ([0037](../decisions/0037-initial-image-format-and-contents.md)) and how the stub checks it ([0040](../decisions/0040-the-stub-checks-the-initial-image.md)) were open here, and are now decided. So are names before the gate: only reserved IDs are used before it, such as the entropy service's and the memory server's, and the node's own well-known objects take IDs under its authority once the key service mints or reads the genesis key, with the random field 0 ([0001](../decisions/0001-object-identifiers.md), rules 4 and 7; [0050](../decisions/0050-ids-for-kernel-objects.md), rule 6; [0070](../decisions/0070-the-object-id-format.md), rule 6). The boot manifest's format is decided too: an IDL-defined record ([0037](../decisions/0037-initial-image-format-and-contents.md), rule 3; [0073](../decisions/0073-the-root-server-and-the-boot-manifest.md), rule 1).
- **Settled since, by the M3 records.** These were open here too, and are now decided:
  - The rest of the seed's path: the root server passes the page's capability to the entropy service unread, and the service zeroes the page once it has absorbed the seed ([0076](../decisions/0076-the-entropy-service.md), rule 1; [design backlog, D42](design-backlog.md#m3-node-user-space-and-the-entropy-gate)).
  - The rest of the root server's design: the boot order, the manifest's routes and the interfaces it serves ([0073](../decisions/0073-the-root-server-and-the-boot-manifest.md); [design backlog, D40](design-backlog.md#m3-node-user-space-and-the-entropy-gate)).
  - How the per-boot servers of these steps are named: they stay unnamed, reached by capability, until the node's ID allocator has a durable block, and logs name each by its manifest entry and a per-boot spawn counter ([0073](../decisions/0073-the-root-server-and-the-boot-manifest.md), rule 9; [design backlog, D161](design-backlog.md#m3-node-user-space-and-the-entropy-gate)).
- **Open.**
  - How a slot is chosen, and how a failed boot falls back to the other slot. It uses files on the ESP, not UEFI variables ([0039](../decisions/0039-no-uefi-runtime-services.md), rule 5). [D146](design-backlog.md#mh-hardware-and-hardening) decides the details ([0035](../decisions/0035-toolchain-image-linkage-and-esp-layout.md), rule 6). The root server counts failed boots in the persistent panic region, and after 3 in a row the node doesn't restart by itself any more ([0082](../decisions/0082-supervision-of-system-servers.md), rule 8). It doesn't try the other slot.
  - The Pi 4's credit rate for jitter (C63) ([0076](../decisions/0076-the-entropy-service.md), Consequences).

## 2. First boot: genesis identity and enrollment

Once its gate is open, a new node mints the key that names it, joins the realm and gets its first certificate. The genesis key is minted once, at first boot, and the certificate lives seven days at most and renews automatically. The founding node is the one exception: it gets its first certificate in [flow 3](#3-realm-creation-ceremony), and every later node enrolls as drawn here ([0029](../decisions/0029-founding-node-self-signed-certificate.md), rule 6).

From step 9 on the flow is [0095](../decisions/0095-admission-enrollment-and-the-rpc-ca.md)'s. **The new node's steps, the registry and the CA are built, and go through this flow together in tests on the host. No program runs them,** so no node can go through it yet.

```mermaid
---
config:
  sequence:
    messageAlign: left
    boxMargin: 16
---
sequenceDiagram
    autonumber
    actor A as Administrator
    participant ES as Entropy<br/>service
    participant KS as Key service
    participant SS as Storage
    participant NI as node-identity
    participant NS as Network<br/>server
    participant CA as Registry<br/>and RPC CA
    participant PDP as CA's node<br/>PDP
    participant AZ as Authorization<br/>service
    KS->>SS: what the disk is,<br/>and its genesis slot
    SS-->>KS: an empty slot, and<br/>no counters: a new disk
    KS->>ES: generate_pr
    Note over ES,KS: Until healthy physical sources<br/>give 256 bits, the service refuses<br/>at once. The key service says<br/>what it waits for, and asks<br/>again within 5 s.
    ES-->>KS: output after<br/>a fresh reseed
    KS->>KS: genesis key,<br/>node UUID
    KS->>SS: the slot, with a counter<br/>for the new authority,<br/>in one change
    SS-->>KS: stored: the node<br/>has its UUID
    KS->>KS: operational key,<br/>stored
    NI-->>A: shows the node's UUID
    A->>CA: approve this<br/>UUID, with a name
    CA->>AZ: principal, state admitted
    A->>NI: domain, address,<br/>fingerprint, key number
    NI->>NS: first_chain
    NS->>CA: aspis-enroll/1:<br/>a handshake
    Note over NS,CA: Every call to the CA goes through<br/>the founding node's network server.<br/>In this one, only that server<br/>shows certificates.
    CA-->>NS: server's, CA's and<br/>root's certificates
    NS-->>NI: the three<br/>certificates
    NI->>NI: fingerprint,<br/>path, dates
    Note over NI: The date comes from the<br/>time call before (C34b)
    NI->>KS: certify_node,<br/>request
    KS-->>NI: genesis key's certificate,<br/>signing request
    NI->>NS: first_call
    NS->>CA: enroll
    CA->>CA: proofs, approval
    CA->>PDP: may this node<br/>have it?
    PDP-->>CA: permit
    CA->>AZ: active, and the certificate
    AZ-->>CA: signed root
    CA-->>NS: certificate, what to<br/>trust, proofs
    NS-->>NI: the answer
    NI->>NI: checks it from the<br/>fingerprint down,<br/>stores it
    loop At each renewal
        NI->>KS: make_next, certify_node,<br/>request, succession
        NI->>CA: renew: the same proofs,<br/>and the present key's<br/>statement
        CA-->>NI: the next certificate
        Note over NI: Waits until no peer may<br/>decide from an older tree
        NI->>KS: switch_key: the old<br/>key is destroyed
        NS->>NS: dials its<br/>peers anew
    end
```

**Notes**

- **As built (C25).** Steps 1 to 8 run in QEMU, in test images. No node asks yet for the genesis key's certificate, only a test does. A later start finds an identity in the slot, compares the disk's serial number with the slot's, counts the start and signs with the same keys ([0087](../decisions/0087-restores-copies-and-a-nodes-new-authority.md), rules 3 and 4).
- **Steps 1–2.** The key service is ready before all of this, so no other server's start waits for a key ([0086](../decisions/0086-key-records-and-the-key-service.md), rule 14). An empty slot beside counters would be a disk that was restored without its slot, which gets a new identity too ([0087](../decisions/0087-restores-copies-and-a-nodes-new-authority.md), rule 3).
- **Steps 3–4.** The genesis key is long-lived, so it is generated only once a physical source has contributed to the generator's state, and immediately after a reseed that counts at least 256 bits from healthy physical sources alone. This is modeled on SP 800-90C's RBG2(P), Method 1, but ASPIS doesn't claim RBG2(P), since its sources aren't validated. With no healthy physical source, the service refuses the request at once and reports what it is waiting for. The key service has one thread for all its clients, so it doesn't wait for the eventcount. It goes on answering, and asks again within 5 seconds ([0021](../decisions/0021-entropy-before-keys.md), rule 5; [0076](../decisions/0076-the-entropy-service.md), rules 4 and 7; [0086](../decisions/0086-key-records-and-the-key-service.md), rule 8). Requests for prediction resistance go to the root DRBG ([0021](../decisions/0021-entropy-before-keys.md), rule 7).
- **Step 5.** The genesis key is a composite of RSA-3072 and ML-DSA-65 ([0003](../decisions/0003-hybrid-post-quantum-cryptography.md), rule 2). The node's UUID is a UUIDv8 built from a truncated SHA3-256 hash of the genesis public key, and it is the node's authority in object IDs ([0001](../decisions/0001-object-identifiers.md), rule 3). Images carry no keys, so every node mints its own ([0021](../decisions/0021-entropy-before-keys.md), rule 11).
- **Steps 6–7.** The key and the counter of the node's new authority are stored in one change, so that after a crash there are both or neither. Until it is stored, nobody is told the UUID and nothing is signed ([0087](../decisions/0087-restores-copies-and-a-nodes-new-authority.md), rule 5). The slot goes to the disk sealed, under a key that comes from the disk's passphrase ([section 13](#13-a-first-and-a-later-start-with-a-passphrase); [0086](../decisions/0086-key-records-and-the-key-service.md), rule 6).
- **Step 8.** The operational key is stored in the key table, an object in the encrypted volume, under a wrapping key that is in the slot ([0086](../decisions/0086-key-records-and-the-key-service.md), rules 3 and 4). The genesis key only certifies operational keys, so they rotate without changing the UUID ([0001](../decisions/0001-object-identifiers.md), rule 3).
- **Steps 9–12.** A person compares two fingerprints. The node's is its UUID, which the node shows and an administrator approves. The realm's is given to the new node, with the number of the key that signs the authorization tree ([0095](../decisions/0095-admission-enrollment-and-the-rpc-ca.md), rule 1). The project owner decided that an administrator approves each node by its fingerprint, and that an unused approval ends after 7 days.
- **Steps 13–16.** The node has no certificate yet, so this is one of the two calls on which only the server shows certificates ([0020](../decisions/0020-realm-certificate-authority.md), rule 3). `node-identity` makes it through its own network server, by two methods of `aspis.rpc.peers/1`.
- **Step 17.** Nothing from the network is believed before this check, and only after it is the node's identity tied to the realm, which is for good ([0095](../decisions/0095-admission-enrollment-and-the-rpc-ca.md), rule 7). Certificates depend on the clock, and the Pi 4 has no battery-backed clock, so a node without a date waits ([0021](../decisions/0021-entropy-before-keys.md), Consequences). Time never comes from firmware: on QEMU a driver reads the PL031 clock, and the Pi 4 has none to read ([0039](../decisions/0039-no-uefi-runtime-services.md), rule 4). The driver hands its readings to the node's time service, which believes them only once somebody has vouched for that clock ([0088](../decisions/0088-time-on-a-node-and-between-nodes.md), rules 3 and 5). Both run (C34a). The service refuses while it has no date, and names an eventcount to wait on (rule 2). Nothing calls another node for the time yet.
- **Steps 18–19.** The RPC CA certifies an operational key that the genesis key has certified, never the genesis key itself ([0020](../decisions/0020-realm-certificate-authority.md), rule 4). The key service makes both proofs, and `node-identity` never has a private key ([0086](../decisions/0086-key-records-and-the-key-service.md), rules 7, 10 and 11).
- **Steps 21–26.** The registry checks that the node holds its genesis key, that the UUID is that key's hash, and that the node is approved ([0020](../decisions/0020-realm-certificate-authority.md), rule 4; [0001](../decisions/0001-object-identifiers.md), rule 6). Issuing is an authorized call: the CA asks its node's PDP last ([0020](../decisions/0020-realm-certificate-authority.md), rule 6). It stores the certificate, records it in the authorization tree, and answers only then (rule 7; [0095](../decisions/0095-admission-enrollment-and-the-rpc-ca.md), rule 3). If the answer is lost, the node asks again with the same key and gets the same certificate. The certificate is an X.509-SVID with one URI SAN, `spiffe://<realm-domain>/<object-id-text>` ([0022](../decisions/0022-spiffe-and-wimse-workload-identity.md), rules 2 and 3), signed with `id-MLDSA65-RSA3072-PSS-SHA512` ([0020](../decisions/0020-realm-certificate-authority.md), rule 2). It carries no revocation pointers (rule 7).
- **Step 29.** The answer has all that the node trusts from then on: the root's certificate and its list of revocations, the certificate of the tree's key, a signed root, and proofs from the tree. The node also takes the realm's emergency key from it ([0095](../decisions/0095-admission-enrollment-and-the-rpc-ca.md), rule 13).
- **Steps 30–34.** A renewal starts when 40% to 50% of the certificate's life is over. It authenticates with the current certificate and uses a new key ([0020](../decisions/0020-realm-certificate-authority.md), rules 6 and 7). The old key goes on until every peer must know the new certificate. A certificate can't change on an open connection, so the network server dials anew ([0095](../decisions/0095-admission-enrollment-and-the-rpc-ca.md), rules 8 and 9).
- **A node whose certificate has ended** goes through steps 13 to 29 again, with a new key and without a new approval, until someone revokes it (rule 10). If two machines ask with one identity, both are stopped until an administrator chooses one (rule 11).
- **Tokens come later.** Nodes, like other workloads, receive tokens bound to keys that they hold, and a node bootstraps its identity from its genesis key ([0015](../decisions/0015-jwt-tokens-and-oidc-identity.md), rule 2). That is C38b's, in M5.
- **Open.**
  - How people hand the realm's domain, fingerprint, key number and address to a new node (C76). Images carry no secrets ([0021](../decisions/0021-entropy-before-keys.md), rule 11), and none of these is one.
  - Time between nodes. Authenticated time is a requirement ([0015](../decisions/0015-jwt-tokens-and-oidc-identity.md), rule 7). [0088](../decisions/0088-time-on-a-node-and-between-nodes.md), rules 4 and 6, has the design: the node asks the founding node, and checks everything about its certificates before their dates. C34b has built the clock's side of it, and not the call. How a realm's first node gets the time from public servers is rule 11's. It must not depend on a certificate the node can't validate before its clock is set ([0020](../decisions/0020-realm-certificate-authority.md), Consequences).
  - How the node authenticates to the provider. A node bootstraps its identity from its genesis key ([0015](../decisions/0015-jwt-tokens-and-oidc-identity.md), rule 2), but that key only certifies operational keys ([0001](../decisions/0001-object-identifiers.md), rule 3), so the node authenticates with a key the genesis key has certified. The mechanism is open.

## 3. Realm-creation ceremony

A realm's roots of trust are made when the realm is created, on its founding node: the CA hierarchy and the tree-signing key. The keys for tokens and for login sessions are made with them. A person founds the realm in an explicit ceremony, never as a step of a node's first boot ([0021](../decisions/0021-entropy-before-keys.md), rule 6).

**Up to step 22 the flow is built, for a new node in QEMU and in test builds alone.** It is [0094](../decisions/0094-the-realm-ceremony-on-one-node.md)'s. What follows is planned.

```mermaid
---
config:
  sequence:
    messageAlign: left
    boxMargin: 16
---
sequenceDiagram
    autonumber
    actor P as Founder
    participant F as cargo xtask<br/>found
    participant D as Root key's<br/>disk
    participant C as Ceremony
    participant KS as Key service
    participant SS as Storage
    participant AZ as Authorization<br/>service
    participant NI as node-identity
    participant CA as Registry<br/>and RPC CA
    P->>F: realm's name, first<br/>administrator, time,<br/>disk's passphrase
    F->>F: a key pair for<br/>this founding
    F->>C: starts the node
    loop Until every question has an answer
        C-->>F: questions with their<br/>facts, in the log
        F->>D: answers, and<br/>the public key
        C->>D: reads them
    end
    Note over D,C: Nothing was changed<br/>until here
    C->>KS: make five keys and<br/>the root key
    Note over KS: Each after fresh entropy<br/>from a physical source
    C->>KS: the root signs its certificate<br/>and the first CRL. From<br/>requests: both CAs' and<br/>the tree key's certificates
    KS-->>C: the root key, encrypted,<br/>and its recovery key
    C->>D: root key's file. Recovery<br/>key and first code,<br/>encrypted to the public key
    D-->>C: both, read back
    C->>KS: compare, and erase<br/>the root key
    C->>KS: certify_node
    KS->>KS: initial certificate:<br/>the genesis key signs<br/>the operational key
    C->>SS: first administrator's login,<br/>with the hash of the code
    C->>AZ: found: the whole first tree
    AZ->>AZ: stores it and signs<br/>the first root
    Note over AZ: From here on<br/>there is a realm
    C->>D: certificates, CRL<br/>and requests
    F->>D: reads what was<br/>handed over
    F-->>P: recovery key and<br/>first code, once
    P->>F: both,<br/>typed back
    F->>D: erases what was<br/>handed over
    Note over KS,CA: Planned: once the founding node's PDP runs,<br/>and before any other node enrolls
    NI->>CA: renew: initial certificate,<br/>new operational key
    Note over CA: Asks its node's PDP,<br/>as for any issuance
    CA->>AZ: record the certificate
    CA-->>NI: X.509-SVID,<br/>seven days at most
    Note over AZ,CA: The initial certificate is revoked<br/>in the tree, and never renewed
```

**Notes**

- **Steps 1–3.** `cargo xtask found` asks the person everything before it writes anything. [Founding a realm](founding-a-realm.md) describes it for them. The node is a new one: it makes its genesis key first, as in steps 1 to 8 of [flow 2](#2-first-boot-genesis-identity-and-enrollment). The private half of the key pair of step 2 stays in the memory of the Mac's program.
- **Steps 4–6.** The ceremony is a program of its own on the node. It asks in the log, and reads the answers from the disk that will keep the root key. An answer counts only if it repeats the question's facts, the node's ID among them ([0094](../decisions/0094-the-realm-ceremony-on-one-node.md), rule 3). The time comes from the Mac's clock, which the person has confirmed. The library can wait for public time servers first, and the program doesn't.
- **Steps 7–8.** Long-lived keys are generated only once a physical source has contributed, each immediately after a reseed with fresh entropy ([0021](../decisions/0021-entropy-before-keys.md), rule 5). Entropy from outside, such as an HSM's, may be mixed in but is never credited, and nothing mixes any in yet.
  - The five keys are those of the RPC CA and the HTTPS CA, the tree-signing key, the key for the realm's tokens and the one for login sessions. The root's key is used for nothing but signing ([0020](../decisions/0020-realm-certificate-authority.md), rule 1). No federation key is made. Those come when a federation is joined ([0086](../decisions/0086-key-records-and-the-key-service.md), rule 7).
  - The root is self-signed ([the CA note](realm-certificate-authority.md#3-the-hierarchy)). It limits each intermediate to the realm's names, with path length 0: the RPC CA to URIs in the realm's trust domain, and the HTTPS CA to DNS names in the realm's domain ([0020](../decisions/0020-realm-certificate-authority.md), rules 1 and 5). The RPC CA's certificate also carries `spiffe://<realm-domain>` ([0022](../decisions/0022-spiffe-and-wimse-workload-identity.md), rule 3). Every certificate uses `id-MLDSA65-RSA3072-PSS-SHA512` ([0020](../decisions/0020-realm-certificate-authority.md), rule 2).
  - Each intermediate's CSR is a PKCS #10 request, and the root signs from it. Its `extensionRequest` proposes CA with path length 0, `keyCertSign` and `cRLSign`, name constraints that permit only the realm's domain, the realm's policy OID, the key identifier and the extended key usage, and the RPC CA's SPIFFE name. Other PKIs can use the same CSR to import or cross-sign the intermediate ([0020](../decisions/0020-realm-certificate-authority.md), rule 8).
- **Steps 9–12.** **The root key is saved, compared and erased before the realm exists.** So a crash can never leave a realm without its saved root key. The recovery key is never on a disk or in a log in the open. The record that carries it doesn't prove who made it, so `found` compares it with the log and with the root key's file before it shows anything ([0094](../decisions/0094-the-realm-ceremony-on-one-node.md), rule 5).
- **Steps 13–14.** The founding node needs a certificate of its own, because RPC's secure channel needs a node certificate at each end ([0020](../decisions/0020-realm-certificate-authority.md), rule 3). No CA can issue it yet: the RPC CA certifies only enrolled nodes and asks its node's PDP first, and no PDP runs during the ceremony ([0020](../decisions/0020-realm-certificate-authority.md), rules 4 and 6). So the founding node generates its initial certificate itself, and its genesis key signs it ([0029](../decisions/0029-founding-node-self-signed-certificate.md), rules 1 and 2; [0020](../decisions/0020-realm-certificate-authority.md), rules 4 and 6).
  - The certified key is the node's operational TLS key, never the genesis key itself. The certificate is the genesis key's certification of that key, in X.509 form. In RFC 5280's terms it is self-issued: the node is both issuer and subject.
  - Otherwise it follows the X.509-SVID profile: one URI SAN, `spiffe://<realm-domain>/<object-id-text>`, signed with `id-MLDSA65-RSA3072-PSS-SHA512`, and a life of seven days at most ([0029](../decisions/0029-founding-node-self-signed-certificate.md), rule 2).
  - Only the founding node uses it. It doesn't chain to the realm's root, the one anchor every node trusts, so no other node or realm ever accepts it ([0029](../decisions/0029-founding-node-self-signed-certificate.md), rule 4; [0020](../decisions/0020-realm-certificate-authority.md), rule 10).
  - The key service holds the genesis key, builds the statement itself, and never offers that key for signing ([0086](../decisions/0086-key-records-and-the-key-service.md), rule 10).
- **Step 15.** Stored first, so that a loss of power can't leave a realm that nobody can log in to ([0099](../decisions/0099-the-token-profile-and-login.md), rule 17). The provider takes such a code at a person's first login ([flow 7](#7-logging-in-at-dm)).
- **Steps 16–17.** Every root of the authorization tree is numbered with a 64-bit epoch and signed with the tree-signing key ([0016](../decisions/0016-authorization-sparse-merkle-tree.md), rule 4; [0020](../decisions/0020-realm-certificate-authority.md), rule 1). The ceremony records the initial certificate in the tree's genesis state, so the first signed root commits to it. It is the only certificate in force that no CA issued ([0029](../decisions/0029-founding-node-self-signed-certificate.md), rule 3). [0094](../decisions/0094-the-realm-ceremony-on-one-node.md), rule 6 lists what else the first tree holds. The certificates, the requests and the CRL are stored beside the tree in the same commit.
- **Step 18.** The realm is to publish its root certificate, each intermediate's CSR and every certificate issued for an intermediate, over HTTPS under the realm's entity identifier, and in its ASPIS-native federation metadata, which the federation key signs. It is to publish its certificate policy too ([0020](../decisions/0020-realm-certificate-authority.md), rules 8 and 9; [0017](../decisions/0017-openid-federation-membership.md), rule 8). Nothing is published yet. The files are on the root key's disk and beside the tree.
- **Steps 19–22.** Both secrets are shown once. If the person can't type the recovery key back, both disks are deleted, and there is no realm. In the end the node's disk gets the image for every day, which has no ceremony in it.
- **After the ceremony.** The root signs only intermediate certificates, cross-certificates, the tree-signing key's certificate and its CRL, in a ceremony, and is otherwise offline ([0020](../decisions/0020-realm-certificate-authority.md), rule 1). The first CRL lasts 366 days, and **no node can make the next one yet.**
- **Steps 23–25, planned.** Once the founding node's PDP runs, the node renews with the RPC CA. It authenticates with its initial certificate and uses a new operational key, which its genesis key certifies in turn. The CA asks its node's PDP as for any issuance, and records the new certificate in the tree. The initial certificate is then revoked in the tree and never renewed. All of this happens before any other node enrolls ([0029](../decisions/0029-founding-node-self-signed-certificate.md), rule 5; [0020](../decisions/0020-realm-certificate-authority.md), rules 6 and 7). From then on, the founding node's certificates renew like any node's, as in [flow 2](#2-first-boot-genesis-identity-and-enrollment) ([0029](../decisions/0029-founding-node-self-signed-certificate.md), rule 6).
- **The bootstrap window.** Until its first renewal, the founding node holds a certificate no CA issued. The window is bounded by the certificate's seven-day life and by the rule to renew before another node enrolls, and the tree records the certificate throughout ([0029](../decisions/0029-founding-node-self-signed-certificate.md), Consequences).
- **Open.**
  - [0094](../decisions/0094-the-realm-ceremony-on-one-node.md), rule 10, lists what isn't built: a new CRL, what a person sees after a restore, a node with a screen of its own, and where a person reads the realm's fingerprint ([design backlog, D79](design-backlog.md#m4-a-founding-node-with-an-identity)).
  - How the intermediates' keys are protected on boards without a TPM. The root key is kept as an encrypted file on removable media, with a long random recovery key that is shown once: the project owner decided that on 2026-12-22 ([the CA note](realm-certificate-authority.md#8-open-questions)).
  - The policies that let the founding node enroll the next node. The one to renew is in the first tree, and C36 writes the rest ([0029](../decisions/0029-founding-node-self-signed-certificate.md), Consequences).

## 4. Binding to an object on the same node

Binding is how a client gets a capability from an object's manager. The manager checks the client's token once, the node PDP decides against the node replica of the authorization tree, and calls then go through a kernel capability with no token.

```mermaid
---
config:
  sequence:
    messageAlign: left
    boxMargin: 16
---
sequenceDiagram
    autonumber
    participant OP as OpenID Provider
    participant C as Client
    participant M as Object manager
    participant PDP as Node PDP
    participant NR as Node replica
    participant K as Kernel
    opt With an<br/>access token
        C->>OP: access token,<br/>with these scopes
        OP-->>C: at+jwt, bound to<br/>the client's key
    end
    C->>M: bind(X, I, major, minimum minor),<br/>token and WPT-form proof
    Note over C,M: The token profile is<br/>in ADR 0099
    M->>M: choose the version,<br/>verify the token<br/>and proof once
    break Newest signed root older<br/>than the staleness bound
        M-->>C: refuse the bind
    end
    M->>PDP: AuthZEN batch over<br/>the bind's methods
    PDP->>NR: principal, groups, policies
    PDP->>PDP: Cedar, capped by<br/>the token's scopes
    PDP-->>M: decisions, what they<br/>relied on, epoch
    M->>K: derive a capability<br/>for the client
    M->>M: tag it with what the<br/>decision relied on
    M-->>C: version spoken, and the capability
    C->>M: calls, with no token per call
```

**Notes**

- **Steps 1–2.** A client can get an access token from the provider ([0015](../decisions/0015-jwt-tokens-and-oidc-identity.md), rule 2; [flow 7](#7-logging-in-at-dm)). It names the realm as its audience, so one token serves many binds, and the proof says for which one it is shown. An access token is a JWS with `typ` `at+jwt`, signed with the composite ML-DSA-65 + RSA-3072 algorithm, bound to its holder's key by `cnf`, and valid for minutes (rule 3). Managers accept access tokens and WITs, never ID tokens ([0015](../decisions/0015-jwt-tokens-and-oidc-identity.md), rule 2). A workload binds with its workload identity: a WIT bound to a key the instance holds. Its process manager assigns that identity when it starts the instance ([0025](../decisions/0025-twelve-factor-app-contract.md), rules 5 and 11; [0022](../decisions/0022-spiffe-and-wimse-workload-identity.md), rules 4 and 7).
- **Step 3.** A bind names an object, an interface ID, a major version and a minimum minor version ([0014](../decisions/0014-versioned-object-apis.md), rule 4). It is a call of `aspis.bind/1` on a badged bind capability, and asks for action groups, or all of them ([0072](../decisions/0072-the-bind-interface-and-bootstrap-binding.md), rules 1 and 3). It carries the token and a proof of possession ([0015](../decisions/0015-jwt-tokens-and-oidc-identity.md), rule 3) in the WPT form, whose `aud` names the object, interface and version being bound ([0022](../decisions/0022-spiffe-and-wimse-workload-identity.md), rule 4).
- **Step 4.** A client asking for M.n can use an implementation of M.m whenever m ≥ n ([0014](../decisions/0014-versioned-object-apis.md), rule 3). The manager verifies the token's signature, `iss`, `aud`, times and `cnf`, and the proof ([the security tokens note](security-tokens.md#43-binding-to-an-object-interface)), once per bind. The kernel never sees or parses the token ([0015](../decisions/0015-jwt-tokens-and-oidc-identity.md), rule 1).
- **Step 5.** Partitions fail closed. If the node's newest signed root is older than the bound, the manager refuses any new bind it can't confirm ([0016](../decisions/0016-authorization-sparse-merkle-tree.md), rule 7).
- **Step 6.** The manager is the enforcement point. It sends one AuthZEN batch evaluation, or several for a bind of more than 63 methods, over local IPC, through a kernel capability to the node's PDP ([0019](../decisions/0019-authzen-decision-protocol.md), rules 1, 3 and 6), with `deny_on_first_deny` ([the policy note](policy-and-decisions.md#51-binding-to-an-object)). It names the principal's ID as the subject, the interface, major version and method as the action, and the object's ID and type as the resource. The context carries verified token claims, the calling channel and the oldest tree epoch the manager accepts ([0019](../decisions/0019-authzen-decision-protocol.md), rule 4).
- **Steps 7–8.** The PDP resolves the principal's attributes and groups itself, from the principal tree, and accepts resource properties only from the object's own manager ([0019](../decisions/0019-authzen-decision-protocol.md), rule 5). Cedar evaluates the grants under the object's branch and the realm-wide policies ([0018](../decisions/0018-cedar-policy-language.md), rule 2). A realm-wide `forbid` rule keeps every decision within the token's scopes ([0019](../decisions/0019-authzen-decision-protocol.md), rule 8).
- **Step 9.** A decision carries the policies that determined it, everything else in the tree it relied on, the epoch, when any of it expires and, on a denial, any step-up hints. The manager rejects a permit whose context it doesn't understand ([0019](../decisions/0019-authzen-decision-protocol.md), rule 7), asks again if the permit is older than the newest root it has applied (rule 8), and a deny refuses the bind.
- **Steps 10–12.** The manager returns a capability to an endpoint or memory object ([0002](../decisions/0002-capability-security-model.md), rule 3), with the version it will speak ([0014](../decisions/0014-versioned-object-apis.md), rule 4). It tags the capability with the determining policies and everything else the decision relied on, so it can revoke the capability when a new root revokes any of those branches ([0019](../decisions/0019-authzen-decision-protocol.md), rule 8).
- **Step 13.** Calls go through the capability, with no token per call. The session also ends when its token expires ([0015](../decisions/0015-jwt-tokens-and-oidc-identity.md), rule 1).
- **Open.**
  - The token profile: the claims each token carries, and how an access token travels with the WPT-form proof. Decided: [0099](../decisions/0099-the-token-profile-and-login.md), rules 4 to 9 and 24. Before step 3 the client also asks the manager for its word, which the proof is made with.
  - How servers bind before the node's first PDP runs, when authority comes only from the root server's capabilities ([0018](../decisions/0018-cedar-policy-language.md), rule 5). Decided: [0072](../decisions/0072-the-bind-interface-and-bootstrap-binding.md), rule 4. The root server hands each client one bind grant per manager its manifest allows. The client binds with no credentials, and the manager authorizes by the grant's badge, with no PDP and no token.
  - How signed roots are distributed ([the authorization tree note](authorization-tree.md#6-open-questions)).
  - The ASPIS AuthZEN profile ([0019](../decisions/0019-authzen-decision-protocol.md), Consequences). Settled by [0085](../decisions/0085-cedar-schemas-and-the-authzen-profile.md), rules 6 to 11.

## 5. Binding and calling across nodes

The same bind when the object is on another node: the client is on node A, and the object's manager is on node B. Raw capabilities never cross the network, so the client holds a capability to a proxy endpoint in its own node's network server, and the two network servers carry the bind and every call over TLS 1.3 on QUIC.

```mermaid
---
config:
  sequence:
    messageAlign: left
    boxMargin: 16
---
sequenceDiagram
    autonumber
    participant LS as Location service
    participant C as Client
    participant NA as Network server A
    participant NB as Network server B
    participant MB as Object manager B
    participant PB as Node PDP B
    opt X has moved, or<br/>its authority is<br/>a deploy's
        C->>LS: where is X?
        LS-->>C: node B
        Note over LS,C: Who asks, and how,<br/>is open
    end
    opt No connection yet
        NA<<->>NB: TLS 1.3 over QUIC,<br/>X25519MLKEM768,<br/>composite signatures,<br/>node certificates both ways
        Note over NA,NB: Each validates the other's<br/>chain, then asks the tree about<br/>its principal and serial
    end
    C->>NA: bind with token and<br/>WPT-form proof
    NA->>NB: bind
    NB->>MB: bind
    MB->>PB: AuthZEN batch
    PB-->>MB: decisions
    MB-->>NB: session bound to the channel
    NB-->>NA: session
    NA-->>C: version, and a proxy<br/>endpoint capability
    C->>NA: call, with a request ID<br/>and a deadline
    NA->>NB: call, on a QUIC stream
    alt Success
        NB->>MB: run at most once
        MB-->>NB: reply, replayed<br/>if the call repeats
        NB-->>NA: reply
        NA-->>C: success
    else Application error
        NA-->>C: the manager's<br/>typed error
    else Unreachable
        NA-->>C: never delivered
    else Indeterminate
        NA-->>C: may have run
    end
    Note over NA,NB: A new root that revokes<br/>either principal or certificate<br/>closes the connection
```

**Notes**

- **Steps 1–2.** An object ID's authority is the first hint of where the object lives, and a location service tracks objects that move ([0004](../decisions/0004-network-transparency-and-failure.md), rule 5). For objects an application creates, the location service resolves the deploy's authority to its ready instances ([0027](../decisions/0027-applications-extend-the-system.md), rule 5). No decision says which component asks it, so the diagram draws the client asking and marks it open.
- **Step 3.** Inside the realm, key exchange is `X25519MLKEM768` and nothing else, and TLS signatures use the composite `mldsa65_rsa3072_pss_sha512` at a private-use codepoint ([0020](../decisions/0020-realm-certificate-authority.md), rule 2). Both network servers present node certificates (rule 3). Each validates the chain to its realm's root and checks the identity URI's trust domain ([the CA note](realm-certificate-authority.md#62-rpc-between-two-nodes-of-a-realm)), then asks the authorization tree about the peer's principal and the certificate's serial number ([0020](../decisions/0020-realm-certificate-authority.md), rule 7). Connections between nodes are long-lived, which spreads the cost of the large handshake (Consequences).
- **Steps 4–11.** Raw capabilities never travel: network server A holds a proxy endpoint for the remote object and gives the client a capability to it ([0002](../decisions/0002-capability-security-model.md), rule 5; [0004](../decisions/0004-network-transparency-and-failure.md), rule 5). Object manager B checks the token and its tree's freshness as in [flow 4](#4-binding-to-an-object-on-the-same-node), asks its own node's PDP ([0019](../decisions/0019-authzen-decision-protocol.md), rule 3), and returns a session bound to the secure channel ([0015](../decisions/0015-jwt-tokens-and-oidc-identity.md), rule 1). The token crosses the channel once, at bind. It is bound to the client's key, so a stolen token is useless without that key ([the security tokens note](security-tokens.md#44-calls-across-nodes)).
- **Steps 12–20.** Every operation that may cross the network carries a deadline, and requests carry IDs, so the server runs each request at most once and can replay its reply. Network server A remembers each ID until its deadline, so a repeat gets no new time ([0093](../decisions/0093-the-secure-rpc-transport.md), rule 14). The client sees one of four outcomes: success, an application error, unreachable (the request was never delivered) or indeterminate (it may have run) ([0004](../decisions/0004-network-transparency-and-failure.md), rule 3). Calls flow over QUIC streams ([the CA note](realm-certificate-authority.md#62-rpc-between-two-nodes-of-a-realm)).
- **Revocation.** When a new root revokes either principal or either certificate, the connection closes ([0020](../decisions/0020-realm-certificate-authority.md), rule 7). A node from another realm is validated through a cross-certificate, and checked against its own realm's signed roots ([0020](../decisions/0020-realm-certificate-authority.md), rules 7 and 10; [0016](../decisions/0016-authorization-sparse-merkle-tree.md), rule 8).
- **Open.**
  - The location service, which is still new work, including its protocol for deploy authorities ([0027](../decisions/0027-applications-extend-the-system.md), Consequences; [0028](../decisions/0028-discovery-and-realm-catalog.md), Consequences).
  - The IANA codepoint that will replace the private-use value for the composite scheme ([0093](../decisions/0093-the-secure-rpc-transport.md), rule 2). RPC's own ALPN identifier is settled: it is `aspis-rpc/1` (rule 6).
  - The token profile, as in flow 4.

## 6. Mapping an object and taking a page fault

Mapping is the primary way to reach data in ASPIS: a process maps an object through a capability, and a pager in user space supplies its pages ([0005](../decisions/0005-single-level-store.md), rules 1 and 2). This flow follows one page fault three ways: to local storage, to another node, and past its deadline.

```mermaid
---
config:
  sequence:
    messageAlign: left
    boxMargin: 16
---
sequenceDiagram
    autonumber
    participant T as Thread
    participant FH as Fault handler
    participant K as Kernel
    participant P as Pager
    participant S as Object store
    participant NS as Network server
    participant RN as Remote node
    T->>K: map object X<br/>through a capability
    K-->>T: mapped
    T->>K: page fault on<br/>an absent page
    K->>P: one-way page request<br/>(aspis.kernel.pager/1)
    alt the page is in<br/>local storage
        P->>S: read the page
        S-->>P: page
        P->>K: supply the page
        K-->>T: resume
    else the page lives<br/>on another node
        P->>NS: fetch the page
        NS->>RN: request, with<br/>a deadline
        alt the page<br/>arrives in time
            RN-->>NS: page
            NS-->>P: page
            P->>K: supply the page
            K-->>T: resume
        else the deadline<br/>passes
            Note right of RN: No page by<br/>the deadline
            Note over K,P: The mapping's fetch<br/>timeout passes
            K->>FH: page-deadline fault,<br/>not an endless block
            Note over T,FH: In POSIX, libc raises SIGBUS
        end
    end
```

**Notes**

- **Steps 1–2.** A process maps an object into an address space through a capability. A global address is an object ID plus a byte offset ([0005](../decisions/0005-single-level-store.md), rule 1).
- **Steps 3–8.** The kernel turns a page fault on a mapped object into a one-way page request to that object's pager, and the pager supplies the page from local storage ([0005](../decisions/0005-single-level-store.md), rule 2). The pager and the object store are one process, the volume's storage server ([0077](../decisions/0077-the-object-store-and-the-storage-servers.md), rule 1), so steps 5 and 6 are calls within it.
- **Steps 9–14.** For a remote object, the pager fetches the page through the network server ([0005](../decisions/0005-single-level-store.md), rule 2). The kernel itself knows nothing about the network ([0004](../decisions/0004-network-transparency-and-failure.md), rule 5). Every operation that may cross the network carries a deadline, and requests carry IDs ([0004](../decisions/0004-network-transparency-and-failure.md), rule 3).
- **Step 15.** If the page can't be fetched by its deadline, the mapping's fetch timeout, the kernel delivers a typed fault, a page-deadline fault, to the thread's fault handler instead of blocking forever ([0004](../decisions/0004-network-transparency-and-failure.md), rule 4). In a POSIX process, libc turns it into `SIGBUS`, the signal POSIX already uses when a mapped file is truncated ([the POSIX note](posix-compatibility.md#48-signals)). The kernel gains no POSIX-specific feature for this ([0012](../decisions/0012-posix-compatibility-layer.md), rule 1): delivering faults to a user-level handler is a general primitive ([the POSIX note](posix-compatibility.md#5-what-the-kernel-must-provide)).
- **Settled since.** The pager protocol is [0057](../decisions/0057-memory-objects-and-the-pager-protocol.md)'s: step 4 is a one-way page request of `aspis.kernel.pager/1`, which the pager answers with Supply or Fail ([the kernel specification](kernel-specification.md#the-pager-protocol)). The mapping sets the page fetch's deadline, its fetch timeout, and the kernel enforces it with a page-deadline fault ([0056](../decisions/0056-faults-and-page-fetch-deadlines.md), rule 4). The kinds of typed fault and how a thread's fault handler is set are [0056](../decisions/0056-faults-and-page-fetch-deadlines.md)'s, rules 1 and 3, and `aspis.kernel.fault/1`'s ([Fault delivery](kernel-specification.md#fault-delivery)). A crashed pager's faults end too: once its endpoint copy goes, a fault takes a page-unavailable fault with the kernel's key `no_pager`, and before then the fetch timeout ends the wait with a page-deadline fault (C15; [Losing the pager](kernel-specification.md#the-pager-protocol)).
- **Open.**
  - Coherence for shared remote objects: leases or tokens, under a protocol the design session still has to define ([0005](../decisions/0005-single-level-store.md), rule 4).

## 7. Logging in at dm

dm is the console, and login happens in a dm pad ([0011](../decisions/0011-dm-window-system.md), rule 5). There are two ways. A person of the realm gives a name and a passphrase to the realm's provider. A person whose identity comes from an external provider uses the device authorization grant, while the provider brokers to their home provider in a browser on another device ([0015](../decisions/0015-jwt-tokens-and-oidc-identity.md), rule 2; [0017](../decisions/0017-openid-federation-membership.md), rule 10).

### With a name and a passphrase

This is built, in test images (C38a, C46a; [0099](../decisions/0099-the-token-profile-and-login.md), rules 15 to 23). dm's own pad does it in the boot tests named `login-window`. In those named `login` a program stands in for dm.

```mermaid
---
config:
  sequence:
    messageAlign: left
    boxMargin: 16
---
sequenceDiagram
    autonumber
    actor U as User
    participant DM as dm
    participant OP as Provider
    participant KS as Key service
    participant SS as Storage server
    participant AZ as Authorization<br/>service
    AZ-->>OP: the realm's tree,<br/>followed all the time
    U->>DM: name and passphrase<br/>at the pad
    DM->>OP: log_in, of aspis.login/1
    OP->>KS: is the disk restored,<br/>or in another machine?
    KS-->>OP: no
    OP->>SS: count one more wrong try
    SS-->>OP: it is on the disk
    OP->>OP: hash what was typed,<br/>and compare
    break It is wrong
        OP-->>DM: wrong, and how long<br/>to wait
    end
    OP->>OP: active in the tree?
    OP->>SS: take the try back
    SS-->>OP: it is on the disk
    OP-->>DM: a login, and the wrong<br/>tries before it
    loop At half of a token's life
        DM->>OP: renew, with scopes<br/>and dm's public key
        OP->>KS: sign with the token key
        KS-->>OP: signature
        OP->>OP: still active?
        OP-->>DM: access token,<br/>for 10 minutes
    end
    DM->>OP: renew_program
    OP->>KS: sign with the token key
    KS-->>OP: signature
    OP-->>DM: WIT for dm, for 1 hour
```

**Notes**

- **Step 1.** The provider keeps a copy of the authorization tree, whose signed root it checks. If nobody has confirmed for the realm's `staleness_s`, 600 seconds unless it chose otherwise, that the tree is the newest, nobody logs in.
- **Step 2.** The person presses F12 first, which leads to the real pad and hides every window. Nothing is a passphrase before that ([0103](../decisions/0103-display-svgs-surfaces-the-focus-and-the-pad.md), rules 9 and 10).
- **Step 3.** dm binds `aspis.login/1` on a grant of the boot manifest alone, since nobody has a token yet ([0015](../decisions/0015-jwt-tokens-and-oidc-identity.md), rule 1). The interface is local to the node, so a passphrase never leaves it.
- **Steps 4–5.** On a restored disk, or one in another machine, the realm's keys are locked. The provider then checks nothing and counts nothing, and the pad says why ([0087](../decisions/0087-restores-copies-and-a-nodes-new-authority.md), rule 6).
- **Steps 6–7.** A try counts before it is checked, so no crash hides one. After five wrong tries each further one doubles a wait, from 5 seconds up to 5 minutes. During a wait nothing is checked ([0099](../decisions/0099-the-token-profile-and-login.md), rule 18).
- **Steps 8–9.** The hash is Argon2id's, with 64 MiB. It takes most of a login's 4 to 8 seconds in QEMU, at the provider's 10% of a core. A name that nobody has costs the same work and gets the same answer.
- **Steps 10–12.** Whoever is suspended hears that only here, after the right passphrase. The second commit takes back the try that step 6 counted.
- **Step 13.** The login is a session in the provider's memory, and lasts 24 hours at most. Each realm is to set that length itself ([0112](../decisions/0112-settings-of-a-realm-and-of-a-node.md)), which isn't built. If dm's own time for the call is over by then, there is none, and the try is taken back (rule 18). There is no ID token and no refresh token (rule 21).
- **Steps 14–18.** An access token names the person, dm and dm's key. It is refused if its scopes don't cover `aspis.catalog/1/discover`, since it would be good for no bind (rule 10). The provider signs with no key that the tree doesn't have (rule 22).
- **Steps 19–22.** The workload identity token (WIT) says which program dm is, and which key it has. The root server attests that by the grant that it gave dm, until the process manager does ([0022](../decisions/0022-spiffe-and-wimse-workload-identity.md), rule 7). [Flow 4](#4-binding-to-an-object-on-the-same-node) goes on from here: dm shows both tokens, with a proof by its key, which the key service has.
- **A person's first login** has a code in place of a passphrase, and brings the passphrase that they chose (`first_passphrase`). The code is used up in the commit of step 11 (rule 17).
- **An unlock** is the same flow, for the person whose screen it is. The new login takes the place of the old one, which dm ends. If somebody else has this name by now, the pad says what a wrong passphrase gets.
- **F12 during the check** stops it. dm waits for the answer all the same, and ends a login that it brings. Only an answer that opens a login, to the question that the pad still asks, opens the screen.
- **On a node without a date** the login works, and there is no token. If the person is an administrator, the pad shows the hardware clock and asks. The provider hands their answer to the time service (`confirm_time`), and then there are tokens (rule 20).
- **If the date goes back by more than two minutes,** or an administrator lets it go back by any amount, the provider signs nothing until the key service has given it another token key and the tree has that one in the old one's place (rule 6).

### Through an external provider

Nothing of this is built yet.

```mermaid
---
config:
  sequence:
    messageAlign: left
    boxMargin: 16
---
sequenceDiagram
    autonumber
    actor U as User
    participant DM as dm
    participant OP as OpenID Provider
    participant B as Browser on<br/>another device
    participant LP as Login page
    participant XP as External identity<br/>provider
    participant RR as Realm registry
    U->>DM: log in at a dm pad
    DM->>OP: start a device<br/>authorization grant
    OP-->>DM: user code and<br/>verification URI
    DM->>U: show the code<br/>and a QR code
    U->>B: scan the QR code,<br/>or enter the code
    B->>LP: choose a<br/>home provider
    Note over B,LP: Web PKI chain<br/>for the browser
    LP->>OP: the chosen provider
    OP->>XP: authorization-code<br/>flow, via the browser
    XP-->>OP: the user,<br/>authenticated
    OP->>OP: trust chain, metadata,<br/>trust marks
    OP->>RR: map iss and sub<br/>to a principal under<br/>the issuer's authority
    Note right of RR: Recorded in the<br/>principal tree
    RR-->>OP: principal
    OP-->>DM: post-quantum<br/>ASPIS tokens
    DM->>OP: access tokens,<br/>as needed
```

**Notes**

- **Steps 2–4.** The device authorization grant (RFC 8628) runs against the realm's own provider, since ASPIS has no web browser. External providers therefore need only standard OIDC and federation registration, not device-grant or CIBA support ([0015](../decisions/0015-jwt-tokens-and-oidc-identity.md), rule 2; [0017](../decisions/0017-openid-federation-membership.md), rule 10).
- **Steps 5–6.** The browser can't verify composite signatures, so the login page sends its Web PKI chain. ASPIS clients never accept a Web PKI certificate for a name in the realm's domain ([0020](../decisions/0020-realm-certificate-authority.md), rule 11; [the CA note](realm-certificate-authority.md#65-a-browser-reaches-the-login-page)).
- **Steps 7–9.** The provider brokers with the standard authorization-code flow ([0017](../decisions/0017-openid-federation-membership.md), rule 10). If it has never registered at that external provider, it registers automatically ([the OpenID Federation note](openid-federation.md#41-an-external-user-logs-in-to-dm)).
- **Step 10.** An external identity is accepted only if its issuer resolves through a valid trust chain to a trust anchor the realm accepts, its Resolved Metadata satisfies the realm's policy, and every trust mark the realm requires is present and active ([0017](../decisions/0017-openid-federation-membership.md), rule 4).
- **Steps 11–12.** The registry maps `iss` and `sub` to a principal, minted under an authority dedicated to that issuer, and the principal is recorded in the principal tree. Distrusting the issuer is then one branch revocation ([0017](../decisions/0017-openid-federation-membership.md), rules 4 and 5; [the OpenID Federation note](openid-federation.md#5-where-federation-meets-the-aspis-model)).
- **Step 13.** The realm issues post-quantum-signed ASPIS tokens for use inside the realm ([0017](../decisions/0017-openid-federation-membership.md), rule 4). Tokens from external providers use classical algorithms, and are accepted only at the edge ([0015](../decisions/0015-jwt-tokens-and-oidc-identity.md), rule 6).
- **Step 14.** Access tokens are composite-signed, bound to their holder's key and live for minutes ([0015](../decisions/0015-jwt-tokens-and-oidc-identity.md), rule 3). A session with a manager ends when its token expires, and renewing it needs a fresh token (rule 1).

**Open, for both ways**

- How passkeys and smart cards are checked in a native login ([design backlog, D105](design-backlog.md#m6-a-console-you-can-log-in-to)). The realm's CA issues no certificates for people ([0020](../decisions/0020-realm-certificate-authority.md), rule 4).
- What the programs that dm starts present when they bind. A bind on a person's behalf carries the person's access token beside the program's own WIT and proof ([0099](../decisions/0099-the-token-profile-and-login.md), rules 6 and 8). So each such program needs a workload identity and a key of its own, which come with the second half of the process manager's first piece, once commands are programs (C49a). The shells that it starts have none, and use dm's sessions.

## 8. Revoking a branch

Revoking access marks a branch of the authorization tree, and the next signed root carries the revocation to every node ([0016](../decisions/0016-authorization-sparse-merkle-tree.md), rules 3–6). The writer is the service that asks for it, such as the policy service, the service broker, the registry or the app platform.

```mermaid
---
config:
  sequence:
    messageAlign: left
    boxMargin: 16
---
sequenceDiagram
    autonumber
    participant W as Writer
    participant AS as Authorization<br/>service
    participant AL as Audit log
    box Every node
        participant NR as Node replica
        participant M as Object manager
        participant NS as Network server
        participant CR as Catalog replica
        participant K as Kernel
    end
    W->>AS: revoke the branch<br/>at prefix p
    AS->>AS: store the marker at p<br/>and the log's entry
    AS->>AS: have the root of<br/>epoch n+1 signed
    AS-->>W: epoch n+1
    AS->>NR: new signed root
    NR->>AS: fetch what the<br/>epoch changed
    AS-->>NR: the changes
    NR->>NR: work out the root,<br/>and compare
    AS->>AL: what the marker<br/>removed, soon after
    par managers
        NR->>M: epoch n+1<br/>revokes p
        M->>M: end sessions<br/>tagged under p
        M->>K: revoke their derived<br/>capabilities
    and network<br/>servers
        NR->>NS: epoch n+1
        NS->>NS: close affected<br/>connections
    and catalog<br/>replicas
        NR->>CR: epoch n+1
        CR->>CR: withdraw<br/>revoked entries
    end
    Note over NR,K: In a partition the PDP decides from the replica.<br/>Past the staleness bound, managers refuse new binds they can't confirm.<br/>They also end every open session, and the network server closes<br/>its connections to other nodes. The bound is 10 minutes,<br/>or what the realm chose, from 2 minutes to 24 hours.
```

**Notes**

- **Step 1.** Revocations come from several places. Unbinding a service revokes the grant's branch ([0026](../decisions/0026-realm-as-cloud-provider.md), rule 7). Distrusting an external issuer revokes its authority's branch ([0017](../decisions/0017-openid-federation-membership.md), rule 5), and revoking a deploy revokes its authority's branch ([0026](../decisions/0026-realm-as-cloud-provider.md), rule 11). Policy changes go through the policy service, which checks each one ([0018](../decisions/0018-cedar-policy-language.md), rule 7).
- **Step 2.** The revoked marker replaces the subtree at the prefix. Its hash commits to the prefix and the epoch, and a proof for any key under the prefix ends at it. Revocation is permanent, and the realm's audit log records what each marker removed ([0016](../decisions/0016-authorization-sparse-merkle-tree.md), rule 3). The marker, the log's entry and the root's body are stored in one commit, and only then is the root signed ([0091](../decisions/0091-the-authorization-service-and-signed-roots.md), rule 3, which draws one set of changes in full).
- **Steps 3–4.** The authorization service applies changes in sets, and answers once the root is signed. Each set produces a new root, numbered with a 64-bit epoch and signed ([0016](../decisions/0016-authorization-sparse-merkle-tree.md), rule 4) with the tree-signing key, which is distinct from the root CA's key ([0020](../decisions/0020-realm-certificate-authority.md), rule 1).
- **Steps 5–8.** Every node holds the tree, or the branches it needs, and follows the signed roots ([0016](../decisions/0016-authorization-sparse-merkle-tree.md), rule 5). Nodes subscribe to new roots and fetch what changed, over ASPIS RPC ([the authorization tree note](authorization-tree.md#4-roots-epochs-and-replication)). That is C30b's. On the service's own node a replica hears of a new root by an eventcount, and asks for it ([0091](../decisions/0091-the-authorization-service-and-signed-roots.md), rule 11).
- **Step 9.** What was beneath the marker is cleared away after that, in pieces, and each piece is an entry of the log. A revocation doesn't wait for it.
- **Steps 10–12.** Managers tag each session and capability with the policies that determined its decision and everything else the decision relied on. When a new root revokes any of those branches, the session ends and the kernel capabilities derived from it are revoked ([0019](../decisions/0019-authzen-decision-protocol.md), rule 8; [0016](../decisions/0016-authorization-sparse-merkle-tree.md), rule 6). A new `forbid` policy is not a revoked branch, so managers ask for a new decision when a root changes any realm-wide policy, or changes anything a decision relied on without revoking it ([0019](../decisions/0019-authzen-decision-protocol.md), rule 8). They also ask again about the sessions of others, and don't end them at once, when all that was revoked is principals whom only an attribute of the object names, such as its owner. Such a session ends on a no, or if no answer comes in time ([0085](../decisions/0085-cedar-schemas-and-the-authzen-profile.md), rule 8).
- **Steps 13–14.** Connections that use a revoked certificate close. Revoking a principal's branch or a CA's branch revokes every certificate under it ([0020](../decisions/0020-realm-certificate-authority.md), rule 7).
- **Steps 15–16.** Revoking a publisher's branch withdraws all its catalog entries in one epoch ([0028](../decisions/0028-discovery-and-realm-catalog.md), rule 4).
- **Not drawn.** Revoking a workload's branch also stops the realm issuing its Subordinate Statement, and marks its keys revoked in the realm's historical-keys endpoint ([0017](../decisions/0017-openid-federation-membership.md), rule 11).
- **Partitions.** The PDP keeps deciding from the node's replica, within the staleness bound ([0019](../decisions/0019-authzen-decision-protocol.md), rule 3). The bound is 10 minutes by default, and each realm may choose from 2 minutes to 24 hours. The project owner decided this on 2026-12-22 ([design backlog](design-backlog.md), D68). Past the bound, managers refuse any new bind they can't confirm. At the same moment the node ends every open session, and its connections to other nodes ([0016](../decisions/0016-authorization-sparse-merkle-tree.md), rule 7). The project owner confirmed this on 2026-12-31. Catalog lookups keep answering, marked with their epoch ([0028](../decisions/0028-discovery-and-realm-catalog.md), rule 6).
- **Settled** by [0091](../decisions/0091-the-authorization-service-and-signed-roots.md), accepted 2026-12-31: the write path (rules 1 to 4), an epoch for each set of changes (rule 2), and the audit log in the authorization service (rules 8 and 9).
- **Open.**
  - How roots reach other nodes ([the authorization tree note](authorization-tree.md#6-open-questions)), with C30b.
  - How several copies of the service agree, later ([0016](../decisions/0016-authorization-sparse-merkle-tree.md), rule 9; [0091](../decisions/0091-the-authorization-service-and-signed-roots.md), rule 14; [backlog, D69](design-backlog.md)).

## 9. Deploying a change

An app developer pushes a commit, and the realm builds and releases it, then rolls it out in four steps ([0026](../decisions/0026-realm-as-cloud-provider.md), rules 3 and 4). This extends [the twelve-factor note's flow](twelve-factor-apps.md#71-deploying-a-change) with the provenance check, the catalog and the location service.

```mermaid
---
config:
  sequence:
    messageAlign: left
    boxMargin: 16
---
sequenceDiagram
    autonumber
    actor D as App developer
    participant A as App API
    participant B as Builder
    participant RS as Release store
    participant PDP as Node PDP
    participant S as Scheduler
    participant PM as Process managers
    participant LS as Location service
    participant R as Router
    participant C as Catalog
    D->>A: git push<br/>to the edge
    A->>B: build the commit
    B->>B: buildpacks in a<br/>POSIX sandbox
    B->>RS: build, CycloneDX<br/>SBOM, provenance
    B-->>A: build ready
    A->>PDP: provenance meets<br/>the deploy's policy?
    PDP-->>A: permit
    Note over A,PDP: Which service asks is open
    A->>C: resolve bindings that<br/>name an interface
    C-->>A: objects to pin
    A->>RS: release vN,<br/>bindings pinned
    A->>S: make vN current
    opt the release<br/>has a task
        S->>PM: run the<br/>release task
        PM-->>S: task succeeded
        Note over S,PM: A failed task<br/>stops the release
    end
    S->>PM: start vN instances
    PM-->>S: instances ready
    PM->>LS: availability<br/>leases
    R->>R: move traffic<br/>to vN
    Note over R: How the router<br/>learns is open
    Note over C: As vN goes live,<br/>its exports are<br/>registered
    S->>PM: stop notices<br/>to old instances
    PM->>LS: withdraw<br/>their leases
```

**Notes**

- **Step 1.** Code reaches the realm by `git push` to the edge, or the builder fetches a commit from the codebase's host ([0026](../decisions/0026-realm-as-cloud-provider.md), rule 12).
- **Steps 2–5.** The builder runs buildpacks (Buildpack API 0.12) in a sandbox under the POSIX personality, with network grants only to the declared package registries or a realm mirror. Each build is immutable, and carries an SBOM and SLSA 1.2 provenance signed with the builder's workload identity ([0026](../decisions/0026-realm-as-cloud-provider.md), rules 2 and 3). The SBOM is CycloneDX, ASPIS's one SBOM format. That settles the format that [0026](../decisions/0026-realm-as-cloud-provider.md), rule 3 left open ([0038](../decisions/0038-reproducible-builds-and-provenance.md), rule 2).
- **Steps 6–7.** A deploy runs a build only if its provenance verifies and meets the deploy's Cedar policy, which may require a particular builder or SLSA build level ([0026](../decisions/0026-realm-as-cloud-provider.md), rule 4). That rule doesn't say which service asks for the decision, so the diagram marks it open. Each platform service asks its node's PDP for its decisions (rule 1), and the diagram draws the App API doing so.
- **Steps 8–11.** Every new build creates a release, numbered per deploy ([0026](../decisions/0026-realm-as-cloud-provider.md), rule 2). A binding that names an interface is resolved through the catalog when the release is created, and the release pins the object it resolved to ([0027](../decisions/0027-applications-extend-the-system.md), rule 9). The release store holds immutable builds and releases ([the twelve-factor note](twelve-factor-apps.md#52-containers)). The App API then makes the release current, as in [the twelve-factor note's flow](twelve-factor-apps.md#71-deploying-a-change).
- **Steps 12–13.** If the release has a task, it runs to completion as a one-off process before the release goes live. If the task fails, the release stops there ([0026](../decisions/0026-realm-as-cloud-provider.md), rule 4).
- **Steps 14–19.** New instances start, they report ready, the router moves traffic to them, and the old instances receive stop notices ([0026](../decisions/0026-realm-as-cloud-provider.md), rule 4). A stop notice carries a deadline, 30 seconds by default ([0025](../decisions/0025-twelve-factor-app-contract.md), rule 9). A process manager registers an availability lease when an instance becomes ready, and withdraws it when the instance stops ([0028](../decisions/0028-discovery-and-realm-catalog.md), rule 5).
- **Exports.** When a release goes live, the platform registers the interfaces, types and published objects its manifest exports in the catalog, for the deploy ([0027](../decisions/0027-applications-extend-the-system.md), rule 6).
- **Open.**
  - How the router learns which instances are ready. [The twelve-factor note](twelve-factor-apps.md#71-deploying-a-change) has the scheduler tell it, but availability leases ([0028](../decisions/0028-discovery-and-realm-catalog.md), rule 5) could serve instead.
  - Which platform service registers the exports, and at which step of the rollout.
  - Where the control plane keeps desired state, and how that state is replicated ([0026](../decisions/0026-realm-as-cloud-provider.md), Consequences; [the twelve-factor note](twelve-factor-apps.md#9-open-questions)).

## 10. Finding a provider, binding and watching

A client finds a provider through its node's catalog replica, binds to it, and then watches the catalog for changes ([0028](../decisions/0028-discovery-and-realm-catalog.md), rules 6–8). The example asks for the default provider of a database interface, as in [the discovery note's example](extensibility-and-discovery.md#6-example-a-relational-database-added-later).

```mermaid
---
config:
  sequence:
    messageAlign: left
    boxMargin: 16
---
sequenceDiagram
    autonumber
    participant C as Client
    participant CR as Catalog replica
    participant PDP as Node PDP
    participant LS as Location service
    participant M as Object manager
    C->>CR: default provider of<br/>org.example.sql.database/1
    Note over C,CR: The query interface is open
    CR->>PDP: discover,<br/>in one batch
    PDP-->>CR: decisions
    CR-->>C: object ID, publisher,<br/>epoch, sequence S
    C->>LS: resolve the ID's<br/>deploy authority
    LS-->>C: ready instances
    Note over C,LS: Who asks, and how, is open
    C->>M: bind, as in<br/>flows 4 and 5
    M->>M: verify, ask its<br/>node's PDP
    M-->>C: version, and<br/>capability or session
    C->>CR: watch from S
    loop every later change
        CR-->>C: change, with its<br/>sequence number
        Note over C,CR: How quickly changes<br/>must arrive is open
    end
```

**Notes**

- **Step 1.** A query can select by ID, name, publisher, type or attribute, or by interface and minimum version under the DCE rule ([0028](../decisions/0028-discovery-and-realm-catalog.md), rule 7). The catalog lists default providers ([0028](../decisions/0028-discovery-and-realm-catalog.md), rule 2), which a realm administrator sets. The administrator can also mount the provider at a system name such as `//<realm>/sys/sql` ([0027](../decisions/0027-applications-extend-the-system.md), rule 8), and mounts are name-service bindings ([the POSIX note](posix-compatibility.md#44-pathnames)).
- **Steps 2–3.** Seeing an entry is the Cedar action `discover`, and the catalog asks its node's PDP in batches. By default, interfaces and types are visible to every principal in the realm, and published objects follow their publisher's and the realm's policy ([0028](../decisions/0028-discovery-and-realm-catalog.md), rule 8).
- **Step 4.** The replica answers locally, also during a partition, and marks each answer with the epoch it reflects ([0028](../decisions/0028-discovery-and-realm-catalog.md), rule 6). Every entry names its publisher (rule 2), and results arrive a page at a time, with a sequence number to watch from (rule 7).
- **Steps 5–6.** Objects an application creates are minted under its deploy's authority, and the location service resolves that authority to the deploy's ready instances ([0027](../decisions/0027-applications-extend-the-system.md), rule 5). Which instances serve an entry is leased soft state, outside the tree ([0028](../decisions/0028-discovery-and-realm-catalog.md), rule 5). As in flow 5, no decision says which component asks the location service.
- **Steps 7–9.** Binding always uses the ID, so a look-alike name can't capture it ([0027](../decisions/0027-applications-extend-the-system.md), rule 7). The bind follows [flow 4](#4-binding-to-an-object-on-the-same-node) or [flow 5](#5-binding-and-calling-across-nodes), and still fails closed if the node's tree is too stale ([0028](../decisions/0028-discovery-and-realm-catalog.md), rule 6).
- **Steps 10–11.** The client listed at S and watches from S, so it misses no change and sees none twice. Local watchers are woken through eventcounts, and remote watchers receive a stream over RPC. Each change has a 64-bit sequence number: a registration when its epoch is signed, and an availability change when its lease starts or ends ([0028](../decisions/0028-discovery-and-realm-catalog.md), rule 6).
- **Open.**
  - The catalog's query interface: fixed kinds of query, or selectors composed as an IDL value. A query is never a string in a query language ([0013](../decisions/0013-abnf-for-protocols-and-calls.md), rule 7; [the discovery note](extensibility-and-discovery.md#8-open-questions)).
  - How quickly changes must reach replicas and watchers ([0028](../decisions/0028-discovery-and-realm-catalog.md), rule 6).
  - The location service's architecture and replication, and its protocol for deploy authorities ([0027](../decisions/0027-applications-extend-the-system.md), Consequences; [0028](../decisions/0028-discovery-and-realm-catalog.md), Consequences).

## 11. A fault that needs memory

A fault takes each page it needs from the job responsible. When that job has none free, the kernel asks the job's memory server for more, on the faulting thread's behalf, and waits for nothing ([0058](../decisions/0058-jobs-and-budgets.md), rule 6). This flow follows two threads of one job J through the three answers: memory lent, memory freed by eviction at a limit, and a refusal.

```mermaid
---
config:
  sequence:
    messageAlign: left
    boxMargin: 16
---
sequenceDiagram
    autonumber
    participant T1 as Thread 1
    participant T2 as Thread 2
    participant FH as Fault handler
    participant K as Kernel
    participant MS as Memory server
    participant P as Pager
    T1->>K: page fault on a page<br/>of J's object
    Note over K: J has no free page
    K->>MS: one-way memory request<br/>(aspis.kernel.memory_request/1)
    T2->>K: page fault, also<br/>paid by J
    Note over T2,K: Thread 2 joins the<br/>request, and sends nothing
    alt below every limit
        MS->>K: lend pages to J,<br/>through job memory
        MS->>K: answer: lent
        K-->>T1: repeat the access
        K-->>T2: repeat the access
    else J, or an ancestor, at its limit
        MS->>P: evict J's least<br/>recently used pages
        P->>K: clean pages first, then<br/>dirty ones written back
        MS->>K: answer: freed
        K-->>T1: repeat the access
        K-->>T2: repeat the access
    else nothing can be evicted
        MS->>K: answer: refused
        K->>FH: memory fault for each<br/>thread, at limit or refused
    end
```

**Notes**

- **Steps 1–2.** A fault takes its pages from the paying job: the object's job for a frame and its page tracking, and the address space's for page tables ([0058](../decisions/0058-jobs-and-budgets.md), rule 6). When that job has no free page, the kernel sends a one-way memory request of `aspis.kernel.memory_request/1` to the job's memory endpoint. Thread 1 carries it, queued as a sender that donates no scheduling context, so the memory server runs on its own and the kernel waits for nothing ([0047](../decisions/0047-the-kernel-follows-sel4.md), rule 4). The badge names the job, and the body the pages needed, what they are for, and the job whose limit binds, if any ([Memory requests and reclaim](kernel-specification.md#memory-requests-and-reclaim)).
- **Step 3.** A job has at most one request out. A later fault paid by the same job joins it and sends nothing, so the memory server is never flooded ([K51](kernel-specification.md#k51-memory-waits-on-the-fault-path)).
- **Steps 4–7.** Below every limit, the memory server lends J pages from the pool, through the job-memory capability it holds to each job it lends to, which lends, takes back, reads accounts, lists pieces and answers memory requests, and nothing else; on the root job it also gives whole free RAM originals to the kernel's store ([0058](../decisions/0058-jobs-and-budgets.md), rules 4 and 9; [0074](../decisions/0074-the-memory-server.md), rule 3). Its answer names the request's sequence number, so a late answer never resolves a later request. Each waiting thread repeats its access, and finds a free page.
- **Steps 8–12.** At a limit, or when reclaim from other jobs found too little, the memory server lends nothing more. It has the pagers of J's own objects evict J's least recently used pages: clean pages first, then dirty pages written back under its deadline ([0058](../decisions/0058-jobs-and-budgets.md), rule 6). Evicting a job's own pages for its own fault takes nothing from its reservation, so a reader that touches a cache's pages can't make the cache's faults fail while the cache has pages it can evict.
- **Steps 13–14.** Only when nothing can be evicted does the memory server refuse. Each waiting thread takes a typed memory fault, marked "at limit" or "refused", which its fault handler or runtime can act on. Nothing kills the job ([0058](../decisions/0058-jobs-and-budgets.md), rules 6 and 7; [0056](../decisions/0056-faults-and-page-fetch-deadlines.md), rule 3).
- **Every wait ends.** The mapping's fetch timeout bounds the wait for memory, and a cancel ends it at once: the thread takes a memory fault, marked timed out or canceled, and a request the memory server hasn't received passes to the next waiting thread or is withdrawn ([0056](../decisions/0056-faults-and-page-fetch-deadlines.md), rule 4). Ending J, or unsetting its memory endpoint, ends the request, and its waiters repeat their access ([Ending a job](kernel-specification.md#ending-a-job)).
- **Settled since.** C16 built the kernel's half of this flow. The memory server is `programs/memory-server` (C83), and the boot test runs this flow with it. The root server answers in its place for a job that isn't registered there ([kernel specification](kernel-specification.md#memory-requests-and-reclaim)).
- **The memory server's policy and interface** are settled too, by [0074](../decisions/0074-the-memory-server.md).
  - The memory server's policy. Pagers register for reclaim with a per-job registration capability, and the memory server asks them to evict, clean or dirty, with a deadline. The request, `evict`, is one-way, so no pager holds the memory server up, and a pager says `done` when it has finished (rule 7). The diagram leaves `done` out. Pagers order their own evictions, by a second-chance sweep over Query's accessed bits (rule 8). Under an ancestor's limit, jobs lose pages in proportion to their excess above their reservations, least recently used first within a job (rule 9). These answer [K54](kernel-specification.md#k54-reclaim-at-a-limit) and [K55](kernel-specification.md#k55-reclaim-under-an-ancestors-limit).
  - `aspis.memory/1`, which a runtime calls when an explicit call fails with "no memory": `pages`, `piece`, `release`, `info`, `pressure` and `registration` (rule 4). The memory server has two endpoints, one for the kernel and managers and one for what jobs send, and each registered job has a badge on each (rule 5). So a job that floods the second holds up no memory request of this flow.
- **The tuning values,** such as the reclaim bound and the pager's deadline, are boot-manifest settings, which C83 measured on QEMU ([0074](../decisions/0074-the-memory-server.md), rule 10). Open: their values on the Raspberry Pi 4.

## 12. Shutting down a node

An orderly shutdown or reboot, from the request to the firmware call. It runs in phases, in reverse boot order, so that managers commit while storage still serves, storage finishes before the drivers stop, and secrets are zeroed before the power goes ([0081](../decisions/0081-shutdown-reboot-and-power.md), rules 1 to 4). C72 has built the kernel's part, steps 10 to 15 with the call in step 9, the order of the phases, and the root server's threads that take the request and run them. In a production image the IP server, the time service, the name service, the storage server, `bootfb`, the boot disk's driver, the PCIe driver and the entropy service each take their part, and the power key's driver asks for the shutdown. In its `stop` the storage server (C22) draws a new seed from the entropy service. A node without a store has no storage server that runs, and nobody is asked for one.

```mermaid
---
config:
  sequence:
    messageAlign: left
    boxMargin: 16
---
sequenceDiagram
    autonumber
    participant RQ as Requester
    participant RS as Root server
    participant W as Workloads
    participant SV as Other servers
    participant SS as Storage servers
    participant ES as Entropy and<br/>key services
    participant DR as Drivers
    participant K as Kernel
    participant FW as Firmware (PSCI)
    RQ->>RS: shutdown(kind, reason,<br/>within_ms) on aspis.root/1
    Note over RQ,RS: Only the holders the boot<br/>manifest names hold<br/>aspis.root/1
    RS->>RS: announce: suspend the<br/>thread that starts entries,<br/>and log the request
    RS->>W: stop the workloads
    RS->>SV: stop() on aspis.lifecycle/1,<br/>last in the manifest first
    SV->>SS: a manager commits<br/>what it has to keep
    RS->>SS: stop(): finish the request<br/>under way, rewrite the<br/>seed, take a checkpoint,<br/>flush the device's caches
    Note over RS,ES: Storage commits nothing that no manager<br/>asked for. It draws the new seed from<br/>the entropy service, which stops later
    RS->>DR: stop DMA,<br/>disable MSIs
    RS->>ES: zero the generators'<br/>state and keys, then<br/>their jobs are ended
    Note over RS: A server that misses<br/>its phase's deadline<br/>is logged. Each other<br/>job is only stopped
    Note over RQ,RS: Until here, a second press<br/>of the power key goes<br/>straight to the power<br/>object, and skips the rest
    RS->>K: system_off or system_reset<br/>on the power object
    K->>K: mask interrupts
    K->>K: SGI 2 to the<br/>other cores
    K->>FW: CPU_OFF, from<br/>each other core
    K->>K: log the reason,<br/>drain the UART
    K->>FW: SYSTEM_OFF or<br/>SYSTEM_RESET
    opt It returns
        K->>K: halt, with<br/>a log line
    end
```

**Notes**

- **Step 1.** A shutdown is asked of the root server with `shutdown(kind, reason, within_ms)` on `aspis.root/1`, where the kind is off or reset, and `within_ms`, which may be left out, is the most time it may take. An answer means that it has begun. The first request wins, and a later one is told that a shutdown is under way. The root server gives `aspis.root/1` only to the holders its boot manifest names. In M3 they are the power-key driver, which QEMU's `system_powerdown` triggers, and in test builds the test harness. The driver has a method of its own, `pressed(at)`: it says that the key was pressed, and when, and the root server decides what that means. It says each press once, and repeats nothing if the call fails. A test build's boot monitor is part of the root server, and starts the same path directly. The root server's own supervision asks too, when it escalates to a reboot. Holding the capability is the whole authority. **A person asks the node manager** instead, which holds the capability, and asks the PDP about the person first (C39a, in test images so far; [0107](../decisions/0107-the-node-manager.md)). The reason is then `operator`, and the node manager's log says who it was ([0081](../decisions/0081-shutdown-reboot-and-power.md), rule 3; [0073](../decisions/0073-the-root-server-and-the-boot-manifest.md), rules 6 and 11; [0082](../decisions/0082-supervision-of-system-servers.md), rule 1; [0018](../decisions/0018-cedar-policy-language.md), rule 5).
- **Steps 2–8.** The root server runs the phases in order, each with a deadline that the boot manifest sets. Within a phase it goes through the entries in the reverse of the manifest's order ([0081](../decisions/0081-shutdown-reboot-and-power.md), rule 4).
  - All of it takes 240 s at the most, as a rule a few seconds.
  - If the watchdog is armed, it arms it so that the reset comes 30 s after the longest that the shutdown may take. Hardware that can't count so far it arms again before the steps, never past that end. From then on nobody pets it, so a shutdown that hangs ends in a reset (C73; [0082](../decisions/0082-supervision-of-system-servers.md), rule 7).
  - It suspends the thread that starts and restarts entries, announces the shutdown, and stops the workloads (steps 2 and 3). In M3 these are test programs. In test images the process manager is one too, and its shells end with it (C49a).
  - It stops the servers that no later phase uses, in M3 the name service and `bootfb`, and in M4 the IP server, the time service, the network server and, once production has them, the key service, and Display SVG with the drivers of keyboards and pointers too. One that would lose something by its end is asked first, through `aspis.lifecycle/1`'s `stop`, whose deadline is the call's own. A manager with changes to keep commits them there, while storage still serves (steps 4 and 5).
  - It asks each storage server once: to finish the request under way, to rewrite the persisted seed, and to take a checkpoint and flush the device's caches, so that the next mount has nothing to replay (step 6; [0076](../decisions/0076-the-entropy-service.md), rule 11). Storage writes back and commits nothing that no manager committed, since that could make half of an update durable ([0077](../decisions/0077-the-object-store-and-the-storage-servers.md), rule 3).
  - Drivers stop DMA (direct memory access) and disable MSIs (message-signaled interrupts) (step 7). The PCIe driver does it for every function: it turns off bus mastering, MSI-X and memory decoding, and reads back whether they are off.
  - The entropy service zeroes its generators' state and keys, and gives nothing more in this boot. The key service, which is a client of storage, has cleared its keys in step 4. Only test images have it so far (C25). Then the root server ends the job of every entry that may hold secrets, whether it answered or not, so that the kernel clears its memory (step 8). After that it clears the pages with keys, as far as the node has them: the one with the disk's key, and then the one with the genesis slot's key, which only an image with the key service has ([0097](../decisions/0097-a-nodes-keys-and-disk-are-sealed-under-a-passphrase.md), rule 8). Every other job is only stopped.
  - A request's `within_ms` shortens the steps up to 6 alone. The memory server has no phase: it serves the others' memory, and the power call ends it.
- **A second press of the power key.** While a shutdown runs, it turns the power off right away, a reboot too: the root server goes to step 9 at once, and asks, stops and clears nothing more. What no manager committed is lost, the seed isn't rewritten, secrets stay in RAM, the pages with keys among them, and the disk stays consistent, as at a power cut. The root server hears it because one of its threads serves `aspis.root/1` while another runs the phases, and because the driver calls above every other entry that may call there ([0081](../decisions/0081-shutdown-reboot-and-power.md), rule 3 and Consequences).
- **Step 9.** Before a reset of a node whose boot stub handed over a page with the disk's key, the root server's last line says that the node starts again only when somebody types its passphrase ([0097](../decisions/0097-a-nodes-keys-and-disk-are-sealed-under-a-passphrase.md), rule 9). The root server holds the power object, `aspis.kernel.power/1`, which can't be copied, so every request goes through step 1 ([0081](../decisions/0081-shutdown-reboot-and-power.md), rule 1).
- **Steps 10–15.** The kernel masks interrupts, stops the other cores with SGI 2 (software-generated interrupt 2, the panic stop's), and has each call PSCI's `CPU_OFF` (PSCI is Arm's Power State Coordination Interface). A core whose `CPU_OFF` fails parks with every exception masked. The kernel logs the reason in the log ring, drains the UART (the serial port), and calls `SYSTEM_OFF` or `SYSTEM_RESET`. If that call returns, it halts, with a log line. If a core panics meanwhile, the panic comes first, so its report isn't cut short ([kernel specification](kernel-specification.md#starting-secondary-cores), "Reset and power-off"). A reset is a cold reset ([0081](../decisions/0081-shutdown-reboot-and-power.md), rule 2; [0052](../decisions/0052-smp-bring-up-and-the-kernel-lock.md), rule 1).
- **Not orderly.** A kernel panic, a watchdog reset or a power cut skips every phase. A node whose watchdog is armed resets after a kernel panic, since nothing pets the watchdog then, and the persistent panic region keeps the report if the reset keeps its RAM, as QEMU's does. The next boot's root server logs it and clears it. A node that restarts itself so 3 times in a row before a boot settles, or 10 times within a day of each boot, doesn't do it again, and waits for a person, who can still turn it off in order with the power key. Storage then relies on its crash consistency, and the seed was already rewritten after it was read at boot ([0081](../decisions/0081-shutdown-reboot-and-power.md), Consequences; [0082](../decisions/0082-supervision-of-system-servers.md), rules 7 and 8).
- **Open.**
  - The phases' default times on CI's runner. C72 measured them in QEMU on the development machine ([0081](../decisions/0081-shutdown-reboot-and-power.md), Consequences).
  - Whether the Raspberry Pi 4 needs a warm reset to keep its RAM (MH).
  - When production has a node manager, through which a person can shut a node down ([0081](../decisions/0081-shutdown-reboot-and-power.md), Consequences).

## 13. A first and a later start with a passphrase

A node's disk is encrypted, and the boot stub asks for the passphrase that opens it at each start ([0097](../decisions/0097-a-nodes-keys-and-disk-are-sealed-under-a-passphrase.md)). From the same passphrase the stub makes the key of the genesis slot, for the key service. **That service opens and seals the slot with it,** so whoever has only the disk has no key of the node ([0086](../decisions/0086-key-records-and-the-key-service.md), rule 6). Nobody outside ASPIS has reviewed that seal yet, and somebody has to before ASPIS SR 1.0. This flow is part of [section 1](#1-boot-to-the-entropy-gate): steps 1 to 11 come after that section's step 6, once the root server is placed, step 12 is its steps 9 and 11, and steps 13 to 22 come after its gate. A node without a store partition has none of it: the stub asks nobody. Production images have no key service so far, so there the second page and all that is drawn for the key service are missing.

```mermaid
---
config:
  sequence:
    messageAlign: left
    boxMargin: 16
---
sequenceDiagram
    autonumber
    actor P as Person
    participant FW as UEFI firmware
    participant ST as Boot stub
    participant RS as Root server
    participant KS as Key service
    participant ES as Entropy service
    participant SS as Storage server
    participant D as Disk
    ST->>ST: allocate a page for<br/>the disk's key, and one<br/>for the slot's key
    ST->>D: through the firmware: find the<br/>store partition, read its<br/>root records
    alt First start: the partition is empty
        ST->>P: This disk is new.<br/>Choose a passphrase
        P->>ST: the new passphrase, twice
        ST->>FW: EFI_RNG_PROTOCOL
        FW-->>ST: a salt and a step
        ST->>ST: Argon2id: a wrapping<br/>key, into the page<br/>with salt, cost and step.<br/>The slot's key,<br/>into the second page
    else Later start: a volume with a lock
        ST->>P: Type this node's<br/>passphrase to start it
        P->>ST: the passphrase, until it is right
        ST->>ST: Argon2id, then open<br/>the lock: the volume's<br/>key, into the page.<br/>The slot's key,<br/>into the second page
    end
    ST->>ST: clear the stack<br/>and the registers
    ST->>RS: enter the kernel, which hands<br/>on the pages and never reads them
    RS->>SS: after the gate: start,<br/>with the page
    alt First start
        SS->>ES: random numbers
        ES-->>SS: a key for the volume,<br/>its UUID, a nonce
        SS->>D: format, with the key<br/>locked in the root record
        SS->>SS: mark the key in the page<br/>as there, clear the<br/>wrapping key
    else Later start, or a restart of the server
        SS->>D: mount, with the<br/>key in the page
    end
    RS->>KS: once storage is ready:<br/>start, with the second<br/>page, to read only
    KS->>KS: copy the slot's key,<br/>and unmap the page
    alt First start: the slot is empty
        KS->>SS: a new identity, in a slot<br/>sealed under that key
    else Later start, or a restart of the service
        SS-->>KS: the sealed slot, which<br/>opens with that key
    end
    Note over RS,SS: Each run of a server gets its page again,<br/>so a restart asks nobody
    Note over P,D: An orderly shutdown
    RS->>KS: stop
    RS->>SS: stop
    RS->>RS: end both jobs, then<br/>write zeros over<br/>each page
```

**Notes**

- **Steps 1 and 2.** The stub makes the second page only if the initial image has an executable named `key-service` too. It looks only if the initial image has an executable named `storage-server`. It reads through the storage server's own libraries and writes nothing. The other cases are in [0097](../decisions/0097-a-nodes-keys-and-disk-are-sealed-under-a-passphrase.md), rule 2: two store partitions, a lock that it doesn't know or a store partition that can't be read stop the start, and the reason stays on the screen until somebody presses Enter. Without a store partition, or with one that holds something else, the boot goes on without a key. Then the node runs without storage in the first case, and in the second the storage server fails, so that somebody looks at the disk.
- **Steps 3 to 7.** The salt and the step are public, and only have to be unique, so they needn't wait for the gate ([0021](../decisions/0021-entropy-before-keys.md), rule 3). The stub makes no key for the disk. The prompt says that everything is lost if the passphrase is forgotten ([A forgotten passphrase](a-forgotten-passphrase.md)). **On a node that has run before, this prompt means that something is wrong with the disk.** Turn the node off, and don't type a passphrase.
- **Steps 8 to 10.** There is no limit on tries. Without a keyboard and a serial line, most firmware lets the stub wait here all the same. The prompt says what to do if no `*` shows.
- **Steps 7 and 10.** The slot's key is SHA3-256 of a label, what Argon2id made of the passphrase, and the step of the lock. So each lock has another one. The stub doesn't look at what is in the slot, and either both pages are filled or neither is handed on.
- **Step 12.** The boot information's record 14 has the addresses of both pages. The kernel makes each a memory object, the first in the root server's slot 38 and the second in slot 39, outside its direct map and mapped non-cacheable ([0041](../decisions/0041-boot-abi.md), rules 3 and 4; [0048](../decisions/0048-kernel-memory-and-address-spaces.md), rule 2).
- **Steps 13 and 19.** Only the manifest's entry for the storage server gets the first page, and only the one for the key service the second ([0073](../decisions/0073-the-root-server-and-the-boot-manifest.md), rules 5 and 8). The key service is a client of storage, so without a store it isn't started.
- **Steps 14 to 17.** The volume's key is a long-lived key, and is drawn under [0021](../decisions/0021-entropy-before-keys.md), rule 5's conditions. The boot test's runs without an entropy service take it from a value that the test knows, in a test build alone. The page says that it has a key only once the volume is there, so a power cut or a restart in the middle is safe ([the object store](object-store.md#the-start-with-a-key)). Every start of the server also draws a prefix for the numbers that name each encryption, which the diagram leaves out.
- **Steps 20 to 22.** The key service maps its page for one read, before it asks anybody for anything, and keeps one copy of the key until it forgets the slot. [Section 2](#2-first-boot-genesis-identity-and-enrollment) shows how it makes a new identity. The storage server carries the sealed slot and can't open it. **If the slot doesn't open,** or is one in the open that an earlier test build wrote, the service writes nothing, makes no new identity and gives no key. The node stays up, and the log says what is wrong and what helps ([0086](../decisions/0086-key-records-and-the-key-service.md), rule 2).
- **Steps 23 to 25.** The key service clears its keys in its `stop`, the slot's key among them, while storage still serves. The two jobs are ended only after every server was asked and the devices are quiet ([section 12](#12-shutting-down-a-node)). Then the root server clears the storage server's page and the key service's, reads the zeros back, and logs for each that it is cleared ([0081](../decisions/0081-shutdown-reboot-and-power.md), rule 4). **A panic, a watchdog, a power cut and a second press of the power key clear nothing.** Whatever restarts the node, the next start waits for a person.
- **Open.**
  - A change of the passphrase, which writes a new lock and a newly sealed slot at once (C25; [0097](../decisions/0097-a-nodes-keys-and-disk-are-sealed-under-a-passphrase.md), "What isn't built").
  - How a machine with a security chip could start by itself one day. Until then every real node asks for its passphrase at each start ([D172](design-backlog.md#m4-a-founding-node-with-an-identity)).

## 14. A logout ends every program of the login

Whoever logs out leaves no program behind, whatever it was doing ([0106](../decisions/0106-dm-pads-and-keys.md), rule 16, and [0113](../decisions/0113-the-process-manager-and-a-logins-programs.md), rule 9, both proposed). This flow begins with two shells in two pads, one of which hangs, and ends with the next person's first shell. It runs in test images alone so far (C49a).

```mermaid
---
config:
  sequence:
    messageAlign: left
    boxMargin: 16
---
sequenceDiagram
    autonumber
    actor P as Person
    participant DM as dm
    participant M as Managers
    participant P1 as Process manager,<br/>first thread
    participant P2 as Process manager,<br/>second thread
    participant K as Kernel
    participant S as Shells
    P->>DM: lo, or F12 and "Log out"
    DM->>M: close the sessions that were<br/>lent, and all that was<br/>opened through them
    DM->>DM: wipe the pads, and<br/>make a new number<br/>for the next login
    DM->>P: dm's own pad
    Note over P,DM: dm has waited for nobody
    DM-)P1: an eventcount advances
    P1->>DM: wishes() on<br/>aspis.pad.programs/1
    DM-->>P1: another login's number, or none
    P1->>K: stop the login's job
    K->>S: no thread runs any more,<br/>also one that hangs or loops
    P1->>DM: ended(), for each program:<br/>its place is free
    P1-)P2: the jobs to end
    par The memory is cleared
        P2->>K: end each program's job,<br/>then the login's
        K->>K: clear the memory
        P2-)P1: the login's rooms are back
    and The next person logs in
        P->>DM: name and passphrase
        DM->>DM: the first pad<br/>wants a shell
        P1->>DM: place(login, place, run)
        DM-->>P1: a bind capability for a pad
        P1->>S: a job for the login, and in it<br/>a new shell, in a free room
        S->>DM: bind aspis.pad/1
    end
```

**Notes**

- **Step 1.** The command `lo`, or the choice after F12, which works also while a program loops.
- **Step 2.** dm closes each copy that it lent to a shell. What the shell opened on it, or on a copy that it made of it, ends there and then ([0066](../decisions/0066-capability-parameters-and-server-streams.md), rule 5). Then dm closes the person's own sessions.
- **Steps 3 and 4.** What was typed, written and copied is wiped before the pad shows. On a developer's Mac the pad was there 19 to 265 ms after the last key.
- **Steps 5 to 7.** dm only rings a bell, so a process manager that is late or has ended delays nobody. The number tells even a late one that there was a logout. If it was asking a program that hangs just then, it hears of it up to 150 ms later.
- **Steps 8 and 9.** A stopped job runs nothing. No program is asked first, so none can refuse or delay it. A change that a command had sent may or may not have happened.
- **Step 10.** dm gives the place to the next program only now, when the last one can't run any more.
- **Steps 11 to 14.** Ending a job clears its memory in the time of whoever ends it ([0058](../decisions/0058-jobs-and-budgets.md)). So a thread of its own does that, with 8% of a core. Nothing was left after 1 to 213 ms, on the same Mac.
- **Steps 15 to 20.** One login has at most four of the five rooms, so the next one finds a free one. The other rooms are there as soon as they are cleared.
- **If the process manager ends in the middle,** the root server ends the job for programs, and with it every program, old and new ([0113](../decisions/0113-the-process-manager-and-a-logins-programs.md), rule 12). The boot test `programs-restart` does that.
- **Open.** A crashed program's memory isn't copied. Once it is, its job has to be kept until then (C85; rule 15).
