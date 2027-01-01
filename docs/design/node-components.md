<!-- SPDX-FileCopyrightText: 2026-2027 Nicole Roy -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# Inside a node

*2026-11-24, updated 2027-01-02. C4's third level for one node: the components that run on each machine in a realm. The realm-level view is [Inside a realm](realm-containers.md); the kernel box is opened up in [Inside the kernel](kernel-components.md). Drawn with the C4 model ([ADR 0024](../decisions/0024-diagrams-mermaid-and-c4.md)). For M3 it also follows [0071](../decisions/0071-the-call-runtime.md) to [0082](../decisions/0082-supervision-of-system-servers.md).*

A node is one machine or virtual machine running ASPIS: the kernel at EL1 and the user-space servers above it. The kernel holds capabilities, memory and threads and does little else; drivers, storage, networking, cryptography, policy and the user interface all run in user space ([0002](../decisions/0002-capability-security-model.md), [0004](../decisions/0004-network-transparency-and-failure.md), [0009](../decisions/0009-text-as-graphics-console.md)). Every component reaches the kernel through the kernel interface library mapped into its process ([0014](../decisions/0014-versioned-object-apis.md), rule 6), so the views don't draw an edge from every component to the kernel.

1. [Overview](#1-overview)
2. [Boot-time core](#2-boot-time-core)
3. [The POSIX personality](#3-the-posix-personality)
4. [Graphics and the console](#4-graphics-and-the-console)
5. [The cores](#5-the-cores)

## 1. Overview

This view shows a node's components in four layers: what people and programs touch; the servers that bind, decide and connect; the core servers; and the base. The later sections zoom in on the boot-time core, the POSIX personality and the graphics stack.

```mermaid
---
config:
  c4:
    c4ShapeMargin: 80
    component_bg_color: "#2F6DB5"
    component_border_color: "#245A96"
    component_db_bg_color: "#2F6DB5"
    component_db_border_color: "#245A96"
    external_component_bg_color: "#6E6E6E"
    external_component_border_color: "#5A5A5A"
    external_container_bg_color: "#6E6E6E"
    external_container_border_color: "#5A5A5A"
---
C4Component
    title Inside a node: overview
    Person(users, "Users", "Work at dm")
    Container_Ext(peers, "Other nodes", "", "Same or federated realms")
    Container_Ext(realm, "Realm services", "", "Scheduler, registry, CAs, authorization, catalog")
    Container_Boundary(node, "ASPIS node") {
        Component(ui, "Display SVG and dm", "User space", "Display server, windows, pads")
        Component(posix, "POSIX personality", "User space", "libc, processes, terminals, sockets")
        Component(pm, "Process manager", "Workloads", "Jobs, identity, lifecycle")
        Component(pdp, "Node PDP and replicas", "Cedar", "Decisions; tree and catalog replicas")
        Component(managers, "Name service and managers", "Objects", "Bind, resolve, enumerate")
        Component(net, "Network server", "RPC over QUIC", "Proxy endpoints, secure channel")
        Component(keys, "Entropy and key services", "HMAC_DRBG, composite keys", "The gate, DRBG, keys")
        Component(store, "Object store and pagers", "Storage", "Persist and page objects")
        Component(ipserver, "IP server", "UDP on IPv6 and IPv4", "Owns the network card")
        Component(root, "Root server", "First process", "Starts servers, hands out capabilities")
        Component(kernel, "Kernel", "EL1", "Capabilities, IPC, memory, scheduling")
        Component(drivers, "Drivers", "User space", "Storage, NIC, RNG, display, input")
        Component(devmgr, "Device manager", "User space", "Reads the device tree, picks drivers")
        Component(mem, "Memory server", "Node's pool", "Lends memory, drives reclaim")
        Component(time, "Time service", "User space", "The date, and how sure it is")
        Component(nodemgr, "Node manager", "People's commands", "Date, network, servers, log, shutdown")
    }
    Rel(users, ui, "Work at")
    BiRel(peers, net, "ASPIS RPC")
    Rel(realm, pm, "Starts instances")
    Rel(posix, managers, "Binds, files")
    Rel(net, ipserver, "Datagrams")
    Rel(ipserver, drivers, "Frames")
    Rel(managers, pdp, "Decisions")
    Rel(managers, store, "Pages")
    Rel(kernel, store, "Page faults")
    Rel(kernel, drivers, "Interrupts")
    Rel(kernel, root, "Starts")
    Rel(root, keys, "Starts entropy first")
    Rel(kernel, mem, "Requests")
    Rel(devmgr, root, "Drivers to start")
    Rel(drivers, time, "Clock readings")
    Rel(nodemgr, time, "Date and clock")
    UpdateRelStyle(users, ui, $offsetX="6", $offsetY="-40")
    UpdateRelStyle(peers, net, $offsetX="-40")
    UpdateRelStyle(realm, pm, $offsetY="-40")
    UpdateRelStyle(posix, managers, $offsetX="8")
    UpdateRelStyle(managers, pdp, $offsetX="-26", $offsetY="-16")
    UpdateRelStyle(managers, store, $offsetX="8")
    UpdateRelStyle(kernel, store, $offsetX="8")
    UpdateRelStyle(kernel, root, $offsetX="-16", $offsetY="-16")
    UpdateRelStyle(root, keys, $offsetX="8")
    UpdateRelStyle(kernel, mem, $offsetX="8")
    UpdateRelStyle(kernel, drivers, $offsetX="-26", $offsetY="-16")
    UpdateRelStyle(net, ipserver, $offsetX="8")
    UpdateRelStyle(ipserver, drivers, $offsetX="8")
    UpdateRelStyle(devmgr, root, $offsetX="8")
    UpdateRelStyle(drivers, time, $offsetX="8")
    UpdateLayoutConfig($c4ShapeInRow="3", $c4BoundaryInRow="1")
```

| Component | What it does | Decisions |
|---|---|---|
| Display SVG and dm | Display SVG keeps each client's SVG document as a retained tree, composites the documents and presents frames through a display driver, one server per display. dm, its privileged client, owns the screen's root document, places windows, routes focus and hosts pads. It is also the console. [Section 4](#4-graphics-and-the-console) zooms in | [0010](../decisions/0010-svg-core-primitive.md), rule 6; [0011](../decisions/0011-dm-window-system.md), rules 1, 3 and 5 |
| POSIX personality | libc in each POSIX process, the POSIX process server, the TTY server and the network stack server, all in user space: the kernel gains no POSIX-specific features. The personality also runs the SPIFFE Workload Endpoint server, for unmodified software. Each node runs one POSIX instance by default. [Section 3](#3-the-posix-personality) zooms in | [0012](../decisions/0012-posix-compatibility-layer.md), rules 1 and 3; [0022](../decisions/0022-spiffe-and-wimse-workload-identity.md), rule 8 |
| Process manager | Starts the instances that the realm's scheduler places on the node, each in a kernel job with memory and CPU budgets. Delivers each instance's environment, bindings, scratch area, workload identity and lifecycle events ([the twelve-factor design note](twelve-factor-apps.md#52-containers)). Attests workloads from the program object and the service principal, never from a process ID, and registers ready instances with the location service as leases | [0022](../decisions/0022-spiffe-and-wimse-workload-identity.md), rule 7; [0025](../decisions/0025-twelve-factor-app-contract.md), rules 4–12; [0026](../decisions/0026-realm-as-cloud-provider.md), rule 5; [0028](../decisions/0028-discovery-and-realm-catalog.md), rule 5 |
| IP server | Owns the network card's session: IPv6 addresses, neighbors, routes and UDP. A client gets one flow, which is a port and the addresses that it may use, by a bind grant. It holds no session keys, so a fault in packet parsing can't reach them. It runs on QEMU (C75). Its clients are the network server, and `network-time`, which asks public time servers, and whose TCP segments it carries too (C34c). It has IPv6 alone so far. C89 adds IPv4 (rule 19) | [0089](../decisions/0089-node-networking.md), rules 1 to 3 |
| Network server | Holds proxy endpoints for remote objects, so raw capabilities never leave the node. Carries ASPIS RPC over TLS 1.3 on QUIC, with node certificates on both sides. It asks the authorization tree about each peer's certificates and node, and closes the connection when they are revoked. [0093](../decisions/0093-the-secure-rpc-transport.md), says how, and has one connection for each pair of nodes. Every production image has the program (C29), and starts it on a node with two cores or more. On QEMU a node and another one call each other's managers. In production it waits: a node gets its certificate and other nodes' names with C36, and no manager there takes calls from other nodes yet. Every request carries an ID and a deadline. Also fetches remote pages for pagers | [0002](../decisions/0002-capability-security-model.md), rule 5; [0004](../decisions/0004-network-transparency-and-failure.md), rules 3 and 5; [0005](../decisions/0005-single-level-store.md), rule 2; [0020](../decisions/0020-realm-certificate-authority.md), rules 3 and 7 |
| Name service and managers | Every interaction with an object goes through one of its interfaces, served by its manager: its type manager, or the name service for directories. A bind is a call of `aspis.bind/1` on a badged bind capability, and asks for action groups. A client binds with a token and a proof of possession; the manager verifies them once, asks the node PDP (policy decision point) and returns a kernel capability, or a session to a remote client. Before the node's first PDP runs, a client binds instead with a bind grant that the root server handed it, and the manager authorizes by the grant's badge. Managers also answer discovery and enumeration, and end a session when a new root revokes a policy that decided it. The name service resolves names to object IDs ([the POSIX design note](posix-compatibility.md#44-pathnames)). Each node runs one, for the directories stored on it. The client resolves a path: each manager resolves as far as it owns and returns a continuation. The name service starts once the entropy gate is open, before the IP server, and stores nothing in a production image yet (C23b). In test images there is also one that stores its directories and checks people: it asks the PDP about each directory on a path, and tells it where each one is (C39a). The boot goes on without it if it isn't ready in time, and no entry waits for it | [0002](../decisions/0002-capability-security-model.md), rule 3; [0014](../decisions/0014-versioned-object-apis.md), rules 1, 4 and 5; [0015](../decisions/0015-jwt-tokens-and-oidc-identity.md), rule 1; [0019](../decisions/0019-authzen-decision-protocol.md), rules 1 and 8; [0028](../decisions/0028-discovery-and-realm-catalog.md), rule 1; [0072](../decisions/0072-the-bind-interface-and-bootstrap-binding.md), rules 1, 3 and 4; [0078](../decisions/0078-the-realm-namespace-and-path-resolution.md), rules 3, 4 and 6; [0079](../decisions/0079-base-discovery-and-enumeration.md) |
| Node PDP and replicas | The node PDP runs Cedar against the node replica of the authorization tree, so decisions are local and keep working during a partition, within the staleness bound. Managers reach it over local IPC, through a kernel capability. It is an active server with a share of its own, 8 ms in 20, and reads the tree from the authorization service into its own memory. On the founding node that service is a program beside the others, `programs/authz-server` (C30a; [0091](../decisions/0091-the-authorization-service-and-signed-roots.md)), which boot tests alone have so far. In those named `chain` and `login` the PDP reads its tree from it, and in the others from a stand-in. In those named `login` the realm's provider runs beside both, `programs/provider` (C38a; [0099](../decisions/0099-the-token-profile-and-login.md)), and there the PDP is critical, since no program can bind for a person without it. It is ready before it has a tree, and answers nobody until then. Built (C32, December 2026) and run in boot tests. No production manifest has it yet. The node replica follows the realm's signed roots. The catalog replica answers lookups locally and wakes local watchers | [0016](../decisions/0016-authorization-sparse-merkle-tree.md), rule 5; [0018](../decisions/0018-cedar-policy-language.md), rule 5; [0019](../decisions/0019-authzen-decision-protocol.md), rules 3 and 6; [0092](../decisions/0092-the-node-pdp-and-the-policy-service.md), rules 2 and 12; [0091](../decisions/0091-the-authorization-service-and-signed-roots.md), rules 11 and 13; [0028](../decisions/0028-discovery-and-realm-catalog.md), rules 3 and 6 |
| Entropy and key services | The entropy service holds the node's root DRBG, the only source of randomness for ASPIS code, and gives no random output until it has 384 bits of credited min-entropy. Until then it refuses each request for output at once, with the eventcount to wait on, and the caller's runtime, `aspis-random`, waits. Cryptography runs outside the kernel, in the key service, the network server and the storage servers, which encrypt their own volumes. On first boot the key service mints the node's genesis key, and so its UUID ([the entropy design note](entropy-and-first-keys.md#3-where-the-first-keys-and-certificates-are-minted)). [Section 2](#2-boot-time-core) shows how they start | [0001](../decisions/0001-object-identifiers.md), rule 3; [0003](../decisions/0003-hybrid-post-quantum-cryptography.md), rule 6; [0021](../decisions/0021-entropy-before-keys.md), rules 1, 2 and 5; [0076](../decisions/0076-the-entropy-service.md), rule 4 |
| Object store and pagers | Storage servers bring up the node's storage at boot, after the entropy gate. One storage server per volume is the store and the pager of every object on it, and type managers are its clients. A process maps an object through a capability; the kernel forwards a page fault on it to the object's pager, in user space, which supplies the page from local storage or, through the network server, from a remote node. A storage server encrypts every block of its volume. A page that can't be fetched by its deadline becomes a typed fault. A node without a disk, or without a store partition, starts without a storage server ([0097](../decisions/0097-a-nodes-keys-and-disk-are-sealed-under-a-passphrase.md), rule 2) | [0004](../decisions/0004-network-transparency-and-failure.md), rule 4; [0005](../decisions/0005-single-level-store.md), rules 1 and 2; [0006](../decisions/0006-uefi-boot-image.md), rule 2; [0073](../decisions/0073-the-root-server-and-the-boot-manifest.md), rule 4; [0077](../decisions/0077-the-object-store-and-the-storage-servers.md), rule 1 |
| Drivers | Run in user space, and reach device memory and interrupts only through capabilities. The root server starts each one as a manifest entry, when the device manager asks. They drive the devices of QEMU `virt` and the Pi 4, such as virtio devices, the RNG sources, the display and QEMU's real-time clock. The kernel programs the SMMUv3 (Arm's System Memory Management Unit, version 3). A driver maps memory for its device's DMA (direct memory access) through a device capability, and the kernel pins the pages, so drivers never see physical addresses where an IOMMU (input-output memory management unit) exists. QEMU's SMMUv3 covers only PCIe (Peripheral Component Interconnect Express) devices such as virtio-pci ([QEMU `virt`](https://www.qemu.org/docs/master/system/arm/virt.html)), so ASPIS's QEMU configurations put every virtio device on PCIe, each with `iommu_platform=on` so that its DMA goes through the SMMUv3; the Pi 4 probably has no IOMMU | [0002](../decisions/0002-capability-security-model.md), rule 1; [0007](../decisions/0007-initial-hardware-targets.md), rules 1 and 2, and Consequences; [0009](../decisions/0009-text-as-graphics-console.md), Context and rule 4; [0021](../decisions/0021-entropy-before-keys.md), rule 12; [0036](../decisions/0036-qemu-configuration-and-test-builds.md), rule 2; [0075](../decisions/0075-the-device-manager-the-smmuv3-and-dma.md), rules 2–4, 6 and 8 |
| Device manager | Started by the root server, after the memory server. It reads the device tree, read-only, beyond what the kernel reads, finds the devices and decides which driver serves each. It spawns nothing: it asks the root server, through `aspis.device_authority/1`, to start a driver's manifest entry, give the driver's job its device pieces and make its interrupt handlers. The PCIe driver reports each function to it, and it asks for that function's driver | [0075](../decisions/0075-the-device-manager-the-smmuv3-and-dma.md), rule 1; [0073](../decisions/0073-the-root-server-and-the-boot-manifest.md), rules 5–7 |
| Root server | The first user process, which the boot stub places from the initial image's `root-server` entry and the kernel starts ([0041](../decisions/0041-boot-abi.md), rule 3; [kernel specification K80](kernel-specification.md#k80-loading-the-root-servers-image)). It starts the entries of the boot manifest in order: the entropy service first, then the memory server, then the other servers the node needs at boot. It spawns only manifest entries until the process manager runs. It hands out the boot-time capabilities along the manifest's routes, with bind grants: until the first PDP runs, they are the only authority on the node. [Section 2](#2-boot-time-core) zooms in | [0006](../decisions/0006-uefi-boot-image.md), rule 2; [0018](../decisions/0018-cedar-policy-language.md), rule 5; [0021](../decisions/0021-entropy-before-keys.md), rule 1; [0073](../decisions/0073-the-root-server-and-the-boot-manifest.md), rules 1, 3–5 and 7 |
| Memory server | Holds the node's pool of pages and of root-job untyped memory, which it splits into power-of-two pieces and reuses itself, and lends it to jobs above their reservations when the kernel's memory requests or runtimes ask, through a job-memory capability to each job. Frees memory before it refuses: under a limit, it asks the pagers registered with it to evict. The root server starts it second | [0058](../decisions/0058-jobs-and-budgets.md), rules 4, 6 and 7; [0074](../decisions/0074-the-memory-server.md), rules 4, 7 and 9 |
| Time service | Says what the date is, and how sure the node is of it, or that it has none. A driver reads the hardware clock and hands in what it says, and nothing is believed until somebody has vouched for the clock or for a time: a person, or public time servers, which `network-time` asks (C34c). Everything on a node starts without a date, and only what needs one is refused. It runs on QEMU (C34a). A production node keeps no date over a restart until it has a UUID (C25). The storage server that would keep it is there | [0088](../decisions/0088-time-on-a-node-and-between-nodes.md), rules 2, 3, 5, 8 and 11; [0051](../decisions/0051-scheduling-timers-and-deadlines.md), rule 6 |
| Node manager | The one server through which a person asks something of a node, or does something with it: the date and the clock, the network, the servers, the kernel's log, and the shutdown. It holds the sessions with the time service, the IP server and the root server, and the right to read the log ring. No person gets any of them. It checks each person at the node PDP, and its log says who set the clock or turned the node off. It has 5% of core 1, and a node goes on without it. The view draws one of its sessions, the time service's. Only test images have it so far (C39a) | [0107](../decisions/0107-the-node-manager.md); [0099](../decisions/0099-the-token-profile-and-login.md), rules 24 to 28; [0073](../decisions/0073-the-root-server-and-the-boot-manifest.md), rules 5 and 6 |
| Kernel | Runs at EL1 and uses capabilities only, with seL4 as the reference model. It holds no policy, never parses tokens, does no cryptography and knows nothing about the network. [Inside the kernel](kernel-components.md) shows its parts | [0002](../decisions/0002-capability-security-model.md), rule 1 and Consequences; [0003](../decisions/0003-hybrid-post-quantum-cryptography.md), rule 6; [0004](../decisions/0004-network-transparency-and-failure.md), rule 5; [0006](../decisions/0006-uefi-boot-image.md), rule 4; [0015](../decisions/0015-jwt-tokens-and-oidc-identity.md), rule 1 |

**Open**

- **Where the name service runs.** `/` is a POSIX instance's root, the node's root by default, and `//` is the network root ([0012](../decisions/0012-posix-compatibility-layer.md), rule 5; [the POSIX design note](posix-compatibility.md#44-pathnames)). The question was whether the name service runs on each node, in each instance or once for the realm. Decided: [0078](../decisions/0078-the-realm-namespace-and-path-resolution.md), rule 3. Each node runs one name service, a node service, for the directories stored on it, and realm directories are presented by the realm services that own their data.
- **The driver model and device discovery.** Decided for QEMU ([design backlog, D43](design-backlog.md#m3-node-user-space-and-the-entropy-gate)). A driver gets its interrupts as handler capabilities that advance eventcounts, with MSI (message-signaled interrupts) managed by the kernel ([0055](../decisions/0055-interrupt-objects.md), rules 1 to 4), and its MMIO (memory-mapped I/O) as device untyped memory, mapped through device memory objects ([0048](../decisions/0048-kernel-memory-and-address-spaces.md), rule 1; [0057](../decisions/0057-memory-objects-and-the-pager-protocol.md), rule 1). [0075](../decisions/0075-the-device-manager-the-smmuv3-and-dma.md) settles the rest. A device manager reads the device tree ([0007](../decisions/0007-initial-hardware-targets.md), rule 3) and asks the root server to start drivers (rule 1). The kernel programs the SMMUv3, and DMA and a translated device's MSI go through a device capability (rules 2 to 4). Rule 6 lists QEMU's drivers of M3, and the clock's of M4. Still open: the Pi 4's list, with C63 and MH.
- **The root server's interface**, and which servers it starts once the boot-time core is up ([0006](../decisions/0006-uefi-boot-image.md), rule 2; [0018](../decisions/0018-cedar-policy-language.md), rule 5). Decided: [0073](../decisions/0073-the-root-server-and-the-boot-manifest.md). It serves `aspis.manager/1`, `aspis.root/1`, `aspis.status/1` and `aspis.device_authority/1` (rule 6), and starts its boot manifest's entries in order (rules 3 and 4).
- **Two network servers.** The network server carries ASPIS RPC ([0004](../decisions/0004-network-transparency-and-failure.md), rule 5; [0020](../decisions/0020-realm-certificate-authority.md), rule 3). The POSIX personality's network stack server provides TCP/IP behind the sockets API ([0012](../decisions/0012-posix-compatibility-layer.md), rule 1; [the POSIX design note](posix-compatibility.md#3-proposed-architecture)). Whether they share NIC drivers and an IP stack is open. [0089](../decisions/0089-node-networking.md) gives the card and the IP and UDP stack to a third server, the IP server, whose client the network server is.
- **A tunnel server is planned** between the two (C90). It lets a node behind an address translator reach the realm through a hub, and be reached, and holds the tunnel's keys. It serves the network server alone, through the IP server's own interface. Nothing is trusted because it came through the tunnel ([0102](../decisions/0102-a-tunnel-to-the-realm.md), rules 1 and 3; [note](reaching-the-realm.md)).

## 2. Boot-time core

This view shows what exists before anything else on a node, in the order it starts. GRUB loads `aspis.efi`, whose boot stub enters the kernel; the kernel starts the root server, and the root server starts the entropy service first ([0006](../decisions/0006-uefi-boot-image.md), rules 1–4; [0021](../decisions/0021-entropy-before-keys.md), rule 1). The entropy service gives no random output until its gate opens, and the boot order is fixed: the entropy service and the RNG drivers start before the key service, the network server and anything that mints IDs ([0021](../decisions/0021-entropy-before-keys.md), rule 2 and Consequences). [0073](../decisions/0073-the-root-server-and-the-boot-manifest.md), rule 4 fixes M3's order: the entropy service, the memory server, the device manager, the PCIe driver and then the RNG drivers, and `bootfb`; then, after the gate, the block driver, storage and the name service. Then come C34a's time service, which needs no gate, and the driver of the hardware clock ([0088](../decisions/0088-time-on-a-node-and-between-nodes.md)). C75's IP server starts after all of these, after the gate and once the network card's driver is ready ([0089](../decisions/0089-node-networking.md)), and C29's network server last ([0093](../decisions/0093-the-secure-rpc-transport.md)), but on a node with one core, which leaves it out. The key service (C25) comes after storage, in the boot test's images alone so far.

```mermaid
---
config:
  c4:
    c4ShapeMargin: 80
    component_bg_color: "#2F6DB5"
    component_border_color: "#245A96"
    component_db_bg_color: "#2F6DB5"
    component_db_border_color: "#245A96"
    external_component_bg_color: "#6E6E6E"
    external_component_border_color: "#5A5A5A"
    external_container_bg_color: "#6E6E6E"
    external_container_border_color: "#5A5A5A"
---
C4Component
    title Inside a node: the boot-time core
    Component(stub, "Boot stub", "In aspis.efi", "Runs under UEFI boot services")
    System_Ext(fw, "Firmware and GRUB", "UEFI, GRUB arm64-efi")
    Container_Boundary(node, "ASPIS node") {
        Component(kernel, "Kernel", "EL1", "Early console, capabilities")
        Component(root, "Root server", "First process", "Starts the manifest's entries")
        ComponentDb(initfs, "Initial image", "initfs.img", "Root server, manifest, core servers")
        Component(mem, "Memory server", "Started second", "Node's memory pool")
        Component(entropy, "Entropy service", "Started first", "The gate, root DRBG")
        Component(devmgr, "Device manager", "Started third", "Reads the device tree")
        Component(bootfb, "bootfb", "Display driver", "Holds the boot framebuffer")
        Component(rng, "RNG drivers", "virtio-rng, Pi 4 SoC", "Samples for health tests")
        Component(pcie, "PCIe driver", "Configuration space", "Filtered PCI sessions")
        Component(keys, "Key service", "M4, composite keys", "Genesis and operational keys")
        Component(net, "Network server", "M4, RPC over QUIC", "Secure channel")
        Component(ipserver, "IP server", "M4, UDP on IPv6", "Owns the network card")
        Component(store, "Storage servers", "After the gate", "Block driver, store, seed")
        Component(time, "Time service", "M4, no gate needed", "The date, from the clock's driver")
        Component(nettime, "network-time", "M4, after the gate", "Asks public time servers")
    }
    Rel(fw, stub, "Loads")
    Rel(stub, kernel, "Boot information")
    Rel(kernel, root, "Starts")
    Rel(root, initfs, "Reads")
    Rel(root, entropy, "Starts first")
    Rel(root, mem, "Starts second")
    Rel(root, devmgr, "Starts third")
    Rel(pcie, devmgr, "Reports functions")
    Rel(pcie, rng, "PCI session")
    Rel(rng, entropy, "Samples")
    Rel(root, bootfb, "Framebuffer")
    Rel(entropy, keys, "After the gate")
    Rel(keys, net, "Operational key")
    Rel(net, ipserver, "Datagrams")
    Rel(pcie, ipserver, "Network driver")
    Rel(time, store, "Record")
    Rel(nettime, time, "Time")
    Rel(nettime, ipserver, "Packets")
    UpdateRelStyle(fw, stub, $offsetX="-17", $offsetY="-16")
    UpdateRelStyle(stub, kernel, $offsetY="-40")
    UpdateRelStyle(kernel, root, $offsetX="-16", $offsetY="-16")
    UpdateRelStyle(root, initfs, $offsetX="-18", $offsetY="-16")
    UpdateRelStyle(root, entropy, $offsetX="8")
    UpdateRelStyle(root, mem, $offsetX="-90")
    UpdateRelStyle(root, bootfb, $offsetX="-60")
    UpdateRelStyle(rng, entropy, $offsetX="8")
    UpdateRelStyle(pcie, devmgr, $offsetX="8")
    UpdateRelStyle(pcie, rng, $offsetY="-16")
    UpdateRelStyle(entropy, keys, $offsetX="-150", $offsetY="90")
    UpdateRelStyle(keys, net, $offsetX="-42", $offsetY="-16")
    UpdateRelStyle(net, ipserver, $offsetX="-26", $offsetY="-16")
    UpdateRelStyle(pcie, ipserver, $offsetX="8")
    UpdateRelStyle(time, store, $offsetX="-16", $offsetY="-16")
    UpdateRelStyle(nettime, time, $offsetX="-14", $offsetY="-16")
    UpdateRelStyle(nettime, ipserver, $offsetX="8")
    UpdateLayoutConfig($c4ShapeInRow="3", $c4BoundaryInRow="1")
```

| Component | What it does | Decisions |
|---|---|---|
| Boot stub | Rust code inside `aspis.efi`, a PE32+ image built for `aarch64-unknown-uefi` that carries the kernel's ELF in a `.kernel` section. GRUB's `linux` command loads it from an ESP slot, such as `/aspis/a/aspis.efi`; `chainloader` and direct firmware boot work too. It reads the command line and collects the memory map, the device tree, ACPI tables or both, the initial image, a linear framebuffer and, where the firmware offers one, a seed from `EFI_RNG_PROTOCOL`. It checks the initial image against a SHA-512 digest embedded in the signed `aspis.efi`, refuses one that doesn't match, and measures it into PCR 9 where a TPM exists. It uses the firmware's random numbers only for its own needs. If the image has a storage server, it asks for the disk's passphrase, at the firmware's keyboard and the serial line, and hands on what the disk is opened with in one page. It places and relocates the kernel, passes what it collected as tagged boot-information records, with the seed bytes it hasn't used in a page of their own, exits boot services and enters the kernel at EL1 with the MMU off. No UEFI runtime service is called after that | [0006](../decisions/0006-uefi-boot-image.md), rules 1, 3 and 4; [0009](../decisions/0009-text-as-graphics-console.md), rule 2; [0021](../decisions/0021-entropy-before-keys.md), rule 3; [0035](../decisions/0035-toolchain-image-linkage-and-esp-layout.md), rules 2, 3 and 6; [0039](../decisions/0039-no-uefi-runtime-services.md), rule 1; [0040](../decisions/0040-the-stub-checks-the-initial-image.md), rules 1–3; [0041](../decisions/0041-boot-abi.md), rules 1–4 and 6; [0097](../decisions/0097-a-nodes-keys-and-disk-are-sealed-under-a-passphrase.md), rules 1 to 7 |
| Kernel | Draws its console, text as graphics, on the boot framebuffer from the first message, and also writes it to the serial UART and the log ring. Reading the log ring needs a capability, which the kernel gives only to the root server. Starts the root server from the initial image ([the entropy design note](entropy-and-first-keys.md#3-where-the-first-keys-and-certificates-are-minted)). It uses no randomness: it never reads the seed's page, hands it to the root server, which passes it unread to the entropy service, and keeps no copy. A fault in a root-server thread that no handler takes panics the kernel, since the root server holds originals nothing else can recover | [0009](../decisions/0009-text-as-graphics-console.md), rules 1 and 3; [0021](../decisions/0021-entropy-before-keys.md), rules 1 and 3; [0041](../decisions/0041-boot-abi.md), rule 4; [0042](../decisions/0042-log-ring-and-panic-path.md), rules 1 and 5; [0076](../decisions/0076-the-entropy-service.md), rule 1; [0082](../decisions/0082-supervision-of-system-servers.md), rule 6 |
| Root server | The first user process. Starts the boot manifest's entries in order, each once the one before reports ready or a named condition holds: the entropy service first, then the memory server, the device manager, the PCIe driver and then the RNG drivers, and `bootfb`; after the gate, the block driver, storage and the name service. Holds the node's memory pool until the memory server starts, and then moves the pool's free RAM originals into the memory server's keep capability node. Keeps every original it can't recover, and hands out narrowed copies along the manifest's routes, with a bind grant for each manager an entry may bind to: until the first PDP runs, they are the only authority on the node. It asks the manager for each grant while it boots, at the priority of the manager's endpoint, and waits for the answer. Holds the only capability to the kernel's power object, which can't be copied. Serves `aspis.manager/1` to the processes it starts, `aspis.root/1` to the holders its manifest names, who may ask it for a shutdown or say that the power key was pressed, and `aspis.device_authority/1` to the device manager. Keeps the page with the disk's key and gives it to each run of the storage server. In an image with the key service it does the same with the page that has the genesis slot's key, which that service may only read. It clears both at a shutdown. Runs an orderly shutdown on a thread of its own, which has no share of the processor before. Restarts a server that dies, or reboots the node, by the entry's restart class, for as many boots in a row as two counts allow, and pets the watchdog while it can keep the node going | [0006](../decisions/0006-uefi-boot-image.md), rule 2; [0009](../decisions/0009-text-as-graphics-console.md), rule 4; [0018](../decisions/0018-cedar-policy-language.md), rule 5; [0021](../decisions/0021-entropy-before-keys.md), rule 1; [0072](../decisions/0072-the-bind-interface-and-bootstrap-binding.md), rule 4; [0073](../decisions/0073-the-root-server-and-the-boot-manifest.md), rules 3–6; [0081](../decisions/0081-shutdown-reboot-and-power.md), rules 1 and 3; [0082](../decisions/0082-supervision-of-system-servers.md), rules 1, 2 and 7; [0097](../decisions/0097-a-nodes-keys-and-disk-are-sealed-under-a-passphrase.md), rules 6 and 8 |
| Initial image | `initfs.img`, which GRUB serves as the initrd; under `chainloader` or direct boot the stub finds it at the path in the `initfs` argument, or beside `aspis.efi` in its slot. It uses an ASPIS format: each entry is page-aligned and has its own SHA-512 digest, and one entry is the boot manifest, an IDL-defined record that `cargo xtask` builds from a typed Rust table. It carries everything the root server starts before storage is up: the root server and the boot manifest, the entropy service and the RNG drivers, the memory server, the device manager, `bootfb`, the key service, the drivers that storage and networking need, and the storage servers and the network server. The drivers are the PCIe driver, the virtio drivers on the virtio-pci library, the power-key driver and the watchdog driver. No SMMUv3 driver: the kernel programs the SMMUv3. Executables are static ELF programs, mapped in place. Like every boot or disk image, it holds no genesis key, no CA key and no credited seed | [0006](../decisions/0006-uefi-boot-image.md), rules 1–3; [0021](../decisions/0021-entropy-before-keys.md), rule 11; [0037](../decisions/0037-initial-image-format-and-contents.md), rules 1 and 3–6; [0041](../decisions/0041-boot-abi.md), rule 6; [0073](../decisions/0073-the-root-server-and-the-boot-manifest.md), rule 1; [0075](../decisions/0075-the-device-manager-the-smmuv3-and-dma.md), rules 2 and 6 |
| Entropy service | Holds the node's root DRBG, HMAC_DRBG with SHA-512 at security strength 256, and is the only source of randomness for ASPIS code. It gives no random output until the DRBG has been instantiated with at least 384 bits of credited min-entropy: the gate. The service itself never waits. Until the gate opens it accepts source input and binds, and refuses each request for output at once, naming the eventcount to wait on; the caller's runtime, `aspis-random`, waits there. It reads `RNDRRS` itself, where the CPU has FEAT_RNG, and CPU timing jitter, in a thread of its own that submits as a driver does. After the gate, ordinary output pauses only after a detected restore, resume or VM (virtual machine) generation change, until a full reseed. In an orderly shutdown it clears its generator, and gives nothing more. It maps the seed's page, absorbs the seed, zeroes the page and deletes its capability. Conditioned hardware sources are credited at a stated 1 bit per octet, the firmware's seed at 0, and jitter at 0 on QEMU. Before the gate only reserved IDs are used, and per-boot processes stay unnamed until the node's ID allocator has a durable block | [0021](../decisions/0021-entropy-before-keys.md), rules 1–4 and 8; [0050](../decisions/0050-ids-for-kernel-objects.md), rule 6; [0073](../decisions/0073-the-root-server-and-the-boot-manifest.md), rule 9; [0076](../decisions/0076-the-entropy-service.md), rules 1, 2, 4 and 10 |
| Memory server | Holds the node's pool of pages and pieces: the root job's memory that no child's reservation holds. Its pieces are root-job untyped memory, which it splits into power-of-two pieces and reuses with its own allocator, as seL4's user-level allocators do; the kernel never reuses a returned piece ([0058](../decisions/0058-jobs-and-budgets.md), rule 4; C83). Holds a job-memory capability to each job it lends to, which lends, takes back, reads accounts, lists pieces and answers memory requests, and nothing else; the one on the root job also gives whole free RAM originals to the kernel's store. Answers the kernel's one-way memory requests on one endpoint and runtimes' `aspis.memory/1` calls on another, so a job that floods the second delays no page fault, lending pages, or untyped pieces for objects, to jobs above their reservations, within their limits. Frees memory before it refuses, and never takes memory within a reservation: pagers register with it for reclaim, and under an ancestor's limit jobs lose pages in proportion to their excess above their reservations. When the pool's free pages fall below a low watermark, it gives the kernel's store one whole free RAM original, before any reclaim. Starts second, right after the entropy service, from the initial image. In M3 its death reboots the node, since it holds the pool's RAM originals. Built in C83, as `programs/memory-server`. The root server registers each entry's job with it, and answers memory requests itself for a job that isn't registered | [0058](../decisions/0058-jobs-and-budgets.md), rules 4, 6 and 7; [0037](../decisions/0037-initial-image-format-and-contents.md), rule 5; [0074](../decisions/0074-the-memory-server.md), rules 2 to 5, 7 and 9; [0082](../decisions/0082-supervision-of-system-servers.md), rule 2 |
| RNG drivers | Read the hardware generators: virtio-rng, which QEMU configurations always attach, and the Pi 4's SoC generator. `RNDRRS` needs no driver: the entropy service reads it. ASPIS can't see their raw noise, so each is credited at a stated fraction once health tests modeled on SP 800-90B's, which the entropy service runs, pass on its conditioned output. CPU timing jitter is credited 0 on QEMU, and on the Pi 4 at a rate C63 measures. virtio-rng sits on the PCIe driver's session for its function. Each driver feeds `aspis.entropy.source/1`, in the loop that all sources share (`aspis_entropy::Feeder`): it samples when the service wants entropy, and for as long as the service's answer says that it wants more | [0021](../decisions/0021-entropy-before-keys.md), rules 4 and 12; [0075](../decisions/0075-the-device-manager-the-smmuv3-and-dma.md), rules 5 and 6; [0076](../decisions/0076-the-entropy-service.md), rules 2, 3 and 5 |
| bootfb | The first display driver, in user space. Holds the boot framebuffer through capabilities to its memory and to the boot framebuffer's kernel object, which the root server gives it. Built by C24. On a machine without a linear framebuffer it runs with no output. The kernel keeps drawing the console until Display SVG claims the display through `bootfb`. Serves `aspis.display/1`: a client imports its own buffer, and `bootfb` copies the damaged rectangles into the framebuffer. A second thread copies the pixels with plain loads. If the client takes its memory away, that thread faults and is started again, and the frame is lost, so a client can't stop the driver. When its client is gone and no other claims the display within 30 seconds, it paints the screen black. Hardware drivers, virtio-gpu first, later add mode setting and page flipping ([section 4](#4-graphics-and-the-console)) | [0009](../decisions/0009-text-as-graphics-console.md), rule 4; [0080](../decisions/0080-the-display-driver-interface-and-the-console-handoff.md), rules 1, 2, 4 and 5 |
| Storage servers | Core servers that bring up the node's storage, from which pagers supply the pages of mapped objects. They start after the gate, with the block driver. One storage server per volume is the store and the pager of every object on it, and encrypts every block of it. The system volume's root record holds the persisted seed, which the entropy service mixes in, uncredited, when storage starts. A storage server formats the disk's empty ASPIS partition on its first start, and draws the volume's key then. At a later start it gets the key in the page that the boot stub filled. The root server makes it a cache job for each run, beside the job that it runs in, and that pays for the pages of every object that is open. When the run ends, so do those objects, for everybody who has them mapped | [0005](../decisions/0005-single-level-store.md), rule 2; [0006](../decisions/0006-uefi-boot-image.md), rule 2; [0073](../decisions/0073-the-root-server-and-the-boot-manifest.md), rule 4; [0076](../decisions/0076-the-entropy-service.md), rule 11; [0077](../decisions/0077-the-object-store-and-the-storage-servers.md), rules 1, 4, 9 and 10; [0097](../decisions/0097-a-nodes-keys-and-disk-are-sealed-under-a-passphrase.md), rule 6 |
| Key service | Starts after the entropy service, the RNG drivers and storage. On first boot it mints the genesis key, an RSA-3072 and ML-DSA-65 composite whose hash gives the node its UUID. It does so only once a physical source has contributed to the generator, and immediately after a reseed that counts at least 256 bits from healthy physical sources alone ([0076](../decisions/0076-the-entropy-service.md), rule 7). It then mints the operational TLS key, which the genesis key certifies ([the entropy design note](entropy-and-first-keys.md#3-where-the-first-keys-and-certificates-are-minted)). It says that it is ready before it has any key, so nothing else's start waits for one, and every other service signs through it, each with a key for its one purpose ([0086](../decisions/0086-key-records-and-the-key-service.md), rules 1, 7 and 14). It asks again when entropy or storage isn't there, and goes on answering. One thread serves, and another only searches for keys, on a core of its own where there are four (rules 8 and 16). It starts again whenever storage does, since storage keeps its keys: the genesis key in the root record's slot, which the key service seals by itself, and the others in the encrypted volume (rules 3 and 6). Each of its runs gets the key that opens and seals that slot in a page from the boot stub, which it maps for one read. A slot that doesn't open stays as it is, and the node then has no identity in that boot (rule 2; [0097](../decisions/0097-a-nodes-keys-and-disk-are-sealed-under-a-passphrase.md), rule 6). If it notices that the disk was restored or copied, it makes a new identity before anything is signed ([0087](../decisions/0087-restores-copies-and-a-nodes-new-authority.md), rule 5). Built (C25): `programs/key-service`, over the logic of `crates/keys` and the seal of `crates/seal`. Only test images have it so far. There it also holds a realm's root key for one session, for the realm's ceremony, which no program holds yet ([0086](../decisions/0086-key-records-and-the-key-service.md), rule 11; C35). In QEMU the boot test shows a disk that comes back with another serial number, and a resume with a root key open. A volume without its slot, a copy of a running machine that is noticed, and a resume without a root key were tested on the host alone | [0001](../decisions/0001-object-identifiers.md), rule 3; [0003](../decisions/0003-hybrid-post-quantum-cryptography.md), rule 2; [0020](../decisions/0020-realm-certificate-authority.md), rule 4; [0021](../decisions/0021-entropy-before-keys.md), rule 5 and Consequences |
| Time service | Is ready before there is a date, so no boot waits for one. The driver of QEMU's real-time clock starts when the device manager asks, and after the service, which it calls. A thread of its own keeps the service's record on the disk: the earliest date that is still possible, and how far the clock is off. Nobody who asks for the date waits for that. So far only a test build stores the record, since a production node has no UUID yet (C25). The storage server is there (C22). With a stored record, the service starts after storage. Both restart if they fail, and neither is critical (C34a), but on a node that offers a login the service is, since the provider can't start without it. The project owner decided on 2026-12-31 that this holds in production too. So far only the boot test's tables of a login have it | [0088](../decisions/0088-time-on-a-node-and-between-nodes.md), rules 2, 5 and 8; [0075](../decisions/0075-the-device-manager-the-smmuv3-and-dma.md), rule 6; [0082](../decisions/0082-supervision-of-system-servers.md), rule 2 |
| Provider | Checks names and passphrases, and gives the realm's tokens ([a login](key-flows.md#7-logging-in-at-dm)). Only the boot test's tables of a login, `login` and `login-window` among them, have it so far. There it starts after the storage server, the key service, the authorization service, the PDP and the time service, which it calls, and with the storage server it starts again, since it maps an object of it. It is ready before it has a tree or a date. One thread serves and calls, on core 1 at priority 129, below every server that it calls. The 64 MiB in which it hashes a passphrase are reserved for it, so nobody is turned away for want of memory. It is critical, and only a node with four cores or more starts it. Built (C38a, December 2026) | [0099](../decisions/0099-the-token-profile-and-login.md), rules 15 to 23; [0073](../decisions/0073-the-root-server-and-the-boot-manifest.md), rule 2; [0082](../decisions/0082-supervision-of-system-servers.md), rule 2 |
| IP server | Starts after the PCIe driver, the gate and the network driver, since addresses need randomness. On a node with no network card it isn't started, and the boot goes on. It is ready before its network works, so no boot waits for one. It restarts if it fails, and isn't critical. The next run has the same addresses, from a page that outlives a run (C75) | [0021](../decisions/0021-entropy-before-keys.md), rule 3; [0082](../decisions/0082-supervision-of-system-servers.md), rule 2; [0089](../decisions/0089-node-networking.md), rules 4 and 9 |
| `network-time` | Asks five public servers for the time, over TLS and Network Time Security, and tells the time service what at least three of them agree on. It comes after the gate and the IP server in production's manifest, with only the network server after it, and is ready before it has asked anybody, so no boot waits for a date. It runs below every server that it calls, with 2% of a core. It restarts if it fails, isn't critical, and keeps nothing. With `servers=none` it asks nobody (C34c) | [0088](../decisions/0088-time-on-a-node-and-between-nodes.md), rule 11; [0082](../decisions/0082-supervision-of-system-servers.md), rule 2 |
| Network server | Starts right after the IP server, and not without it. So it also comes after the entropy service and the RNG drivers. It is ready before it has a certificate, a date or an address, so no boot waits for one. It restarts if it fails, and isn't critical (C29). With C36 it uses the operational key for ASPIS RPC's secure channel, TLS 1.3 over QUIC. The RPC CA certifies that key when the node enrolls. The founding node is the exception: its initial certificate is signed with its own genesis key, and it renews with the RPC CA later | [0020](../decisions/0020-realm-certificate-authority.md), rules 3 and 4; [0021](../decisions/0021-entropy-before-keys.md), Consequences; [0029](../decisions/0029-founding-node-self-signed-certificate.md), rules 1, 2 and 5; [0082](../decisions/0082-supervision-of-system-servers.md), rule 2; [0093](../decisions/0093-the-secure-rpc-transport.md), rules 12 and 15 |

### How one entry starts

The root server has six threads (C19, C20b, C72). One runs the boot: it starts the entries and calls their servers. One serves `aspis.manager/1`. One takes the kernel's messages about the entries, their faults and their memory requests. One serves `aspis.device_authority/1` to the device manager. One serves `aspis.root/1`, through which a shutdown is asked for. The last runs a shutdown, and does nothing before. The four in the middle wait for nobody, so an entry can always reach its manager, and its start always gets memory or a refusal, even while the boot thread waits for that same entry. Once an entry runs, the memory server answers for its memory (C83). A test build has a seventh thread, the boot monitor.

The sequence shows the start of an entry that is a client of a manager started before it ([0073](../decisions/0073-the-root-server-and-the-boot-manifest.md), rules 2 and 3; [0072](../decisions/0072-the-bind-interface-and-bootstrap-binding.md), rules 4 and 5; [0082](../decisions/0082-supervision-of-system-servers.md), rule 3).

```mermaid
sequenceDiagram
    participant B as Root server:<br/>the boot thread
    participant S as Root server:<br/>the manager thread
    participant K as Root server:<br/>the kernel's messages
    participant M as A manager,<br/>already ready
    participant L as Memory server
    participant E as The entry
    Note over B: Its waits are over:<br/>earlier entries, conditions,<br/>and its managers are ready
    B->>B: check the executable's digest,<br/>on the entry's first start
    B->>B: make the instance job,<br/>in the entry's service job
    B->>K: watch this run
    B->>S: issue a manager session
    opt On the client's first start
        B->>M: mint a grant, allow each interface
        M-->>B: the grant
    end
    opt A route names an offered session
        B->>M: session_dup
        M-->>B: a duplicate for this run
    end
    opt The memory server runs
        B->>L: register the instance job
        L-->>B: an endpoint for the kernel,<br/>a session for the entry
    end
    B->>E: spawn, with its sessions, grants and routes
    E->>M: bind, on the grant
    opt The entry serves others
        E->>S: announce its grant minter, offer sessions
    end
    E->>S: ready
    S->>B: it is ready
    Note over B: The next entry's turn
```

Until the process runs, only the boot thread needs its job's memory, as it writes the program's pages. So it puts the memory server's endpoint on the job after the spawn, right before the process may run, and until then the third thread answers. An entry that runs before the memory server is ready, as the entropy service will, is registered then. It has no session of `aspis.memory/1`, but its page faults are the memory server's from then on (C83; [0074](../decisions/0074-the-memory-server.md), rule 6). The memory server itself gets the node's pool before its spawn, and offers the root server the session that `register` is called on.

When the entry's process ends, the kernel's fault message reaches the third thread, which stops the instance job and tells the boot thread. If the process panicked, the boot thread logs its message, and for an entry that holds secrets (`never_debug`) only the file and the line, since a message may carry a value and the log reaches the serial port. The boot thread then has the managers end the client's sessions, closes the duplicates, ends the instance job, takes it off the memory server's list, and does what the entry's restart class says: it starts the entry again, after its backoff and within its bound, or leaves it stopped. After the end of an entry of class reboot, or of a critical one past its bound, it reboots the node in order. In a boot that may not restart the node, it starts nothing more, and what runs goes on ([0082](../decisions/0082-supervision-of-system-servers.md), rules 1 and 8).

An entry with a `liveness_ms` also ends when it hangs (C73; [0082](../decisions/0082-supervision-of-system-servers.md), rule 7). When nothing else is to do, the boot thread asks it whether it still takes calls, with `alive` on the session of `aspis.lifecycle/1` that it offered. It asks at the priority that the entry serves at, so that no client's calls hold the question up, and for 1 s at the most. A run that leaves every question of so long a time unanswered is ended, and the entry starts again as after any other end. If other work keeps coming between the questions, it is ended once they come to four times that. An entry whose runs all hang so is past its bound, however long each took. A boot that is held asks its servers too. In a production image the memory server, the entropy service, the PCIe driver, the boot disk's driver, the storage server, the name service, `bootfb`, the time service and the IP server are asked.

The root server also arms and pets the hardware watchdog, through its driver, which offers it a session of `aspis.watchdog/1`. Before each pet it has its own threads answer, so the hardware resets a node whose root server hangs. If a critical entry can't be kept running, it reboots the node in order. After 3 boots in a row that didn't settle, or 10 that weren't up for a day, it does neither any more, and the node waits for a person. Such a boot also goes on without the watchdog's driver, if that can't be kept running (rules 7 and 8). Nothing more starts in it but the device manager and the power key's driver, once each, so that a press still turns the node off in order (rule 1).

**Open**

- **The initial image's format and full contents.** [0006](../decisions/0006-uefi-boot-image.md), rule 2 names only the root server and the core servers for storage and networking, but boot also needs the entropy service, the RNG drivers, bootfb and the key service. Decided: [0037](../decisions/0037-initial-image-format-and-contents.md), rules 1 and 5. The image uses an ASPIS format, and carries everything the root server starts before storage is up. Rule 2 of 0006 is read as a minimum. Since then the memory server has joined the image, started right after the entropy service ([0058](../decisions/0058-jobs-and-budgets.md), rule 4). The kernel presents the image as a resident immutable memory object, one of its boot objects, so the root server maps executables in place ([0048](../decisions/0048-kernel-memory-and-address-spaces.md), rule 2). The manifest is an IDL-defined record ([0037](../decisions/0037-initial-image-format-and-contents.md), rule 3; [0073](../decisions/0073-the-root-server-and-the-boot-manifest.md), rule 1), and the image's drivers are now listed: the device manager joins it, with the PCIe, virtio, power-key and watchdog drivers, and no SMMUv3 driver ([0037](../decisions/0037-initial-image-format-and-contents.md), rule 5; [0075](../decisions/0075-the-device-manager-the-smmuv3-and-dma.md), rules 1, 2 and 6).
- **How the seed is handed over.** The kernel hands the stub's seed to the entropy service and keeps no copy ([0021](../decisions/0021-entropy-before-keys.md), rule 1). The root server starts the entropy service, so [the entropy design note](entropy-and-first-keys.md#3-where-the-first-keys-and-certificates-are-minted) passes the seed through the root server. Partly decided: [0041](../decisions/0041-boot-abi.md), rule 4. The stub puts the seed in a page of its own and erases every other copy, and the kernel never reads that page. The kernel hands that page to the root server as a frame it never maps ([0048](../decisions/0048-kernel-memory-and-address-spaces.md), rule 2). How the page travels from the kernel through the root server to the entropy service, and how it is erased after use, was open ([design backlog, D42](design-backlog.md#m3-node-user-space-and-the-entropy-gate)), and the diagram draws no edge for the seed. Decided: [0076](../decisions/0076-the-entropy-service.md), rule 1. The root server copies its capability to the page into the entropy service when it spawns it, deletes its own copy and never maps the page. The service maps the page, absorbs the seed, overwrites the page with zeros, unmaps it and deletes the capability.
- **The root server's design:** its interface, how it learns what to start, and which capabilities the kernel gives it ([0006](../decisions/0006-uefi-boot-image.md), rule 2; [0018](../decisions/0018-cedar-policy-language.md), rule 5; [0021](../decisions/0021-entropy-before-keys.md), rule 1). Decided: it learns what to start before storage from the boot manifest in the initial image ([0037](../decisions/0037-initial-image-format-and-contents.md), rules 3 and 5), and the kernel gives it the capability to read the log ring ([0042](../decisions/0042-log-ring-and-panic-path.md), rule 5). The kernel also gives it the boot objects, the root job, its own thread, capability space and address space, the control capabilities, the rest of usable RAM as untyped memory, but for one piece the kernel puts in the root job's store, and the MMIO ranges as device untyped memory ([0048](../decisions/0048-kernel-memory-and-address-spaces.md), rules 1 and 2). It holds the node's memory pool until it starts the memory server ([0058](../decisions/0058-jobs-and-budgets.md), rule 4), and spawns the node's servers until the process manager runs ([0060](../decisions/0060-processes-native-spawn-and-elf.md), rule 2). [0073](../decisions/0073-the-root-server-and-the-boot-manifest.md) settles the manifest's format and the rest of the design, and C19 built it ([design backlog, D40](design-backlog.md#m3-node-user-space-and-the-entropy-gate)). The manifest is an IDL record (rule 1), whose entries name their routes, bind grants, restart class and readiness condition (rule 2). The root server keeps the originals it can't recover and routes narrowed copies (rule 5), serves three interfaces (rule 6), spawns only manifest entries until the process manager runs (rule 7), and checks priorities at boot, as `cargo xtask` does at build time (rule 8).
- **Names before the gate.** Decided: before the gate only reserved IDs are used. The entropy service, the memory server and the key service take reserved IDs, as the catalog does, so they can be named from the start ([0001](../decisions/0001-object-identifiers.md), rule 7; [0021](../decisions/0021-entropy-before-keys.md), rule 3). The node object and the root directory take IDs under the node's authority once the key service reports it: right after genesis on a first boot, once the stored key is read on a later boot ([0050](../decisions/0050-ids-for-kernel-objects.md), rule 6). Their random field is 0 ([0070](../decisions/0070-the-object-id-format.md), rule 6). Per-boot processes take no well-known number, and how they and other objects made before storage are named is settled too ([D161](design-backlog.md#m3-node-user-space-and-the-entropy-gate)): [0073](../decisions/0073-the-root-server-and-the-boot-manifest.md), rule 9, with [0050](../decisions/0050-ids-for-kernel-objects.md), rule 6. Processes started before the node authority exists stay unnamed, reached by capability, and are named through their startup block's ID record once the ID allocator has a durable block. Until then, logs name each by its manifest entry and a per-boot spawn counter.

## 3. The POSIX personality

The POSIX personality lets Unix software run on ASPIS APIs, entirely in user space ([0012](../decisions/0012-posix-compatibility-layer.md), rule 1). The view follows one POSIX program's calls: to the personality's servers for processes, terminals, sockets and workload identity, and straight to native components for files, since there is no POSIX file server ([POSIX note §3](posix-compatibility.md#3-proposed-architecture)). Native programs never pass through the layer, and Rust's standard library targets ASPIS APIs directly ([0012](../decisions/0012-posix-compatibility-layer.md), rule 9). Until that port exists, native programs are `no_std` ([0035](../decisions/0035-toolchain-image-linkage-and-esp-layout.md), rule 5).

```mermaid
---
config:
  c4:
    c4ShapeMargin: 90
    component_bg_color: "#2F6DB5"
    component_border_color: "#245A96"
    component_db_bg_color: "#2F6DB5"
    component_db_border_color: "#245A96"
    external_component_bg_color: "#6E6E6E"
    external_component_border_color: "#5A5A5A"
    external_container_bg_color: "#6E6E6E"
    external_container_border_color: "#5A5A5A"
---
C4Component
    title Inside a node: the POSIX personality
    Person(user, "User", "At a pad in dm")
    Container_Boundary(node, "ASPIS node") {
        Component(pad, "dm pad", "Terminal mode", "The terminal's far end")
        Component(tty, "TTY server", "POSIX personality", "Pseudo-terminals, job control")
        Component(netstack, "Network stack server", "POSIX personality", "TCP/IP, sockets, AF_UNIX")
        Component(psrv, "POSIX process server", "One per POSIX instance", "pids, fork, exec, wait, kill")
        Component(prog, "POSIX program", "With relibc", "fd table, signals, environ")
        Component(managers, "Object managers", "Native", "Open file descriptions")
        Component(kernel, "Kernel", "General primitives", "COW clones, capability copies")
        Component(wl, "Workload Endpoint server", "SPIFFE Workload API", "SVIDs and bundles over AF_UNIX")
        Component(names, "Name service", "Native", "Resolves paths to IDs")
        Component(pm, "Process manager", "One per node", "Twelve-factor instances")
    }
    Rel(user, pad, "Types")
    Rel(pad, tty, "Terminal I/O")
    Rel(tty, prog, "fds 0–2")
    Rel(tty, psrv, "Signals")
    Rel(prog, psrv, "fork, exec, kill")
    Rel(prog, netstack, "Sockets")
    Rel(prog, managers, "Binds")
    Rel(prog, wl, "Workload API")
    Rel(prog, names, "Paths")
    Rel(psrv, kernel, "COW, caps")
    Rel(pm, wl, "Identity")
    UpdateRelStyle(user, pad, $offsetX="8")
    UpdateRelStyle(pad, tty, $offsetX="-36", $offsetY="-16")
    UpdateRelStyle(tty, prog, $offsetX="8")
    UpdateRelStyle(tty, psrv, $offsetX="-30")
    UpdateRelStyle(prog, psrv, $offsetX="-42", $offsetY="-16")
    UpdateRelStyle(prog, managers, $offsetX="-15", $offsetY="-16")
    UpdateRelStyle(prog, wl, $offsetX="8")
    UpdateRelStyle(psrv, kernel, $offsetX="8")
    UpdateLayoutConfig($c4ShapeInRow="3", $c4BoundaryInRow="1")
```

| Component | What it does | Decisions |
|---|---|---|
| POSIX program | A Unix program compiled for ASPIS, with relibc as its C library. libc keeps the descriptor table, the signal state and `environ`, built from the environment block, and runs a signal thread that delivers signals. By default it retries until the deadline, then fails with `EIO` or `ETIMEDOUT`; "hard" subtrees wait instead, and a signal can interrupt them. `getrandom`, `getentropy`, `/dev/random` and `/dev/urandom` block until the entropy gate opens, and never after, except during the pause after a detected restore, resume or VM-generation change | [0012](../decisions/0012-posix-compatibility-layer.md), rules 7 and 9; [0025](../decisions/0025-twelve-factor-app-contract.md), rule 4; [0021](../decisions/0021-entropy-before-keys.md), rule 10; [POSIX note §4.8](posix-compatibility.md#48-signals) |
| POSIX process server | One per POSIX instance, with the instance's pid space, uid/gid map and root directory. A node runs one instance by default, and each instance of a POSIX app runs in its own. It owns process groups, sessions, `wait`, signal routing and credentials. `fork` uses copy-on-write clones of memory objects and a copy of the capability table; `posix_spawn` is the fast path. uid 0 is an administrative principal limited by policy, not an all-powerful superuser | [0012](../decisions/0012-posix-compatibility-layer.md), rules 3, 4 and 6; [0025](../decisions/0025-twelve-factor-app-contract.md), rule 8; [POSIX note §3](posix-compatibility.md#3-proposed-architecture) |
| TTY server | Pseudo-terminals and the line discipline. A dm pad in terminal mode holds the manager side of each pseudo-terminal (POSIX.1-2024's term for the master side), and the program's standard streams use the subsidiary side. Job control lives here and in the process server | [0012](../decisions/0012-posix-compatibility-layer.md), rules 2 and 8; [POSIX note §4.10](posix-compatibility.md#410-terminals-and-job-control) |
| dm pad | Pads are not terminals. A program that needs a terminal gets a pad in terminal mode, which the POSIX layer provides | [0011](../decisions/0011-dm-window-system.md), rule 3 |
| Network stack server | User-space TCP/IP behind the sockets API. `AF_UNIX` with `SCM_RIGHTS` carries capabilities, and ASPIS RPC is not a socket family. Port numbers are local to each app instance. It is not the network server, which carries ASPIS RPC between nodes | [0012](../decisions/0012-posix-compatibility-layer.md), rule 1; [0025](../decisions/0025-twelve-factor-app-contract.md), rule 7; [0004](../decisions/0004-network-transparency-and-failure.md), rule 5; [POSIX note §4.20](posix-compatibility.md#420-sockets) |
| Workload Endpoint server | Serves the SPIFFE Workload API to unmodified software: gRPC on the Unix socket that `SPIFFE_ENDPOINT_SOCKET` names. It identifies each caller through the process server, and native interfaces back it. Native programs use the native workload identity interface instead | [0022](../decisions/0022-spiffe-and-wimse-workload-identity.md), rule 8; [0025](../decisions/0025-twelve-factor-app-contract.md), rules 1 and 4 |
| Name service | The manager for directories, one per node. It resolves names to object IDs: `/` is the instance's root, the node root by default, and `//` is the network root, which a process reaches only when its namespace includes it. A process's namespace is a bounded table of path prefixes in its startup block. Shared mounts are directory entries whose target another manager serves, and per-process views are the namespace table. libc resolves `..` lexically and follows symbolic links | [0002](../decisions/0002-capability-security-model.md), rule 3; [0012](../decisions/0012-posix-compatibility-layer.md), rule 5; [0078](../decisions/0078-the-realm-namespace-and-path-resolution.md), rules 3, 8–10 and 12; [POSIX note §4.4](posix-compatibility.md#44-pathnames) |
| Object managers | Each holds the open file descriptions for its objects, offset included, and a descriptor maps to one. Sharing a description means sharing the session capability that a bind returns. Managers also serve advisory locks, under leases | [0012](../decisions/0012-posix-compatibility-layer.md), rule 5; [0014](../decisions/0014-versioned-object-apis.md), rule 4; [POSIX note §4.3](posix-compatibility.md#43-file-descriptors), [§4.13](posix-compatibility.md#413-locks) |
| Kernel | Gains no POSIX-specific features. What the personality needs from it is general-purpose: copy-on-write clones of memory objects and address spaces, copying a capability table, canceling a blocked IPC wait, suspending a thread to read or write its registers, delivering faults to a user-level handler, waiting on a set of eventcounts, waiting and waking on an eventcount word in user memory, and a per-thread TLS register | [0012](../decisions/0012-posix-compatibility-layer.md), rule 1; [POSIX note §5](posix-compatibility.md#5-what-the-kernel-must-provide) |
| Process manager | Not part of the personality. The node's process manager starts each twelve-factor instance in a job and assigns its workload identity, which the Workload Endpoint server serves to unmodified software. The platform names the endpoint's socket in `SPIFFE_ENDPOINT_SOCKET` | [0022](../decisions/0022-spiffe-and-wimse-workload-identity.md), rule 7; [0025](../decisions/0025-twelve-factor-app-contract.md), rules 4, 8 and 11 |

**Open**

- How many TTY servers and network stack servers run, and whether per node or per POSIX instance. [0012](../decisions/0012-posix-compatibility-layer.md), rule 1 names one of each, and rule 3 defines an instance by its process server alone.
- Where the Workload Endpoint server runs, per node or per POSIX instance. [0022](../decisions/0022-spiffe-and-wimse-workload-identity.md), rule 8 says only that it is part of the personality, and that it identifies each caller through the POSIX process server.
- Whether the network stack server and the network server share NIC drivers and an IP stack. [0004](../decisions/0004-network-transparency-and-failure.md), rule 5 and [0012](../decisions/0012-posix-compatibility-layer.md), rule 1 define them separately. [0089](../decisions/0089-node-networking.md), rule 1 answers it for the network server: a separate IP server owns the card. Whether the POSIX network stack server uses it too stays open.
- How the POSIX layer provides the pads' terminal mode. [0011](../decisions/0011-dm-window-system.md), rule 3 says it does, and rule 6 leaves pad types to the design session.
- The executable format is decided: static, position-independent ELF64 for native and POSIX programs alike ([0060](../decisions/0060-processes-native-spawn-and-elf.md), rule 5). Dynamic linking is still open ([design backlog, D162](design-backlog.md#m6-a-console-you-can-log-in-to)).
- The [POSIX note's own open questions](posix-compatibility.md#8-open-questions), among them `fork` in multithreaded processes, cross-node pids, uid and gid mapping between federated realms, and setuid policy.

## 4. Graphics and the console

There is no character mode: from its first message, the kernel console is text drawn as graphics ([0009](../decisions/0009-text-as-graphics-console.md), rule 1). The view shows the user-space stack that takes the display over: Display SVG on the native SVG layer, its input and display drivers, and dm, which is both the window system and the console ([0010](../decisions/0010-svg-core-primitive.md), [0011](../decisions/0011-dm-window-system.md)). The handoff from the kernel is drawn below as a state diagram.

```mermaid
---
config:
  c4:
    c4ShapeMargin: 90
    component_bg_color: "#2F6DB5"
    component_border_color: "#245A96"
    component_db_bg_color: "#2F6DB5"
    component_db_border_color: "#245A96"
    external_component_bg_color: "#6E6E6E"
    external_component_border_color: "#5A5A5A"
    external_container_bg_color: "#6E6E6E"
    external_container_border_color: "#5A5A5A"
---
C4Component
    title Inside a node: graphics and the console
    Container_Ext(clients, "Client programs", "Local or on other nodes", "Own surfaces")
    Person(user, "User", "Sees and types")
    Container_Boundary(node, "ASPIS node") {
        Component(display, "Display drivers", "bootfb, virtio-gpu, Pi 4", "Frames, modes, flips")
        Component(dsvg, "Display SVG", "One per display", "Retained trees, composite, present")
        Component(dm, "dm", "Privileged Display SVG client", "Windows, focus, login")
        Component(input, "Input drivers", "User space", "Keyboard and pointer")
        Component(renderer, "SVG renderer", "Library and service", "ASPIS SVG profile")
        Component(pads, "Pads", "In dm", "Transcripts, terminal mode")
        Component(svgtm, "SVG type manager", "Native SVG layer", "SVG documents as objects")
        Component(decoders, "Decoder servers", "Isolated", "XML, images")
        Component(fonts, "Font service", "Isolated", "Reads font files, outlines")
    }
    Rel(dsvg, renderer, "Rasterizes")
    Rel(user, dm, "Works in")
    Rel(clients, dsvg, "DOM operations")
    Rel(dm, dsvg, "Root document")
    Rel(dsvg, display, "Frames")
    Rel(input, dsvg, "Events")
    Rel(dm, pads, "Hosts")
    Rel(dsvg, fonts, "Letters")
    UpdateRelStyle(dsvg, renderer, $offsetX="8")
    UpdateRelStyle(dm, dsvg, $offsetX="-40", $offsetY="-16")
    UpdateRelStyle(dsvg, display, $offsetX="-20", $offsetY="-16")
    UpdateRelStyle(dm, pads, $offsetX="8")
    UpdateLayoutConfig($c4ShapeInRow="3", $c4BoundaryInRow="1")
```

| Component | What it does | Decisions |
|---|---|---|
| dm | A privileged Display SVG client. It owns the screen's root document, places windows and routes focus, grants the capabilities to create surfaces, and draws window decorations as SVG. Themes with Cascading Style Sheets (CSS) are a goal without a date. Selection, copy and search work in every window. dm is the console: it adopts the console surface when it starts. Proposed in [0106](../decisions/0106-dm-pads-and-keys.md): how windows look, get the focus, and are moved and sized with the keys or the mouse, and dm's keys and commands. One look is built, without CSS, and the console's text can't be copied. The logic is `crates/dm`, and the program `programs/dm`, which runs on the real screen in test images alone (C46a). It is on core 2 there. It restarts and isn't critical: when it ends, all windows are gone, and the shells start again with it. People log in on its pad, with `crates/login`, and lock the screen and log out there. That pad is in relief, with ASPIS's logo ([0106](../decisions/0106-dm-pads-and-keys.md), rule 17, proposed; [0099](../decisions/0099-the-token-profile-and-login.md), rules 15 to 21) | [0011](../decisions/0011-dm-window-system.md), rules 1, 4 and 5 |
| Pads | Pads replace character terminals. A program's standard streams render as SVG text, with a transcript from process birth, and programs can add SVG fragments. A program that needs a terminal gets a pad in terminal mode from the POSIX layer ([section 3](#3-the-posix-personality)). Login happens in a dm pad. Proposed in [0106](../decisions/0106-dm-pads-and-keys.md): `aspis.pad/1`, with which a program writes lines and says what each part means, and a shell asks dm for sessions of the person who is logged in. That shell is built, `programs/shell` with its commands (C87; [0105](../decisions/0105-the-command-language.md)), and runs in test images alone. There are four of them, a fixed number until the process manager starts them. After ends in a row a shell starts later each time, and is never given up ([0082](../decisions/0082-supervision-of-system-servers.md), rule 1). Drawings and terminal mode come later | [0011](../decisions/0011-dm-window-system.md), rules 3 and 5; [0012](../decisions/0012-posix-compatibility-layer.md), rule 8 |
| Display SVG | One per display. It holds each client's document as a retained tree, composites the documents, rasterizes, and presents frames through the display driver, redrawing only what changed. It hit-tests pointer events and delivers each to the owning client. While a button is down, all of them go to the surface where it went down. Keyboard focus follows dm's policy. Decided in [0103](../decisions/0103-display-svgs-surfaces-the-focus-and-the-pad.md): a client holds one capability for each surface, only dm moves the focus, and F12 takes the keys from every program at once and hides their surfaces, until dm's pad for a passphrase is on the screen. Each client has limits on element count, path complexity, filter area, image memory and text size, and on its turns and budget of drawing. It draws the pointer and the text cursor itself, so a movement waits for no document. It is built (C45a): the logic is `crates/display-svg` and the program `programs/display-svg`, which runs in test images alone, with dm there too. It comes to production with dm's entry, once there is a login. It holds what a person types, so no debugger may read it. It restarts and isn't critical, and a node with fewer than four cores leaves it out. When it claims the display, it imports the console's text, reading it from the kernel's log ring by ring position through a capability the root server passes on | [0010](../decisions/0010-svg-core-primitive.md), rules 6, 9 and 11; [0009](../decisions/0009-text-as-graphics-console.md), rule 4; [0042](../decisions/0042-log-ring-and-panic-path.md), rule 5 and Consequences; [0103](../decisions/0103-display-svgs-surfaces-the-focus-and-the-pad.md) |
| SVG renderer | A library and service for any program, for example to render into an image object or for printing. It renders the ASPIS SVG profile of SVG 2's static rendering model. Scripting, `foreignObject` and external URLs are excluded permanently: images and other documents are referenced by object ID, which needs a capability, and a font by its family's name. CPU rasterization in pure Rust comes first, by ASPIS's own `crates/raster`, GPU acceleration later. `crates/svg` holds a document as a tree and draws only what changed. Both are built, and Display SVG uses them, in test images so far | [0010](../decisions/0010-svg-core-primitive.md), rules 2, 3, 4 and 10 |
| Text and fonts | Text stays Unicode in `<text>` elements, so any text on screen can be selected, copied, searched and read by assistive technology. It is laid out with OpenType fonts, which are read while the system runs: no font for windows is bound when it is built. What ships is Noto Sans Mono, regular and bold, with Noto Sans Math and Noto Sans Symbols behind it, under OFL-1.1, as files in the initial image. Administrators can load more, which are objects of the node's store. The kernel's glyph atlases are rasterized from Noto Sans Mono, and are for its console, and for text until the first font is there. Shaping isn't built: combined accents and text from right to left aren't right yet | [0010](../decisions/0010-svg-core-primitive.md), rule 5; [0009](../decisions/0009-text-as-graphics-console.md), rule 3; [0034](../decisions/0034-noto-fonts-under-ofl.md), rules 1 and 2; [0109](../decisions/0109-fonts-are-bound-late.md) |
| Font service | The one program that reads font files, all of which it takes for hostile (C44a). It checks every letter of a file before it uses it, and hands out outlines and widths in blocks of 32 characters. Display SVG holds each answer to limits of its own, makes the pictures of letters and keeps them, on a thread that nobody waits for: windows and the login work without this service. Its files come from the initial image, from the node's store, where it keeps the fonts that people loaded, and from the *font disk*, a small disk that it can only read. So it asks the storage server, the entropy service and that disk's driver, and the node manager asks it to load a font, in the name of an administrator. It has no right to the display, to names or to keys. It restarts and isn't critical, and a node with fewer than four cores leaves it out. It runs in test images alone: the logic is `crates/fonts`, and the program `programs/font-service` | [0010](../decisions/0010-svg-core-primitive.md), rule 11; [0109](../decisions/0109-fonts-are-bound-late.md) |
| Display drivers | Serve `aspis.display/1`, which lists outputs. A client claims an output, imports buffers from its own memory, and presents a buffer with damage rectangles. A presented buffer is busy until the driver releases it, and each output has a release eventcount and a frames-presented eventcount. Drivers allocate no buffers for clients. The first, `bootfb`, holds the boot framebuffer through a capability from the root server, copies the damaged rectangles into it by CPU, and releases each buffer at once. Hardware drivers add mode setting and page flipping, and have their device read the clients' buffers through the SMMUv3: virtio-gpu on QEMU first, then the Pi 4's display pipeline. **`virtio-gpu` is built, in test images only so far** (C48, [0108](../decisions/0108-virtio-gpu-and-the-screen-that-a-person-sees.md)), those with dm and with the login among them, whose screen has 1280 × 1024. It shows a frame whole or not at all, has sizes up to 1920 × 1200, and a layer for the pointer, so a movement needs no frame. Until the display is claimed its screen shows the kernel's console. Display SVG takes it where the machine has the device, and `bootfb` elsewhere. A driver that changes the boot framebuffer's own scan-out must retire it first | [0009](../decisions/0009-text-as-graphics-console.md), rule 4; [0042](../decisions/0042-log-ring-and-panic-path.md), rule 6; [0080](../decisions/0080-the-display-driver-interface-and-the-console-handoff.md), rules 1–5; [0108](../decisions/0108-virtio-gpu-and-the-screen-that-a-person-sees.md) |
| Input drivers | Keyboard and pointer drivers, in user space like every driver. They push HID usages to Display SVG through `aspis.input.source/1`, in numbered batches, and say when events are missing, so that no key stays down. Display SVG turns them into text and repeats, and gives F12, the attention key, and the other function keys to dm alone. The logic is in `crates/input`. The driver of virtio's keyboards, mice and tablets is built, `programs/virtio-input`, and Display SVG takes its events. Both run in test images alone, with dm there too, and come to production with dm's entry ([D163](design-backlog.md#m6-a-console-you-can-log-in-to)). Whom Display SVG hands them to is in [0103](../decisions/0103-display-svgs-surfaces-the-focus-and-the-pad.md), rules 9 to 11 | [0009](../decisions/0009-text-as-graphics-console.md), Context; [0010](../decisions/0010-svg-core-primitive.md), rule 9; [0075](../decisions/0075-the-device-manager-the-smmuv3-and-dma.md), rule 6; [0100](../decisions/0100-input-from-keyboards-and-pointers.md) |
| SVG type manager | SVG documents are a first-class object type, with IDs. Their type manager's traits cover editing a document and rendering it, and through `io` a document reads as XML | [0010](../decisions/0010-svg-core-primitive.md), rule 1; [POSIX note §4.17](posix-compatibility.md#417-typed-objects) |
| Decoder servers | XML, font and image decoders run in isolated servers, without the display server's authority. The one for fonts is the font service, above, which Display SVG calls. Which components call the others isn't decided yet | [0010](../decisions/0010-svg-core-primitive.md), rule 11 |
| Client programs | Programs on this node or another that own surfaces. They change their documents with a binary protocol of DOM operations: create, set attribute, insert, remove, set text and commit. It is defined in the IDL and carried by ASPIS RPC; XML is for import, export and storage, never the hot path. Creating a surface needs a capability that dm grants under its policy. dm makes each surface and hands on its session, and the client names its elements by numbers of its own ([0103](../decisions/0103-display-svgs-surfaces-the-focus-and-the-pad.md), rules 1 and 5) | [0010](../decisions/0010-svg-core-primitive.md), rules 7 and 8; [0011](../decisions/0011-dm-window-system.md), rule 1 |

**Console ownership.** The console passes from the kernel to Display SVG, which imports its text so that nothing on screen jumps or flickers, and then to dm ([0009](../decisions/0009-text-as-graphics-console.md), rule 4; [0011](../decisions/0011-dm-window-system.md), rule 5). `bootfb` holds the boot framebuffer before that, but the kernel keeps drawing until Display SVG claims the display through its display driver, `bootfb` or `virtio-gpu`. Separately, the kernel tracks the boot framebuffer's state, Kernel, Claimed or Retired, so that a panic knows whether it may still draw there ([0080](../decisions/0080-the-display-driver-interface-and-the-console-handoff.md), rules 5 and 6). A hardware driver of the same screen retires the boot framebuffer before it changes the display mode, and from then on a kernel panic reaches only the serial UART ([0009](../decisions/0009-text-as-graphics-console.md), rule 5 and Consequences; [0042](../decisions/0042-log-ring-and-panic-path.md), rules 6 and 7). virtio-gpu is another screen beside QEMU's `ramfb`, so its driver retires nothing. A panic is drawn on `ramfb` even then, and the steps that the driver left in the kernel show it on the GPU's screen ([0108](../decisions/0108-virtio-gpu-and-the-screen-that-a-person-sees.md), rules 3 and 10).

```mermaid
stateDiagram-v2
    state "Running" as run {
        state "Kernel early console" as K
        K: Draws text as graphics
        state "bootfb" as B
        B: Holds the boot framebuffer
        B: The kernel still draws
        state "Display SVG" as D
        D: Imports the console text
        D: The kernel stops drawing
        state "dm" as M
        M: Adopts the console surface
        [*] --> K: first message
        K --> B: root server starts bootfb
        B --> D: claims the display
        D --> M: dm starts
        --
        state "Framebuffer: Kernel" as FK
        FK: The kernel draws on it
        state "Framebuffer: Claimed" as FC
        FC: The kernel draws nothing but a panic
        state "Framebuffer: Retired" as FR
        FR: Another driver owns the scan-out
        [*] --> FK
        FK --> FC: Display SVG claims the display
        FC --> FR: retired before a mode change
        FK --> FR: retired before any claim
    }
    state "Panic report" as P
    P: Always on the serial UART and in the log ring
    P: On the boot framebuffer unless it is retired
    run --> P: kernel panic
```

| State | What happens | Decisions |
|---|---|---|
| Kernel early console | From its first message, the kernel draws text, filled rectangles and bitmaps into the boot framebuffer, with glyphs from atlases rasterized at build time from Noto Sans Mono, with Noto Sans Math and Noto Sans Symbols for the WGL4 symbols it lacks ([0034](../decisions/0034-noto-fonts-under-ofl.md), rule 1), with cells 16, 24 or 32 pixels high. It has no font rasterizer and no SVG code. Output also goes to the serial UART and the log ring. The UART and the framebuffer show records at or above the `log.level` argument. Without a linear framebuffer, the console uses the UART until a display driver starts | [0009](../decisions/0009-text-as-graphics-console.md), rules 1, 2 and 3; [0034](../decisions/0034-noto-fonts-under-ofl.md), rules 1 and 4; [0042](../decisions/0042-log-ring-and-panic-path.md), rule 4 |
| bootfb | The root server starts `bootfb` with capabilities to the framebuffer memory and to the boot framebuffer's kernel object, so `bootfb` holds the boot framebuffer (C24). The kernel draws on until Display SVG claims the display | [0009](../decisions/0009-text-as-graphics-console.md), rule 4; [0080](../decisions/0080-the-display-driver-interface-and-the-console-handoff.md), rule 5 |
| Display SVG | Claims the display through its display driver, which makes the kernel call. The call returns the console's state: the ring position of the first record on screen and the line in it, the cursor, the cell size, the rows and columns, the first row that holds text, and the level filter. Display SVG imports the console's text, read from the log ring from that position, as its first text surface, which dm shows and nobody can write to. The root server gives it the ring to read, by the route `log_read` ([0073](../decisions/0073-the-root-server-and-the-boot-manifest.md), rule 5; [0103](../decisions/0103-display-svgs-surfaces-the-focus-and-the-pad.md), rule 15). From then on the kernel stops drawing | [0009](../decisions/0009-text-as-graphics-console.md), rule 4; [0042](../decisions/0042-log-ring-and-panic-path.md), rules 5 and 6; [0080](../decisions/0080-the-display-driver-interface-and-the-console-handoff.md), rules 5 and 7 |
| dm | Adopts the console surface when it starts. Login happens in a dm pad | [0011](../decisions/0011-dm-window-system.md), rule 5 |
| Framebuffer: Kernel | The kernel draws its console on the boot framebuffer, at the resolution the firmware set. On QEMU, `ramfb` provides the linear framebuffer. `bootfb` may already hold it | [0009](../decisions/0009-text-as-graphics-console.md), rule 2 and Consequences; [0042](../decisions/0042-log-ring-and-panic-path.md), rule 6 |
| Framebuffer: Claimed | Display SVG has claimed the display through a display driver, and the kernel has stopped drawing. The framebuffer is still scanned out, on the only screen with `bootfb` and on a second one with `virtio-gpu`, so a panic can still be drawn there, on the whole screen | [0009](../decisions/0009-text-as-graphics-console.md), rule 4; [0042](../decisions/0042-log-ring-and-panic-path.md), rule 6; [0080](../decisions/0080-the-display-driver-interface-and-the-console-handoff.md), rule 6 |
| Framebuffer: Retired | A hardware driver of the same screen, as the Pi 4's display pipeline will be, retires the boot framebuffer before it changes the scan-out. No driver does so yet. It may retire it from Kernel too, before any claim, and the kernel stops drawing at either move. Each move between these states is a call on the boot framebuffer's kernel object, and the states only go forward. A second retire succeeds and does nothing | [0009](../decisions/0009-text-as-graphics-console.md), rule 4; [0042](../decisions/0042-log-ring-and-panic-path.md), rule 6; [0080](../decisions/0080-the-display-driver-interface-and-the-console-handoff.md), rule 6 |
| Panic report | The kernel always writes the report to the serial UART and records it in the log ring. It also draws it on the boot framebuffer unless that is retired, and on the whole screen once it is claimed. After all else it makes the steps that a display driver may have left, with which a virtio GPU shows the framebuffer (C48). The panic path takes no lock that a normal writer holds. It also writes it to a persistent panic region, which the stub reserves on every boot, and the next boot's kernel says that it found it. The root server logs it then, once, and clears it (C73) | [0009](../decisions/0009-text-as-graphics-console.md), rule 5 and Consequences; [0042](../decisions/0042-log-ring-and-panic-path.md), rules 6 and 7; [0082](../decisions/0082-supervision-of-system-servers.md), rule 8 |

**Open**

- The ASPIS SVG profile ([0010](../decisions/0010-svg-core-primitive.md), rule 2), and the text stack ([design backlog, D100](design-backlog.md#m6-a-console-you-can-log-in-to)). Decided: the renderer is ASPIS's own, in whole numbers, `crates/raster` (rule 10). Decided too: the first part of the profile, a document's limits and how a change is drawn ([0104](../decisions/0104-the-svg-profile-and-the-documents-tree.md)), built as `crates/svg`. Of the text stack, fonts are decided in [0109](../decisions/0109-fonts-are-bound-late.md) and built. Shaping is open.
- The display driver interface, and how input reaches Display SVG. [0009](../decisions/0009-text-as-graphics-console.md), rule 4 and [0010](../decisions/0010-svg-core-primitive.md), rule 9 name the parts but not the interfaces. Decided: [0080](../decisions/0080-the-display-driver-interface-and-the-console-handoff.md), rules 1 to 4, for the display driver interface, `aspis.display/1`, with client buffers that the driver imports. Decided too: [0100](../decisions/0100-input-from-keyboards-and-pointers.md), for how the events of keyboards and pointers reach Display SVG. Seats and several displays' policy stay open for M6 ([design backlog, D163](design-backlog.md#m6-a-console-you-can-log-in-to)).
- How the handoff works: how Display SVG imports the console's text, how the kernel learns to stop drawing, and how it knows at a panic whether the boot framebuffer is still the active scan-out. [0009](../decisions/0009-text-as-graphics-console.md), rules 4 and 5 fix the behavior, not the mechanism. Decided: [0042](../decisions/0042-log-ring-and-panic-path.md) and [0080](../decisions/0080-the-display-driver-interface-and-the-console-handoff.md) ([design backlog, D55](design-backlog.md#m3-node-user-space-and-the-entropy-gate)). At a panic the kernel goes by the boot framebuffer's state, and each move between states is a call on the framebuffer's kernel object (rule 6). Display SVG reads the console's text from the log ring by ring position (rule 5). The rest is in [0080](../decisions/0080-the-display-driver-interface-and-the-console-handoff.md), rules 5 to 7. `bootfb` holds the framebuffer's kernel object and makes the call when Display SVG claims the display through it; the call returns the console's state, so Display SVG can lay out the same text; and the states are Kernel, Claimed and Retired, with a retire allowed from Kernel. Decided too: [0108](../decisions/0108-virtio-gpu-and-the-screen-that-a-person-sees.md), for a hardware driver whose screen isn't the framebuffer's.
- dm's command language, key bindings, pad types and window policies ([0011](../decisions/0011-dm-window-system.md), rule 6). The command language is designed with the command interpreter, and that design chooses how it is specified. It is not specified in ABNF, which is for what machines exchange and read ([0031](../decisions/0031-abnf-is-not-a-command-language.md), rules 1 and 2). Decided: [0105](../decisions/0105-the-command-language.md), for the form of a line, on dm's command line and in a pad's shell. dm's commands, its keys, pads and windows are proposed in [0106](../decisions/0106-dm-pads-and-keys.md). Terminal mode, the login pad and the catalog browser are still open ([D103 to D105](design-backlog.md#m6-a-console-you-can-log-in-to)).
- The OpenType family that the SVG layer and the kernel's glyph atlases share, and whether its license fits [0008](../decisions/0008-mpl-2.0-license.md), rule 4. [0009](../decisions/0009-text-as-graphics-console.md), rule 3 names no family. Decided: [0034](../decisions/0034-noto-fonts-under-ofl.md), rules 1 and 2. The family is Noto, Noto Sans Mono and Noto Sans, under OFL-1.1, which [0008](../decisions/0008-mpl-2.0-license.md), rule 4 admits for fonts only.

## 5. The cores

*2026-12-26, updated 2027-01-01. The sums are computed by the test `a_first_login_fits_on_four_cores_but_for_dms_own` in `tools/boot-manifest/tests/tool.rs`, from the rows of the boot manifest. Every program has a row now, and none is a guess. Most of the shares are Claude's, and where the project owner has decided one it says so.*

Each entry of the boot manifest names a core for each of its threads, and what it may use of it at most ([0073](../decisions/0073-the-root-server-and-the-boot-manifest.md), rule 2). The checks refuse a manifest that promises more than a core has. A share is a promise, not what a program uses on a quiet node. A core's number is taken modulo the cores that there are. So on a node with three cores, core 3's shares fall on core 0, and with two, core 2's fall there and core 3's on core 1.

This is what a first login on one node takes of four cores, with production's shares:

| Core | What it has | Sum |
|---|---|---|
| 0 | The root server 32%; the disk's driver 5%; the entropy service 4%; the device manager, the PCIe driver and the network card's driver 2% each; the drivers of the watchdog, the power key and two random number generators, of which a machine has one, and the time service, 1% each; the clock's driver 0.5%; two drivers of a keyboard and a pointer, 5% each | 62.5% |
| 1 | The memory server 17%; `bootfb` 30% †; the provider 10%; four shells, 5% each; the node manager 5% ‡; the name service 5% ‡ | 87% |
| 2 | The policy decision point 40%; the key service 12% †; the storage server 10%; the authorization service 10% | 72% |
| | With the network server, 16% | 88% |
| 3 | Display SVG 54.5% §; the key service's search for keys 4%; the IP server 3.4%; `network-time` 2% | 64% |
| Open | dm 25%. Its row names core 2, for the boot tests | |

- **The provider's 10%** is what its row in the boot test's tables of a login gives it. By that share a login takes 4 to 8 seconds in QEMU, most of it for the hash of the passphrase. Production has no such row yet.
- **† More than today's row for production gives:** `bootfb` has 2% until something draws, and its row says that a login needs 30. The key service's row says 4% for production, when it gets there. The boot tests give it 12%, since a login needs signatures.
- **‡ The project owner's decision of 2026-12-30:** 5% of core 1 each. No production table has the node manager yet. The name service, which checks nobody there, still has 1% of core 2.
- **§ Chosen by measuring** (`crates/display-svg/src/shares.rs`). Boot tests alone have this row so far. It comes to production with dm.

**So a first login fits on four cores if dm gets another core than its row names.** Core 2 has 12% left, and with dm it would have 113%, or 97% without the network server. Core 0 would have 87.5% with dm, and core 3 89%. The font service isn't in these sums, since a login works without it. It takes 10% of core 0, which with dm too would have 97.5%. dm has 25%, more than twice what was guessed before it had a row. Which core it gets is to be settled before production has it. A login doesn't need the network server, which carries calls to other nodes. Production has it all the same, on a node with two cores or more.

**It doesn't fit on three.** There all of core 3 falls on core 0, which would have 126.5%, with the network server or without it. So Display SVG's row asks for four cores, and a node with fewer leaves it out and keeps the kernel's console.

**The boot tests have a node that does all of it** (2026-12-31): the table `login-window`, with dm's real row, and the process manager with room for five shells, of which four run at once. Its cores have 85.7%, 92.0%, 97.0% and 72.0%. The font service takes 10% of the first, the driver of the disk that people load fonts from 5% of it, and Display SVG's thread for its letters 5% of the last. So does the virtio GPU's driver, whose screen a person's window shows ([0108](../decisions/0108-virtio-gpu-and-the-screen-that-a-person-sees.md)), with 10%. The driver was on core 1, which the process manager's programs fill now. It has no network server, no `network-time`, no watchdog and no power key. **With dm's 25% core 2 has no room for the network server's 16%,** not even if the key service keeps its 4%. **And core 1 has 8% left:** the provider's share twice as large, which would halve the time of a login, takes 10%, and has no room. So production has to move something before it gets dm.

**If dm stays on core 2,** one of these gives way, or both. Neither is done:

- **The network server moves to core 0,** which then has 78.5%. This is a proposal. It must not go to core 3, the IP server's: the two must not share a core where there is another (`crates/network-server/src/serving.rs`). Its boot tests would have to be measured again.
- **The key service keeps the 4%** of its row. By arithmetic each signature then takes about three times as long.

**A node with too few cores leaves entries out, says so in its log, and goes on** ([0073](../decisions/0073-the-root-server-and-the-boot-manifest.md), rule 2, `fewest_cores`). It doesn't stop. The boot test `chain-1-core` shows it: the policy decision point and its clients aren't started, and the realm is founded all the same. That boot test's table asks for three cores for the decision point, since it has less beside it than a login has.

**A critical entry may ask for more than one core too** ([0073](../decisions/0073-the-root-server-and-the-boot-manifest.md), rule 2; [0082](../decisions/0082-supervision-of-system-servers.md), rule 1). It is critical where it starts. A node that is too small for it goes on without it, and doesn't reboot. The policy decision point and the provider need that, since neither fits on one core beside the servers that it needs. The boot test `login-3-cores` shows it: both are critical in its table and ask for four cores, and the node says why nobody can log in there.
