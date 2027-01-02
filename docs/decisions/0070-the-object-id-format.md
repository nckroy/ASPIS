<!-- SPDX-FileCopyrightText: 2026-2027 Nicole Roy -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# 0070. The object ID format

- **Status:** Accepted
- **Date:** 2026-11-29, updated 2027-01-01

## Context

[0001](0001-object-identifiers.md) fixes the binary form of an object ID: 32 octets of authority, sequence, version, class and random, compared bytewise. It leaves the text form, the class registry and the exact hash encoding to "the ID format specification" (its closing paragraph). It also reserves an authority and the sequence numbers below 2^16 for well-known objects (rules 4 and 7) without assigning either. And it allows authorities that aren't nodes (rule 3), for external issuers ([0017](0017-openid-federation-membership.md), rule 5) and deploys ([0026](0026-realm-as-cloud-provider.md), rule 11), without saying how they are formed. The design backlog carries these as D34 (the format), D35 (the reserved authority and the well-known table) and D37 (authorities that aren't nodes).

Accepted records constrain the answers:

- **The binary form** is the core rule `object-id` ([0062](0062-core-rules-big-endian-fixed-width.md), rule 3), and a value has exactly one encoding.
- **The text form** is given in ABNF, Augmented Backus–Naur Form ([0013](0013-abnf-for-protocols-and-calls.md), rule 2). It uses only SPIFFE (Secure Production Identity Framework For Everyone) path characters, because a principal's identity URI (uniform resource identifier) is `spiffe://<realm-domain>/<object-id-text>` ([0022](0022-spiffe-and-wimse-workload-identity.md), rule 2). So the text is one path segment. The SPIFFE-ID standard, marked "Stable" and undated, allows letters, digits, `.`, `-` and `_` in a segment, forbids empty, `.` and `..` segments and percent-encoding, and is case-sensitive.
- **The same text** appears in call targets and error references ([`grammars/names.abnf`](../../grammars/names.abnf); [0063](0063-names-and-the-canonical-call-text.md), rule 9), in Cedar entity UIDs, in JSON strings ([0067](0067-the-aspis-idl.md), rule 8) and in the IDL's `object_id(...)` (rule 2). A name is two or more labels of lowercase letters, digits and `_` ([0063](0063-names-and-the-canonical-call-text.md), rule 1). A text made of hex groups joined by `-` can never parse as a name, or as the kernel target `-`.
- **RFC 9562** (May 2024) is still the current UUID (universally unique identifier) standard. The RFC Editor lists nothing that obsoletes or updates it.
- **Classes.** 0001 names file, directory, process, thread, endpoint, type, principal, node and realm. [0026](0026-realm-as-cloud-provider.md), rule 2 adds app, deploy, build and release, and the [twelve-factor note §5.3](../design/twelve-factor-apps.md#53-objects) adds binding, route and instance. Interfaces are objects ([0014](0014-versioned-object-apis.md), rule 2). Application types share one general-purpose class ([0027](0027-applications-extend-the-system.md), rule 4).
- **Reserved IDs in use.** A lock's canonical form keeps `reserved(n)`, so n is inside every published hash ([0067](0067-the-aspis-idl.md), rule 7). Published today: `aspis.rpc` 1.0 (`0x0001`), `aspis.kernel.fault` 1.0 (`0x0120`), `aspis.kernel.pager` 1.0 (`0x0121`), `aspis.kernel.memory_request` 1.0 (`0x0122`), and the call-language note's example `aspis.catalog` 1.0 (`0x0201`). `aspis.kernel.eventcount`, once the note's second example, is the real interface since C17a, at `0x0103`. C17a binds the kernel's interfaces, `0x0100`–`0x0114`, and publishes their 1.0 minors at its merge, all but `aspis.kernel.boot_framebuffer`'s, which C24 publishes.
- **The genesis key** is the composite signature key of [0003](0003-hybrid-post-quantum-cryptography.md), rule 2. It only certifies operational keys, and the key-encapsulation keys are operational. 0001, rule 3 said the node's UUID hashes "the hybrid key bundle", which didn't match.

Two conflicts sat inside this work, and edits of 0001, 0021 and 0050 settle them in the same change:

- **Names before the gate on a first boot** (D36). On a first boot no node authority exists until the key service mints the genesis key, after the entropy gate ([0021](0021-entropy-before-keys.md), rule 5). Yet 0021, rule 3 and [0050](0050-ids-for-kernel-objects.md), rule 6 named the objects that exist before the gate from the node's well-known range. And 0001's table filled every random field from a CSPRNG (cryptographically secure pseudorandom number generator), while rule 7 makes reserved IDs identical on every node.
- **Per-boot processes.** The root server, the entropy service and the memory server exist before the gate on every boot. A process with a fixed well-known number would carry the same ID on every boot. That is reuse, which 0001, rule 4 forbids.

Claude drafted this record from the options set out for the project owner, who accepted every recommendation on 2026-11-29.

## Decision

1. **The binary form is 0001's.** 32 octets, big-endian, compared bytewise. This record defines version 1 (`0x01`) and adds no field.
2. **The text form** is 72 characters: 64 lowercase hex digits and 8 hyphens. The authority is written as an RFC 9562 UUID string, and a `-` comes before each of the sequence, the version, the class and the random field. Each octet becomes two hex digits, in order, and the hyphens sit at offsets 8, 13, 18, 23, 36, 53, 56 and 61. The ABNF, which `grammars/object-id.abnf` gives after its license lines (`DIGIT` is RFC 5234's):

   ```abnf
   ; The object ID text form (ADR 0070, rule 2).
   ; DIGIT is the RFC 5234 core rule. Only lowercase hex is allowed.

   object-id-text    = id-authority-text "-" id-sequence-text "-" id-version-text
                       "-" id-class-text "-" id-random-text
   id-authority-text = 8hex "-" 4hex "-" 4hex "-" 4hex "-" 12hex  ; octets 0-15, an RFC 9562 UUID string
   id-sequence-text  = 16hex                                       ; octets 16-23
   id-version-text   = 2hex                                        ; octet 24, any value
   id-class-text     = 4hex                                        ; octets 25-26
   id-random-text    = 10hex                                       ; octets 27-31
   hex               = DIGIT / %x61-66                             ; 0-9 a-f
   ```

   - **One text per value.** Every 32-octet string has exactly one text, and every text that matches has exactly one octet string. A parser refuses any other length, uppercase, and a hyphen anywhere else.
   - **Order is kept.** The hyphens sit in the same places in every text, and in ASCII `0`–`9` sort before `a`–`f`. So bytewise text order equals binary order ([0001](0001-object-identifiers.md), rule 2).
   - **The form doesn't read the version octet.** A later ID version keeps this form, or defines a new rule.
   - **No escaping.** The text is one SPIFFE path segment, and needs no escaping in JSON, Cedar or a URI.
   - **Where it is used:** call targets and error references, the JSON mapping's `id`, Cedar entity UIDs, identity URIs and, beside `reserved(n)`, the IDL's `object_id(...)`. Its parser is a trust-boundary parser, with the fuzz target `object-id-text` ([0068](0068-the-fuzzing-and-differential-testing-gate.md), rule 4).
   - **Example:** `aspis.rpc` is `ffffffff-ffff-ffff-ffff-ffffffffffff-0000000000000001-01-0006-0000000000`.
3. **The class registry** is the table below. A number is never reused, and the table only grows. `0x0000` is never assigned. An object's class is fixed for its life ([0001](0001-object-identifiers.md), Consequences).
   - System classes are `0x0001`–`0x00ff`, and platform classes `0x0100`–`0x01ff`. Numbers from `0x0200` up are unassigned.
   - **A node service** is a lasting role that a system server fills on every node. Its ID names the role, never the process that fills it.
   - IDs of classes `node` and `node_service` are only well-known IDs (rule 5). No sequence block mints them.
   - **Application types** use the general-purpose class, with the type as an attribute ([0027](0027-applications-extend-the-system.md), rule 4).
   - **A group** ([0018](0018-cedar-policy-language.md), rule 3) has a class of its own, not `principal`. A group never logs in, so its ID can never be a token's subject, and the class alone shows it ([0084](0084-the-authorization-trees-format.md), rule 9). To Cedar it is a type of its own too, `aspis::group` ([0085](0085-cedar-schemas-and-the-authzen-profile.md), rule 4).
   - **Still open:** whether memory objects and jobs get classes when a server presents them ([0050](0050-ids-for-kernel-objects.md), rule 2; C22 and C49: the memory server names jobs by badge and presents no objects, [0074](0074-the-memory-server.md), rule 11), and the class of an issuer's trust registration (rule 9; C36), for which `0x000e` is kept.
   - The table's layout is fixed, so a tool can read it: each class as `0x` and four lowercase hex digits, its name in backticks. `cargo xtask idl` checks it against the library (rule 11).

   | Class | Name | Range | Source |
   |---|---|---|---|
   | 0x0001 | `node` | system | [0001](0001-object-identifiers.md) |
   | 0x0002 | `realm` | system | [0001](0001-object-identifiers.md) |
   | 0x0003 | `principal` | system | [0001](0001-object-identifiers.md) |
   | 0x0004 | `type` | system | [0001](0001-object-identifiers.md) |
   | 0x0005 | `general` | system | General-purpose objects, [0027](0027-applications-extend-the-system.md), rule 4 |
   | 0x0006 | `interface` | system | [0014](0014-versioned-object-apis.md), rule 2 |
   | 0x0007 | `file` | system | [0001](0001-object-identifiers.md) |
   | 0x0008 | `directory` | system | [0001](0001-object-identifiers.md) |
   | 0x0009 | `process` | system | [0001](0001-object-identifiers.md); [0050](0050-ids-for-kernel-objects.md), rule 3 |
   | 0x000a | `thread` | system | [0001](0001-object-identifiers.md); [0050](0050-ids-for-kernel-objects.md), rule 4 |
   | 0x000b | `endpoint` | system | [0001](0001-object-identifiers.md); [0050](0050-ids-for-kernel-objects.md), rule 5 |
   | 0x000c | `node_service` | system | This rule |
   | 0x000d | `group` | system | [0084](0084-the-authorization-trees-format.md), rule 9 |
   | 0x000f | `key` | system | [0086](0086-key-records-and-the-key-service.md), rule 3: a key that a node's key service holds |
   | 0x0010 | `font` | system | C44b: a font that a person loaded, in a node's store. Its octets are the font's file |
   | 0x0100 | `app` | platform | [0026](0026-realm-as-cloud-provider.md), rule 2 |
   | 0x0101 | `deploy` | platform | [0026](0026-realm-as-cloud-provider.md), rule 2 |
   | 0x0102 | `build` | platform | [0026](0026-realm-as-cloud-provider.md), rule 2 |
   | 0x0103 | `release` | platform | [0026](0026-realm-as-cloud-provider.md), rule 2 |
   | 0x0104 | `binding` | platform | [Twelve-factor note §5.3](../design/twelve-factor-apps.md#53-objects) |
   | 0x0105 | `route` | platform | [Twelve-factor note §5.3](../design/twelve-factor-apps.md#53-objects) |
   | 0x0106 | `instance` | platform | [Twelve-factor note §5.3](../design/twelve-factor-apps.md#53-objects) |

4. **The reserved authority** is RFC 9562's Max UUID, `ffffffff-ffff-ffff-ffff-ffffffffffff` (section 5.10). It isn't a version 8 UUID, so no derivation of rules 8 and 9 can produce it, and the registry refuses to enroll it ([0001](0001-object-identifiers.md), rule 6). The Nil UUID (section 5.9) is no authority's.
5. **The well-known table.** The reserved authority and every node's authority share one space of numbers below 2^16, with disjoint ranges. So a number alone names a role, and, where the table gives a class, its range fixes it.
   - **Use** says what a row is: `interface` (an interface, bound to the name given), `held` (kept for the interface or object in Notes, whose name a later chunk confirms), `type`, `node service`, `node object`, `spare` (free, in a range whose authority is fixed, and whose class is too where the Class column gives one, as it does in every range of the reserved authority), `unassigned` (no class yet) or `never`.
   - **Name** is given only for a bound number. Notes aren't checked.
   - The layout is fixed, so a tool can read it: Numbers is `0x` and four lowercase hex digits, or two such numbers joined by `–`; Authority is `reserved`, `node` or `—`; Class is a name from rule 3, or `—`. `cargo xtask idl` checks the table against the library (rule 11).

   | Numbers | Authority | Class | Use | Name | Notes |
   |---|---|---|---|---|---|
   | 0x0000 | — | — | never | — | Never assigned |
   | 0x0001 | reserved | interface | interface | `aspis.rpc` | The system errors ([0065](0065-typed-errors-and-minor-versions-on-the-wire.md), rule 6). Published |
   | 0x0002 | reserved | interface | interface | `aspis.base` | The base discovery interface ([0014](0014-versioned-object-apis.md), rule 5; [0079](0079-base-discovery-and-enumeration.md), rule 1). C23 writes it |
   | 0x0003 | reserved | interface | interface | `aspis.bind` | The bind interface ([0072](0072-the-bind-interface-and-bootstrap-binding.md), rule 1). C18 publishes it |
   | 0x0004 | reserved | interface | interface | `aspis.rpc.node` | The interface of RPC (remote procedure call) session 0: the bind that one node's network server asks another's for ([0072](0072-the-bind-interface-and-bootstrap-binding.md), rule 6). C29 writes it |
   | 0x0005–0x00ff | reserved | interface | spare | — | Protocol interfaces |
   | 0x0100 | reserved | interface | interface | `aspis.kernel.endpoint` | The endpoint's own operations. A transferred endpoint stays typed as a session (C17a) |
   | 0x0101 | reserved | interface | interface | `aspis.kernel.reply` | The reply object |
   | 0x0102 | reserved | interface | interface | `aspis.kernel.wait_set` | The wait set |
   | 0x0103 | reserved | interface | interface | `aspis.kernel.eventcount` | The eventcount. Once the call-language note's example; C17a rewrote it in place as the real interface |
   | 0x0104 | reserved | interface | interface | `aspis.kernel.thread` | The thread |
   | 0x0105 | reserved | interface | interface | `aspis.kernel.sched_context` | The scheduling context |
   | 0x0106 | reserved | interface | interface | `aspis.kernel.sched_control` | Scheduling control |
   | 0x0107 | reserved | interface | interface | `aspis.kernel.cnode` | The capability node, named after seL4's CNode. The number was held for the capability space |
   | 0x0108 | reserved | interface | interface | `aspis.kernel.untyped` | Untyped memory |
   | 0x0109 | reserved | interface | interface | `aspis.kernel.address_space` | The address space |
   | 0x010a | reserved | interface | interface | `aspis.kernel.memory` | The memory object |
   | 0x010b | reserved | interface | interface | `aspis.kernel.pager_object` | The pager capability |
   | 0x010c | reserved | interface | interface | `aspis.kernel.job` | The job |
   | 0x010d | reserved | interface | interface | `aspis.kernel.interrupt_control` | The interrupt controller |
   | 0x010e | reserved | interface | interface | `aspis.kernel.interrupt_handler` | The interrupt handler |
   | 0x010f | reserved | interface | interface | `aspis.kernel.its_device` | The ITS (interrupt translation service) device |
   | 0x0110 | reserved | interface | interface | `aspis.kernel.log_ring` | The kernel log ring ([0042](0042-log-ring-and-panic-path.md), rule 5) |
   | 0x0111 | reserved | interface | interface | `aspis.kernel.boot_framebuffer` | The boot framebuffer. C24 built its object and published the interface |
   | 0x0112 | reserved | interface | interface | `aspis.kernel.device_memory` | The device memory object |
   | 0x0113 | reserved | interface | interface | `aspis.kernel.job_memory` | The job-memory capability ([0058](0058-jobs-and-budgets.md), rule 9) |
   | 0x0114 | reserved | interface | interface | `aspis.kernel.clock` | The library's time conversions, which name no kernel object ([0051](0051-scheduling-timers-and-deadlines.md), rule 5; [0059](0059-the-kernel-interface-library.md), rule 1) |
   | 0x0115 | reserved | interface | interface | `aspis.kernel.device` | The device and device-control capabilities ([0075](0075-the-device-manager-the-smmuv3-and-dma.md), rule 3) |
   | 0x0116 | reserved | interface | interface | `aspis.kernel.power` | The power object ([0081](0081-shutdown-reboot-and-power.md), rule 1). C72 wrote and published it |
   | 0x0117–0x011f | reserved | interface | spare | — | Kernel object interfaces, and the library's own |
   | 0x0120 | reserved | interface | interface | `aspis.kernel.fault` | Published |
   | 0x0121 | reserved | interface | interface | `aspis.kernel.pager` | Published |
   | 0x0122 | reserved | interface | interface | `aspis.kernel.memory_request` | Published |
   | 0x0123–0x01ff | reserved | interface | spare | — | Interfaces the kernel calls |
   | 0x0200 | reserved | interface | spare | — | System interfaces |
   | 0x0201 | reserved | interface | interface | `aspis.catalog` | The call-language note's example, which C51 replaces. Published |
   | 0x0202 | reserved | interface | interface | `aspis.memory` | The memory server's interface ([0058](0058-jobs-and-budgets.md), rule 6; C83) |
   | 0x0203 | reserved | interface | interface | `aspis.entropy` | The entropy service's interface for consumers ([0076](0076-the-entropy-service.md), rule 5). C21 writes and publishes it |
   | 0x0204 | reserved | interface | interface | `aspis.keys` | Signing with a key that the key service holds ([0086](0086-key-records-and-the-key-service.md), rule 11). C25 writes it |
   | 0x0205 | reserved | interface | interface | `aspis.root` | The root server's interface, for shutdown ([0073](0073-the-root-server-and-the-boot-manifest.md), rule 6; [0081](0081-shutdown-reboot-and-power.md), rule 3). C72 wrote and published it |
   | 0x0206 | reserved | interface | interface | `aspis.manager` | The session every process holds to its manager ([0072](0072-the-bind-interface-and-bootstrap-binding.md), rule 5). C18 writes it and C19 publishes it |
   | 0x0207 | reserved | interface | interface | `aspis.entropy.source` | The entropy service's interface for sources ([0076](0076-the-entropy-service.md), rule 5). C20b drafted it, and C21 completed and published it |
   | 0x0208 | reserved | interface | interface | `aspis.device_authority` | The root server's interface for the device manager ([0073](0073-the-root-server-and-the-boot-manifest.md), rule 6). C20b writes it |
   | 0x0209 | reserved | interface | interface | `aspis.memory.manage` | Through which managers register jobs with the memory server ([0074](0074-the-memory-server.md), rule 6). C83 writes it |
   | 0x020a | reserved | interface | interface | `aspis.memory.pager` | Through which pagers register for reclaim ([0074](0074-the-memory-server.md), rule 7). C83 writes it |
   | 0x020b | reserved | interface | interface | `aspis.memory.reclaim` | Which pagers serve to the memory server ([0074](0074-the-memory-server.md), rule 7). C83 writes it |
   | 0x020c | reserved | interface | interface | `aspis.page_error` | Why a page isn't there, served on every pager-backed object's session ([0077](0077-the-object-store-and-the-storage-servers.md), rule 8). C22 writes it, and C23b publishes it once it has used it |
   | 0x020d | reserved | interface | interface | `aspis.pci` | The PCIe (Peripheral Component Interconnect Express) driver's filtered session for each function's driver ([0075](0075-the-device-manager-the-smmuv3-and-dma.md), rule 5). C20b writes it |
   | 0x020e | reserved | interface | interface | `aspis.display` | The display driver interface ([0080](0080-the-display-driver-interface-and-the-console-handoff.md), rule 1). C20b drafted it and C24 completed it. It is published once the login has used it |
   | 0x020f | reserved | interface | interface | `aspis.collection` | Served by the manager of every collection ([0079](0079-base-discovery-and-enumeration.md), rule 3). C23 writes it |
   | 0x0210 | reserved | interface | interface | `aspis.directory` | The directory interface ([0078](0078-the-realm-namespace-and-path-resolution.md)). The type of the same name is `0x1001`. C23 writes it |
   | 0x0211 | reserved | interface | interface | `aspis.lifecycle` | Through which the root server stops and supervises servers ([0081](0081-shutdown-reboot-and-power.md), rule 4). C72 wrote it, C73 added to it, and C72 published it |
   | 0x0212 | reserved | interface | interface | `aspis.store` | The storage server's object-store interface for managers ([0077](0077-the-object-store-and-the-storage-servers.md), rule 1). C22 writes it, and C23b publishes it once it has used it |
   | 0x0213 | reserved | interface | interface | `aspis.sequence` | Hands out sequence blocks ([0077](0077-the-object-store-and-the-storage-servers.md), rule 4). C22 writes it, and C23b publishes it once it has used it |
   | 0x0214 | reserved | interface | interface | `aspis.bind.grants` | The grant minter, through which a manager's spawner has bind grants made ([0072](0072-the-bind-interface-and-bootstrap-binding.md), rule 5). C18 writes it and C19 publishes it |
   | 0x0215 | reserved | interface | interface | `aspis.boot.manifest` | The boot manifest's types ([0073](0073-the-root-server-and-the-boot-manifest.md), rule 1), an interface with no methods. C19 writes it, and it stays unpublished through M3 |
   | 0x0216 | reserved | interface | interface | `aspis.keys.manage` | The key service's management ([0086](0086-key-records-and-the-key-service.md), rule 11). C25 writes it |
   | 0x0217 | reserved | interface | interface | `aspis.store.genesis` | The genesis slot, which the storage server serves to the key service alone ([0077](0077-the-object-store-and-the-storage-servers.md), rule 4; [0086](0086-key-records-and-the-key-service.md), rule 12). C25 writes it |
   | 0x0218 | reserved | interface | interface | `aspis.time` | The time service's interface for whoever needs a date ([0088](0088-time-on-a-node-and-between-nodes.md)). C34a writes it, and it is published once C29 has used it |
   | 0x0219 | reserved | interface | interface | `aspis.net.link` | A network driver's interface: Ethernet frames through shared slots ([0075](0075-the-device-manager-the-smmuv3-and-dma.md), rule 6). C20b writes it, for C75 |
   | 0x021a | reserved | interface | interface | `aspis.net.udp` | A node's UDP: datagrams over IPv6, and later IPv4, through shared slots ([0089](0089-node-networking.md)). C75 writes it |
   | 0x021b | reserved | interface | interface | `aspis.tree` | Through which a replica and other readers get the authorization tree ([0016](0016-authorization-sparse-merkle-tree.md)). C30a writes it |
   | 0x021c | reserved | interface | interface | `aspis.authz` | The authorization service, through which the tree is changed ([0016](0016-authorization-sparse-merkle-tree.md), rule 4). C30a writes it |
   | 0x021d | reserved | interface | interface | `aspis.audit` | The realm's audit log, for its readers ([0016](0016-authorization-sparse-merkle-tree.md), rule 3). C30a writes it |
   | 0x021e | reserved | interface | interface | `aspis.pdp` | The policy decision point, asked in AuthZEN's messages ([0019](0019-authzen-decision-protocol.md), rule 2). C31 writes it and C32 serves it. It is published once the login has used it |
   | 0x021f | reserved | interface | interface | `aspis.policy` | The policy service, which checks each change of a policy, a grant or a schema ([0092](0092-the-node-pdp-and-the-policy-service.md), rule 8). C33 writes it |
   | 0x0220 | reserved | interface | interface | `aspis.ca` | The realm's certificate authority for calls between nodes, asked for a node's certificate ([0020](0020-realm-certificate-authority.md), rule 6). C36 writes it |
   | 0x0221 | reserved | interface | interface | `aspis.registry` | The realm's registry, through which nodes are approved, listed and removed ([0095](0095-admission-enrollment-and-the-rpc-ca.md)). C36 writes it |
   | 0x0222 | reserved | interface | interface | `aspis.log` | What a server writes into its log ([0042](0042-log-ring-and-panic-path.md), rule 5), and reading the kept logs. C74a writes it |
   | 0x0223 | reserved | interface | interface | `aspis.status` | How a node's servers are doing, from the root server ([0096](0096-logs-crash-records-and-health-on-one-node.md), rule 11). C39a writes it |
   | 0x0224 | reserved | interface | interface | `aspis.tree.record` | The records of the authorization tree ([0084](0084-the-authorization-trees-format.md), rule 9). It has no methods. C27 writes it, and it is published once C35 has founded the first realm that is kept |
   | 0x0225 | reserved | interface | interface | `aspis.block` | A disk driver's interface ([0075](0075-the-device-manager-the-smmuv3-and-dma.md), rule 6). C20b writes it, for C22 |
   | 0x0226 | reserved | interface | interface | `aspis.devices` | The device manager's interface for the PCIe driver ([0075](0075-the-device-manager-the-smmuv3-and-dma.md), rule 1). C20b writes it |
   | 0x0227 | reserved | interface | interface | `aspis.watchdog` | The watchdog driver's interface ([0082](0082-supervision-of-system-servers.md), rule 7). C20b wrote it, and C73 published it |
   | 0x0228 | reserved | interface | interface | `aspis.time.control` | Through which a clock's driver and an administrator set the time ([0088](0088-time-on-a-node-and-between-nodes.md)). C34a writes it, and it is published once C35 has used it |
   | 0x0229 | reserved | interface | interface | `aspis.time.date` | The type of a date ([0088](0088-time-on-a-node-and-between-nodes.md)), an interface with no methods. C34a writes it, and it is published with the first published interface that imports it |
   | 0x022a | reserved | interface | interface | `aspis.keys.record` | What the key service stores ([0086](0086-key-records-and-the-key-service.md), rules 2 and 3). It has no methods. C25 writes it |
   | 0x022b | reserved | interface | interface | `aspis.directory.record` | The types of a stored directory ([0078](0078-the-realm-namespace-and-path-resolution.md), rule 11), an interface with no methods. C23 writes it |
   | 0x022c | reserved | interface | interface | `aspis.rpc.peers` | Through which a program of this node reaches another node: a bind capability for it, and whether it can be reached ([0093](0093-the-secure-rpc-transport.md)). C29 writes it |
   | 0x022d | reserved | interface | interface | `aspis.keys.root` | The realm's root key, which the key service holds for one session: it is made or opened, signs, is saved encrypted, and is erased ([0086](0086-key-records-and-the-key-service.md)). C35 writes it |
   | 0x022e | reserved | interface | interface | `aspis.ceremony.record` | What the realm ceremony reads and writes on its disk: the questions' facts, the answers, the results, and the secrets for a person, encrypted ([0094](0094-the-realm-ceremony-on-one-node.md)). It has no methods. C35 writes it |
   | 0x022f | reserved | interface | interface | `aspis.crash.record` | What stands in the open before an encrypted copy of a crashed server's memory ([0061](0061-debugging.md), rule 5). It has no methods. M4's crash copies write it |
   | 0x0230 | reserved | interface | spare | — | System interfaces |
   | 0x0231 | reserved | interface | interface | `aspis.identity` | A node's own side of its place in the realm: joining, its certificate, and what it trusts ([0020](0020-realm-certificate-authority.md), rule 6). C36 writes it |
   | 0x0232 | reserved | interface | interface | `aspis.surface` | One surface of Display SVG: its document, and the keys and clicks that come to it ([0010](0010-svg-core-primitive.md), rules 7 to 9). C45a writes it |
   | 0x0233 | reserved | interface | interface | `aspis.screen` | The screen, for the window manager alone: it makes surfaces, says who gets the keys, and hears of the attention key ([0010](0010-svg-core-primitive.md), rule 8; [0011](0011-dm-window-system.md)). C45a writes it |
   | 0x0234 | reserved | interface | interface | `aspis.input.source` | Through which the drivers of keyboards and pointers push what happened. C86 writes it |
   | 0x0235 | reserved | interface | interface | `aspis.pad` | A pad of dm's, for the program that runs in it: its lines, what a person types there, and for a shell the person's sessions ([0011](0011-dm-window-system.md)). C46a writes it |
   | 0x0236 | reserved | interface | interface | `aspis.login` | Logging in with a name and a passphrase, and what a session is asked ([0099](0099-the-token-profile-and-login.md), rules 15 to 21). C38 writes it |
   | 0x0237 | reserved | interface | interface | `aspis.people` | The realm's people, their accounts and their logins ([0099](0099-the-token-profile-and-login.md)). C38 writes it |
   | 0x0238 | reserved | interface | interface | `aspis.node` | What a person may ask of a node, and do with it. C39a writes it |
   | 0x0239 | reserved | interface | held | — | Kept for `aspis.console`, a console on a serial line, which comes with the next part of the work on the Raspberry Pi 4 |
   | 0x023a | reserved | interface | interface | `aspis.font` | The font service: which fonts there are on a node, and the outlines of their letters. C44a writes it |
   | 0x023b | reserved | interface | interface | `aspis.pad.programs` | How many programs dm wants for the person who is logged in, and the places that the process manager starts them in |
   | 0x023c | reserved | interface | interface | `aspis.settings` | What administrators set for the realm and for each node, and a person's own time until the lock. Nothing serves it yet |
   | 0x023d–0x0fff | reserved | interface | spare | — | System interfaces |
   | 0x1000 | reserved | type | type | — | Built-in types, such as `aspis.file` and `aspis.principal` |
   | 0x1001 | reserved | type | type | — | The type `aspis.directory` ([0078](0078-the-realm-namespace-and-path-resolution.md)). It has the name of the interface `0x0210`, so the Name column leaves it out: a name there belongs to one number |
   | 0x1002 | reserved | type | type | — | The type `aspis.policy`, of the policy service and what it keeps ([0092](0092-the-node-pdp-and-the-policy-service.md), rule 3). It has the name of the interface `0x021f`, so the Name column leaves it out too |
   | 0x1003 | reserved | type | type | — | The type `aspis.ca`, of the realm's certificate authority for calls between nodes ([0095](0095-admission-enrollment-and-the-rpc-ca.md)). It has the name of the interface `0x0220`, so the Name column leaves it out too |
   | 0x1004 | reserved | type | type | — | The type `aspis.registry`, of the realm's registry ([0095](0095-admission-enrollment-and-the-rpc-ca.md)). It has the name of the interface `0x0221`, so the Name column leaves it out too |
   | 0x1005 | reserved | type | type | — | The type `aspis.node`, of the realm's nodes. It has the name of the interface `0x0238`, so the Name column leaves it out too |
   | 0x1006 | reserved | type | type | — | The type `aspis.people`, of the realm's people and their accounts ([0099](0099-the-token-profile-and-login.md)). It has the name of the interface `0x0237`, so the Name column leaves it out too |
   | 0x1007 | reserved | type | type | — | The type `aspis.settings`, of what is set for a whole realm. It has the name of the interface `0x023c`, so the Name column leaves it out too |
   | 0x1008–0x1fff | reserved | type | type | — | Built-in types |
   | 0x2000–0x7fff | — | — | unassigned | — | |
   | 0x8000 | reserved | node_service | node service | — | The catalog object ([0028](0028-discovery-and-realm-catalog.md), rule 3), not the `aspis.catalog` interface |
   | 0x8001 | reserved | node_service | node service | — | The entropy service |
   | 0x8002 | reserved | node_service | node service | — | The memory server |
   | 0x8003 | reserved | node_service | node service | — | The key service |
   | 0x8004 | reserved | node_service | node service | — | The name service ([0078](0078-the-realm-namespace-and-path-resolution.md), rule 3). C23 builds it |
   | 0x8005–0x8fff | reserved | node_service | spare | — | Node services |
   | 0x9000–0xefff | — | — | unassigned | — | |
   | 0xf000 | node | node | node object | — | The node object |
   | 0xf001 | node | directory | node object | — | The node's root directory |
   | 0xf002 | node | general | node object | — | The time service's stored record ([0088](0088-time-on-a-node-and-between-nodes.md)) |
   | 0xf003 | node | general | node object | — | The authorization service's state (C30a) |
   | 0xf004 | node | general | node object | — | The node's log, which the log service keeps (C74a) |
   | 0xf005 | node | general | node object | — | What the provider keeps of the realm's logins ([0099](0099-the-token-profile-and-login.md), rule 16). C38 names it, and the realm's ceremony stores its first contents |
   | 0xf006–0xffff | node | — | spare | — | Per-node well-known objects |

   - **The kernel interfaces.** C17a confirmed the list (D29): one interface for each kind of capability a program uses, except frames, plus `aspis.kernel.clock`, which names no object. Each is bound above. C20a added `aspis.kernel.device`, which two kinds share: a device and device control. C72 added `aspis.kernel.power`, for M3's other new kind, the power object. A frame has no interface: DMA (direct memory access) uses memory objects ([0075](0075-the-device-manager-the-smmuv3-and-dma.md), rule 4), and whether the kind is kept is C63's. The chunk that confirms a held name binds it by editing this table in place.
   - **A role takes a node-service number only if some client must name it by ID**: it binds by ID, from another node, or through the catalog, rather than through a capability its spawner routed. So the device manager, the drivers, `bootfb`, each volume's storage server and the root server take none ([0073](0073-the-root-server-and-the-boot-manifest.md); [0075](0075-the-device-manager-the-smmuv3-and-dma.md); [0077](0077-the-object-store-and-the-storage-servers.md)).
   - **`reserved(n)`** in the IDL is the reserved authority, sequence n, version 1, class `interface` and random 0. n must be an interface number, `0x0001`–`0x0fff`. An interface in `interfaces/` takes a bound or held number. A spare number is added to this table first.
   - **Numbers already used are kept:** those in published locks (`0x0001`, `0x0003`, `0x0100`–`0x0116`, `0x0120`–`0x0122`, `0x0205`–`0x0207`, `0x0211`, `0x0214`, `0x0227`, and the example `aspis.catalog`'s `0x0201`). So every kernel interface is published. C24 published `0x0111`, `aspis.kernel.boot_framebuffer`, once its display driver had used it. C18 published `0x0003`, `aspis.bind`, once a real bind had used it, and C19 its other two, `0x0206`, `aspis.manager`, and `0x0214`, `aspis.bind.grants`, once its root server had served the one and called the other. C83 published the manager's 1.1. C73 published `0x0227`, `aspis.watchdog`, which C20b wrote, once its root server had armed and petted a watchdog with it. C72 published `0x0116`, `aspis.kernel.power`, `0x0205`, `aspis.root`, and `0x0211`, `aspis.lifecycle`, once the power key's driver had asked for a shutdown and every server that is asked had answered in it. C21 published `0x0207`, `aspis.entropy.source`, which C20b drafted, once the service had served its sources under load. `0x0215`, `aspis.boot.manifest`, is C19's, bound but unpublished through M3: an image and its root server are built together, so no older reader exists. And so are C22's three, `0x020c`, `aspis.page_error`, `0x0212`, `aspis.store`, and `0x0213`, `aspis.sequence`: the storage server serves them, and they stay unpublished until C23b has used them. `0x0203`, `aspis.entropy`, is C21's. The entropy service serves it, but it is unpublished until it is decided whether `status` also gives the machine's generation ID, which C25 asks for. C20b's other six are bound but unpublished until a program has used each: `0x0208`, `aspis.device_authority`; `0x020d`, `aspis.pci`; `0x020e`, `aspis.display`, which also waits for 256 windows and the mouse (below); `0x0219`, `aspis.net.link`; `0x0225`, `aspis.block`; and `0x0226`, `aspis.devices`.  C83's four are bound but unpublished too, while only the root server and tests use them: `0x0202`, `aspis.memory`, `0x0209`, `aspis.memory.manage`, `0x020a`, `aspis.memory.pager`, and `0x020b`, `aspis.memory.reclaim`. C23's four are unpublished too: `0x0002`, `aspis.base`, until the first manager whose objects have typed attributes; `0x020f`, `aspis.collection`, and `0x0210`, `aspis.directory`, until their first real client; and `0x022b`, `aspis.directory.record`, until a node stores a directory. `0x021a`, `aspis.net.udp`, is C75's, unpublished until C29 has used it. `0x021e`, `aspis.pdp`, is C31's, unpublished until the login has used it. `0x021f`, `aspis.policy`, is C33's, unpublished until the commands that give and take rights have used it. `0x0224`, `aspis.tree.record`, is unpublished until C35 founds the first realm that is kept. C34a's three, `0x0218`, `aspis.time`, `0x0228`, `aspis.time.control`, and `0x0229`, `aspis.time.date`, are unpublished until their first users have used them. C25's four, `0x0204`, `0x0216`, `0x0217` and `0x022a`, are unpublished until C36 has used them. C35's two, `0x022d`, `aspis.keys.root`, and `0x022e`, `aspis.ceremony.record`, are unpublished until C36 has used them. C30a's three, `0x021b`, `aspis.tree`, `0x021c`, `aspis.authz`, and `0x021d`, `aspis.audit`, are unpublished until C32 and C35 have used them. `0x022f`, `aspis.crash.record`, is unpublished until a node has written a copy. `0x0222`, `aspis.log`, is C74a's, unpublished until C74b has used it. C29's two, `0x0004`, `aspis.rpc.node`, and `0x022c`, `aspis.rpc.peers`, are unpublished until C36 has used them. C36's two, `0x0220`, `aspis.ca`, and `0x0231`, `aspis.identity`, are unpublished until a node has enrolled through them. C38's two, `0x0236`, `aspis.login`, and `0x0237`, `aspis.people`, are unpublished until a person has logged in through the login service. C45a's two, `0x0232`, `aspis.surface`, and `0x0233`, `aspis.screen`, are unpublished until Display SVG serves them to a real client. C39a's two, `0x0223`, `aspis.status`, and `0x0238`, `aspis.node`, are unpublished until C74's third step has used the first, and the shell's commands the second. C86's `0x0234`, `aspis.input.source`, is unpublished until a server of the product serves it. C46a's `0x0235`, `aspis.pad`, is unpublished, and in test images dm serves it to the shell. C44a's `0x023a`, `aspis.font`, is unpublished until a font that no image has was loaded through it. **For the interfaces of the login, the windows and rights there is a later condition than those above:** they are published only once 256 windows and the mouse are in (the project owner, 2026-12-31; [0101](0101-versions-their-names-and-releases.md), rule 9). These are `aspis.login`, `aspis.people`, `aspis.display`, `aspis.surface`, `aspis.screen`, `aspis.pad`, `aspis.authz`, `aspis.tree`, `aspis.audit` and `aspis.policy`, and, as Claude's default, `aspis.pdp`. C49a's `0x023b`, `aspis.pad.programs`, is unpublished until production has the process manager. `0x023c`, `aspis.settings`, is unpublished until two commands of the shell have used it.
6. **The random field.** Every minted ID takes 40 bits of CSPRNG output from the entropy service ([0021](0021-entropy-before-keys.md), rule 1). Every reserved ID, and every node-authority ID below 2^16, has the random field 0. A value derived from the other fields would add no uniqueness. A per-node random salt would make well-known IDs impossible to compute from the node's UUID, and an undetected clone copies the salt anyway.
7. **Sequence blocks.** Minted numbers start at 2^16. Under an authority other than the reserved one and a node's, every number below 2^16 is unused.
   - The holder of an authority's counter records the last number of a block durably before it issues any number from it. After a crash it resumes after the recorded number. Gaps are allowed, reuse never, and the counter never wraps ([0001](0001-object-identifiers.md), rule 4).
   - The recorded number is a high-water mark and never goes down. When several blocks are reserved at once, their records can land in any order, so the holder records the larger of what it holds and the block's last number.
   - A node that would pass 2^64 − 1 takes a new genesis key, and so a new authority. A derived authority (rule 9) that exhausts its counter mints no more IDs.
   - Blocks can be handed out, as the control plane does to a deploy's instances ([0027](0027-applications-extend-the-system.md), rule 5).
8. **The node UUID.** h = SHA3-256( text("aspis.authority/1") ‖ text("node") ‖ octets(oid) ‖ octets(public key) ), where `text` and `octets` are the core rules: a `len32` length, then the value ([0062](0062-core-rules-big-endian-fixed-width.md), rule 3).
   - `oid` is the complete DER (Distinguished Encoding Rules) encoding of the OID (object identifier) `id-MLDSA65-RSA3072-PSS-SHA512`, 1.3.6.1.5.5.7.6.41, with its tag `0x06` and length included: the 10 octets `06 08 2b 06 01 05 05 07 06 29`.
   - The public key is RFC 10073's composite public key, 2,350 octets: ML-DSA-65's 1,952, then RSA-3072's 398 in DER ([0069](0069-cryptography-libraries.md), rules 4 and 5). The whole frame is 2,397 octets.
   - The UUID is h's first 16 octets, with octet 6 set to `0x80 | (octet 6 & 0x0f)` and octet 8 set to `0x80 | (octet 8 & 0x3f)`. That sets RFC 9562's version 8 and variant (section 5.8), as its Appendix B.2 does with SHA-256. The other 122 bits are hash bits.
   - Only the signature key is hashed. The key-encapsulation keys are operational, and the genesis key certifies them ([0001](0001-object-identifiers.md), rule 3; [0003](0003-hybrid-post-quantum-cryptography.md), rule 2). The OID keeps a later genesis algorithm's keys from colliding with this one's ([0003](0003-hybrid-post-quantum-cryptography.md), rule 5).
9. **Authorities that aren't nodes** use the same frame, text("aspis.authority/1") ‖ text(kind) ‖ octets(owner), where the owner is the 32-octet ID of the object that owns the authority. The UUID is set from h as in rule 8.
   - **Kind `deploy`:** the owner is the deploy object's ID, of class `deploy` ([0026](0026-realm-as-cloud-provider.md), rule 11). The control plane holds the counter ([0027](0027-applications-extend-the-system.md), rule 5).
   - **Kind `issuer`:** the owner is the ID of the issuer's trust registration in the registry ([0017](0017-openid-federation-membership.md), rule 5). The registry holds the counter, and hands blocks to the service that creates principals. The trust registration's class is C36's.
   - Both counters follow rule 7. A derived authority has no well-known numbers.
   - **Unique by construction.** Object IDs are never reused, so no two owners give one authority. The registry still enrolls each derived authority and refuses one it already knows ([0001](0001-object-identifiers.md), rule 6).
   - **A revoked branch never comes back.** A re-trusted issuer or a recreated deploy has a new owner, so it gets a new authority ([0017](0017-openid-federation-membership.md), rule 5; [0026](0026-realm-as-cloud-provider.md), rule 11). A name-based input would bring a revoked authority back when a name was reused.
   - **Kind `publisher`** is reserved and not defined. D110 decides its input, which must stay the same across realms.
10. **Well-known IDs name roles.** Each of these rules has its home in another record:
    - a well-known number names a lasting role, never a per-boot instance, and no ID under a node's authority exists before its genesis key does ([0001](0001-object-identifiers.md), rule 4);
    - a reserved node-service ID always means the caller's own node's service, and is never a principal ([0001](0001-object-identifiers.md), rule 7);
    - when objects take these IDs on a boot ([0021](0021-entropy-before-keys.md), rules 3 and 5; [0050](0050-ids-for-kernel-objects.md), rule 6);
    - what a detected restore or clone does to them ([0001](0001-object-identifiers.md), rule 5). Detecting a restore or clone is [0087](0087-restores-copies-and-a-nodes-new-authority.md)'s.
11. **One library.** `crates/object-id` (`aspis-object-id`) is the only implementation of these rules. It is `no_std`, with no `alloc`, and `#![forbid(unsafe_code)]`. Its `authority` feature takes SHA3-256 from `aspis-crypto` ([0069](0069-cryptography-libraries.md), rule 2), so a user that only parses and prints IDs, such as the IDL runtime, takes no cryptography. The IDL runtime and compiler, the fuzz gate and the servers use it. `cargo xtask idl` checks that the tables of rules 3 and 5 match its constants, and `cargo xtask grammars` checks rule 2's ABNF against `grammars/object-id.abnf`.

## Consequences

- **D34, D35 and D37 are settled.** D34 by rules 2, 3 and 8, D35 by rules 4 and 5, and D37 by rule 9. **D36 is settled** by the edits of [0001](0001-object-identifiers.md) (its table and rules 4, 5 and 7), [0021](0021-entropy-before-keys.md) (rules 3 and 5, and Consequences) and [0050](0050-ids-for-kernel-objects.md) (rule 6), with rules 5 and 6 here. The call-language note's L01 and L02 are settled, L02's kernel interface list by C17a (D29).
- **The kernel's interfaces use `0x0100`–`0x0122`.** They are numbers only, and `reserved(n)` hides the authority.
- **Reserved IDs sort last.** That costs nothing.
- **IDs are 72 characters in logs,** 8 more than the 64 hex digits the build used until now.
- **The interim forms are gone.** The IDL's `hex(...)` gives way to the text form, so the compiler's fixtures' locks change. No published lock changes, because the canonical form keeps `reserved(n)`. C07's interim `reserved(n)` octets, the Nil UUID with class 0, become the Max UUID with class `interface`. That is a regeneration of the bindings, not a lock change.
- **The authority hint doesn't apply to reserved IDs.** They always mean the local node's object ([0001](0001-object-identifiers.md), rule 7, and its Consequences).
- **Still open, each with its owner:**
  - detecting a restore or clone, and what carries over after a restore ([0087](0087-restores-copies-and-a-nodes-new-authority.md); C25);
  - the `publisher` kind (D110);
  - classes for memory objects and jobs (C22, C49), and for an issuer's trust registration (C36), as rule 3 says.

## References

- [RFC 9562, Universally Unique IDentifiers (UUIDs)](https://www.rfc-editor.org/rfc/rfc9562), May 2024: sections 5.8 (UUIDv8), 5.9 (Nil), 5.10 (Max) and Appendix B.2
- [RFC 10073](https://www.rfc-editor.org/rfc/rfc10073), the ML-DSA and RSA composite: section 4.1 (the public key)
- [FIPS 202, SHA-3](https://csrc.nist.gov/pubs/fips/202/final)
- [The SPIFFE-ID standard](https://github.com/spiffe/spiffe/blob/main/standards/SPIFFE-ID.md)
- [RFC 5234, ABNF](https://www.rfc-editor.org/rfc/rfc5234) (STD 68), and [RFC 7405](https://www.rfc-editor.org/rfc/rfc7405)
- [0001](0001-object-identifiers.md), [0003](0003-hybrid-post-quantum-cryptography.md), [0013](0013-abnf-for-protocols-and-calls.md), [0014](0014-versioned-object-apis.md), [0017](0017-openid-federation-membership.md), [0018](0018-cedar-policy-language.md), [0021](0021-entropy-before-keys.md), [0022](0022-spiffe-and-wimse-workload-identity.md), [0026](0026-realm-as-cloud-provider.md), [0027](0027-applications-extend-the-system.md), [0028](0028-discovery-and-realm-catalog.md), [0050](0050-ids-for-kernel-objects.md), [0058](0058-jobs-and-budgets.md), [0059](0059-the-kernel-interface-library.md), [0062](0062-core-rules-big-endian-fixed-width.md), [0063](0063-names-and-the-canonical-call-text.md), [0065](0065-typed-errors-and-minor-versions-on-the-wire.md), [0067](0067-the-aspis-idl.md), [0068](0068-the-fuzzing-and-differential-testing-gate.md), [0069](0069-cryptography-libraries.md), [0084](0084-the-authorization-trees-format.md)
- The M3 records that hold numbers in rule 5's table: [0072](0072-the-bind-interface-and-bootstrap-binding.md), [0073](0073-the-root-server-and-the-boot-manifest.md), [0074](0074-the-memory-server.md), [0075](0075-the-device-manager-the-smmuv3-and-dma.md), [0076](0076-the-entropy-service.md), [0077](0077-the-object-store-and-the-storage-servers.md), [0078](0078-the-realm-namespace-and-path-resolution.md), [0079](0079-base-discovery-and-enumeration.md), [0080](0080-the-display-driver-interface-and-the-console-handoff.md) and [0081](0081-shutdown-reboot-and-power.md)
- [The call-language specification](../design/call-language.md): [L01](../design/call-language.md#l01-the-object-id-text-form), [L02](../design/call-language.md#l02-reserved-numbers)
- [Design backlog](../design/design-backlog.md#m3-node-user-space-and-the-entropy-gate): D34 to D37, D110, D161
