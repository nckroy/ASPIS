<!-- SPDX-FileCopyrightText: 2026-2027 Nicole Roy -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# 0078. The realm namespace and path resolution

- **Status:** Accepted
- **Date:** 2026-12-14, updated 2027-01-01

## Context

ASPIS names objects in one tree, as Domain/OS did. [0012](0012-posix-compatibility-layer.md), rule 5 makes `//` the network root and `/` a POSIX (Portable Operating System Interface) instance's root. [0002](0002-capability-security-model.md), rule 3 makes the name service the manager that binds a process to a directory. The design backlog leaves the rest open:

- **D51** asks where `//<realm>/sys/…`, `//<realm>/apps/…` and the catalog's view sit, how nodes appear, how friendly names sit over node UUIDs (universally unique identifiers), and where the name service runs. "Node names are UUIDs with a friendly name on top" is a [founding requirement](README.md#founding-requirements) with no mechanism yet.
- **D52** asks whether lookups return IDs or capabilities, what is checked at each path component, what `..` means at an instance's root and at `//`, how symbolic links and variant links work, and how a process that holds only root and working-directory capabilities reaches `//`.
- **A conflict** in the backlog, "Reaching `//` from a confined process": 0012, rule 5 makes `//` the network root, while [0025](0025-twelve-factor-app-contract.md), rule 3 says an app's process's namespace "holds only four things".

C23 builds the name service ([build plan](../design/build-plan.md)). Its scope names `/`, `//`, mounts and variant links.

### What accepted records already fix

- **IDs grant nothing** ([0002](0002-capability-security-model.md), rule 2). A process binds to an ID at the object's manager, which checks policy ([0002](0002-capability-security-model.md), rule 3; [0014](0014-versioned-object-apis.md), rule 4). An ID resolves to a capability wherever the object lives ([0004](0004-network-transparency-and-failure.md), rule 2).
- **Names are byte strings,** UTF-8 (the Unicode encoding) by convention ([0012](0012-posix-compatibility-layer.md), rule 5).
- **Examples already use `//<realm>/`** as the first component: `//<realm>/apps/<app>/<deploy>` ([0026](0026-realm-as-cloud-provider.md), rule 2) and `//<realm>/sys/sql`, where an administrator mounts an application's published object ([0027](0027-applications-extend-the-system.md), rule 8). The catalog lists mounts at system names ([0028](0028-discovery-and-realm-catalog.md), rule 2).
- **Permissions are Cedar policies in the realm's authorization tree** ([0016](0016-authorization-sparse-merkle-tree.md), rule 1; [0018](0018-cedar-policy-language.md), rule 2). A manager reads them from the tree, and asks its node's PDP (policy decision point) for a decision ([0019](0019-authzen-decision-protocol.md)).
- **A resource's parent,** such as its containing directory, comes from the object's manager ([0018](0018-cedar-policy-language.md), rule 3). Directory-inherited access comes from Cedar's entity model (its Consequences). Yet directories belong to the name service and files to their type managers. So a file's manager must learn which directories hold it. Nothing said how.
- **Before the first PDP,** authority comes only from the capabilities the root server hands out ([0018](0018-cedar-policy-language.md), rule 5). [0072](0072-the-bind-interface-and-bootstrap-binding.md) gives each client one bind grant per manager its manifest allows (rule 4). A manager authorizes a bind by the grant's badge, and never hands out its unbadged endpoint (rule 2).
- **The node's root directory** is a node-authority well-known object, `0xf001`, of class `directory` ([0070](0070-the-object-id-format.md), rule 5). It carries no ID until the key service reports the node's authority, and is reached only by capability until then ([0050](0050-ids-for-kernel-objects.md), rule 6).
- **A process starts with what spawn gives it:** named initial capabilities, delivered in the startup block, a page the spawner fills ([0060](0060-processes-native-spawn-and-elf.md), rules 2 and 4). The startup block's CAPS record names each capability with a label of 1 to 32 octets. These are names, not paths.

### The constraint that shapes M3

M3 has no node authority. The key service mints the genesis key in M4 (C25). So in M3 nothing but reserved objects has an ID, and storage can't mint one ([0001](0001-object-identifiers.md), rule 4). There is no PDP (C32), no token on a bind (C39), no network server (C29), no location service (C50) and no realm. A directory entry that maps a name to an ID has little to map to. The options were volatile entries in M3 with persistent ones tested on the host; store-local handles renamed at genesis, a second naming scheme to retire; or a fixed test authority in test builds, shared with C22. The project owner chose the first: host tests with synthetic IDs, and no test authority now.

### Precedents and options

- **Domain/OS** had one hierarchy: `//` the network root, `/` the node's root. Directories mapped each name to a UID (unique identifier) or to a link substituted during resolution ([research note, §2.3](../research/aegis-domain-os.md#23-naming)). `//` listed nodes by friendly name over a node number, and every node kept a copy of the network root (the comp.sys.apollo FAQ, or frequently asked questions, items 4.22 and 5.13). Variant links put `$(SYSTYPE)` in link text, so one path resolved differently for BSD (Berkeley Software Distribution) and System V processes. Where Domain/OS took the variable's value from isn't confirmed from a primary source: FAQ item 5.23 shows only a path, and *Domain/OS Design Principles* is still unread.
- **DCE** (Distributed Computing Environment) 1.1 names a global root `/...` and the local cell's root `/.:`. ASPIS realms are "like DCE cells" ([0004](0004-network-transparency-and-failure.md), rule 1), so `//<realm>/…` is DCE's `/.../<cell>/…`, and a link to the local realm is DCE's `/.:`.
- **Plan 9** gives each process its own namespace, built with `bind` and `mount`. Its kernel keeps each channel's absolute name, so `..` is lexical (Pike, "Lexical File Names in Plan 9").
- **Fuchsia** has no global root. Each component receives "a table that maps one or more namespace path prefixes to object handles", and "There is no ambient authority." Its servers refuse `..`, and the client library cleans paths lexically. A symbolic link's target means nothing to the server; the client follows it.
- **QNX** sends each path to a central process manager, which matches it against a prefix tree of resource managers. That central table is a hub every open passes through.
- **seL4's Microkit and Genode** resolve names at build time or through the parent that starts a process. Capability systems put naming in user space, close to whoever starts the process.
- **NetBSD's magic symlinks and DragonFly BSD's `varsym`** expand variables inside ordinary symbolic links. That reinterprets links that programs wrote literally.
- **POSIX.1-2024** (Issue 8), XBD (the Base Definitions volume) 4.16: after two leading slashes, "the first component following the leading <slash> characters may be interpreted in an implementation-defined manner", and "in the root directory, dot-dot may refer to the root directory itself". Its floor on symbolic links followed, `_POSIX_SYMLOOP_MAX`, is 8. Linux follows at most 40, and its `openat2` can refuse to leave a starting directory (`RESOLVE_BENEATH`).

The options weighed, question by question:

- **What sits at `//`:** realms by domain, each with its own top-level names (chosen); `//` as the local realm, with others under `//realms/` (which changes a path's meaning with the realm it is used in, and contradicts the examples above); or nodes, as in Domain/OS (no home for realm-wide names).
- **Friendly node names:** one lowercase DNS (Domain Name System) label with a separate UTF-8 display name (chosen); or any UTF-8 name, which allows look-alike characters, needs IDNA (Internationalized Domain Names in Applications) to reach DNS, and can't travel in ASCII (American Standard Code for Information Interchange) kernel arguments ([0041](0041-boot-abi.md), rule 5).
- **Where the name service runs:** one per node (chosen); one per POSIX instance (native processes have no instance); one per realm (a partition breaks local lookups).
- **Who resolves:** the client, with each manager resolving as far as it owns (chosen); one component per call (slow); a central resolver (a hub).
- **What a lookup returns:** the ID and a way to bind (chosen); IDs only (nothing yet finds an ID's manager); capabilities only (the name service would bind on the target's behalf, a confused deputy, and a persistent entry can't hold a capability).
- **Checks:** a lookup check on every directory traversed (chosen); only the starting capability and the final bind, as Fuchsia and Capsicum do, under which denying a directory doesn't stop traversal past it.
- **`..`:** lexical in the client (chosen); server-side, which lets a directory capability reach its parent and breaks confinement.
- **Variant links:** a separate entry kind with a fixed set of variables the spawner sets (chosen); Domain/OS's `$(NAME)` in ordinary links, from the environment, which changes the meaning of POSIX links that contain `$(` and lets a caller steer what a trusted program opens; or none.
- **Reaching `//`:** through a per-process table of path prefixes (chosen, the backlog's named option); or always, filtered by policy, which is ambient authority.
- **Mounts:** both shared mounts and per-process views (chosen); only one of them.

Claude drafted this record from the options set out for the project owner, who accepted every recommendation on 2026-12-14.

## Decision

1. **`//` lists realms by their domain.** `//<realm-domain>/` is the realm's root. Under it are `nodes`, `sys`, `apps`, `catalog` and `principals`.
   - `sys` holds realm functions ([0027](0027-applications-extend-the-system.md), rule 8), `apps` the apps and their deploys ([0026](0026-realm-as-cloud-provider.md), rule 2), `catalog` the catalog's view ([0028](0028-discovery-and-realm-catalog.md)), and `principals` people, groups and services.
   - Each node's root directory has a `realm` link to its own realm's root, as DCE's `/.:` is, so a script needn't spell the domain.
   - **Until the node belongs to a realm, `//` is empty** and takes no change, and `/` has no `realm` link. There is no domain to show yet, and a made-up one would mislead.
2. **Friendly node names are entries in `//<realm-domain>/nodes/`,** each naming a node object's ID. The realm registry keeps them unique.
   - A friendly name is one lowercase DNS label: an LDH (letters, digits, hyphen) label of RFC 5890, section 2.3.1, with lowercase letters only. That is 1 to 63 octets of `a`–`z`, `0`–`9` and `-`, with no hyphen first or last. So it is also `<name>.<realm-domain>` in DNS, and fits ASCII kernel arguments.
   - A name in the form of a UUID, 8-4-4-4-12 hexadecimal digits, isn't a friendly name, though it is such a label. It would hide the entry of the node that has this UUID (below).
   - A UTF-8 display name is a separate attribute of the node object.
   - A rename changes the entry, never an ID.
   - The text form of the node's UUID also resolves in `nodes/` ([0070](0070-the-object-id-format.md), rule 8, the node UUID; rule 2, its text form).
3. **Each node runs one name service.** It manages the directories stored on that node, and is their manager in the sense of [0002](0002-capability-security-model.md), rule 3.
   - It is node service `0x8004` ([0070](0070-the-object-id-format.md), rule 5). Like every reserved node-service ID, it always means the caller's own node's service ([0001](0001-object-identifiers.md), rule 7).
   - Realm directories are presented by the realm services that own their data, not copied into any name service.
   - Each node's name service builds `//` itself.
   - A POSIX instance has no name service of its own. Its `/` is a root directory capability ([0012](0012-posix-compatibility-layer.md), rule 3).
4. **The client resolves a path.** The client runtime sends the rest of the path to the directory session it starts from. That manager resolves every component it owns, and returns either the final entry or a continuation. A continuation holds what to go on with, a link's target or the next object's ID, and how many octets of the path are done. The client has the path, so nobody sends the rest back.
   - A continuation comes at a symbolic link, at a variant link, and at an entry whose target another manager serves (a shared mount, rule 12). A link that ends the path is one too: the client decides whether to follow it.
   - A path that goes on past an object which is no directory and no mount is an error, which says how far the path got.
   - A resolution follows at most 40 continuations, Linux's limit. One that needs more fails in the client, with an error of the client's own: no manager sees the whole path.
   - A `..` or a link that crosses prefixes (rule 10) costs calls too, so a resolution makes at most 128. Its caller gives one deadline for all of them, and there is no default.
   - So a path costs one call per manager crossed, not one per component, and no central resolver sits in every open.
5. **An entry holds its target's ID and kind.** The kinds are an object, a symbolic link and a variant link (rule 9).
   - **Once managers can take each other's sessions for a person** (C39's part between managers, not built), a lookup returns the target's ID and, where another manager serves it, a capability to that manager's bind endpoint. That capability grants only the right to ask for a bind, as a DCE server entry gave a binding. The bind is still made at the target's manager, which checks policy ([0002](0002-capability-security-model.md), rule 3).
   - **Until then** lookups return IDs only. A client binds a target with a grant its manifest already gave it, and a person's program shows its tokens there ([0072](0072-the-bind-interface-and-bootstrap-binding.md), rule 4). The name service holds no other manager's bind capability, so it can neither act as a confused deputy nor pass on grants beyond the caller's manifest.
   - When the final object is one the name service itself serves, such as a directory, `open(path, interface, major, minimum minor)` resolves and binds in one round trip.
   - **`open` serves the directory interface alone,** and its session has the caller's own action groups at most. Any other interface is refused before the path is looked at. To list a directory is a right of its own, so `aspis.collection/1` is opened by another method, `open_collection`, in another group. **A session opened on a lent copy ends with that copy** (C49a; [0066](0066-capability-parameters-and-server-streams.md), rule 5), so a shell that crashes leaves no folder open here. `aspis.base/1` needs an ordinary bind ([0079](0079-base-discovery-and-enumeration.md), rule 2). Otherwise a client that may only look names up could list them all, or describe without a grant for it.
6. **Every directory traversed is checked for lookup,** with one AuthZEN batch per manager crossed ([0019](0019-authzen-decision-protocol.md)). A walk starts from a directory session whose bind was checked, so it checks the directories below.
   - This gives directory permissions one meaning, for native and POSIX programs alike: a denial on a directory stops traversal past it ([0012](0012-posix-compatibility-layer.md), rule 6).
   - **A name service that checks people asks the PDP about each directory** (C39a; [0099](0099-the-token-profile-and-login.md), rules 24 to 28). Test images have one, and production's doesn't check people yet: its directories have no IDs that a right could name (rule 11). Where people are checked:
     - **A person's session goes down one name at a time.** A path that leads through a directory is answered with a continuation at that directory, on the same manager. The client runtime opens it and goes on from there, and the new session is asked about at its first use. So the PDP is asked once for each directory, and not yet in one batch. The batch needs a question about many objects, which `crates/enforce` doesn't have.
     - **A directory that a person may not see isn't there** for them: `no_such_object`, whether or not it exists. The same goes for a damaged one, whose attributes nobody can tell the PDP.
     - **`rename` to a path of more than one name is refused** with `method_not_granted`. The person renames within one directory. The directories on the way would each need a question in the middle of a change.
     - **A server that the check itself needs shows no token.** Its grant has the role 2 (rule 10), and one for `//` the role 1. A grant with neither gets nothing without tokens, so an entry of the manifest that somebody forgot is refused and not let in.
     - **The name service starts without the PDP and the time service,** which come after it in the boot's order ([0073](0073-the-root-server-and-the-boot-manifest.md), rule 3, `start_without`). So a node whose PDP fails still has its names, for all that show no token. People get nothing there until the PDP answers.
     - **It tells the PDP where its directories are a little at a time:** for half a second between two messages, for one second before a question, and in one call of at most a second after a change. What is left over is said later, and until all is said nobody is asked about. So a slow PDP keeps people waiting, and other clients no longer than that.
     - **One person has at most 4 sessions there,** of the 8 that one grant can have. The next one ends that person's session that was used least recently, with `session_ended` and `expired` ([0099](0099-the-token-profile-and-login.md), rule 28).
     - **A change takes at most 35 seconds in that build,** and not 50, so that a turn with its questions, 47.5 seconds by these limits, stays within the root server's limit for a name service with stored directories ([0082](0082-supervision-of-system-servers.md), rule 7). All of these times and numbers are C39a's defaults.
   - **In a name service that checks nobody,** the bootstrap authorizer makes the check from the session's grant: a session whose grant includes the directory interface's `lookup` action group passes every directory that manager owns. For servers that show no token it stays so everywhere.
   - **Every method that goes down a path is checked,** whatever group it is in. A session without `lookup` stays in its own directory: with `list` it lists that one, and with `change` it renames within it. A path below it is refused before it is looked at, so the refusal tells nothing of what is there.
7. **A directory has exactly one parent. Other objects may have several.**
   - Each object's manager keeps the IDs of its parents, as part of the object. The name service's link and unlink update them. That is how a manager gives the PDP a resource's parent ([0018](0018-cedar-policy-language.md), rule 3), with no change to that rule or to [0002](0002-capability-security-model.md), rule 3.
   - A directory's ancestors are its path, which its name service knows.
   - **A directory has no attributes that a rule could ask about.** The number of its entries was one. Every name that came or went changed it, and then everybody with a session on the directory was asked about again, while no rule used it. So it is gone (the project owner, 2026-12-31). The name service doesn't give it out through `aspis.base/1` either, which is Claude's default.
   - **A directory and an object of another manager are never in one commit.** So after a crash or a restore an entry may name an object that isn't there, and a bind says so. A program that creates commits the object first and then links it. One that deletes unlinks first (C23b's default).
   - **Parents reach the PDP in two ways.** With each request the manager sends the object's direct parents. The levels above those the PDP completes from a table of directories in its own memory, since it never asks the name service ([0085](0085-cedar-schemas-and-the-authzen-profile.md), rule 6, and [0092](0092-the-node-pdp-and-the-policy-service.md), rule 4).
   - **The name service fills that table,** with the methods of the group `place` of `aspis.pdp/1`: all of its directories after each start of the PDP, and then each new one, each move and each removal. Until it has said where a directory is, everything in that directory is denied. Both sides are built (C39a), the name service's in test images.
     - It says all of it before its first question to a run of the PDP, and each change before it answers it. So it never asks about a tree that the PDP doesn't have.
     - **If the PDP can't be told, the change is answered all the same,** since it is stored by then. The name service then asks nothing until it has said what it owes. It tries by itself, and rests four times as long as the last try took, from 1 to 20 seconds. Servers that need no token have their names meanwhile, and people wait.
   - *Open:* the protocol by which link and unlink reach the other manager. It is in C39a's row of the build plan, and not built.
8. **`..` is lexical, in the client runtime.**
   - The runtime keeps each directory capability's resolved path, with symbolic links already expanded. `..` drops the last component.
   - `..` is clamped at the process's root and at `//`: `/..` is `/`, and `//..` is `//`.
   - A directory capability opened in beneath mode refuses a `..` that would leave it, as Linux's `RESOLVE_BENEATH` does.
   - A manager never resolves `..`, and refuses a path that contains it. So a directory capability never reaches its parent.
   - Because links are expanded first and a directory has one parent (rule 7), this `..` is POSIX's physical one.
   - A path that doesn't begin with `/` starts at an open directory. That directory counts as one more prefix (rule 10), at its own path, and goes before a prefix of the table at the same path: it is what the caller holds.
   - **It counts only until the path leaves it:** by a `..` above it, or by a link whose target begins with `/`. It never counts for a path that begins with `/`. Such a name is what the table says now, as with POSIX's `openat`. The open directory may have been renamed, and another made in its place.
9. **Variant links and symbolic links are entry kinds of their own.**
   - **A variant link** is made by a native call, never by POSIX `symlink`. Its target may use `$(NAME)` with one of a fixed set of variables: `SYSTYPE` (the personality), `ARCH`, `NODE` and `REALM`. The process's spawner sets their values with its namespace (rule 10). The program's environment never does, so a caller can't steer what a trusted program opens.
   - **A symbolic link** holds an opaque target of octets, which no manager interprets. The client runtime follows it, as POSIX resolves one: a target that begins with `/` from the process's root, any other from the link's directory. POSIX `symlink` and `readlink` map onto it.
   - Following either kind counts against rule 4's 40 continuations, which bounds loops.
10. **A process's namespace is a bounded table of path prefixes,** each mapped to one of its initial capabilities. The runtime resolves a path from the longest prefix that matches it.
    - A prefix matches whole names: `/a` covers `/a/b`, and not `/ab`. `/` never matches a path under `//`, nor `//` one under `/`.
    - The table is read again after every link and every `..`, with the path as it is by then. Either can lead into another prefix, or out of one.
    - A prefix needn't be reachable in the tree above it, as a mount point is in POSIX. What that tree has in the prefix's place isn't seen. To ask the tree first would cost a call on every path.
    - What no prefix covers has no name for the process. No call is made for it.
    - The table travels in the startup block's NAMESPACE record, type 13. It lists at most 8 prefixes of at most 48 octets each, and names each prefix's capability by its index in CAPS: a session of the directory, or a bind grant for it. The record's layout is in the [kernel specification](../design/kernel-specification.md#the-startup-block), and it comes in the block's minor 1.2. That is about 0.5 KiB at most. A worst-case block must still fit in its one page, and the minor that adds the record carries a test that it does ([kernel specification K91](../design/kernel-specification.md#k91-the-startup-blocks-minor-11)).
    - A spawner with a larger namespace passes it as a memory object named in CAPS.
    - The record also carries the value of rule 9's `SYSTYPE`: `native`, `posix` or none. `ARCH` is `aarch64` on every node. `NODE` and `REALM` have no value until the node belongs to a realm, and nothing carries them yet. A variant link that names a variable without a value is an error, not an empty name.
    - **A process reaches `//` only if its spawner gives it**, as a prefix in this table ([0012](0012-posix-compatibility-layer.md), rule 5). The default POSIX instance's root includes it. An app's processes get only the four things of [0025](0025-twelve-factor-app-contract.md), rule 3, and reach realm objects through their bindings.
    - **Until a PDP decides binds, the grant says which root it leads to.** A bind that names no object gets `/`. It gets `//` where the boot manifest gives its grant the role 1 ([0072](0072-the-bind-interface-and-bootstrap-binding.md), rule 5). The role 2 leads to `/` as no role does, and needs no token where the name service checks people (rule 6). A grant with another role leads to neither. The boot manifest's checks hold each prefix to that: one at `//` or below it can't have a grant for `/`, nor any other prefix one for `//`. Else whoever may change the node's `/` would say what a realm's name means.
11. **In M3 the name service serves volatile entries and reserved IDs.**
    - A volatile entry lives only in the name service's memory, and is lost when the node stops.
    - Persistent entries, which name objects with node-authority IDs, are built in C23 and tested on the host with synthetic IDs, on the store's simulated disk. A chunk of its own, C23b, connects them to the storage server. What the rest of this rule says is built, and tested on the host over the storage server's own logic.
    - **In test builds the name service stores its directories on a node,** under the one test authority that the storage server's tests have too ([0036](0036-qemu-configuration-and-test-builds.md), rule 6). **Production's names are still volatile,** and its program has none of this. It takes the store once C25's key service can say which authority the node has.
    - **`0xf001` is how a client names the node's root directory, and is never stored.** It follows from the node's authority ([0050](0050-ids-for-kernel-objects.md), rule 6), so a stored copy would no longer name this node's root once the node has a new authority. The stored root directory says that it is the root. **The object that holds it in the store has an ordinary ID and a mark,** an attribute that no other object of the name service has. The name service finds it by that mark among its own objects, so neither a new authority nor a restore without the key slot loses it. It makes a root only where it has no object at all, by a search that the store answered in full. No entry of a stored directory holds an ID below 2^16 under the node's own authority, for the same reason. **The same goes for whatever else is stored:** a record says which role it means, such as "this node's root directory", and never that object's ID ([0087](0087-restores-copies-and-a-nodes-new-authority.md), rule 9). The key service makes the authority (C25), in test images so far, and makes another when it finds that the disk was restored or copied.
    - **A stored directory is one object of the store,** in the form of `aspis.directory.record/1`. It holds at most 256 entries, those that are gone and still remembered among them. When it is full, its oldest remembered deletion goes.
    - **A change is one commit** ([0077](0077-the-object-store-and-the-storage-servers.md), rule 3), of all the directories it touches. The name service's memory changes after the commit, and a watcher is told last. So a crash leaves all of a change or none.
    - **All stored directories are read when the name service starts.** It has room for 64 directories and 512 entries, and an entry that isn't in memory can't make a walk fail half way.
    - **A directory whose record is wrong is `damaged`,** and no other is. It answers so to everything, and its entry can't be removed or renamed, since nobody knows what it holds. It takes no room but its own entry's, so others may take what it had. Whether it is damaged never depends on how much room there is. The same holds for a directory that can't be read because a node of the store's own tree is damaged: that doesn't pass, so nobody waits for it (C23b's default).
    - **When the store can't say whether a commit was made,** the client gets `storage_failed`, which promises nothing about the change. The directories of that commit answer so to everything until the name service has started again and read what is there.
      - The name service answers that client, and then starts again by itself. A change that surely wasn't made, because the store was busy, is refused with `not_ready`, and may be tried again (C23b's defaults).
      - What such a change left in the store is taken back before the next change begins. If the store only has no time for that, the next change is `not_ready` too. If it can't do it at all, that directory alone answers `storage_failed`, and all others go on.
    - **Before the node has an authority, and until the directories are read,** every method on `/` is refused with `not_ready`, or with the system's `overloaded` where the interface has no error of its own. The boot doesn't wait for it. (This, and the next two, are C23b's defaults.)
    - **Until then a bind by an ID,** but the service's own `0x8004`, is refused with `overloaded`, and never with `no_such_object`, which would say that the object is gone. While there is no authority, `0xf001` is nobody's ID ([0050](0050-ids-for-kernel-objects.md), rule 6). Whoever shows tokens is told `overloaded` for that one too, since it may become this node's root (C39a's default).
    - **Every stored directory may have two pages, and all together 896 more.** A directory's object never gets shorter, so its pages come back only when it is removed. One that can't grow takes entries in the pages it has, and then answers `directory_full`.
    - **When the root can't be told,** `/` is `damaged` for that run, and a bind by an ID is refused with `internal`. Nobody is told to come back, since waiting doesn't help. That is so when the service has objects and none has the mark, when more than one has it, or when it has more than 1,024 objects and no root was seen among them. It makes no root then. (This, and the next three, are C23b's defaults too.)
    - **A search that can't come to its end takes the one marked root that it has seen.** What can't be read may be another manager's, and must not take all names away. If the root wasn't seen, `/` stays `not_ready`, no root is made, and the search begins again every ten minutes. A root behind a damaged node of the store's tree isn't found today, since the storage server's search ends there.
    - **A store whose list of objects is damaged never gets a new root.** The storage server then says that something is `missing` ([0077](0077-the-object-store-and-the-storage-servers.md), rule 1). The name service searches three times in all, and takes the one marked root that it has seen. Without one `/` is `damaged` for that run. That holds also if a later search of the same run has nothing missing: a store that says both can't be trusted to have had no root (C23b's defaults).
    - **A store that is slow hasn't failed.** A directory is read in as many pieces as it takes. It is passed over after three failures, or after ten minutes in which nothing of it came.
    - **A directory at which the store failed is looked at again every ten minutes.** Once it can be read, the name service starts again by itself and reads it. Until then it answers `storage_failed`.
    - **What may be stored keeps its room.** A directory that finds no room at the start would be damaged though its record is right. So room that the next start may need is given to nothing new:
      - An entry whose commit may have been made keeps the room of one entry, and of its directory or its link, until the name service has started again.
      - While a directory couldn't be read at the last start, a new entry can only take the place of one that was removed since.
      - The client gets `directory_full` or `limit_reached`, and nothing has changed.
    - **A store can still have more than the name service has room for:** another system wrote it, or a damaged directory can be read again after others took its room. Then a sound directory finds no room at the start, and answers `damaged` too. Which one it is depends on all that are read before it.
      - The name service makes and moves nothing in such a store. It removes an entry only if every directory that it can use now still has its room at the next start. It refuses anything else with `directory_full`.
      - So the store gets smaller. When all of it fits, the next start finds every directory, and takes every change again.
    - **Nobody can throw a damaged directory away in M4,** as the project owner decided on 2026-12-24. The question comes back with C42.
    - **A store without room refuses what needs another page:** a new directory, and an entry for which its directory has to grow. The client gets `directory_full`, and nothing has changed. A removal works, and so does every change within the pages that a directory has. The store keeps room for the next version of each page that is there ([the object store note](../design/object-store.md#reservation)).
    - **A record's positions can't use up those of other directories.** Positions stay below 2^63, and a change that would need a higher one is refused. A stored position of 2^62 or more, which no manager reaches by itself, counts for its own directory alone. So such a directory may take no more changes, and every other goes on.
    - **A stored directory has an ID, so it serves `aspis.base/1`** ([0014](0014-versioned-object-apis.md), rule 5), and may be bound by that ID. The bind needs a grant that names the ID. A grant for `/` is enough for `/` alone, by its ID or by `0xf001`. Otherwise a client could reach a directory by its ID without the right to look names up (rule 6).
      - **A person who shows tokens may bind any stored directory by its ID** (C39a), whatever the grant names. The PDP decides about that directory, with all that are above it. So a policy that forbids something in a directory and below it must say `resource in`, since `resource ==` is about that one alone. The root is `0xf001` to a person, and never the ID that it is stored under.
    - **`/services` is an ordinary stored directory** (C39a). At each start the name service puts in the name of each server that runs and has a well-known ID, and takes out the names that lead to one that doesn't run. Its settings say which run. What others put there stays, and if somebody moved the directory away, a new one is made. If it can't be filled in three tries, the log says so and the name service goes on. Production has none, since its names are volatile.
    - **A tree is of one kind.** A new directory is stored exactly when its parent is, and a rename between a stored and a volatile directory is refused.
12. **Shared mounts are entries, and per-process views are the namespace table.**
    - **A shared mount** is a directory entry whose target another manager serves. Resolution continues at that manager (rule 4). Everyone who resolves through the directory sees it. It is made with the directory interface's `mount` method. The administrator's mounts of [0027](0027-applications-extend-the-system.md), rule 8 are this kind.
    - **A per-process view** is the spawner's namespace table (rule 10). It needs no new mechanism.
    - **Nobody makes a shared mount yet.** The name service refuses `mount` to everybody, no manifest gives its action group, and no policy that ships permits it. Once it is built, the PDP authorizes it for people as a directory action.
    - In a POSIX instance, `mount` maps to a shared mount on a directory that instance's servers own, and `chroot` to a per-process view: the process gets a different root capability.

The directory interface is `aspis.directory/1`, number `0x0210` ([0070](0070-the-object-id-format.md), rule 5). It builds on the enumeration interface, `aspis.collection/1` ([0079](0079-base-discovery-and-enumeration.md), rule 3). The built-in type `aspis.directory` is `0x1001`. The interface's methods are in `interfaces/aspis/directory/v1.idl`, in four action groups:

- `lookup`: `walk` and `open`;
- `list`: `open_collection`, which also needs `lookup` for a path that isn't empty (rule 6);
- `change`: `link`, `link_symbolic`, `link_variant`, `make_directory`, `unlink` and `rename`, which replaces nothing and stays below the session's directory, and also needs `lookup` for a path of more than one name (rule 6);
- `mount`: `mount`.

It stays unpublished until its first real client, which publishes it with `aspis.collection/1`.

This diagram shows a resolution that crosses two managers once lookups return a capability to the next manager's bind endpoint (rule 5), and each manager asks in one batch (rule 6). Neither is built. Until then the continuation carries no capability, and the client binds manager B with a grant from its manifest.

```mermaid
sequenceDiagram
    participant C as Client runtime
    participant A as Name service (manager A)
    participant B as Manager B
    C->>A: walk "a/b/c/d" on a directory session
    A->>A: check lookup on its directories in the path, in one batch
    A-->>C: continuation at b: target ID, B's bind capability, 3 octets done
    C->>B: bind the target ID, aspis.directory/1
    B-->>C: directory session
    C->>B: walk "c/d"
    B->>B: check lookup on its directories in the path, in one batch
    B-->>C: final entry: ID and kind
```

## Consequences

- **This record settles D51 and D52,** symbolic links and mounts included, and answers the conflict "Reaching `//` from a confined process" with the edit of [0012](0012-posix-compatibility-layer.md), rule 5 (rule 10). D51 by rules 1 to 3, D52 by rules 4 to 10 and 12.
- **The 0018 gap closes without an edit.** Rule 7 gives each manager its objects' parents, as [0018](0018-cedar-policy-language.md), rule 3 requires, and gives `..` a single meaning. The cost: link and unlink become two-manager operations.
- **A walk is to cost one PDP batch per manager crossed.** As built it costs a question for each directory. POSIX programs and administrators get the behavior they expect from directory permissions.
- **Lookups return IDs only, for now.** A client must hold a manifest grant for every manager it binds. That costs little so far, since no shared mount exists.
- **How long people wait for names** was measured in QEMU on the development Mac on 2026-12-26, on 4 cores.
  - With 5% of a core a command such as `ld` took about 1 s. Other clients waited 0.4 s at the most while people worked. While the PDP was stopped they waited 2 s once and then about 1 s for each try, and up to 1.4 s while the PDP first started.
  - With production's 1% a command took 2 to 4 s. Others waited up to 5.6 s.
  - So a name service that checks people is to have 5% of core 1 in production (the project owner, 2026-12-30). Production's row, for the one that checks nobody, still has its 1% of core 2. On a machine with two cores that core is the PDP's too, and has less than 2% left.
- **Checking people takes memory:** 449,120 octets of a heap of 1 MiB, and 654,048 of a stack of 1 MiB, in the same boots. The name service that checks nobody has no heap.
- **QEMU (Quick Emulator) shows stored directories in test builds alone** (rule 11). C23b's boot tests make names on 1, 4 and 8 cores, and find each one after a restart of the name service, a restart of storage, a reboot and a loss of power. They also show a full store, one that is busy for some seconds, and an authority that comes late. A damaged store and one that fails are shown on the host alone. No test shows production's names stored until its program has the store, which needs C25.
- **A start with a full store is slow at production's share of 1%.** With 63 directories it took 35 s on the development Mac under QEMU's emulation, on 2026-12-24, and until then `/` answers `not_ready`. A change took 0.2 to 0.5 s there, and 1.0 s at the most. The name service may need a larger share once production's names are stored.
- **Directory capabilities stay confined.** No server resolves `..`, so a capability to a directory reaches only what is below it.
- **Variant links keep the AEGIS feature** without reinterpreting ordinary links. The set of variables must be curated, and grows only by editing rule 9.
- **The startup block gains a record.** Its page was nearly full in the worst case, which is why the table is bounded (rule 10).
- **Still open, each with its owner:**
  - how a process learns the values of `NODE` and `REALM` (C36, with the names themselves), and the form of a namespace of more than 8 prefixes (C49);
  - whether rule 11's bounds on stored directories stay, whether anybody may repair or remove a damaged one, and what makes a store smaller that has too much for removals alone (C42);
  - a limit for each account on the entries it makes. Until then a client that may change a directory can fill the name service's table for everyone (C49);
  - which realm service presents each realm directory: the registry (C36), the catalog (C51) and the control plane (C54) are the candidates, and who presents `sys` is not decided;
  - how other realms appear under `//` (D114);
  - where a new node's friendly name comes from, and its default before an administrator picks one (D94);
  - how link and unlink reach the other manager, and how a client reaches one that its manifest gives no grant for (rules 5 and 7);
  - `obty /services/names` for a person: the name leads to the service's own ID, `0x8004`, for which no object type and no policy exists, so the bind says `no_such_object`;
  - who names the root directory in the first tree's policies when the node isn't the realm's founder, or got a new authority after a restore. The policy names one node's root, so it no longer fits then ([0092](0092-the-node-pdp-and-the-policy-service.md), rule 11);
  - whether a node with one core gets a name service that checks people. The PDP has 40% of a core, and all of it together doesn't fit;
  - where a subtree's failure policy is recorded ([0012](0012-posix-compatibility-layer.md), rule 7), what `readlink` shows for a variant link, and remote paths such as `//<realm-domain>/nodes/<node>/…` in POSIX (C42);
  - assembling namespaces for the processes the process manager spawns (C49), and the exact contents of an app's namespace (D107);
  - reaching directories on other nodes (C29) and objects that moved (C50);
  - where Domain/OS took `$(SYSTYPE)`'s value from. It doesn't change rule 9.

## References

- [0001](0001-object-identifiers.md), [0002](0002-capability-security-model.md), [0004](0004-network-transparency-and-failure.md), [0012](0012-posix-compatibility-layer.md), [0014](0014-versioned-object-apis.md), [0016](0016-authorization-sparse-merkle-tree.md), [0018](0018-cedar-policy-language.md), [0019](0019-authzen-decision-protocol.md), [0025](0025-twelve-factor-app-contract.md), [0026](0026-realm-as-cloud-provider.md), [0027](0027-applications-extend-the-system.md), [0028](0028-discovery-and-realm-catalog.md), [0041](0041-boot-abi.md), [0050](0050-ids-for-kernel-objects.md), [0060](0060-processes-native-spawn-and-elf.md), [0070](0070-the-object-id-format.md)
- [0072](0072-the-bind-interface-and-bootstrap-binding.md) (rules 2 and 4) and [0079](0079-base-discovery-and-enumeration.md) (rule 3)
- [Design backlog](../design/design-backlog.md#m3-node-user-space-and-the-entropy-gate): D51, D52, D94, D107, D114; [Conflicts between accepted ADRs](../design/design-backlog.md#conflicts-between-accepted-adrs)
- [Build plan](../design/build-plan.md): C23; [POSIX compatibility note, §4.4](../design/posix-compatibility.md#44-pathnames); [extensibility and discovery note, §8](../design/extensibility-and-discovery.md#8-open-questions); [node components](../design/node-components.md); [kernel specification, the startup block](../design/kernel-specification.md#the-startup-block)
- [0085](0085-cedar-schemas-and-the-authzen-profile.md), rule 6: how a manager sends an object's parents
- [AEGIS and Domain/OS research note, §2.3](../research/aegis-domain-os.md#23-naming)
- [comp.sys.apollo FAQ](https://jk.kom.tuwien.ac.at/Software/Apollo/FAQ.html), revision 5, December 2001: items 4.5, 4.22, 5.13 and 5.23
- The Open Group, [*DCE 1.1: Directory Services*, chapter 1](https://pubs.opengroup.org/onlinepubs/9629499/chap01.htm)
- Plan 9: [`walk(5)`](https://9p.io/magic/man2html/5/walk); Rob Pike, ["Lexical File Names in Plan 9, or Getting Dot-Dot Right"](https://9p.io/sys/doc/lexnames.html)
- Fuchsia: [Namespaces](https://fuchsia.dev/fuchsia-src/concepts/process/namespaces); ["Dot-dot considered harmful"](https://fuchsia.dev/fuchsia-src/concepts/filesystems/dotdot); [`fuchsia.io`](https://fuchsia.dev/reference/fidl/fuchsia.io)
- QNX 8.0 System Architecture, ["Resolving pathnames"](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.sys_arch/topic/proc_Resolving_pathnames.html)
- [seL4 Microkit User Manual, v2.4.0](https://github.com/seL4/microkit/blob/2.4.0/docs/manual.md) (30 October 2026); *Genode Foundations* 26.05, ["The init component"](https://genode.org/documentation/genode-foundations/26.05/system_configuration/The_init_component.html)
- NetBSD [`symlink(7)`](https://man.netbsd.org/symlink.7); DragonFly BSD [`varsym(1)`](https://man.dragonflybsd.org/?command=varsym&section=1)
- [POSIX.1-2024](https://pubs.opengroup.org/onlinepubs/9799919799/basedefs/V1_chap04.html) (IEEE Std 1003.1-2024, The Open Group Base Specifications Issue 8), XBD 4.16, Pathname Resolution
- Linux man-pages 6.20: [`openat2(2)`](https://man7.org/linux/man-pages/man2/openat2.2.html) and [`path_resolution(7)`](https://man7.org/linux/man-pages/man7/path_resolution.7.html)
- [RFC 5890](https://www.rfc-editor.org/rfc/rfc5890), Internationalized Domain Names for Applications (IDNA): Definitions and Document Framework, section 2.3.1 (LDH label)
