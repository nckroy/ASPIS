// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The reserved authority and the well-known table (ADR 0070, rules 4
//! to 6).
//!
//! The reserved authority, [`RESERVED_AUTHORITY`], is RFC 9562's Max
//! UUID. Its IDs are identical on every node (ADR 0001, rule 7). It and
//! every node's authority share one space of numbers below 2^16, with
//! disjoint ranges, so a number alone names a role and its range fixes
//! its class ([`TABLE`]). Every reserved ID and every node-authority ID
//! below 2^16 has the random field 0 (rule 6), so each is a pure function
//! of its authority and number: [`reserved`] and [`node`] compute them.
//!
//! A well-known number names a lasting role, never a per-boot instance
//! (ADR 0001, rule 4). A reserved node-service ID always means the
//! caller's own node's service, and is never a principal (ADR 0001, rule
//! 7). No ID under a node's authority exists before its genesis key does
//! (ADR 0001, rule 4; ADR 0021, rule 3).
//!
//! [`TABLE`] must match the table in ADR 0070, rule 5, row for row.
//! `cargo xtask idl` checks it. A chunk that binds a held number edits
//! both in place.

use crate::{Class, ObjectId, Random, Uuid};

/// The reserved authority: RFC 9562's Max UUID (ADR 0070, rule 4).
pub const RESERVED_AUTHORITY: Uuid = Uuid::MAX;

/// `aspis.rpc`, the system errors (ADR 0065, rule 6). Published.
pub const RPC: u16 = 0x0001;
/// `aspis.base`, the base discovery interface (ADR 0014, rule 5; ADR 0079,
/// rule 1). C23 names it.
pub const BASE: u16 = 0x0002;
/// `aspis.bind`, the bind interface (ADR 0072, rule 1). C18 names it.
pub const BIND: u16 = 0x0003;
/// `aspis.rpc.node`, the interface of RPC session 0, between the network
/// servers of two nodes (ADR 0072, rule 6). C29 names it.
pub const RPC_SESSION: u16 = 0x0004;
/// `aspis.kernel.endpoint`, the endpoint's kernel interface (C17a confirms
/// the kernel interfaces, one per kind of kernel object; ADR 0059, rule 1).
pub const KERNEL_ENDPOINT: u16 = 0x0100;
/// `aspis.kernel.reply`, the reply object's.
pub const KERNEL_REPLY: u16 = 0x0101;
/// `aspis.kernel.wait_set`, the wait set's.
pub const KERNEL_WAIT_SET: u16 = 0x0102;
/// `aspis.kernel.eventcount`, the eventcount's.
pub const KERNEL_EVENTCOUNT: u16 = 0x0103;
/// `aspis.kernel.thread`, the thread's.
pub const KERNEL_THREAD: u16 = 0x0104;
/// `aspis.kernel.sched_context`, the scheduling context's.
pub const KERNEL_SCHED_CONTEXT: u16 = 0x0105;
/// `aspis.kernel.sched_control`, scheduling control's.
pub const KERNEL_SCHED_CONTROL: u16 = 0x0106;
/// `aspis.kernel.cnode`, the capability node's (C17a names it after
/// seL4's CNode; the number was held for the capability space).
pub const KERNEL_CNODE: u16 = 0x0107;
/// `aspis.kernel.untyped`, untyped memory's.
pub const KERNEL_UNTYPED: u16 = 0x0108;
/// `aspis.kernel.address_space`, the address space's.
pub const KERNEL_ADDRESS_SPACE: u16 = 0x0109;
/// `aspis.kernel.memory`, the memory object's.
pub const KERNEL_MEMORY: u16 = 0x010a;
/// `aspis.kernel.pager_object`, the pager capability's.
pub const KERNEL_PAGER_OBJECT: u16 = 0x010b;
/// `aspis.kernel.job`, the job's.
pub const KERNEL_JOB: u16 = 0x010c;
/// `aspis.kernel.interrupt_control`, the interrupt controller's.
pub const KERNEL_INTERRUPT_CONTROL: u16 = 0x010d;
/// `aspis.kernel.interrupt_handler`, the interrupt handler's.
pub const KERNEL_INTERRUPT_HANDLER: u16 = 0x010e;
/// `aspis.kernel.its_device`, the ITS (interrupt translation service)
/// device's.
pub const KERNEL_ITS_DEVICE: u16 = 0x010f;
/// `aspis.kernel.log_ring`, the kernel log ring's.
pub const KERNEL_LOG_RING: u16 = 0x0110;
/// `aspis.kernel.boot_framebuffer`, the boot framebuffer's (C24).
pub const KERNEL_BOOT_FRAMEBUFFER: u16 = 0x0111;
/// `aspis.kernel.device_memory`, the device memory object's.
pub const KERNEL_DEVICE_MEMORY: u16 = 0x0112;
/// `aspis.kernel.job_memory`, the job-memory capability's (C17a).
pub const KERNEL_JOB_MEMORY: u16 = 0x0113;
/// `aspis.kernel.clock`, the library's time conversions, which name no
/// kernel object (C17a; ADR 0051, rule 5; ADR 0059, rule 1).
pub const KERNEL_CLOCK: u16 = 0x0114;
/// `aspis.kernel.device`, the device and device-control capabilities'
/// (C20a; ADR 0075, rule 3).
pub const KERNEL_DEVICE: u16 = 0x0115;
/// `aspis.kernel.power`, the power object's (C72; ADR 0081, rule 1).
pub const KERNEL_POWER: u16 = 0x0116;
/// `aspis.kernel.fault`. Published.
pub const KERNEL_FAULT: u16 = 0x0120;
/// `aspis.kernel.pager`. Published.
pub const KERNEL_PAGER: u16 = 0x0121;
/// `aspis.kernel.memory_request`. Published.
pub const KERNEL_MEMORY_REQUEST: u16 = 0x0122;
/// `aspis.catalog`, the interface (not the catalog object, [`CATALOG`]).
pub const CATALOG_INTERFACE: u16 = 0x0201;
/// `aspis.memory`, the memory server's interface for runtimes (ADR 0074,
/// rule 4).
pub const MEMORY: u16 = 0x0202;
/// `aspis.entropy`, the entropy service's interface for consumers (ADR
/// 0076, rule 5). C21 names it.
pub const ENTROPY_INTERFACE: u16 = 0x0203;
/// `aspis.keys`, the key service's interface for signing. C25 names it.
pub const KEY_INTERFACE: u16 = 0x0204;
/// `aspis.root`, the root server's interface for shutdown (ADR 0081, rule
/// 3). C72 names it.
pub const ROOT_INTERFACE: u16 = 0x0205;
/// `aspis.manager`, the session every process holds to its manager (ADR
/// 0072, rule 5). C18 names it.
pub const MANAGER: u16 = 0x0206;
/// `aspis.entropy.source`, the entropy service's interface for sources
/// (ADR 0076, rule 5). C20b names it, and C21 publishes it.
pub const ENTROPY_SOURCE: u16 = 0x0207;
/// `aspis.device_authority`, the root server's interface for the device
/// manager (ADR 0073, rule 6). C20b names it.
pub const DEVICE_AUTHORITY: u16 = 0x0208;
/// `aspis.memory.manage`, through which managers register jobs with the
/// memory server (ADR 0074, rule 6). C83 names it.
pub const MEMORY_MANAGE: u16 = 0x0209;
/// `aspis.memory.pager`, through which pagers register for reclaim (ADR
/// 0074, rule 7). C83 names it.
pub const MEMORY_PAGER: u16 = 0x020a;
/// `aspis.memory.reclaim`, which pagers serve to the memory server (ADR
/// 0074, rule 7). C83 names it.
pub const MEMORY_RECLAIM: u16 = 0x020b;
/// `aspis.page_error`, served on every pager-backed object's session (ADR
/// 0077, rule 8). C22 names it.
pub const PAGE_ERROR: u16 = 0x020c;
/// `aspis.pci`, the PCIe driver's filtered session for each function's
/// driver (ADR 0075, rule 5). C20b names it.
pub const PCI: u16 = 0x020d;
/// `aspis.display`, the display driver interface (ADR 0080, rule 1). C20b
/// names it. It is unpublished until the login has used it.
pub const DISPLAY: u16 = 0x020e;
/// `aspis.collection`, which lists a collection and watches it (ADR 0079,
/// rule 3). C23 names it.
pub const COLLECTION: u16 = 0x020f;
/// `aspis.directory`, the directory interface (ADR 0078). C23 names it.
/// The type of the same name is [`DIRECTORY_TYPE`].
pub const DIRECTORY_INTERFACE: u16 = 0x0210;
/// `aspis.lifecycle`, through which the root server stops and supervises
/// servers (ADR 0081, rule 4). C72 names it, and C73 adds to it.
pub const LIFECYCLE: u16 = 0x0211;
/// `aspis.store`, the storage server's object-store interface for managers
/// (ADR 0077, rule 1). C22 names it.
pub const STORE: u16 = 0x0212;
/// `aspis.sequence`, which hands out sequence blocks (ADR 0077, rule 4).
/// C22 names it.
pub const SEQUENCE: u16 = 0x0213;
/// `aspis.bind.grants`, the grant minter's interface (ADR 0072, rule 5).
/// C18 names it.
pub const BIND_GRANTS: u16 = 0x0214;
/// `aspis.boot.manifest`, the boot manifest's types (ADR 0073, rule 1).
/// C19 names it.
pub const BOOT_MANIFEST: u16 = 0x0215;
/// `aspis.net.link`, a network driver's interface (ADR 0075, rule 6). C20b
/// names it.
pub const NET_LINK: u16 = 0x0219;
/// `aspis.block`, a disk driver's interface (ADR 0075, rule 6). C20b names
/// it.
pub const BLOCK: u16 = 0x0225;
/// `aspis.devices`, the device manager's interface for the PCIe driver
/// (ADR 0075, rule 1). C20b names it.
pub const DEVICES: u16 = 0x0226;
/// `aspis.watchdog`, the watchdog driver's interface (ADR 0082, rule 7).
/// C20b names it.
pub const WATCHDOG: u16 = 0x0227;
/// `aspis.directory.record`, the types of a stored directory (ADR 0078, rule
/// 11). C23 names it.
pub const DIRECTORY_RECORD: u16 = 0x022b;
/// The built-in type `aspis.directory` (ADR 0078). [`TABLE`] doesn't name it,
/// since the interface [`DIRECTORY_INTERFACE`] has the same name and
/// [`number_of`] finds a number by its name.
pub const DIRECTORY_TYPE: u16 = 0x1001;
/// `aspis.keys.manage`, the key service's management. C25 names it.
pub const KEYS_MANAGE: u16 = 0x0216;
/// `aspis.store.genesis`, the genesis slot, which the storage server serves
/// to the key service alone (ADR 0077, rule 4). C25 names it.
pub const STORE_GENESIS: u16 = 0x0217;
/// `aspis.time`, the time service's interface for whoever needs a date
/// (ADR 0088). C34a names it.
pub const TIME: u16 = 0x0218;
/// `aspis.net.udp`, a node's UDP (ADR 0089, proposed). C75 names it.
pub const NET_UDP: u16 = 0x021a;
/// `aspis.tree`, through which a replica and other readers get the
/// authorization tree. C30a names it.
pub const TREE: u16 = 0x021b;
/// `aspis.authz`, the authorization service's interface for whoever changes
/// the tree. C30a names it.
pub const AUTHZ: u16 = 0x021c;
/// `aspis.audit`, the reader's interface of the realm's audit log. C30a
/// names it.
pub const AUDIT: u16 = 0x021d;
/// `aspis.pdp`, the policy decision point's interface (ADR 0019, rule 2).
/// C31 names it.
pub const PDP: u16 = 0x021e;
/// `aspis.policy`, the policy service's interface (ADR 0092, rule 8). C33
/// names it. The type of the same name is [`POLICY_TYPE`].
pub const POLICY: u16 = 0x021f;
/// The built-in type `aspis.policy`, whose objects are the policy service and
/// what it keeps (ADR 0092, rule 3; proposed). [`TABLE`] doesn't name it, as
/// it doesn't name [`DIRECTORY_TYPE`].
pub const POLICY_TYPE: u16 = 0x1002;
/// The built-in type `aspis.ca`, whose one object is the realm's certificate
/// authority for calls between nodes (ADR 0095, proposed).
pub const CA_TYPE: u16 = 0x1003;
/// The built-in type `aspis.registry`, whose one object is the realm's
/// registry (ADR 0095, proposed).
pub const REGISTRY_TYPE: u16 = 0x1004;
/// The built-in type `aspis.node`, whose objects are a realm's nodes, each
/// under its own [`NODE`].
pub const NODE_TYPE: u16 = 0x1005;
/// The built-in type `aspis.people`, whose one object stands for the people,
/// groups and accounts of a realm (ADR 0099, proposed).
pub const PEOPLE_TYPE: u16 = 0x1006;
/// The built-in type `aspis.settings`, whose one object stands for what is set
/// for a whole realm (ADR 0112).
pub const SETTINGS_TYPE: u16 = 0x1007;
/// `aspis.tree.record`, the records of the authorization tree (ADR 0084,
/// rule 9). C27 names it.
pub const TREE_RECORD: u16 = 0x0224;
/// `aspis.time.control`, through which a clock's driver and an
/// administrator set the time (ADR 0088). C34a names it.
pub const TIME_CONTROL: u16 = 0x0228;
/// `aspis.time.date`, the type of a date (ADR 0088). C34a names it.
pub const TIME_DATE: u16 = 0x0229;
/// `aspis.keys.record`, what the key service stores. C25 names it.
pub const KEYS_RECORD: u16 = 0x022a;
/// `aspis.rpc.peers`, through which a program reaches another node. C29 names
/// it.
pub const RPC_PEERS: u16 = 0x022c;
/// `aspis.keys.root`, the realm's root key for one session of the key service
/// (ADR 0086). C35 names it.
pub const KEYS_ROOT: u16 = 0x022d;
/// `aspis.ceremony.record`, what the realm ceremony reads and writes on its
/// disk (ADR 0029). C35 names it.
pub const CEREMONY_RECORD: u16 = 0x022e;
/// `aspis.crash.record`, the head of an encrypted copy of a crashed server's
/// memory (ADR 0061, rule 5).
pub const CRASH_RECORD: u16 = 0x022f;
/// `aspis.log`, the record that a server writes into its log, and later the
/// log service's interface (ADR 0042, rule 5). C74a names it.
pub const LOG: u16 = 0x0222;
/// `aspis.status`, how a node's servers are doing, which the root server
/// serves (ADR 0096, rule 11). C39a names it.
pub const STATUS: u16 = 0x0223;
/// `aspis.ca`, the realm's certificate authority for calls between nodes (ADR
/// 0020, rule 6). C36 names it. The type of the same name is [`CA_TYPE`].
pub const CA: u16 = 0x0220;
/// `aspis.registry`, through which a realm's nodes are approved, listed and
/// removed (ADR 0095, proposed). C36 names it. The type of the same name is
/// [`REGISTRY_TYPE`].
pub const REGISTRY: u16 = 0x0221;
/// `aspis.identity`, a node's own side of its place in the realm. C36 names
/// it.
pub const IDENTITY: u16 = 0x0231;
/// `aspis.surface`, one surface of Display SVG (ADR 0010, rules 7 to 9). C45a
/// names it.
pub const SURFACE: u16 = 0x0232;
/// `aspis.screen`, through which the window manager makes surfaces (ADR 0010,
/// rule 8). C45a names it.
pub const SCREEN: u16 = 0x0233;
/// `aspis.input.source`, through which the drivers of keyboards and pointers
/// push what happened. C86 names it.
pub const INPUT_SOURCE: u16 = 0x0234;
/// `aspis.pad`, a pad of dm's for the program that runs in it (ADR 0011).
/// C46a names it.
pub const PAD: u16 = 0x0235;
/// `aspis.login`, by which a person logs in (ADR 0099, rules 15 to 21;
/// proposed). C38 names it.
pub const LOGIN: u16 = 0x0236;
/// `aspis.people`, a realm's people and their accounts (ADR 0099, proposed).
/// C38 names it. The type of the same name is [`PEOPLE_TYPE`].
pub const PEOPLE: u16 = 0x0237;
/// `aspis.node`, what a person may ask of a node and do with it. C39a names
/// it. The type of the same name is [`NODE_TYPE`], and [`NODE`] is an object
/// of that type.
pub const NODE_INTERFACE: u16 = 0x0238;
/// `aspis.font`, the font service: which fonts there are, and their outlines.
/// C44a names it.
pub const FONT: u16 = 0x023a;

/// `aspis.pad.programs`, by which dm says how many programs it wants, and the
/// process manager gets their places (ADR 0113, proposed).
pub const PAD_PROGRAMS: u16 = 0x023b;

/// `aspis.settings`, what administrators set for a realm and for each of its
/// nodes (ADR 0112). The type of the same name is
/// [`SETTINGS_TYPE`].
pub const SETTINGS: u16 = 0x023c;
/// The catalog object, a node service (ADR 0028, rule 3).
pub const CATALOG: u16 = 0x8000;
/// The entropy service, a node service.
pub const ENTROPY_SERVICE: u16 = 0x8001;
/// The memory server, a node service.
pub const MEMORY_SERVER: u16 = 0x8002;
/// The key service, a node service.
pub const KEY_SERVICE: u16 = 0x8003;
/// The name service, a node service (C23).
pub const NAME_SERVICE: u16 = 0x8004;
/// The node object, under the node's authority.
pub const NODE: u16 = 0xf000;
/// The node's root directory, under the node's authority.
pub const ROOT_DIRECTORY: u16 = 0xf001;
/// The object that holds the time service's stored record, under the node's
/// authority (ADR 0088).
pub const CLOCK_RECORD: u16 = 0xf002;
/// The object that holds the authorization service's state, under the
/// node's authority. C30a names it.
pub const AUTHZ_STATE: u16 = 0xf003;
/// The node's log: what the log service keeps (C74a).
pub const NODE_LOG: u16 = 0xf004;
/// The object that holds what the provider keeps of the realm's logins, under
/// the node's authority (ADR 0099, rule 16; proposed). C38 names it.
pub const PROVIDER_STATE: u16 = 0xf005;

/// Which authority a row's numbers are under.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Authority {
    /// The reserved authority, [`RESERVED_AUTHORITY`].
    Reserved,
    /// Each node's own authority (ADR 0070, rule 8).
    Node,
}

impl Authority {
    /// The name ADR 0070's table writes.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Reserved => "reserved",
            Self::Node => "node",
        }
    }
}

/// What a row is (ADR 0070, rule 5, "Use").
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Use {
    /// An interface, bound to the row's name.
    Interface,
    /// Kept for the interface or object the table's notes give, whose
    /// name a later chunk confirms.
    Held,
    /// A built-in type.
    Type,
    /// A node service.
    NodeService,
    /// A per-node well-known object.
    NodeObject,
    /// Free, in a range whose authority is fixed, and whose class is too
    /// where the row gives one, as it does in every range of the reserved
    /// authority.
    Spare,
    /// No class yet.
    Unassigned,
    /// Never assigned.
    Never,
}

impl Use {
    /// The name ADR 0070's table writes.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Interface => "interface",
            Self::Held => "held",
            Self::Type => "type",
            Self::NodeService => "node service",
            Self::NodeObject => "node object",
            Self::Spare => "spare",
            Self::Unassigned => "unassigned",
            Self::Never => "never",
        }
    }
}

/// One row of the well-known table: the numbers `first` to `last`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Assignment {
    /// The row's first number.
    pub first: u16,
    /// The row's last number, `first` for a single number.
    pub last: u16,
    /// The authority the numbers are under, if any yet.
    pub authority: Option<Authority>,
    /// The class of every ID in the row, if fixed.
    pub class: Option<Class>,
    /// What the row is.
    pub usage: Use,
    /// The interface name, for a bound number only.
    pub name: Option<&'static str>,
}

/// A row, in [`TABLE`]'s shorthand.
const fn row(
    first: u16,
    last: u16,
    authority: Option<Authority>,
    class: Option<Class>,
    usage: Use,
    name: Option<&'static str>,
) -> Assignment {
    Assignment {
        first,
        last,
        authority,
        class,
        usage,
        name,
    }
}

const R: Option<Authority> = Some(Authority::Reserved);
const N: Option<Authority> = Some(Authority::Node);
const IFACE: Option<Class> = Some(Class::INTERFACE);
const SERVICE: Option<Class> = Some(Class::NODE_SERVICE);

/// A bound interface number.
const fn bound(n: u16, name: &'static str) -> Assignment {
    row(n, n, R, IFACE, Use::Interface, Some(name))
}

/// A range of spare interface numbers.
const fn spare(first: u16, last: u16) -> Assignment {
    row(first, last, R, IFACE, Use::Spare, None)
}

/// Numbers of built-in types.
const fn built_in(first: u16, last: u16) -> Assignment {
    row(first, last, R, Some(Class::TYPE), Use::Type, None)
}

/// A node service's number.
const fn service(n: u16) -> Assignment {
    row(n, n, R, SERVICE, Use::NodeService, None)
}

/// A per-node well-known object's number.
const fn node_object_row(n: u16, class: Class) -> Assignment {
    row(n, n, N, Some(class), Use::NodeObject, None)
}

/// The well-known table (ADR 0070, rule 5), in number order. It covers
/// every number below 2^16, with no gap or overlap.
pub const TABLE: &[Assignment] = &[
    row(0x0000, 0x0000, None, None, Use::Never, None),
    bound(RPC, "aspis.rpc"),
    bound(BASE, "aspis.base"),
    bound(BIND, "aspis.bind"),
    bound(RPC_SESSION, "aspis.rpc.node"),
    spare(0x0005, 0x00ff),
    bound(KERNEL_ENDPOINT, "aspis.kernel.endpoint"),
    bound(KERNEL_REPLY, "aspis.kernel.reply"),
    bound(KERNEL_WAIT_SET, "aspis.kernel.wait_set"),
    bound(KERNEL_EVENTCOUNT, "aspis.kernel.eventcount"),
    bound(KERNEL_THREAD, "aspis.kernel.thread"),
    bound(KERNEL_SCHED_CONTEXT, "aspis.kernel.sched_context"),
    bound(KERNEL_SCHED_CONTROL, "aspis.kernel.sched_control"),
    bound(KERNEL_CNODE, "aspis.kernel.cnode"),
    bound(KERNEL_UNTYPED, "aspis.kernel.untyped"),
    bound(KERNEL_ADDRESS_SPACE, "aspis.kernel.address_space"),
    bound(KERNEL_MEMORY, "aspis.kernel.memory"),
    bound(KERNEL_PAGER_OBJECT, "aspis.kernel.pager_object"),
    bound(KERNEL_JOB, "aspis.kernel.job"),
    bound(KERNEL_INTERRUPT_CONTROL, "aspis.kernel.interrupt_control"),
    bound(KERNEL_INTERRUPT_HANDLER, "aspis.kernel.interrupt_handler"),
    bound(KERNEL_ITS_DEVICE, "aspis.kernel.its_device"),
    bound(KERNEL_LOG_RING, "aspis.kernel.log_ring"),
    bound(KERNEL_BOOT_FRAMEBUFFER, "aspis.kernel.boot_framebuffer"),
    bound(KERNEL_DEVICE_MEMORY, "aspis.kernel.device_memory"),
    bound(KERNEL_JOB_MEMORY, "aspis.kernel.job_memory"),
    bound(KERNEL_CLOCK, "aspis.kernel.clock"),
    bound(KERNEL_DEVICE, "aspis.kernel.device"),
    bound(KERNEL_POWER, "aspis.kernel.power"),
    spare(0x0117, 0x011f),
    bound(KERNEL_FAULT, "aspis.kernel.fault"),
    bound(KERNEL_PAGER, "aspis.kernel.pager"),
    bound(KERNEL_MEMORY_REQUEST, "aspis.kernel.memory_request"),
    spare(0x0123, 0x01ff),
    spare(0x0200, 0x0200),
    bound(CATALOG_INTERFACE, "aspis.catalog"),
    bound(MEMORY, "aspis.memory"),
    bound(ENTROPY_INTERFACE, "aspis.entropy"),
    bound(KEY_INTERFACE, "aspis.keys"),
    bound(ROOT_INTERFACE, "aspis.root"),
    bound(MANAGER, "aspis.manager"),
    bound(ENTROPY_SOURCE, "aspis.entropy.source"),
    bound(DEVICE_AUTHORITY, "aspis.device_authority"),
    bound(MEMORY_MANAGE, "aspis.memory.manage"),
    bound(MEMORY_PAGER, "aspis.memory.pager"),
    bound(MEMORY_RECLAIM, "aspis.memory.reclaim"),
    bound(PAGE_ERROR, "aspis.page_error"),
    bound(PCI, "aspis.pci"),
    bound(DISPLAY, "aspis.display"),
    bound(COLLECTION, "aspis.collection"),
    bound(DIRECTORY_INTERFACE, "aspis.directory"),
    bound(LIFECYCLE, "aspis.lifecycle"),
    bound(STORE, "aspis.store"),
    bound(SEQUENCE, "aspis.sequence"),
    bound(BIND_GRANTS, "aspis.bind.grants"),
    bound(BOOT_MANIFEST, "aspis.boot.manifest"),
    bound(KEYS_MANAGE, "aspis.keys.manage"),
    bound(STORE_GENESIS, "aspis.store.genesis"),
    bound(TIME, "aspis.time"),
    bound(NET_LINK, "aspis.net.link"),
    bound(NET_UDP, "aspis.net.udp"),
    bound(TREE, "aspis.tree"),
    bound(AUTHZ, "aspis.authz"),
    bound(AUDIT, "aspis.audit"),
    bound(PDP, "aspis.pdp"),
    bound(POLICY, "aspis.policy"),
    bound(CA, "aspis.ca"),
    bound(REGISTRY, "aspis.registry"),
    bound(LOG, "aspis.log"),
    bound(STATUS, "aspis.status"),
    bound(TREE_RECORD, "aspis.tree.record"),
    bound(BLOCK, "aspis.block"),
    bound(DEVICES, "aspis.devices"),
    bound(WATCHDOG, "aspis.watchdog"),
    bound(TIME_CONTROL, "aspis.time.control"),
    bound(TIME_DATE, "aspis.time.date"),
    bound(KEYS_RECORD, "aspis.keys.record"),
    bound(DIRECTORY_RECORD, "aspis.directory.record"),
    bound(RPC_PEERS, "aspis.rpc.peers"),
    bound(KEYS_ROOT, "aspis.keys.root"),
    bound(CEREMONY_RECORD, "aspis.ceremony.record"),
    bound(CRASH_RECORD, "aspis.crash.record"),
    spare(0x0230, 0x0230),
    bound(IDENTITY, "aspis.identity"),
    bound(SURFACE, "aspis.surface"),
    bound(SCREEN, "aspis.screen"),
    bound(INPUT_SOURCE, "aspis.input.source"),
    bound(PAD, "aspis.pad"),
    bound(LOGIN, "aspis.login"),
    bound(PEOPLE, "aspis.people"),
    bound(NODE_INTERFACE, "aspis.node"),
    // Kept for `aspis.console`, a console on a serial line.
    row(0x0239, 0x0239, R, IFACE, Use::Held, None),
    bound(FONT, "aspis.font"),
    bound(PAD_PROGRAMS, "aspis.pad.programs"),
    bound(SETTINGS, "aspis.settings"),
    spare(0x023d, 0x0fff),
    built_in(0x1000, 0x1000),
    built_in(DIRECTORY_TYPE, DIRECTORY_TYPE),
    built_in(POLICY_TYPE, POLICY_TYPE),
    built_in(CA_TYPE, CA_TYPE),
    built_in(REGISTRY_TYPE, REGISTRY_TYPE),
    built_in(NODE_TYPE, NODE_TYPE),
    built_in(PEOPLE_TYPE, PEOPLE_TYPE),
    built_in(SETTINGS_TYPE, SETTINGS_TYPE),
    built_in(0x1008, 0x1fff),
    row(0x2000, 0x7fff, None, None, Use::Unassigned, None),
    service(CATALOG),
    service(ENTROPY_SERVICE),
    service(MEMORY_SERVER),
    service(KEY_SERVICE),
    service(NAME_SERVICE),
    row(0x8005, 0x8fff, R, SERVICE, Use::Spare, None),
    row(0x9000, 0xefff, None, None, Use::Unassigned, None),
    node_object_row(NODE, Class::NODE),
    node_object_row(ROOT_DIRECTORY, Class::DIRECTORY),
    node_object_row(CLOCK_RECORD, Class::GENERAL),
    node_object_row(AUTHZ_STATE, Class::GENERAL),
    node_object_row(NODE_LOG, Class::GENERAL),
    node_object_row(PROVIDER_STATE, Class::GENERAL),
    row(0xf006, 0xffff, N, None, Use::Spare, None),
];

/// Stands in for a number [`TABLE`] doesn't cover. It covers every one,
/// as the tests check, so [`lookup`] never returns this.
const UNCOVERED: Assignment = row(0, 0, None, None, Use::Never, None);

/// The row that holds `n`.
pub fn lookup(n: u16) -> &'static Assignment {
    TABLE
        .iter()
        .find(|a| a.first <= n && n <= a.last)
        .unwrap_or(&UNCOVERED)
}

/// The interface name bound to `n`, if `n` is bound.
pub fn name_of(n: u16) -> Option<&'static str> {
    lookup(n).name
}

/// The number bound to the interface `name`, if one is.
pub fn number_of(name: &str) -> Option<u16> {
    TABLE.iter().find(|a| a.name == Some(name)).map(|a| a.first)
}

/// Whether `n` is an interface number, `0x0001`–`0x0fff`: what the IDL's
/// `reserved(n)` may name (ADR 0070, rule 5).
pub const fn is_interface_number(n: u16) -> bool {
    matches!(n, 0x0001..=0x0fff)
}

/// The ID of a well-known number: random field 0, version 1 (ADR 0070,
/// rules 5 and 6).
const fn well_known(authority: Uuid, n: u16, class: Class) -> ObjectId {
    ObjectId::from_parts(
        authority,
        n as u64,
        ObjectId::VERSION_1,
        class,
        Random::ZERO,
    )
}

/// The ID that the IDL's `reserved(n)` names: the reserved authority,
/// sequence n, version 1, class interface, random 0 (ADR 0070, rule 5).
/// `None` unless `n` is an interface number. A spare number gives an ID
/// too; `cargo xtask idl` refuses one in `interfaces/` until the table
/// assigns it.
pub const fn interface(n: u16) -> Option<ObjectId> {
    if is_interface_number(n) {
        Some(well_known(RESERVED_AUTHORITY, n, Class::INTERFACE))
    } else {
        None
    }
}

/// The reserved ID of `n`, with the class the table fixes for it: an
/// interface, a built-in type or a node service. `None` for a number
/// whose row isn't under the reserved authority or has no class.
pub fn reserved(n: u16) -> Option<ObjectId> {
    let a = lookup(n);
    match (a.authority, a.class) {
        (Some(Authority::Reserved), Some(class)) => Some(well_known(RESERVED_AUTHORITY, n, class)),
        _ => None,
    }
}

/// The well-known ID of `n` under a node's authority, with the class the
/// table fixes for it. `None` unless the row is a node object with a
/// class, or unless `authority` is a version 8 UUID, as every node's is
/// (ADR 0070, rule 8).
///
/// Call it only once the key service reports the node's authority: no ID
/// under it exists before the genesis key does (ADR 0001, rule 4; ADR
/// 0050, rule 6).
pub fn node(authority: Uuid, n: u16) -> Option<ObjectId> {
    let a = lookup(n);
    match (a.authority, a.class) {
        (Some(Authority::Node), Some(class)) if authority.is_v8() => {
            Some(well_known(authority, n, class))
        }
        _ => None,
    }
}

/// `aspis.rpc`'s ID: `reserved(0x0001)`.
pub const fn rpc() -> ObjectId {
    well_known(RESERVED_AUTHORITY, RPC, Class::INTERFACE)
}

/// The ID of the built-in type `aspis.directory`. The interface's is
/// `reserved(0x0210)`.
pub const fn directory_type() -> ObjectId {
    well_known(RESERVED_AUTHORITY, DIRECTORY_TYPE, Class::TYPE)
}

/// The ID of the built-in type `aspis.policy`. The interface's is
/// `reserved(0x021f)`.
pub const fn policy_type() -> ObjectId {
    well_known(RESERVED_AUTHORITY, POLICY_TYPE, Class::TYPE)
}

/// The ID of the built-in type `aspis.ca`. The interface's is
/// `reserved(0x0220)`.
pub const fn ca_type() -> ObjectId {
    well_known(RESERVED_AUTHORITY, CA_TYPE, Class::TYPE)
}

/// The ID of the built-in type `aspis.registry`. The interface's is
/// `reserved(0x0221)`.
pub const fn registry_type() -> ObjectId {
    well_known(RESERVED_AUTHORITY, REGISTRY_TYPE, Class::TYPE)
}

/// The ID of the built-in type `aspis.node`. The interface's is
/// `reserved(0x0238)`.
pub const fn node_type() -> ObjectId {
    well_known(RESERVED_AUTHORITY, NODE_TYPE, Class::TYPE)
}

/// The ID of the built-in type `aspis.people`. The interface's is
/// `reserved(0x0237)`.
pub const fn people_type() -> ObjectId {
    well_known(RESERVED_AUTHORITY, PEOPLE_TYPE, Class::TYPE)
}

/// The ID of the built-in type `aspis.settings`. The interface's is
/// `reserved(0x023c)`.
pub const fn settings_type() -> ObjectId {
    well_known(RESERVED_AUTHORITY, SETTINGS_TYPE, Class::TYPE)
}

/// The catalog object's ID (ADR 0028, rule 3). Not the `aspis.catalog`
/// interface's, which is `reserved(0x0201)`.
pub const fn catalog() -> ObjectId {
    well_known(RESERVED_AUTHORITY, CATALOG, Class::NODE_SERVICE)
}

/// The entropy service's ID, on every node.
pub const fn entropy_service() -> ObjectId {
    well_known(RESERVED_AUTHORITY, ENTROPY_SERVICE, Class::NODE_SERVICE)
}

/// The memory server's ID, on every node.
pub const fn memory_server() -> ObjectId {
    well_known(RESERVED_AUTHORITY, MEMORY_SERVER, Class::NODE_SERVICE)
}

/// The key service's ID, on every node.
pub const fn key_service() -> ObjectId {
    well_known(RESERVED_AUTHORITY, KEY_SERVICE, Class::NODE_SERVICE)
}

/// The node object's ID under the node's `authority`, or `None` if that
/// isn't a version 8 UUID.
pub fn node_object(authority: Uuid) -> Option<ObjectId> {
    node(authority, NODE)
}

/// The node's root directory's ID under the node's `authority`, or `None`
/// if that isn't a version 8 UUID.
pub fn root_directory(authority: Uuid) -> Option<ObjectId> {
    node(authority, ROOT_DIRECTORY)
}

/// The ID of the object that holds the time service's stored record, under
/// the node's `authority`, or `None` if that isn't a version 8 UUID.
pub fn clock_record(authority: Uuid) -> Option<ObjectId> {
    node(authority, CLOCK_RECORD)
}

/// The ID of the object that holds the authorization service's state, under
/// the node's `authority`, or `None` if that isn't a version 8 UUID.
pub fn authz_state(authority: Uuid) -> Option<ObjectId> {
    node(authority, AUTHZ_STATE)
}

/// The ID of the object that holds the node's log, under the node's
/// `authority`, or `None` if that isn't a version 8 UUID.
pub fn node_log(authority: Uuid) -> Option<ObjectId> {
    node(authority, NODE_LOG)
}

/// The ID of the object that holds what the provider keeps of the realm's
/// logins, under the node's `authority`, or `None` if that isn't a version 8
/// UUID.
pub fn provider_state(authority: Uuid) -> Option<ObjectId> {
    node(authority, PROVIDER_STATE)
}
