// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The Rust bindings of ASPIS's interfaces (ADR 0067, rule 10;
//! docs/design/call-language.md, "Back ends").
//!
//! `build.rs` generates one module per interface major under
//! `interfaces/`, nested by name: `aspis_interfaces::aspis::catalog::v1`.
//! `aspis::rpc::v1` is idl-rt's binding of the system errors. The crate is
//! `no_std` and forbids `unsafe`, because its decoders read input from
//! across a trust boundary (ADR 0068, rule 2). The `alloc` feature adds
//! owned values (`idl_rt::view::IntoOwned`).
//!
//! Which interfaces are here: `aspis.bind`, through which a client gets a
//! session, and the `[local]` interfaces of the grant minter
//! (`aspis.bind.grants`) and the manager session (`aspis.manager`), which
//! C18 writes (ADR 0072); the storage server's, which C22 writes (ADR 0077):
//! the object store (`aspis.store`) and sequence blocks (`aspis.sequence`),
//! both `[local]`, and `aspis.page_error`, which says why a pager can't supply
//! a page; the memory server's four `[local]` interfaces, which C83 writes
//! (ADR 0074): `aspis.memory` and, under it, `manage`, `pager` and `reclaim`;
//! `aspis.boot.manifest`, the types of the boot manifest and no methods (ADR
//! 0073, C19); the `[local]` interfaces of devices and their drivers, which
//! C20b writes (ADR 0075): `aspis.block`, `aspis.net.link`, `aspis.pci`,
//! `aspis.devices`, `aspis.device_authority`, `aspis.watchdog` and
//! `aspis.display`, which C24 completed; the entropy service's, both `[local]`
//! (ADR 0076, C21): `aspis.entropy` for its clients and `aspis.entropy.source`
//! for its sources; C72's two `[local]` interfaces for a shutdown (ADR 0081),
//! `aspis.root`, through which it is asked for and the power key is reported,
//! and `aspis.lifecycle`, through which the root server stops its servers and
//! asks whether they still answer (C73); what the name service serves, which
//! C23 writes: base discovery (`aspis.base`) and collections
//! (`aspis.collection`; ADR 0079) and directories (`aspis.directory`; ADR
//! 0078), with `aspis.directory.record`, the types of a stored directory; the
//! `[local]` interface of a node's UDP (`aspis.net.udp`), which C75 writes;
//! C29's two for calls between nodes, `aspis.rpc.node`, which one node's
//! network server speaks to another's, and `aspis.rpc.peers`, `[local]`,
//! through which a program reaches another node; `aspis.catalog`, the design
//! note's example, which C51 replaces; `aspis.pdp`, the policy decision point,
//! which C31 writes and C32 serves (ADR 0085); `aspis.policy`, `[local]`,
//! through which the policy service changes a realm's policies, grants and
//! schema (ADR 0092, C33); the time service's (ADR 0088, C34a), `aspis.time`
//! for whoever needs a date, `aspis.time.control`, which sets the clock, and
//! `aspis.time.date`, the type of a date and no methods;
//! `aspis.tree.record`, the records of the authorization tree (ADR 0084),
//! which has no methods; C30a's `[local]` interfaces of the authorization
//! service, `aspis.authz` for whoever changes the tree, `aspis.tree` for its
//! readers and `aspis.audit` for the audit log's; C25's `[local]` interfaces
//! of the key service, `aspis.keys` and `aspis.keys.manage`, C35's third one
//! for a realm's root key, `aspis.keys.root`, their records
//! `aspis.keys.record`, which have no methods, and `aspis.store.genesis`,
//! through which it reaches the storage server's genesis slot;
//! `aspis.ceremony.record`, what the realm ceremony reads and writes on its
//! disk, which has no methods (ADR 0029, C35); `aspis.crash.record`, the head
//! of an encrypted copy of a crashed server's memory, which has none either
//! (ADR 0061, rule 5); `aspis.log`, the record that a server writes into its
//! log, and what the log service hands out of it (C74a); C36's `aspis.ca`,
//! through which a node asks the realm for its certificate,
//! `aspis.registry`, through which administrators approve and remove nodes,
//! and `aspis.identity`, `[local]`, a node's own side of the first; C38's
//! `aspis.login`, `[local]`, by which a person logs in (ADR 0099), and
//! `aspis.people`, which tells who has an account and who is logged in;
//! C45a's `aspis.surface`, through which a program draws one surface of
//! Display SVG and gets its keys, and `aspis.screen`, `[local]`, through
//! which the window manager makes the surfaces and moves the focus (ADR
//! 0010); C86's `aspis.input.source`, `[local]`, through which the drivers
//! of keyboards and pointers push what happened; C46a's `aspis.pad`,
//! `[local]`, through which a program writes into its window of dm's and
//! gets what is typed there (ADR 0011), and `aspis.pad.programs`, `[local]`,
//! by which dm tells the process manager how many programs it wants; C39a's `aspis.status`, `[local]`,
//! through which the root server says how each server is doing, and
//! `aspis.node`, `[local]`, through which a person asks a node for its date,
//! network, servers and log, sets its clock and shuts it down; C44a's
//! `aspis.font`, `[local]`, through which Display SVG hears which fonts there
//! are and gets the outlines of their letters; `aspis.settings`, what
//! administrators set for a realm and for each node, which nothing serves yet
//! (ADR 0112); the `[local]` interfaces of messages the kernel sends
//! (`aspis.kernel.fault`, `aspis.kernel.pager` and
//! `aspis.kernel.memory_request`); and C17a's `[kernel]` interfaces, one
//! per kernel object and the clock, whose modules hold plain values, a
//! `buffer` module of codecs for the values that travel in the IPC buffer,
//! and a `Calls` trait that aspis-rt implements (ADR 0059, rule 1).

#![no_std]
#![forbid(unsafe_code)]

include!(concat!(env!("OUT_DIR"), "/interfaces.rs"));
