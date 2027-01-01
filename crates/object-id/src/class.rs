// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The class registry (ADR 0070, rule 3).
//!
//! An ID's class says what kind of object it names, and is fixed for the
//! object's life (ADR 0001, Consequences). A number is never reused and
//! the registry only grows. `0x0000` is never assigned. System classes
//! are `0x0001`–`0x00ff` and platform classes `0x0100`–`0x01ff`; numbers
//! from `0x0200` up are unassigned. Application types share
//! [`Class::GENERAL`], with the type as an attribute (ADR 0027, rule 4).
//!
//! [`REGISTRY`] must match the table in ADR 0070, rule 3, row for row.
//! `cargo xtask idl` checks it.

/// An ID's class: octets 25–26, big-endian.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct Class(pub u16);

impl Class {
    /// The node object (ADR 0001).
    pub const NODE: Class = Class(0x0001);
    /// The realm (ADR 0001).
    pub const REALM: Class = Class(0x0002);
    /// A principal (ADR 0001).
    pub const PRINCIPAL: Class = Class(0x0003);
    /// A type (ADR 0001).
    pub const TYPE: Class = Class(0x0004);
    /// A general-purpose object, whose type is an attribute: every
    /// application type's (ADR 0027, rule 4).
    pub const GENERAL: Class = Class(0x0005);
    /// An interface (ADR 0014, rule 2). Every `reserved(n)` of the IDL is
    /// one.
    pub const INTERFACE: Class = Class(0x0006);
    /// A file (ADR 0001).
    pub const FILE: Class = Class(0x0007);
    /// A directory (ADR 0001).
    pub const DIRECTORY: Class = Class(0x0008);
    /// A process (ADR 0001; ADR 0050, rule 3).
    pub const PROCESS: Class = Class(0x0009);
    /// A thread (ADR 0001; ADR 0050, rule 4).
    pub const THREAD: Class = Class(0x000a);
    /// An endpoint (ADR 0001; ADR 0050, rule 5).
    pub const ENDPOINT: Class = Class(0x000b);
    /// A node service: a lasting role that a system server fills on every
    /// node. Its ID names the role, never the process that fills it (ADR
    /// 0070, rule 3).
    pub const NODE_SERVICE: Class = Class(0x000c);
    /// A group of principals (ADR 0018, rule 3; ADR 0084, rule 9). It has a
    /// class of its own because a group never logs in: no token's subject
    /// is one.
    pub const GROUP: Class = Class(0x000d);
    /// A key that a node's key service holds (C25; ADR 0086, rule 3). `0x000e` is kept for a
    /// trust registration's class, which C36 settles.
    pub const KEY: Class = Class(0x000f);
    /// A font that a person loaded, in the node's store (C44b). Its octets are
    /// the font's file.
    pub const FONT: Class = Class(0x0010);
    /// An app (ADR 0026, rule 2).
    pub const APP: Class = Class(0x0100);
    /// A deploy (ADR 0026, rule 2).
    pub const DEPLOY: Class = Class(0x0101);
    /// A build (ADR 0026, rule 2).
    pub const BUILD: Class = Class(0x0102);
    /// A release (ADR 0026, rule 2).
    pub const RELEASE: Class = Class(0x0103);
    /// A binding (the twelve-factor note, §5.3).
    pub const BINDING: Class = Class(0x0104);
    /// A route (the twelve-factor note, §5.3).
    pub const ROUTE: Class = Class(0x0105);
    /// An instance (the twelve-factor note, §5.3).
    pub const INSTANCE: Class = Class(0x0106);

    /// The class's registered name, or `None` if the registry doesn't
    /// have it.
    pub fn name(self) -> Option<&'static str> {
        REGISTRY.iter().find(|(c, _)| *c == self).map(|(_, n)| *n)
    }

    /// The class with this registered name.
    pub fn from_name(name: &str) -> Option<Class> {
        REGISTRY.iter().find(|(_, n)| *n == name).map(|(c, _)| *c)
    }

    /// Whether the number is in the system range, `0x0001`–`0x00ff`.
    pub const fn is_system(self) -> bool {
        matches!(self.0, 0x0001..=0x00ff)
    }

    /// Whether the number is in the platform range, `0x0100`–`0x01ff`.
    pub const fn is_platform(self) -> bool {
        matches!(self.0, 0x0100..=0x01ff)
    }
}

/// Every registered class and its name, in number order: ADR 0070,
/// rule 3's table.
pub const REGISTRY: &[(Class, &str)] = &[
    (Class::NODE, "node"),
    (Class::REALM, "realm"),
    (Class::PRINCIPAL, "principal"),
    (Class::TYPE, "type"),
    (Class::GENERAL, "general"),
    (Class::INTERFACE, "interface"),
    (Class::FILE, "file"),
    (Class::DIRECTORY, "directory"),
    (Class::PROCESS, "process"),
    (Class::THREAD, "thread"),
    (Class::ENDPOINT, "endpoint"),
    (Class::NODE_SERVICE, "node_service"),
    (Class::GROUP, "group"),
    (Class::KEY, "key"),
    (Class::FONT, "font"),
    (Class::APP, "app"),
    (Class::DEPLOY, "deploy"),
    (Class::BUILD, "build"),
    (Class::RELEASE, "release"),
    (Class::BINDING, "binding"),
    (Class::ROUTE, "route"),
    (Class::INSTANCE, "instance"),
];
