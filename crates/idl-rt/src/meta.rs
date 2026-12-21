// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! An interface's metadata, which the compiler records and the runtime,
//! managers, network servers and the catalog read (docs/design/
//! call-language.md, "Rights a session needs", "Local methods and
//! interfaces", "Spilling", "Server streams in the IDL").

use crate::cap::Rights;

/// A capability parameter's declared type ("Capability types").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapType {
    /// The interface it names, such as `aspis.kernel.memory`; empty for
    /// `cap<session>` ([`CapType::SESSION`]).
    pub interface: &'static str,
    pub major: u16,
    pub minor: u16,
    /// A kernel object's capability: an `aspis.kernel.*` interface other
    /// than the three the kernel calls. Otherwise a session capability.
    pub kernel_object: bool,
    /// A kernel object's declared rights: the stub attenuates to exactly
    /// these, and the receiver checks them. A session capability's are
    /// computed, and the receiver checks write and grant-reply.
    pub rights: Rights,
    /// `immutable`: only with `aspis.kernel.memory`.
    pub immutable: bool,
}

impl CapType {
    /// `cap<session>`: a session whose interface the call names at run
    /// time, as a bind's reply does (ADR 0066, rule 1). Every session needs
    /// write and grant-reply, which [`CapType::check`] asks for. The
    /// interface's own metadata says what more this one needs:
    /// [`InterfaceMeta::check_session`].
    pub const SESSION: CapType = CapType {
        interface: "",
        major: 0,
        minor: 0,
        kernel_object: false,
        rights: Rights::NONE,
        immutable: false,
    };

    /// The rights a received capability of this type must have.
    pub fn required(&self) -> Rights {
        if self.kernel_object {
            self.rights
        } else {
            Rights::WRITE.union(Rights::GRANT_REPLY)
        }
    }

    /// Checks a received capability against the type, with what the
    /// kernel's identify operation said of it (None: nothing there). The
    /// error is the rights it lacks; a capability of the wrong kind lacks
    /// them all.
    pub fn check(&self, id: Option<Identity<'_>>) -> Result<(), Rights> {
        let need = self.required();
        let Some(id) = id else {
            return Err(need);
        };
        let kind_ok = match id.kind {
            Kind::Endpoint => !self.kernel_object,
            Kind::Object(name) => {
                self.kernel_object && name == self.interface && (!self.immutable || id.immutable)
            }
        };
        if !kind_ok {
            return Err(need);
        }
        let missing = need.missing_from(id.rights);
        if missing == Rights::NONE {
            Ok(())
        } else {
            Err(missing)
        }
    }
}

/// What kind of object a capability names, as the kernel's identify
/// operation reports it (ADR 0047, rule 3; L41).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind<'a> {
    /// An endpoint: a session capability.
    Endpoint,
    /// A kernel object, by its kernel interface's name.
    Object(&'a str),
}

/// What identify says of a received capability.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Identity<'a> {
    pub kind: Kind<'a>,
    pub rights: Rights,
    /// A memory object that is immutable.
    pub immutable: bool,
}

impl Identity<'static> {
    /// What a server knows of a capability that came unwrapped
    /// ([`crate::cap::CapIn::Own`]), without asking the kernel: it was an
    /// endpoint capability, to the server's own endpoint. The kernel gives
    /// no rights with the badge, and none are needed, since the server acts
    /// on its own session and never calls through it. So it passes as a
    /// session, and never as a kernel object.
    pub const OWN: Identity<'static> = Identity {
        kind: Kind::Endpoint,
        rights: Rights::WRITE.union(Rights::GRANT_REPLY),
        immutable: false,
    };
}

/// What a stub and a dispatcher know of a method.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MethodInfo {
    pub number: u16,
    /// The minor that added it.
    pub since: u16,
    /// Local, written or inferred.
    pub local: bool,
}

/// A stream method's kind ("Server streams in the IDL").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamKind {
    Lossless,
    Lossy,
    Coalescing,
}

/// One direction of a method's messages, in the worst case.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BodyMeta {
    /// The most octets the body takes. For a stream method's reply, the
    /// opening reply, with its stream ID and start position.
    pub max: u64,
    /// Capability positions, counting optional ones and a union's largest
    /// arm.
    pub caps: u8,
    /// Whether the body may spill beside the largest header ("Spilling").
    pub may_spill: bool,
}

/// A stream method's items.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamMeta {
    pub kind: StreamKind,
    /// The largest item.
    pub item_max: u64,
    /// The largest entry: the item, plus 13 octets of kind, position and
    /// length. Items are at most 2^24 - 8 - 4 - 13 octets.
    pub entry_max: u64,
}

/// One method.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MethodMeta {
    pub number: u16,
    pub name: &'static str,
    /// The minor that added it.
    pub since: u16,
    /// Written `[local]`, or inferred from a capability that can't cross
    /// nodes ("Local methods and interfaces").
    pub local: bool,
    pub oneway: bool,
    pub idempotent: bool,
    pub readonly: bool,
    /// The action groups it belongs to (ADR 0063, rule 7), each one of
    /// [`InterfaceMeta::groups`].
    pub groups: &'static [&'static str],
    /// The rights a `[kernel]` method needs on its target, from
    /// `[requires(...)]` (ADR 0066, rule 1): none for a method of any
    /// other interface, and for a `[static]` one.
    pub requires: Rights,
    /// A `[kernel]` method marked `[static]`, which names no object: the
    /// generated call takes no target.
    pub is_static: bool,
    pub request: BodyMeta,
    /// None for a one-way method.
    pub reply: Option<BodyMeta>,
    pub stream: Option<StreamMeta>,
}

/// One interface major, at its newest minor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InterfaceMeta {
    pub name: &'static str,
    pub id: [u8; 32],
    pub major: u16,
    pub minor: u16,
    /// Declared `[local]` or `[kernel]`.
    pub local: bool,
    pub kernel: bool,
    /// An interface the kernel calls (ADR 0063, rule 3): its requests are
    /// read tolerantly, and its dispatcher refuses nothing.
    pub kernel_called: bool,
    /// The rights a manager gives a session capability: write and
    /// grant-reply always, and grant when a request carries capabilities,
    /// its own or a spilled body's memory object ("Rights a session
    /// needs"). They mean nothing for a `[kernel]` interface, which has no
    /// sessions.
    pub session_rights: Rights,
    /// The first minor whose sessions need grant, when any does
    /// ([`InterfaceMeta::rights_at`]).
    pub grant_since: Option<u16>,
    /// The action groups the interface declares, in order (ADR 0063,
    /// rule 7).
    pub groups: &'static [&'static str],
    pub methods: &'static [MethodMeta],
}

impl InterfaceMeta {
    pub fn method(&self, number: u16) -> Option<&'static MethodMeta> {
        self.methods.iter().find(|m| m.number == number)
    }

    /// The methods a session at `minor` has: what a bind for "all" covers
    /// (ADR 0072, rule 3).
    pub fn methods_at(&self, minor: u16) -> impl Iterator<Item = &'static MethodMeta> + use<> {
        self.methods.iter().filter(move |m| m.since <= minor)
    }

    /// The methods an action group covers at a session's minor: what a
    /// bind that asks for the group expands it to (ADR 0072, rule 3). None
    /// for a group the interface doesn't declare. A declared group may
    /// cover no method at an older minor.
    pub fn group(
        &self,
        name: &str,
        minor: u16,
    ) -> Option<impl Iterator<Item = &'static MethodMeta> + use<>> {
        let name = *self.groups.iter().find(|g| **g == name)?;
        Some(
            self.methods_at(minor)
                .filter(move |m| m.groups.contains(&name)),
        )
    }

    /// The rights a session at `minor` needs. An older manager gives its
    /// sessions no grant when no request of its minor carries a capability,
    /// so what a newer minor lets spill can't reach it (ADR 0072, rule 1).
    pub fn rights_at(&self, minor: u16) -> Rights {
        match self.grant_since {
            Some(since) if minor < since => self.session_rights.missing_from(Rights::GRANT),
            _ => self.session_rights,
        }
    }

    /// Checks a capability as a session of this interface at `minor`, with
    /// every right such a session needs: for a `cap<session>`, whose type
    /// names no interface. The error is the rights it lacks. A `[kernel]`
    /// interface has no sessions, so nothing is one of its sessions.
    pub fn check_session(&self, id: Option<Identity<'_>>, minor: u16) -> Result<(), Rights> {
        if self.kernel {
            return Err(Rights::WRITE
                .union(Rights::GRANT_REPLY)
                .union(Rights::GRANT));
        }
        let have = match id {
            Some(id) if id.kind == Kind::Endpoint => id.rights,
            _ => Rights::NONE,
        };
        match self.rights_at(minor).missing_from(have) {
            Rights::NONE => Ok(()),
            missing => Err(missing),
        }
    }
}
