// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Distinguished names, realms' domains and CAs' names (ADR 0083, rule 3).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use der::{Encode, Tag};

use crate::oid::{self, Oid};
use crate::shape::{self, Element};
use crate::write;
use crate::{DecodeError, NameError};

/// The most parts (relative distinguished names) a name may have.
pub const MAX_RDNS: usize = 16;
/// The most octets an attribute's value may have.
pub const MAX_ATTRIBUTE: usize = 64;

/// A distinguished name, as its DER octets.
///
/// Two names are equal when their octets are: ASPIS writes every name it
/// accepts, so nothing folds case or spaces.
#[derive(Clone, PartialEq, Eq)]
pub struct Name(Vec<u8>);

impl Name {
    /// The name's DER octets.
    pub fn as_der(&self) -> &[u8] {
        &self.0
    }

    /// The name with no parts.
    pub(crate) fn empty() -> Self {
        Self(write::sequence(&[]))
    }

    /// The name with a `domainComponent` for each of `labels`, in this
    /// order, then `common_name`.
    pub(crate) fn of<'a>(labels: impl Iterator<Item = &'a str>, common_name: &str) -> Self {
        let rdn = |attribute: &Oid, tag: u8, text: &str| {
            let value = write::element(tag, &[text.as_bytes()]);
            let pair = write::sequence(&[&write::oid(attribute), &value]);
            write::element(write::SET, &[&pair])
        };
        let mut parts = Vec::new();
        for label in labels {
            parts.extend(rdn(&oid::DOMAIN_COMPONENT, write::IA5_STRING, label));
        }
        parts.extend(rdn(&oid::COMMON_NAME, write::UTF8_STRING, common_name));
        Self(write::sequence(&[&parts]))
    }

    /// Whether the name has no parts, as a leaf's subject has none.
    pub fn is_empty(&self) -> bool {
        self.0 == [write::SEQUENCE, 0]
    }

    /// The name `name`, which the strict decoder read, if it has at most
    /// [`MAX_RDNS`] parts, each of one attribute, and each value is 1 to
    /// [`MAX_ATTRIBUTE`] octets of UTF8String, PrintableString or IA5String
    /// with no control character.
    pub(crate) fn from_decoded(name: &x509_cert::name::Name) -> Result<Self, DecodeError> {
        if name.len() > MAX_RDNS {
            return Err(DecodeError::Name);
        }
        for rdn in name.iter_rdn() {
            let mut attributes = rdn.iter();
            let (Some(attribute), None) = (attributes.next(), attributes.next()) else {
                return Err(DecodeError::Name);
            };
            if !is_plain_text(attribute.value.header().tag(), attribute.value.value()) {
                return Err(DecodeError::Name);
            }
        }
        // The decoder has compared these octets with the input's.
        name.to_der().map(Self).map_err(|_| DecodeError::Name)
    }
}

/// Whether `value` is an acceptable attribute value of string type `tag`.
fn is_plain_text(tag: Tag, value: &[u8]) -> bool {
    let Ok(text) = core::str::from_utf8(value) else {
        return false;
    };
    let charset = match tag {
        Tag::Utf8String => true,
        Tag::Ia5String => text.is_ascii(),
        Tag::PrintableString => text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b" '()+,-./:=?".contains(&b)),
        _ => false,
    };
    charset && (1..=MAX_ATTRIBUTE).contains(&value.len()) && !text.chars().any(char::is_control)
}

impl fmt::Debug for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Name({})", crate::Hex(&self.0))
    }
}

/// A realm's domain: its name in DNS, and the trust domain of its
/// identities.
///
/// 2 to 8 labels of lowercase letters, digits and hyphens, each of 1 to 63
/// octets, not starting or ending with a hyphen. The last starts with a
/// letter, so a domain is never an IP address.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RealmDomain(String);

impl RealmDomain {
    /// The most octets: 253, DNS's limit, less the 4 of `pki.`, the host
    /// under the domain that every realm's certificates name.
    pub const MAX_LEN: usize = 249;
    /// The fewest labels.
    pub const MIN_LABELS: usize = 2;
    /// The most labels.
    pub const MAX_LABELS: usize = 8;
    /// The domain that the HTTPS CA's name constraints use to mean "no
    /// host" (ADR 0083, rule 6), so no realm may have it.
    pub const NONE: &'static str = "none.invalid";

    /// The domain `text`, if it has the form above.
    pub fn parse(text: &str) -> Result<Self, NameError> {
        if text.len() > Self::MAX_LEN {
            return Err(NameError::TooLong);
        }
        if !text.split('.').all(has_label_characters) {
            return Err(NameError::Character);
        }
        let count = text.split('.').count();
        if !(Self::MIN_LABELS..=Self::MAX_LABELS).contains(&count) {
            return Err(NameError::LabelCount);
        }
        let last_starts_with_letter = text
            .rsplit('.')
            .next()
            .is_some_and(|l| l.starts_with(|c: char| c.is_ascii_lowercase()));
        if !text.split('.').all(has_label_form) || !last_starts_with_letter {
            return Err(NameError::Label);
        }
        if text == Self::NONE {
            return Err(NameError::Reserved);
        }
        Ok(Self(String::from(text)))
    }

    /// The domain's text.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Whether `host` is a DNS name that a server certificate of this realm
    /// may have: the domain itself, or one under it, of labels as a domain
    /// has them, and at most 253 octets. A wildcard isn't one.
    pub fn covers(&self, host: &str) -> bool {
        let under = host
            .strip_suffix(self.as_str())
            .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'));
        under
            && host.len() <= MAX_HOST
            && host
                .split('.')
                .all(|label| has_label_characters(label) && has_label_form(label))
    }
}

/// The most octets of a DNS name's text.
const MAX_HOST: usize = 253;

/// Whether `label` has only lowercase letters, digits and hyphens.
fn has_label_characters(label: &str) -> bool {
    label
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Whether `label` has a label's length, and a hyphen at neither end.
fn has_label_form(label: &str) -> bool {
    (1..=63).contains(&label.len()) && !label.starts_with('-') && !label.ends_with('-')
}

impl fmt::Display for RealmDomain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(&self.0)
    }
}

impl fmt::Debug for RealmDomain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RealmDomain({self})")
    }
}

/// What the holder of a [`CaName`] does.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Role {
    /// The realm's root, its one trust anchor.
    Root,
    /// The RPC CA, which certifies nodes and workloads.
    RpcCa,
    /// The HTTPS CA, which certifies servers in the realm's domain.
    HttpsCa,
    /// The key that signs the authorization tree's roots. It isn't a CA, but
    /// is named as one (ADR 0083, rule 7).
    Tree,
}

impl Role {
    /// Every role.
    pub const ALL: [Role; 4] = [Role::Root, Role::RpcCa, Role::HttpsCa, Role::Tree];

    /// The role's part of the common name.
    pub const fn text(self) -> &'static str {
        match self {
            Role::Root => "ASPIS Root CA",
            Role::RpcCa => "ASPIS RPC CA",
            Role::HttpsCa => "ASPIS HTTPS CA",
            Role::Tree => "ASPIS Tree",
        }
    }
}

/// The name of a CA, or of the tree-signing key: the realm's domain, then a
/// common name of a role and a generation, such as
/// `DC=org, DC=example, CN=ASPIS RPC CA G1`.
///
/// A new key gets a new generation, so a name stands for one key.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CaName {
    realm: RealmDomain,
    role: Role,
    generation: u32,
}

impl CaName {
    /// The name of `role` in `realm`, of generation 1 or more.
    pub fn new(realm: RealmDomain, role: Role, generation: u32) -> Result<Self, NameError> {
        if generation == 0 {
            return Err(NameError::Generation);
        }
        Ok(Self {
            realm,
            role,
            generation,
        })
    }

    /// The realm.
    pub fn realm(&self) -> &RealmDomain {
        &self.realm
    }

    /// The role.
    pub fn role(&self) -> Role {
        self.role
    }

    /// The generation.
    pub fn generation(&self) -> u32 {
        self.generation
    }

    /// The common name, such as `ASPIS RPC CA G1`.
    pub fn common_name(&self) -> String {
        format!("{} G{}", self.role.text(), self.generation)
    }

    /// The distinguished name: one part for each label of the domain, the
    /// last label first, as `domainComponent` (RFC 2247), then the common
    /// name.
    pub fn to_name(&self) -> Name {
        Name::of(self.realm.as_str().rsplit('.'), &self.common_name())
    }

    /// The CA's name that `name` is. Only what [`Self::to_name`] writes is
    /// one: a distinguished name in any other form is refused.
    pub fn parse(name: &Name) -> Result<Self, NameError> {
        let found = Self::read(name.as_der()).ok_or(NameError::CaName)?;
        if found.to_name() == *name {
            Ok(found)
        } else {
            Err(NameError::CaName)
        }
    }

    /// Reads the parts of a name without checking their form, which
    /// [`Self::parse`] does by writing them again.
    fn read(der: &[u8]) -> Option<Self> {
        let text = |e: &Element| core::str::from_utf8(der.get(e.value..e.end)?).ok();
        let inside = |at: usize, outer: &Element| shape::element(der, at, outer.end).ok();

        let outer = shape::element(der, 0, der.len()).ok()?;
        let mut labels = Vec::new();
        let mut common_name = None;
        let mut at = outer.value;
        while at < outer.end {
            // A part after the common name isn't ours.
            if common_name.is_some() {
                return None;
            }
            let set = inside(at, &outer)?;
            let pair = inside(set.value, &set)?;
            let attribute = inside(pair.value, &pair)?;
            let value = inside(attribute.end, &pair)?;
            let attribute = der.get(attribute.value..attribute.end)?;
            if attribute == oid::DOMAIN_COMPONENT.as_bytes() {
                labels.push(text(&value)?);
            } else {
                common_name = Some(text(&value)?);
            }
            at = set.end;
        }
        labels.reverse();
        let realm = RealmDomain::parse(&labels.join(".")).ok()?;
        let (role, generation) = common_name?.rsplit_once(" G")?;
        let role = Role::ALL.into_iter().find(|r| r.text() == role)?;
        Self::new(realm, role, generation.parse().ok()?).ok()
    }
}
