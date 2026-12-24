// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The realm's root, the certificate of the key that signs its tree, and the
//! root's revocation list.
//!
//! The root's certificate is the committed one, which holds until 2046. **The
//! other two are signed here, for the date that the node has:** the committed
//! list ends on 2028-01-01, and a boot test must not stop working on a day.

use alloc::{format, vec::Vec};

use aspis_crypto::{
    composite::{CompositeSigningKey, CompositeVerifyingKey, PRIVATE_KEY_LEN, RANDOMNESS_LEN},
    hash::sha3_256,
};
use aspis_x509::{
    CaName, Certificate, EnterpriseNumber, RealmDomain, Role, Serial, TrustAnchor, UnixTime,
    Validity,
    crl::CrlSpec,
    issue::{Signable, TreeSpec, Unsigned},
    time::life::DAY,
};

/// The realm's name in the root's certificate.
pub const DOMAIN: &str = "realm.test";
/// The root's certificate.
pub const ROOT: &[u8] = include_bytes!("../../../crates/x509/tests/data/root.cer");
/// 2027-02-01: a day on which the root's certificate is good. A node with an
/// earlier date gets this one.
pub const EARLIEST: i64 = 1_801_440_000;

/// How long the two papers hold. No boot test takes a day.
const DAYS: i64 = 90;

/// Every key of aspis-x509's tests, and what each is for.
const KEYS: &str = include_str!("../../../crates/x509/tests/data/keys.json");

/// The two keys that the stand-in signs with.
#[derive(Debug)]
pub struct Keys {
    root: CompositeSigningKey,
    pub(crate) tree: CompositeSigningKey,
}

impl Keys {
    /// The committed ones. None if the file isn't as it was.
    pub fn committed() -> Option<Self> {
        Some(Self {
            root: key("root")?,
            tree: key("tree")?,
        })
    }
}

/// The key with this name in the file.
fn key(name: &str) -> Option<CompositeSigningKey> {
    let (_, of_key) = KEYS.split_once(&format!("\"name\": \"{name}\""))?;
    let field = |field: &str| {
        let (_, value) = of_key.split_once(&format!("\"{field}\": \""))?;
        octets(value.split_once('"')?.0)
    };
    let private: [u8; PRIVATE_KEY_LEN] = field("private")?.try_into().ok()?;
    let public = CompositeVerifyingKey::from_bytes(&field("public")?).ok()?;
    CompositeSigningKey::from_bytes(&private, &public).ok()
}

fn octets(hex: &str) -> Option<Vec<u8>> {
    let digit = |octet: &u8| char::from(*octet).to_digit(16);
    let (pairs, rest) = hex.as_bytes().as_chunks::<2>();
    let octet = |[high, low]: &[u8; 2]| u8::try_from(digit(high)? * 16 + digit(low)?).ok();
    let octets = pairs.iter().map(octet).collect::<Option<Vec<u8>>>();
    octets.filter(|_| rest.is_empty())
}

/// What a reader needs to trust the tree's roots.
#[derive(Clone, Debug)]
pub struct Papers {
    /// The certificate of the key that signs the tree.
    pub tree: Vec<u8>,
    /// A list that revokes nothing, and its number.
    pub crl: Vec<u8>,
    pub crl_number: u64,
}

/// The stand-in can't make its papers or a root. This is the step that failed.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Failed(pub &'static str);

pub(crate) fn need<T, E>(step: &'static str, made: Result<T, E>) -> Result<T, Failed> {
    made.map_err(|_| Failed(step))
}

impl Papers {
    /// Signs both on this day. `number` is the list's, from 1 on: a later run
    /// of the program has a higher one, so its reader takes its papers and not
    /// those of the run before.
    pub fn signed(keys: &Keys, now: i64, number: u64) -> Result<Self, Failed> {
        let date = need("the date", UnixTime::new(now))?;
        let domain = need("the domain", RealmDomain::parse(DOMAIN))?;
        let root = need("the root's certificate", Certificate::decode(ROOT))?;
        let anchor = need("the anchor", TrustAnchor::from_root(&root, &domain))?;
        let validity = need("the validity", Validity::issued(date, DAYS * DAY))?;

        let spec = TreeSpec {
            anchor: &anchor,
            name: &need("the name", CaName::new(domain, Role::Tree, 1))?,
            key: keys.tree.verifying_key(),
            number: EnterpriseNumber::example(),
            validity,
        };
        let random = sha3_256(&number.to_be_bytes());
        let (random, _) = random
            .split_first_chunk()
            .ok_or(Failed("a random number"))?;
        let serial = need("the serial number", Serial::from_random(random))?;
        let tree = need("the tree's certificate", spec.unsigned(serial))?;
        let tree = sign("the tree's certificate", &tree, &keys.root)?;

        let list = CrlSpec {
            anchor: &anchor,
            number,
            updates: validity,
            revocations: &[],
        };
        let list = need("the revocation list", list.unsigned())?;
        let list = sign("the revocation list", &list, &keys.root)?;
        Ok(Self {
            tree: tree.as_der().to_vec(),
            crl: list.as_der().to_vec(),
            crl_number: number,
        })
    }
}

fn sign<T: Signable>(
    what: &'static str,
    unsigned: &Unsigned<T>,
    by: &CompositeSigningKey,
) -> Result<T, Failed> {
    let random = [7; RANDOMNESS_LEN];
    let signature = by.sign_prehashed(&unsigned.prehash(), b"", &random);
    need(what, unsigned.finish(&need(what, signature)?))
}
