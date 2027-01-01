// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The records that the writers put, and how a set is sent.

use core::num::NonZeroU8;

use super::alloc::vec::Vec;

use aspis_crypto::hash::sha3_256;
use aspis_interfaces::aspis::authz::v1::{
    errors::Error,
    methods::submit,
    types::{self, Phase, WaitsFor},
};
use aspis_object_id::ObjectId;
use aspis_tree::{
    Key, Path, hash,
    key::{IssuerPart, Levels, ObjectKey, expiry_week},
    record::{
        self, Certificate, Date, Entry, Grant, ObjectHead, PrincipalKind, PrincipalRecord,
        PrincipalState, Template, profile,
    },
};
use idl_rt::view::{Array, Bytes, Seq};

use super::{Client, LOOK_MS, LOOKS, opts, papers::need, u, until};
use crate::{randomness::again, sleep_ms};

/// One change of a set.
pub enum Change {
    /// A record where there is none.
    Put(Path, Vec<u8>),
    /// A record in the place of the one with this hash.
    #[cfg(feature = "chain")]
    Replace(Path, Vec<u8>, [u8; 32]),
    /// The end of the record with this hash.
    Delete(Path, [u8; 32]),
    /// A branch, by its first octets.
    Revoke(Vec<u8>),
}

impl Change {
    /// Where it is among the others.
    fn place(&self) -> Vec<u8> {
        let mut octets = match self {
            Self::Revoke(prefix) => prefix.clone(),
            at_a_path => at_a_path.path().to_vec(),
        };
        octets.resize(Path::LEN, 0);
        octets
    }

    /// Its path. A branch has none.
    fn path(&self) -> [u8; Path::LEN] {
        match self {
            Self::Put(path, _) | Self::Delete(path, _) => path.octets(),
            #[cfg(feature = "chain")]
            Self::Replace(path, ..) => path.octets(),
            Self::Revoke(_) => [0; Path::LEN],
        }
    }

    /// The record that it brings.
    fn record(&self) -> &[u8] {
        match self {
            Self::Put(_, record) => record,
            #[cfg(feature = "chain")]
            Self::Replace(_, record, _) => record,
            Self::Delete(..) | Self::Revoke(_) => &[],
        }
    }

    pub fn as_type<'a>(path: &'a [u8; Path::LEN], length: usize) -> types::Change<'a> {
        types::Change::Put(types::Put {
            path: Array(Seq::Slice(path)),
            length: length as u32,
            was: None,
        })
    }
}

/// Why a set was refused, as far as this test looks at it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum No {
    NotYours,
    /// It waits for this.
    NotNow(WaitsFor),
    Covered,
    Moved(u64),
}

/// Puts the changes in their order, and gives them and their records as a call
/// has them.
pub fn with_changes<T>(
    mut changes: Vec<Change>,
    then: impl FnOnce(&[types::Change<'_>], &[u8]) -> T,
) -> T {
    changes.sort_by_key(Change::place);
    let paths: Vec<_> = changes.iter().map(Change::path).collect();
    let asked: Vec<_> = changes
        .iter()
        .zip(&paths)
        .map(|(c, path)| match c {
            Change::Put(_, record) => Change::as_type(path, record.len()),
            #[cfg(feature = "chain")]
            Change::Replace(_, record, was) => types::Change::Put(types::Put {
                path: Array(Seq::Slice(path)),
                length: record.len() as u32,
                was: Some(Array(Seq::Slice(was))),
            }),
            Change::Delete(_, was) => types::Change::Delete(types::Delete {
                path: Array(Seq::Slice(path)),
                was: Array(Seq::Slice(was)),
            }),
            Change::Revoke(prefix) => types::Change::Revoke(types::Revoke {
                prefix: Bytes::from(&prefix[..]),
            }),
        })
        .collect();
    let mut records = Vec::new();
    for c in &changes {
        records.extend_from_slice(c.record());
    }
    then(&asked, &records)
}

/// Sends a set, and returns the epoch that it made, once that is signed. A set
/// that has to wait for the signature of the one before is sent again.
pub fn submit<const BUF: usize>(
    client: &mut Client<'_, BUF>,
    changes: Vec<Change>,
    next: Option<u64>,
) -> Result<u64, No> {
    with_changes(changes, |asked, records| {
        send(client, asked, records, next, &PERSON)
    })
}

/// The same, but it gives back that the service or the storage server had too
/// little time for a set of this size. The call's own runtime has tried it again
/// by then, up to three times: `not_now` allows that, and a later try goes
/// faster, since pages stay in memory.
pub fn submit_large<const BUF: usize>(
    client: &mut Client<'_, BUF>,
    changes: Vec<Change>,
) -> Result<u64, No> {
    let given_back = [WaitsFor::TIME, WaitsFor::STORAGE];
    with_changes(changes, |asked, records| {
        send(client, asked, records, None, &given_back)
    })
}

/// What only a person can bring, so another try is of no use.
const PERSON: [WaitsFor; 2] = [WaitsFor::REALM, WaitsFor::NEW_KEY];

fn send<const BUF: usize>(
    client: &mut Client<'_, BUF>,
    asked: &[types::Change<'_>],
    records: &[u8],
    next: Option<u64>,
    given_back: &[WaitsFor],
) -> Result<u64, No> {
    let mut options = opts();
    for _ in 0..LOOKS {
        let req = submit::Request {
            changes: Seq::from(asked),
            records: Bytes::from(records),
            next,
            actor: None,
            unknown_: u(),
        };
        let e = match client.submit(&options, req) {
            Ok(r) => {
                assert!(r.changed, "the set changed nothing");
                return Ok(r.epoch);
            }
            Err(e) => e,
        };
        match e.app() {
            None => options = again(&e),
            Some(Error::NotYours(_)) => return Err(No::NotYours),
            Some(Error::Covered(_)) => return Err(No::Covered),
            Some(Error::Moved(d)) => return Err(No::Moved(d.epoch)),
            Some(Error::NotNow(d)) if given_back.contains(&d.waits_for) => {
                return Err(No::NotNow(d.waits_for));
            }
            Some(Error::NotNow(_)) => {
                sleep_ms(LOOK_MS);
                options = opts();
            }
            Some(Error::Unsigned(d)) => {
                let epoch = d.epoch;
                until(client, "signed", |s| {
                    s.phase == Phase::SERVING && s.signed >= epoch
                });
                return Ok(epoch);
            }
            _ => panic!("the set is refused: {e:?}"),
        }
    }
    panic!("the service takes no set");
}

pub fn encoded(entry: &Entry<'_>) -> Vec<u8> {
    need("a record", record::encode(entry))
}

/// A principal that is active. A node has its genesis key.
pub fn principal(id: &ObjectId, genesis_key: Option<&[u8]>) -> Change {
    let kind = match genesis_key {
        Some(_) => PrincipalKind::NODE,
        None => PrincipalKind::PERSON,
    };
    let record = encoded(&Entry::Principal(PrincipalRecord {
        principal: id.octets(),
        kind,
        state: PrincipalState::ACTIVE,
        groups: Seq::default(),
        issuer: None,
        genesis_key: genesis_key.map(Bytes::Borrowed),
        genesis_proof: None,
        name: None,
        expires: None,
        lock_s: None,
        unknown_: u(),
    }));
    Change::Put(Key::Principal(*id).path(), record)
}

/// The generation of an object's grants.
const FIRST: NonZeroU8 = NonZeroU8::MIN;

fn grant_path(object: &ObjectId) -> Path {
    let Some(levels) = Levels::new(1, 0, 0) else {
        panic!("no first grant");
    };
    let key = Key::Grant {
        object: ObjectKey::of(object),
        generation: FIRST,
        levels,
    };
    key.path()
}

/// An object with one grant: its head, a template and the grant itself, for
/// `grantee`, which is issued in the epoch that the set is to make.
pub fn shared(object: &ObjectId, owner: &ObjectId, grantee: &ObjectId, epoch: u64) -> Vec<Change> {
    let actions = ["org.example.photos/1.view".into()];
    let template = encoded(&Entry::Template(Template {
        name: "reader".into(),
        actions: Seq::Slice(&actions),
        text: "permit(principal == ?principal, action, resource == ?resource);".into(),
        narrows: None,
        unknown_: u(),
    }));
    let of_template = hash::record(&template);
    let head = encoded(&Entry::Object(ObjectHead {
        object: object.octets(),
        object_type: owner.octets(),
        generation: FIRST.get(),
        highest_grant: 1,
        unknown_: u(),
    }));
    let grant = encoded(&Entry::Grant(Grant {
        object: object.octets(),
        grantee: grantee.octets(),
        template: Array(Seq::Slice(of_template.as_octets())),
        issuer: owner.octets(),
        epoch,
        may_pass_on: 0,
        highest_child: 0,
        expires: None,
        unknown_: u(),
    }));
    [
        Change::Put(Key::template(&of_template).path(), template),
        Change::Put(Key::Head(ObjectKey::of(object)).path(), head),
        Change::Put(grant_path(object), grant),
    ]
    .into()
}

/// The place of an object's one grant, and the revocation of all its grants of
/// that generation.
pub fn unshare(object: &ObjectId) -> (Path, Change) {
    let path = grant_path(object);
    let branch = path.octets().iter().copied().take(26).collect();
    (path, Change::Revoke(branch))
}

/// The record of a certificate that the CA `issuer` gave to a node.
pub fn issued(certificate: &aspis_x509::Certificate, issuer: &ObjectId, to: &ObjectId) -> Change {
    let (from, end) = (
        certificate.validity().not_before().seconds(),
        certificate.validity().not_after().seconds(),
    );
    let date = |seconds| Date { seconds, nanos: 0 };
    let serial = need("16 octets", certificate.serial().as_octets().try_into());
    let Some(week) = expiry_week(end) else {
        panic!("no week for {end}");
    };
    let key = Key::Certificate {
        issuer: IssuerPart::of(issuer),
        week,
        serial,
    };
    let public = sha3_256(certificate.public_key_octets());
    let signed = certificate.tbs_hash();
    let record = encoded(&Entry::Certificate(Certificate {
        issuer: issuer.octets(),
        serial: Array(Seq::Slice(&serial)),
        principal: to.octets(),
        key: Array(Seq::Slice(&public)),
        signed_part: Array(Seq::Slice(&signed)),
        not_before: date(from),
        not_after: date(end),
        profile: profile::NODE,
        unknown_: u(),
    }));
    Change::Put(key.path(), record)
}

/// The revocation of what a change put.
pub fn revoked(put: &Change) -> Change {
    Change::Revoke(put.place())
}
