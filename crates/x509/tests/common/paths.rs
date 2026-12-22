// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A valid path for each purpose, and the table of single changes to them,
//! each with the error it must give. The path validator's own tests, the
//! fuzz gate's seeds and the differential against certval share it: the
//! last two include this file from `fuzz/`.

use aspis_x509::path::Purpose;
use aspis_x509::time::life;
use aspis_x509::{PathError, ProfileError as E, RealmDomain};

use super::columns::*;
use super::pki::{self, NOW, public};
use super::{common_name, id_ce, tlv};

/// An HTTPS server, asked for by the second of its names.
pub const HTTPS: Purpose<'static> = Purpose::HttpsServer {
    host: "www.realm.test",
};

/// A leaf, its CA's certificate, and what is asked of them.
#[derive(Clone)]
pub struct Path {
    pub leaf: Column,
    pub leaf_by: &'static str,
    pub ca: Column,
    pub ca_by: &'static str,
    pub realm: RealmDomain,
    pub purpose: Purpose<'static>,
    pub now: i64,
}

impl Path {
    /// The path with one change.
    pub fn but(&self, change: impl FnOnce(&mut Self)) -> Self {
        let mut changed = self.clone();
        change(&mut changed);
        changed
    }
}

fn path(leaf: &str, ca: &'static str, purpose: Purpose<'static>) -> Path {
    Path {
        leaf: column(leaf),
        leaf_by: ca,
        ca: column(ca),
        ca_by: "root",
        realm: pki::realm(),
        purpose,
        now: NOW,
    }
}

pub fn node() -> Path {
    path("node", "rpc-ca", Purpose::RpcNode)
}

pub fn workload() -> Path {
    path("workload", "rpc-ca", Purpose::Workload)
}

pub fn server() -> Path {
    path("server", "https-ca", HTTPS)
}

/// A node of the other realm, under this realm's cross-certificate.
pub fn partner_node() -> Path {
    let policy = policies(&[pki::partner_policy().nodes().as_bytes()]);
    let id = format!("spiffe://partner.test/{}", node_id());
    let mut leaf = column("node")
        .with(&id_ce(17), Some((true, san(&[text(0x86, &id)]))))
        .with(&id_ce(32), Some((false, policy)))
        .with(&id_ce(35), Some((false, aki("partner-rpc-ca"))))
        .with(
            &AIA,
            Some((false, aia(&ISSUERS, "http://pki.partner.test/rpc-g1.p7c"))),
        );
    leaf.parts.issuer = ca_name("partner", "ASPIS RPC CA G1");
    Path {
        leaf,
        leaf_by: "partner-rpc-ca",
        ca: column("cross"),
        realm: pki::partner(),
        ..node()
    }
}

/// The text of the node's object ID.
pub fn node_id() -> String {
    format!("{}-000000000000f000-01-0001-0000000000", pki::node())
}

pub fn paths() -> [(&'static str, Path); 4] {
    [
        ("node", node()),
        ("workload", workload()),
        ("server", server()),
        ("partner's node", partner_node()),
    ]
}

/// One extension changed in, added to or removed from a column.
pub fn set(column: &mut Column, oid: &[u8], change: Option<(bool, Vec<u8>)>) {
    *column = column.with(oid, change);
}

pub fn set_san(column: &mut Column, names: &[Vec<u8>]) {
    set(column, &id_ce(17), Some((true, san(names))));
}

pub fn date(text: &[u8]) -> Vec<u8> {
    tlv(0x17, &[text])
}

/// The error that names an extension.
pub fn extension_error(oid: &[u8]) -> E {
    match oid {
        [.., 0x1d, 19] => E::BasicConstraints,
        [.., 0x1d, 15] => E::KeyUsage,
        [.., 0x1d, 17] => E::SubjectAltName,
        [.., 0x1d, 30] => E::NameConstraints,
        [.., 0x1d, 37] => E::ExtendedKeyUsage,
        [.., 0x1d, 32] => E::CertificatePolicies,
        [.., 0x1d, 14] => E::SubjectKeyId,
        [.., 0x1d, 35] => E::AuthorityKeyId,
        [.., 0x1d, 31] => E::CrlDistributionPoints,
        [.., 0x1d, 56] => E::NoRevAvail,
        _ => E::AuthorityInfoAccess,
    }
}

/// One row of [`changes`].
pub struct Change {
    /// The path it starts from, as [`paths`] names it.
    pub path: &'static str,
    /// What is changed. The same words mean the same change of every path.
    pub what: String,
    pub changed: Path,
    /// What the validator must say of it.
    pub expected: Result<(), PathError>,
}

/// Each valid path, then each with one change: every extension taken out,
/// marked the other way and given another value, every other field, the
/// signers, and what is asked.
pub fn changes() -> Vec<Change> {
    let mut table = Vec::new();
    for (name, valid) in paths() {
        let mut add = |what: &str, expected, change: &dyn Fn(&mut Path)| {
            table.push(Change {
                path: name,
                what: what.to_owned(),
                changed: valid.but(change),
                expected,
            });
        };
        add("nothing", Ok(()), &|_| {});
        leaf_changes(&valid, &mut add);
        ca_changes(&valid, &mut add);
        question_changes(&valid, &mut add);
    }
    table
}

type Add<'a> = dyn FnMut(&str, Result<(), PathError>, &dyn Fn(&mut Path)) + 'a;

fn leaf_changes(valid: &Path, add: &mut Add<'_>) {
    let bad = |error| Err(PathError::Certificate(error));
    for (oid, critical, value) in &valid.leaf.extensions {
        let error = extension_error(oid);
        add(&format!("leaf without {error:?}"), bad(error), &|p| {
            set(&mut p.leaf, oid, None);
        });
        let what = format!("leaf with {error:?} marked the other way");
        add(&what, bad(E::Critical), &|p| {
            set(&mut p.leaf, oid, Some((!critical, value.clone())));
        });
    }
    let (own, partners) = (pki::policy(), pki::partner_policy());
    let (own, partners) = (own.nodes().as_bytes(), partners.nodes().as_bytes());
    let more: [(&str, u8, bool, Vec<u8>, E); 11] = [
        (
            "a CA's basicConstraints",
            19,
            true,
            CA_0.to_vec(),
            E::BasicConstraints,
        ),
        ("a CA's keyUsage", 15, true, CA_USAGE.to_vec(), E::KeyUsage),
        (
            "nameConstraints",
            30,
            true,
            rpc_constraints("realm.test"),
            E::NameConstraints,
        ),
        (
            "a CRL's URL",
            31,
            false,
            crl_at("http://pki.realm.test/root-g1.crl"),
            E::CrlDistributionPoints,
        ),
        (
            "two policies",
            32,
            false,
            policies(&[own, partners]),
            E::CertificatePolicies,
        ),
        (
            "anyPolicy",
            32,
            false,
            policies(&[&[0x55, 0x1d, 0x20, 0]]),
            E::CertificatePolicies,
        ),
        (
            "any purpose",
            37,
            false,
            seq(&[ANY_PURPOSE.to_vec()]),
            E::ExtendedKeyUsage,
        ),
        (
            "only a client's purpose",
            37,
            false,
            seq(&[CLIENT.to_vec()]),
            E::ExtendedKeyUsage,
        ),
        (
            "another key's identifier",
            14,
            false,
            tlv(4, &[&[7; 20]]),
            E::SubjectKeyId,
        ),
        // policyConstraints: skip no certificate before a policy is needed.
        (
            "an unknown extension",
            36,
            false,
            vec![0x30, 3, 0x80, 1, 0],
            E::UnknownExtension,
        ),
        (
            "an unknown critical one",
            99,
            true,
            vec![5, 0],
            E::UnknownExtension,
        ),
    ];
    for (what, id, critical, value, error) in &more {
        add(&format!("leaf with {what}"), bad(*error), &|p| {
            set(&mut p.leaf, &id_ce(*id), Some((*critical, value.clone())));
        });
    }
    add("leaf with a subject", bad(E::Subject), &|p| {
        p.leaf.parts.subject = common_name("a node");
    });
    add("leaf of an issuer that is no CA", bad(E::Issuer), &|p| {
        p.leaf.parts.issuer = common_name("a CA");
    });
    add(
        "leaf of the CA's next generation",
        bad(E::AuthorityInfoAccess),
        &|p| {
            // The last octet of the name is the generation.
            *p.leaf.parts.issuer.last_mut().unwrap() = b'2';
        },
    );
    add("leaf that expired", Err(PathError::Dates), &|p| {
        p.leaf.parts.not_after = date(b"261231235959Z");
    });
    add("leaf from tomorrow", Err(PathError::Dates), &|p| {
        p.leaf.parts.not_before = date(b"270101120000Z");
        p.leaf.parts.not_after = date(b"270102000000Z");
    });
    add("leaf for 8 days", bad(E::Lifetime), &|p| {
        p.leaf.parts.not_after = date(b"270108235859Z");
    });
    add("leaf with another serial", Ok(()), &|p| {
        p.leaf.parts.serial = vec![2, 1, 7];
    });
    add("leaf with another key", bad(E::SubjectKeyId), &|p| {
        p.leaf.parts.key = tlv(3, &[&[0], &public("spare").to_bytes()]);
    });
    add("leaf with a key that is none", bad(E::Key), &|p| {
        p.leaf.parts.key = tlv(3, &[&[0], &[0x11; 2350]]);
        let id = &aspis_crypto::hash::sha3_256(&[0x11; 2350])[..20];
        set(&mut p.leaf, &id_ce(14), Some((false, tlv(4, &[id]))));
    });
    for by in ["root", "spare", "https-ca"] {
        if by != valid.leaf_by {
            add(&format!("leaf signed by {by}"), bad(E::Signature), &|p| {
                p.leaf_by = by;
            });
        }
    }
    let names: [(&str, Vec<Vec<u8>>); 3] = [
        ("an address", vec![tlv(0x87, &[&[10, 0, 0, 1]])]),
        ("a mailbox", vec![text(0x81, "root@realm.test")]),
        (
            "a URI and a host",
            vec![text(0x86, "spiffe://realm.test"), text(0x82, "realm.test")],
        ),
    ];
    for (what, names) in &names {
        add(
            &format!("leaf named by {what}"),
            bad(E::SubjectAltName),
            &|p| {
                set_san(&mut p.leaf, names);
            },
        );
    }
    // A name that the leaf's own CA may not give.
    let own = valid.realm.as_str();
    let other = if own == pki::PARTNER {
        "realm.test"
    } else {
        pki::PARTNER
    };
    for (what, realm) in [
        ("another realm", other.to_owned()),
        ("a domain below the realm's", format!("a.{own}")),
        ("a domain that ends as the realm's", format!("x{own}")),
    ] {
        let id = match valid.purpose {
            Purpose::RpcNode => node_id(),
            Purpose::Workload => pki::workload().to_string(),
            // Any host below the realm's domain is a server's to have.
            Purpose::HttpsServer { .. } if realm.starts_with("a.") => continue,
            Purpose::HttpsServer { host } => {
                add(
                    &format!("leaf named in {what}"),
                    bad(E::SubjectAltName),
                    &|p| {
                        set_san(&mut p.leaf, &[text(0x82, host), text(0x82, &realm)]);
                    },
                );
                continue;
            }
        };
        let name = text(0x86, &format!("spiffe://{realm}/{id}"));
        add(
            &format!("leaf named in {what}"),
            Err(PathError::Realm),
            &|p| {
                set_san(&mut p.leaf, std::slice::from_ref(&name));
            },
        );
    }
}

/// An extension that a certificate gets: what it is, its OBJECT IDENTIFIER,
/// whether it is critical, its value, and the error it must give.
type Row<'a> = (&'a str, Vec<u8>, bool, Vec<u8>, E);

fn ca_changes(valid: &Path, add: &mut Add<'_>) {
    let bad = |error| Err(PathError::Ca(error));
    for (oid, critical, value) in &valid.ca.extensions {
        let error = extension_error(oid);
        // Without the identifier of its key it isn't found at all.
        let expected = match error {
            E::SubjectKeyId => Err(PathError::NoIssuer),
            error => bad(error),
        };
        add(&format!("CA without {error:?}"), expected, &|p| {
            set(&mut p.ca, oid, None);
        });
        let what = format!("CA with {error:?} marked the other way");
        add(&what, bad(E::Critical), &|p| {
            set(&mut p.ca, oid, Some((!critical, value.clone())));
        });
    }
    let access = aia(&ISSUERS, "http://pki.realm.test/rpc-g1.p7c");
    let more: [Row<'_>; 8] = [
        (
            "no path length",
            id_ce(19),
            true,
            CA.to_vec(),
            E::BasicConstraints,
        ),
        (
            "a leaf's basicConstraints",
            id_ce(19),
            true,
            NO_CA.to_vec(),
            E::BasicConstraints,
        ),
        (
            "a leaf's keyUsage",
            id_ce(15),
            true,
            LEAF_USAGE.to_vec(),
            E::KeyUsage,
        ),
        (
            "another domain in its constraints",
            id_ce(30),
            true,
            constraints(
                &[text(0x82, "other.test"), text(0x86, "other.test")],
                &any_ip(),
            ),
            E::NameConstraints,
        ),
        (
            "only a client's purpose",
            id_ce(37),
            false,
            seq(&[CLIENT.to_vec()]),
            E::ExtendedKeyUsage,
        ),
        (
            "a CA's URL",
            AIA.to_vec(),
            false,
            access,
            E::AuthorityInfoAccess,
        ),
        ("noRevAvail", id_ce(56), false, NULL.to_vec(), E::NoRevAvail),
        (
            "an unknown critical extension",
            id_ce(99),
            true,
            vec![5, 0],
            E::UnknownExtension,
        ),
    ];
    for (what, oid, critical, value, error) in &more {
        add(&format!("CA with {what}"), bad(*error), &|p| {
            set(&mut p.ca, oid, Some((*critical, value.clone())));
        });
    }
    add(
        "CA with another realm's policy",
        Err(PathError::Policy),
        &|p| {
            // The same arc at the end, so the same role.
            let at = usize::from(p.leaf.file == "server");
            let id = aspis_x509::testing::realm_policy().unwrap();
            let mut other = [id.nodes(), id.servers()][at].as_bytes().to_vec();
            let middle = other.len() - 2;
            other[middle] ^= 1;
            set(&mut p.ca, &id_ce(32), Some((false, policies(&[&other]))));
        },
    );
    add("CA of another root's name", bad(E::Issuer), &|p| {
        p.ca.parts.issuer = ca_name("partner", "ASPIS Root CA G1");
    });
    add("CA of another root's key", bad(E::AuthorityKeyId), &|p| {
        set(&mut p.ca, &id_ce(35), Some((false, aki("partner-root"))));
    });
    add("CA of another name", Err(PathError::NoIssuer), &|p| {
        *p.ca.parts.subject.last_mut().unwrap() = b'2';
    });
    add("CA with another key", bad(E::SubjectKeyId), &|p| {
        p.ca.parts.key = tlv(3, &[&[0], &public("spare").to_bytes()]);
    });
    add("CA with a key that is none", bad(E::Key), &|p| {
        p.ca.parts.key = tlv(3, &[&[0], &[0x11; 2350]]);
        let id = &aspis_crypto::hash::sha3_256(&[0x11; 2350])[..20];
        set(&mut p.ca, &id_ce(14), Some((false, tlv(4, &[id]))));
        let of = tlv(0x30, &[&tlv(0x80, &[id])]);
        set(&mut p.leaf, &id_ce(35), Some((false, of)));
    });
    add("CA that expired", Err(PathError::CaDates), &|p| {
        p.ca.parts.not_after = date(b"261231235959Z");
    });
    add("CA from tomorrow", Err(PathError::CaDates), &|p| {
        p.ca.parts.not_before = date(b"270102000000Z");
    });
    add("CA with another serial", Ok(()), &|p| {
        p.ca.parts.serial = vec![2, 1, 7];
    });
    for by in ["partner-root", "spare"] {
        add(&format!("CA signed by {by}"), bad(E::Signature), &|p| {
            p.ca_by = by;
        });
    }
}

/// What the caller asks, of a path that is valid otherwise.
fn question_changes(valid: &Path, add: &mut Add<'_>) {
    let before = NOW - life::BACKDATE - 1;
    add("a time before the root", Err(PathError::RootDates), &|p| {
        p.now = before;
    });
    add("a time after the root", Err(PathError::RootDates), &|p| {
        p.now = before + life::ROOT + 1;
    });
    // The root is what has expired: the rest is in its dates.
    add(
        "a path that outlives the root",
        Err(PathError::RootDates),
        &|p| {
            p.now = before + life::ROOT + 1;
            p.ca.parts.not_before = date(b"451231235900Z");
            p.ca.parts.not_after = date(b"481230235859Z");
            p.leaf.parts.not_before = date(b"461231235900Z");
            p.leaf.parts.not_after = date(b"470101225859Z");
        },
    );
    add("a time after the leaf", Err(PathError::Dates), &|p| {
        p.now = before + 30 * life::DAY;
    });
    let other = if valid.realm == pki::realm() {
        pki::partner()
    } else {
        pki::realm()
    };
    add("another realm", Err(PathError::Realm), &|p| {
        p.realm = other.clone();
    });
    match valid.purpose {
        Purpose::RpcNode => add("a workload", Err(PathError::Principal), &|p| {
            p.purpose = Purpose::Workload;
        }),
        Purpose::Workload => add("a node", Err(PathError::Principal), &|p| {
            p.purpose = Purpose::RpcNode;
        }),
        Purpose::HttpsServer { .. } => add("another host", Err(PathError::Host), &|p| {
            p.purpose = Purpose::HttpsServer {
                host: "www.partner.test",
            };
        }),
    }
}
