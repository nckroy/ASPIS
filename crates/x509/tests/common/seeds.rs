// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The fuzz targets' seeds (ADR 0068, rule 5): what the library writes, RFC
//! 10073's certificate, and an input for each kind of refusal, named after
//! it. This crate's tests run the fuzz entries over them, and `fuzz/gate`
//! includes this file and gives them to libFuzzer.

use aspis_x509::bundle::{MAX_CERTIFICATES, MAX_OCTETS};
use aspis_x509::crl::{MAX_REVOCATIONS, Reason};
use aspis_x509::fuzz::frame;
use aspis_x509::path::{MAX_CANDIDATES, Purpose};
use aspis_x509::shape::Limits;
use aspis_x509::time::life;
use aspis_x509::{KeyId, PathError, ProfileError as E};

use super::columns::*;
use super::pki::{self, NOW, golden, public, serial};
use super::{CN, Parts, bundles, common_name, crls, extension, id_ce, paths, rdn, requests};
use super::{rfc10073, tlv};

/// A seed's name, and its octets. The name is the kind it reaches, then
/// what tells it from others of that kind, after a dot.
pub type Seeds = Vec<(String, Vec<u8>)>;

fn named(list: Vec<(&str, Vec<u8>)>) -> Seeds {
    list.into_iter()
        .map(|(name, octets)| (name.to_owned(), octets))
        .collect()
}

/// Inputs that the scan refuses, whatever structure is asked for. The
/// longest one is an octet over `octets`.
fn hostile(octets: usize, items: usize) -> Vec<(&'static str, Vec<u8>)> {
    let deep = (0..16).fold(vec![5, 0], |inner, _| tlv(0x30, &[&inner]));
    let mut long = tlv(0x30, &[&tlv(4, &[&vec![0; octets - 8]])]);
    long.resize(octets + 1, 0);
    vec![
        ("truncated", Vec::new()),
        ("truncated.in-the-length", vec![0x30, 0x82, 1]),
        ("length", vec![0x30, 0x80, 0, 0]),
        ("length.not-the-shortest", vec![0x30, 0x81, 2, 5, 0]),
        ("tag", vec![0x24, 2, 4, 0]),
        ("object-identifier", vec![6, 0]),
        ("trailing", vec![0x30, 0, 0]),
        ("syntax", vec![0x30, 0]),
        ("too-deep", deep),
        ("too-many", tlv(0x30, &[&[5, 0].repeat(items)])),
        ("too-long", long),
    ]
}

/// `x509-certificate`'s seeds: certificates, and texts of identities that
/// `grammars/identity-uri.vectors` doesn't have.
pub fn certificates() -> Seeds {
    let Limits { octets, items } = Limits::CERTIFICATE;
    let but = |change: &dyn Fn(&mut Parts)| {
        let mut parts = Parts::default();
        change(&mut parts);
        parts.build()
    };
    let with = |id: u8, value: &[u8]| Parts::with_extension(&id_ce(id), false, value).build();
    let unknown = |i: u8| extension(&[6, 2, 0x2a, i], i.is_multiple_of(2), b"\x30\x80");
    // The longest certificate: it fills the limit with an extension that
    // the profile doesn't know.
    let filled = |n: usize| Parts::with_extension(&[6, 2, 0x2a, 3], false, &vec![0; n]).build();
    let longest = filled(8_000 + octets - filled(8_000).len());
    assert_eq!(longest.len(), octets);

    let mut seeds = hostile(octets, items);
    for file in [
        "root", "rpc-ca", "https-ca", "cross", "node", "workload", "server", "tree", "genesis",
    ] {
        seeds.push(("accepted", golden(&format!("{file}.cer")).to_vec()));
    }
    seeds.extend([
        ("accepted", rfc10073("x5c")),
        ("accepted", but(&|_| {})),
        (
            "accepted",
            but(&|p| {
                // 16 parts in the name, 16 extensions, a long serial number
                // and the last date there is.
                p.subject = tlv(0x30, &[&rdn(&CN, 0x13, b"a b").repeat(16)]);
                p.extensions = (0..15).map(unknown).collect();
                p.extensions.insert(3, extension(&id_ce(56), true, &[5, 0]));
                p.serial = tlv(2, &[&[0x7f; 20]]);
                p.not_after = tlv(0x18, &[b"99991231235959Z"]);
            }),
        ),
        ("accepted", longest),
        ("not-canonical", with(19, &[0x30, 3, 1, 1, 0])),
        ("version", but(&|p| p.version = Vec::new())),
        ("unique-id", but(&|p| p.unique_ids = vec![0x81, 2, 0, 1])),
        ("serial", but(&|p| p.serial = vec![2, 1, 0x80])),
        ("algorithm", but(&|p| p.algorithm[11] = 0x2a)),
        ("key", but(&|p| p.key = tlv(3, &[&[0], &[0x11; 2349]]))),
        (
            "signature",
            but(&|p| p.signature = tlv(3, &[&[0], &[0x22; 3694]])),
        ),
        ("name", but(&|p| p.subject = common_name(""))),
        ("name.17-parts", {
            but(&|p| p.issuer = tlv(0x30, &[&rdn(&CN, 0x0c, b"a").repeat(17)]))
        }),
        (
            "validity",
            but(&|p| p.not_after = tlv(0x17, &[b"251231235959Z"])),
        ),
        ("extensions", but(&|p| p.extensions.clear())),
        (
            "extensions.17",
            but(&|p| p.extensions = (0..17).map(unknown).collect()),
        ),
        (
            "duplicate-extension",
            but(&|p| p.extensions = vec![unknown(1), unknown(2), unknown(1)]),
        ),
        // Zeros in front of the last number: the node policy's own form, and
        // a second keyUsage.
        ("object-identifier.policy", {
            let policy = pki::policy();
            let (last, front) = policy.nodes().as_bytes().split_last().unwrap();
            with(32, &policies(&[&[front, &[0x80, *last]].concat()]))
        }),
        (
            "object-identifier.extension",
            but(&|p| {
                let id = [6, 4, 0x55, 0x1d, 0x80, 15];
                p.extensions.push(extension(&id, true, &LEAF_USAGE));
            }),
        ),
        ("empty", with(17, &[0x30, 0])),
        (
            "subtree",
            with(30, &[0x30, 9, 0xa1, 7, 0x30, 5, 0x82, 0, 0x81, 1, 5]),
        ),
        // A generation that no CA has.
        (
            "name-not-a-ca",
            but(&|p| p.issuer = ca_name("realm", "ASPIS Root CA G0")),
        ),
    ]);
    // `seeds` has each name once, so what decodes is numbered.
    let mut numbers = 0..;
    let mut seeds: Seeds = seeds
        .into_iter()
        .map(|(name, octets)| match name {
            "accepted" => (format!("accepted.{}", numbers.next().unwrap()), octets),
            _ => (name.to_owned(), octets),
        })
        .collect();

    let id = paths::node_id();
    seeds.extend(named(vec![
        ("name-too-long", {
            let label = "a".repeat(63);
            format!("spiffe://{label}.{label}.{label}.{label}/{id}").into_bytes()
        }),
        (
            "name-label-count",
            format!("spiffe://realm/{id}").into_bytes(),
        ),
        (
            "name-label",
            format!("spiffe://realm.-test/{id}").into_bytes(),
        ),
        (
            "name-character",
            format!("spiffe://Realm.test/{id}").into_bytes(),
        ),
        (
            "name-reserved",
            format!("spiffe://none.invalid/{id}").into_bytes(),
        ),
        (
            "name-scheme",
            format!("https://realm.test/{id}").into_bytes(),
        ),
        ("name-object-id", b"spiffe://realm.test/".to_vec()),
        ("identity", format!("spiffe://realm.test/{id}").into_bytes()),
    ]));
    seeds
}

/// `x509-request`'s seeds.
pub fn requests() -> Seeds {
    use requests::{CHALLENGE, asking, rpc, rpc_extensions};
    let Limits { octets, items } = Limits::CERTIFICATE;
    let base = rpc(&rpc_extensions());
    let but = |change: &dyn Fn(&mut requests::Parts)| {
        let mut parts = base.clone();
        change(&mut parts);
        parts.build()
    };
    let asks = |list: &[Vec<u8>]| rpc(list).build();
    // One extension taken out, put in or changed.
    let without = |i: usize| {
        let mut list = rpc_extensions();
        list.remove(i);
        asks(&list)
    };
    let more = |id: Vec<u8>, critical: bool, value: &[u8]| {
        let mut list = rpc_extensions();
        list.push(extension(&id, critical, value));
        asks(&list)
    };
    let password = tlv(0x30, &[&CHALLENGE, &tlv(0x31, &[&tlv(0x0c, &[b"a"])])]);
    let aki = tlv(0x30, &[&tlv(0x80, &[&[7; 20]])]);
    let access = aia(&ISSUERS, "http://pki.realm.test/rpc-g1.p7c");
    let backwards: Vec<_> = rpc_extensions().into_iter().rev().collect();
    let mut seeds = hostile(octets, items);
    seeds.extend([
        ("accepted.rpc", golden("rpc-ca.csr").to_vec()),
        ("accepted.https", golden("https-ca.csr").to_vec()),
        // The signature covers the order.
        ("profile-signature.order", asks(&backwards)),
        (
            "profile-signature",
            but(&|p| *p.subject.last_mut().unwrap() = b'2'),
        ),
        ("profile-subject", golden("node.csr").to_vec()),
        (
            "profile-subject.root",
            but(&|p| p.subject = ca_name("realm", "ASPIS Root CA G1")),
        ),
        // Octets of the right length and identifier that are no key.
        ("profile-key", {
            let mut list = rpc_extensions();
            let id = KeyId::of(&[0x11; 2350]);
            list[6] = extension(&id_ce(14), false, &tlv(4, &[id.as_octets()]));
            let mut parts = rpc(&list);
            parts.key = tlv(3, &[&[0], &[0x11; 2350]]);
            parts.build()
        }),
        ("profile-critical", {
            let mut list = rpc_extensions();
            list[1] = extension(&id_ce(15), false, &CA_USAGE);
            asks(&list)
        }),
        (
            "profile-unknown-extension",
            more(id_ce(54), false, &[2, 1, 0]),
        ),
        ("profile-basic-constraints", without(0)),
        ("profile-key-usage", without(1)),
        ("profile-subject-alt-name", without(2)),
        ("profile-name-constraints", without(3)),
        ("profile-extended-key-usage", without(4)),
        ("profile-certificate-policies", without(5)),
        ("profile-subject-key-id", without(6)),
        ("profile-authority-key-id", more(id_ce(35), false, &aki)),
        (
            "profile-authority-info-access",
            more(AIA.to_vec(), false, &access),
        ),
        (
            "profile-crl-distribution-points",
            more(
                id_ce(31),
                false,
                &crl_at("http://pki.realm.test/root-g1.crl"),
            ),
        ),
        ("profile-no-rev-avail", more(id_ce(56), false, &NULL)),
        (
            "not-canonical",
            asks(&[tlv(0x30, &[&id_ce(15), &[1, 1, 0], &tlv(4, &[&CA_USAGE])])]),
        ),
        (
            "object-identifier.extension",
            more(vec![6, 4, 0x55, 0x1d, 0x80, 15], true, &CA_USAGE),
        ),
        ("algorithm", but(&|p| p.algorithm[11] = 0x2a)),
        ("key", but(&|p| p.key = tlv(3, &[&[0], &[0x11; 2351]]))),
        (
            "signature",
            but(&|p| p.signature = tlv(3, &[&[4], &[0; 3693]])),
        ),
        ("name", but(&|p| p.subject = common_name("a\u{7f}"))),
        ("extensions", asks(&[])),
        (
            "duplicate-extension",
            asks(&[
                extension(&id_ce(56), false, &NULL),
                extension(&id_ce(56), false, &NULL),
            ]),
        ),
        ("empty", asks(&[extension(&id_ce(15), true, &[3, 1, 0])])),
        (
            "subtree",
            asks(&[extension(
                &id_ce(30),
                true,
                &[0x30, 9, 0xa0, 7, 0x30, 5, 0x86, 0, 0x80, 1, 1],
            )]),
        ),
        (
            "attribute",
            but(&|p| p.attributes = tlv(0xa0, &[&password])),
        ),
        (
            "attribute.two",
            but(&|p| p.attributes = tlv(0xa0, &[&password, &asking(&rpc_extensions())])),
        ),
    ]);
    named(seeds)
}

/// `x509-crl`'s seeds.
pub fn crls() -> Seeds {
    use crls::{entry, generalized, issuer_key, number, reason};
    let Limits { octets, items } = Limits::CRL;
    let but = |change: &dyn Fn(&mut crls::Parts)| {
        let mut parts = crls::Parts::default();
        change(&mut parts);
        parts.build()
    };
    let serial = |i: u16| [&[0x7f; 18][..], &i.to_be_bytes()].concat();
    let full = |count: u16| {
        let last = generalized(b"99991231235959Z");
        let of = |i| {
            let why = Reason::ALL[usize::from(i) % Reason::ALL.len()];
            let why = tlv(0x30, &[&reason(why.code())]);
            tlv(0x30, &[&tlv(2, &[&serial(i)]), &last, &why])
        };
        but(&|p| p.revoked = Some((0..count).map(of).collect()))
    };
    let most = MAX_REVOCATIONS as u16;
    let mut seeds = hostile(octets, items);
    seeds.extend([
        ("accepted", golden("root.crl").to_vec()),
        ("accepted.empty", golden("root-empty.crl").to_vec()),
        ("profile-signature.most", full(most)),
        (
            "too-many.revocations",
            but(&|p| {
                let short = |i: u16| entry(&(0x4000 + i).to_be_bytes(), &[]);
                p.revoked = Some((0..=most).map(short).collect());
            }),
        ),
        (
            "profile-signature",
            but(&|p| p.extensions[1] = number(&[1, 0x2d])),
        ),
        ("profile-signature.order", but(&|p| p.extensions.reverse())),
        (
            "profile-issuer",
            but(&|p| p.issuer = ca_name("realm", "ASPIS Root CA G2")),
        ),
        (
            "profile-authority-key-id",
            but(&|p| p.extensions[0] = extension(&id_ce(35), false, &aki("spare"))),
        ),
        // `x509-cert` keeps an extension's value as octets, so the comparison
        // finds what is outside one.
        (
            "not-canonical",
            but(&|p| {
                p.extensions[1] = tlv(0x30, &[&id_ce(20), &[1, 1, 0], &tlv(4, &[&[2, 1, 7]])]);
            }),
        ),
        ("version", but(&|p| p.version = vec![2, 1, 0])),
        ("serial", but(&|p| p.revoked = Some(vec![entry(&[0], &[])]))),
        ("algorithm", but(&|p| p.inner_algorithm[11] = 0x2a)),
        (
            "signature",
            but(&|p| p.signature = tlv(3, &[&[0], &[1; 3692]])),
        ),
        ("name", but(&|p| p.issuer = common_name(&"a".repeat(65)))),
        (
            "validity",
            but(&|p| p.next_update = tlv(0x17, &[b"261231235959Z"])),
        ),
        ("empty", but(&|p| p.revoked = Some(Vec::new()))),
        (
            "time",
            but(&|p| p.this_update = generalized(b"20270101000000Z")),
        ),
        ("next-update", but(&|p| p.next_update = Vec::new())),
        (
            "order",
            but(&|p| p.revoked = Some(vec![entry(&[5], &[]), entry(&[4], &[])])),
        ),
        (
            "revocation",
            but(&|p| p.revoked = Some(vec![entry(&[5], &[reason(6)])])),
        ),
        (
            "crl-extension",
            but(&|p| p.extensions = vec![issuer_key(false)]),
        ),
        (
            "object-identifier.extension",
            but(&|p| {
                let id = [6, 4, 0x55, 0x1d, 0x80, 20];
                p.extensions.push(extension(&id, false, &[2, 1, 7]));
            }),
        ),
        (
            "crl-extension.delta",
            but(&|p| p.extensions.push(extension(&id_ce(27), true, &[2, 1, 6]))),
        ),
        (
            "crl-number",
            but(&|p| p.extensions[1] = number(&[1, 0, 0, 0, 0, 0, 0, 0, 0])),
        ),
    ]);
    named(seeds)
}

/// `x509-bundle`'s seeds.
pub fn bundles() -> Seeds {
    use bundles::Parts;
    let opaque = |i: u8| tlv(0x30, &[&[2, 1, i]]);
    let of = |list: &[Vec<u8>]| {
        let list: Vec<&[u8]> = list.iter().map(Vec::as_slice).collect();
        Parts::of(&list).build()
    };
    let some = |n: u8| (0..n).map(opaque).collect::<Vec<_>>();
    let deep = (0..16).fold(vec![5, 0], |inner, _| tlv(0x30, &[&inner]));
    let long = |i: u8| tlv(0x30, &[&tlv(4, &[&vec![i; 16 * 1024 - 8]])]);
    let mut over = of(&(0..15).map(long).collect::<Vec<_>>());
    over.resize(MAX_OCTETS + 1, 0);
    let most = MAX_CERTIFICATES as u8;
    named(vec![
        ("accepted", golden("rpc.p7c").to_vec()),
        ("accepted.opaque", of(&some(2))),
        ("accepted.most", of(&some(most))),
        (
            "accepted.longest",
            of(&(0..15).map(long).collect::<Vec<_>>()),
        ),
        ("too-many", of(&some(most + 1))),
        (
            "too-many.elements",
            of(&[tlv(0x30, &[&[5, 0].repeat(512)])]),
        ),
        ("too-long", over),
        (
            "too-long.certificate",
            of(&[tlv(0x30, &[&tlv(4, &[&[0; 16 * 1024]])])]),
        ),
        ("too-deep", of(&[deep])),
        ("truncated", Vec::new()),
        ("truncated.signers", {
            let mut parts = Parts::of(&[&opaque(1)]);
            parts.signers = Vec::new();
            parts.build()
        }),
        ("length", of(&[vec![0x30, 0x81, 3, 2, 1, 1]])),
        ("tag", of(&[tlv(0x10, &[&[2, 1, 1]])])),
        ("trailing", [golden("rpc.p7c"), &[0]].concat()),
        ("syntax", golden("node.cer").to_vec()),
        ("syntax.version", {
            let mut parts = Parts::of(&[&opaque(1)]);
            parts.version = vec![2, 1, 3];
            parts.build()
        }),
        (
            "object-identifier",
            of(&[tlv(0x30, &[&[6, 3, 0x2a, 0x80, 1]])]),
        ),
        ("order", of(&[opaque(2), opaque(1)])),
        ("empty", of(&[])),
    ])
}

/// `x509-path`'s seeds: every change to a node's path
/// ([`paths::changes`]), the other three valid paths and the changes that
/// only they have, and the certificates that aren't on a path. The names are
/// numbered; what each must reach is beside it.
pub fn framed() -> Vec<(String, Vec<u8>, Result<(), PathError>)> {
    /// The leaf's signature and the first candidate's are good.
    const GOOD: u16 = 0x8001;
    let time = |now: i64| u32::try_from(now).unwrap();
    let mut seeds: Vec<(String, Vec<u8>, Result<(), PathError>)> = Vec::new();
    for change in paths::changes() {
        let path = &change.changed;
        let is_own = path.realm == pki::realm();
        let (question, host) = match path.purpose {
            Purpose::RpcNode => (0, 0),
            Purpose::Workload => (1, 0),
            Purpose::HttpsServer { host: "realm.test" } => (2, 0),
            Purpose::HttpsServer {
                host: "www.realm.test",
            } => (2, 1),
            Purpose::HttpsServer { .. } => (2, 2),
        };
        // The answers are the frame's, so a wrong signer is a bit there.
        let good = |by, expected, bit| if by == expected { GOOD & bit } else { 0 };
        let leaf_by = match change.path {
            "partner's node" => "partner-rpc-ca",
            "server" => "https-ca",
            _ => "rpc-ca",
        };
        let answers = good(path.leaf_by, leaf_by, 0x8000) | good(path.ca_by, "root", 1);
        let of_node = change.path == "node";
        let is_new = matches!(
            change.what.as_str(),
            "nothing" | "another realm" | "another host" | "a node"
        );
        let is_name = change.what.starts_with("leaf named in");
        if of_node || is_new || is_name {
            let input = frame(
                question,
                u8::from(!is_own) << 1 | host << 4,
                answers,
                time(path.now),
                &[&path.leaf.build(), &path.ca.build()],
            );
            seeds.push((format!("path-{:03}", seeds.len()), input, change.expected));
        }
    }

    let node = paths::node();
    let (leaf, ca) = (node.leaf.build(), node.ca.build());
    let mut add = |name: &str, question, choices, now, expected, certificates: &[&[u8]]| {
        let input = frame(question, choices, GOOD, time(now), certificates);
        seeds.push((name.to_owned(), input, expected));
    };
    let ok = Ok(());
    add(
        "not-listed",
        0,
        1 << 2,
        NOW,
        Err(PathError::NotListed),
        &[&leaf, &ca],
    );
    add(
        "revoked",
        0,
        2 << 2,
        NOW,
        Err(PathError::Revoked),
        &[&leaf, &ca],
    );
    // The same of the CA's certificate, and of a cross-certificate, whose
    // node the partner's tree lists.
    for (name, choices, error) in [
        ("ca-not-listed", 1 << 6, PathError::CaNotListed),
        ("ca-revoked", 2 << 6, PathError::CaRevoked),
    ] {
        add(name, 0, choices, NOW, Err(error), &[&leaf, &ca]);
    }
    let partners = paths::partner_node();
    let (partners, cross) = (partners.leaf.build(), partners.ca.build());
    add(
        "cross-revoked",
        0,
        2 << 6 | 2,
        NOW,
        Err(PathError::CaRevoked),
        &[&partners, &cross],
    );
    add(
        "no-candidate",
        0,
        0,
        NOW,
        Err(PathError::NoIssuer),
        &[&leaf],
    );
    add(
        "issuer-second",
        0,
        0,
        NOW,
        Err(PathError::Ca(E::Signature)),
        &[&leaf, &[], &ca],
    );
    // The longest path: 8 candidates, the good one last.
    let mut variants: Vec<Vec<u8>> = (1..MAX_CANDIDATES as u8)
        .map(|n| node.but(|p| p.ca.parts.serial = vec![2, 1, n]).ca.build())
        .collect();
    variants.push(ca.clone());
    let list = |more: &[Vec<u8>]| -> Vec<Vec<u8>> {
        [std::slice::from_ref(&leaf), &variants, more].concat()
    };
    let longest = list(&[]);
    let longest: Vec<&[u8]> = longest.iter().map(Vec::as_slice).collect();
    let input = frame(0, 0, 0x8080, time(NOW), &longest);
    add("most-candidates-first", 0, 0, NOW, ok, &longest);
    let nine = list(&[vec![0x30, 0]]);
    let nine: Vec<&[u8]> = nine.iter().map(Vec::as_slice).collect();
    let many = Err(PathError::TooManyCandidates);
    add("too-many-candidates", 0, 0, NOW, many, &nine);

    // A renewed CA certificate beside the old one, both by the root.
    let old = node.but(|p| {
        p.ca.parts.not_after = paths::date(b"261231235959Z");
        p.ca.parts.serial = vec![2, 1, 7];
    });
    let renewed = [&leaf[..], &old.ca.build(), &ca];
    let input_renewed = frame(0, 0, GOOD | 2, time(NOW), &renewed);

    // The tree-signing key, and the founding node.
    let tree = column("tree");
    add("tree-signer", 3, 0, NOW, ok, &[&tree.build()]);
    let mut revoked = tree.clone();
    revoked.parts.serial = tlv(2, &[&serial("an old tree key").octets()]);
    let gone = Err(PathError::Revoked);
    add("tree-signer-revoked", 3, 0, NOW, gone, &[&revoked.build()]);
    let late = Err(PathError::Dates);
    add(
        "tree-signer-late",
        3,
        0,
        NOW + 4 * 365 * life::DAY,
        late,
        &[&tree.build()],
    );
    let unnamed = Err(PathError::Certificate(E::Subject));
    add("node-as-tree-signer", 3, 0, NOW, unnamed, &[&leaf]);
    // The partner's tree signer, which its own root's list would be about.
    let mut partners = tree
        .with(&id_ce(35), Some((false, aki("partner-root"))))
        .with(
            &id_ce(31),
            Some((false, crl_at("http://pki.partner.test/root-g1.crl"))),
        );
    partners.parts.issuer = ca_name("partner", "ASPIS Root CA G1");
    partners.parts.subject = ca_name("partner", "ASPIS Tree G1");
    let others = Err(PathError::Crl);
    add(
        "partners-tree-signer",
        3,
        1,
        NOW,
        others,
        &[&partners.build()],
    );
    let genesis = column("genesis");
    add("genesis", 4, 0, NOW, ok, &[&genesis.build()]);
    let mut itself = genesis;
    itself.parts.key = tlv(3, &[&[0], &public("genesis").to_bytes()]);
    let reuse = Err(PathError::KeyReuse);
    add("genesis-key-reuse", 4, 0, NOW, reuse, &[&itself.build()]);
    seeds.push(("most-candidates-last".to_owned(), input, ok));
    seeds.push(("ca-renewed".to_owned(), input_renewed, ok));
    seeds
}
