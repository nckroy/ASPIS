// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The path validator's fuzz entry, with the feature `testing` alone: it
//! puts answers from the input in place of the signature checks.

use alloc::borrow::ToOwned;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use aspis_crypto::composite::CompositeVerifyingKey;
use aspis_object_id::{Class, authority, well_known};

use crate::ext::{BasicConstraints, Extensions, GeneralName, KeyUsage};
use crate::path::{MAX_CANDIDATES, NeedsTree, PeerName, Purpose, TreeStatus, TreeStatuses};
use crate::time::life;
use crate::{
    CaName, Certificate, Crl, EnterpriseNumber, KeyId, PathError, ProfileError, RealmDomain, Role,
    TrustAnchor, UnixTime, VerifiedCrl, genesis, oid, path as validator,
};

/// What an input's certificates are judged against, all of it fixed: two
/// realms' roots, the revocation list of the first, and the genesis key of
/// the first's founding node.
pub struct World {
    anchors: [TrustAnchor; 2],
    crl: VerifiedCrl,
    genesis: CompositeVerifyingKey,
}

impl World {
    /// The world with these roots, each with its realm's domain, this CRL
    /// and this key. The signatures of the roots and of the CRL are really
    /// checked. It is `None` if one of them isn't what it should be.
    pub fn new(
        roots: [(&[u8], &str); 2],
        crl: &[u8],
        genesis: CompositeVerifyingKey,
    ) -> Option<Self> {
        let anchor = |(der, realm): (&[u8], &str)| {
            let realm = RealmDomain::parse(realm).ok()?;
            TrustAnchor::from_root(&Certificate::decode(der).ok()?, &realm).ok()
        };
        let [first, second] = roots;
        let anchors = [anchor(first)?, anchor(second)?];
        let crl = Crl::decode(crl).ok()?.verify(&anchors[0]).ok()?;
        Some(Self {
            anchors,
            crl,
            genesis,
        })
    }
}

/// The octets of an input before its certificates.
const HEADER: usize = 8;
/// The answer about the leaf. Bit `i` is the answer about candidate `i`.
const LEAF: u16 = 1 << 15;

/// An input: what is asked, and of which certificates.
///
/// | Octets | What they say |
/// |---|---|
/// | 0 | the question, modulo 5: a node, a workload, an HTTPS server, the tree-signing key, a genesis certificate |
/// | 1 | bit 0: which root; bit 1: the peer's realm; bits 2 and 3: what the tree says of the leaf; bits 4 and 5: the host; bits 6 and 7: what the tree says of the CA's certificate |
/// | 2 and 3 | which signatures are good: bit 15 is the leaf's, and bit `i` is candidate `i`'s |
/// | 4 to 7 | the time, in seconds since 1970 |
/// | the rest | the leaf and then the candidates, each after its length in 2 octets |
///
/// Integers are big-endian. An input that ends early is read as if zeros
/// followed, and a length past the end as the rest, so every input asks
/// something.
struct Input<'a> {
    question: u8,
    choices: u8,
    good: u16,
    now: UnixTime,
    leaf: &'a [u8],
    candidates: Vec<&'a [u8]>,
}

impl<'a> Input<'a> {
    fn read(data: &'a [u8]) -> Self {
        let octet = |i: usize| data.get(i).copied().unwrap_or(0);
        let seconds = u32::from_be_bytes([octet(4), octet(5), octet(6), octet(7)]);
        let mut rest = data.get(HEADER..).unwrap_or_default();
        let mut certificates = Vec::new();
        while let [high, low, after @ ..] = rest {
            let len = usize::from(u16::from_be_bytes([*high, *low]));
            let (certificate, next) = after.split_at(len.min(after.len()));
            certificates.push(certificate);
            // At least the two octets of the length further on.
            rest = next;
        }
        let mut certificates = certificates.into_iter();
        Self {
            question: octet(0) % 5,
            choices: octet(1),
            good: u16::from_be_bytes([octet(2), octet(3)]),
            now: UnixTime::new(seconds.into()).expect("32 bits of seconds"),
            leaf: certificates.next().unwrap_or_default(),
            candidates: certificates.collect(),
        }
    }

    /// Whether the signature of `certificate` is good. It depends on the
    /// certificate alone, wherever it stands.
    fn answer(&self, certificate: &Certificate) -> bool {
        let der = certificate.as_der();
        let bit = if der == self.leaf {
            LEAF
        } else {
            let at = self.candidates.iter().position(|c| *c == der);
            1 << at.expect("a certificate from the input")
        };
        self.good & bit != 0
    }
}

/// The input that asks `question` with these `choices`, answers and time
/// about `certificates`, the leaf first, in the form that [`path`] reads.
/// The seeds are made with it.
pub fn frame(
    question: u8,
    choices: u8,
    good: u16,
    seconds: u32,
    certificates: &[&[u8]],
) -> Vec<u8> {
    let mut out = Vec::from([question, choices]);
    out.extend(good.to_be_bytes());
    out.extend(seconds.to_be_bytes());
    for certificate in certificates {
        // An input holds none longer than a certificate may be, but one.
        let len = u16::try_from(certificate.len()).unwrap_or(u16::MAX);
        out.extend(len.to_be_bytes());
        out.extend_from_slice(certificate);
    }
    out
}

/// What [`path`] gives for a leaf that doesn't decode, and for each of the
/// five questions when the answer is yes.
const NOT_A_CERTIFICATE: &str = "not-a-certificate";
const YES: [&str; 5] = ["node", "workload", "server", "tree-signer", "genesis"];

/// The hosts an input can ask for.
const HOSTS: [&str; 4] = [
    "realm.test",
    "www.realm.test",
    "www.partner.test",
    "other.realm.test",
];

/// Asks the validator what the input says, checks the answer (module docs)
/// and gives its kind, one of [`PATH_KINDS`].
pub fn path(data: &[u8], world: &World) -> &'static str {
    let input = Input::read(data);
    let Ok(leaf) = Certificate::decode(input.leaf) else {
        return NOT_A_CERTIFICATE;
    };
    let anchor = &world.anchors[usize::from(input.choices & 1)];
    let realm = world.anchors[usize::from(input.choices >> 1 & 1)]
        .name()
        .realm();
    let answer = match input.question {
        3 => tree_signer(&input, &leaf, anchor, &world.crl),
        4 => founding_node(&input, &leaf, &world.genesis, realm),
        _ => peer(&input, &leaf, anchor, realm),
    };
    match answer {
        Ok(()) => YES[usize::from(input.question)],
        Err(error) => path_kind(error),
    }
}

/// A path to `anchor`, for a peer in `realm`.
fn peer(
    input: &Input<'_>,
    leaf: &Certificate,
    anchor: &TrustAnchor,
    realm: &RealmDomain,
) -> Result<(), PathError> {
    let host = HOSTS[usize::from(input.choices >> 4 & 3)];
    let purpose = match input.question {
        0 => Purpose::RpcNode,
        1 => Purpose::Workload,
        _ => Purpose::HttpsServer { host },
    };
    // What was asked about, and whether the answer was yes.
    let mut asked: Vec<(Certificate, KeyId, bool)> = Vec::new();
    let mut validate = |candidates: &[&[u8]], none_is_good: bool| {
        asked.clear();
        let check = |certificate: &Certificate, key: &CompositeVerifyingKey| {
            let good = input.answer(certificate) && !none_is_good;
            asked.push((certificate.clone(), KeyId::of(&key.to_bytes()), good));
            good.then_some(()).ok_or(ProfileError::Signature)
        };
        let answer =
            validator::validate_with(check, leaf, candidates, anchor, realm, purpose, input.now);
        assert!(asked.len() <= MAX_CANDIDATES + 1, "too many checks");
        (answer, core::mem::take(&mut asked))
    };

    // No good signature, no path. And the candidates' order means nothing.
    assert!(validate(&input.candidates, true).0.is_err());
    let backwards: Vec<&[u8]> = input.candidates.iter().rev().copied().collect();
    let other_way = validate(&backwards, false).0.is_ok();
    let (answer, asked) = validate(&input.candidates, false);
    assert_eq!(other_way, answer.is_ok(), "the order matters");
    check_halves(input, leaf, anchor, realm, purpose, &answer);
    let answer = answer?;
    assert!(input.candidates.len() <= MAX_CANDIDATES, "too many");

    // The last two checks said that the root signed the CA's certificate,
    // and the CA's key the leaf.
    let [.., (ca, by_root, true), (last, by_ca, true)] = &asked[..] else {
        panic!("a path without two good signatures");
    };
    assert_eq!(last.as_der(), leaf.as_der());
    assert_eq!(*by_root, anchor.key_id());
    assert_eq!(*by_ca, ca.key_id());
    let name = check_path(leaf, ca, anchor, realm, purpose, input.now);

    let found = answer.lookup();
    for (listing, certificate, key, of) in [
        (found.ca, ca, anchor.key_id(), anchor.name().realm()),
        (found.leaf, leaf, ca.key_id(), realm),
    ] {
        assert_eq!(listing.issuer.to_name(), *certificate.issuer());
        assert_eq!(listing.issuer_key, key);
        assert_eq!(listing.serial, certificate.serial());
        assert_eq!(listing.not_after, certificate.validity().not_after());
        assert_eq!(*listing.tbs_hash, certificate.tbs_hash());
        assert_eq!(listing.realm(), of, "another realm's tree");
    }
    match &name {
        PeerName::Principal(identity) => {
            assert_eq!(found.principal, Some(identity.id()));
            assert!(found.hosts.is_empty());
        }
        PeerName::Server(hosts) => {
            assert!(found.principal.is_none());
            assert_eq!(found.hosts, hosts);
        }
    }
    let status = |shift: u8| match input.choices >> shift & 3 {
        1 => TreeStatus::NotListed,
        2 => TreeStatus::Revoked,
        _ => TreeStatus::Listed,
    };
    let (ca, leaf_status) = (status(6), status(2));
    let peer = answer.resolve(TreeStatuses {
        ca,
        leaf: leaf_status,
    })?;
    let both = [ca, leaf_status];
    assert_eq!(both, [TreeStatus::Listed; 2], "a tree doesn't list one");
    assert_eq!(*peer.name(), name);
    assert_eq!(peer.key().to_bytes(), *leaf.public_key_octets());
    Ok(())
}

/// Checks that the validator accepts what its two halves do, everything but
/// the dates and then the dates, and finds the same path. `whole` is its
/// answer.
fn check_halves(
    input: &Input<'_>,
    leaf: &Certificate,
    anchor: &TrustAnchor,
    realm: &RealmDomain,
    purpose: Purpose<'_>,
    whole: &Result<NeedsTree, PathError>,
) {
    let candidates = &input.candidates;
    let undated = |none_is_good: bool| {
        let mut asked = 0;
        let check = |certificate: &Certificate, _: &CompositeVerifyingKey| {
            asked += 1;
            let good = input.answer(certificate) && !none_is_good;
            good.then_some(()).ok_or(ProfileError::Signature)
        };
        let answer =
            validator::validate_undated_with(check, leaf, candidates, anchor, realm, purpose);
        assert!(asked <= MAX_CANDIDATES + 1, "too many checks without dates");
        answer
    };
    assert!(undated(true).is_err(), "no good signature");
    let halves = match undated(false) {
        Ok(undated) => undated.at(input.now),
        Err(error) => {
            use PathError::{CaDates, Dates, RootDates};
            assert!(!matches!(error, RootDates | Dates | CaDates), "a date");
            Err(error)
        }
    };
    match (whole, &halves) {
        (Ok(whole), Ok(halves)) => {
            let shown = |answer: &NeedsTree| format!("{:?}", answer.lookup());
            assert_eq!(shown(whole), shown(halves), "another path");
        }
        (Err(_), Err(_)) => {}
        _ => panic!("the halves say {halves:?}, and the whole {whole:?}"),
    }
}

/// The certificate of the key that signs the authorization tree.
fn tree_signer(
    input: &Input<'_>,
    leaf: &Certificate,
    anchor: &TrustAnchor,
    crl: &VerifiedCrl,
) -> Result<(), PathError> {
    let mut asked = 0;
    let check = |_: &Certificate, key: &CompositeVerifyingKey| {
        asked += 1;
        assert_eq!(KeyId::of(&key.to_bytes()), anchor.key_id());
        let good = input.answer(leaf);
        good.then_some(()).ok_or(ProfileError::Signature)
    };
    let number = EnterpriseNumber::example();
    let answer = validator::validate_tree_signer_with(check, leaf, anchor, number, input.now);
    assert!(asked <= 1);
    let answer = answer?;

    assert!(input.answer(leaf) && asked == 1, "no good signature");
    assert!(is_during(anchor.validity(), input.now) && is_during(leaf.validity(), input.now));
    let name = CaName::parse(leaf.subject()).expect("the key's name");
    assert_eq!(
        (name.role(), name.realm()),
        (Role::Tree, anchor.name().realm())
    );
    let found = leaf.extensions();
    assert_eq!(
        criticality(found),
        [YES_, YES_, NO, NO, YES_, NO, NOT, NOT, NO, NOT, NO]
    );
    check_end_entity(leaf);
    let purposes = found.extended_key_usage.as_ref().expect("a purpose");
    let purpose = number.tree_signing_purpose().expect("the example number");
    assert_eq!(purposes.value()[..], [purpose]);
    check_keys(leaf, anchor.key_id());
    check_crl_url(found, anchor);

    let is_revoked = crl.find(leaf.serial()).is_some();
    let signer = answer.resolve(crl)?;
    assert!(!is_revoked, "a revoked key");
    assert_eq!(crl.issuer_key(), anchor.key_id(), "another root's list");
    assert_eq!(signer.key().to_bytes(), *leaf.public_key_octets());
    assert_eq!(signer.generation(), name.generation());
    Ok(())
}

/// The founding node's first certificate.
fn founding_node(
    input: &Input<'_>,
    leaf: &Certificate,
    genesis_key: &CompositeVerifyingKey,
    realm: &RealmDomain,
) -> Result<(), PathError> {
    let mut asked = 0;
    let check = |_: &Certificate, key: &CompositeVerifyingKey| {
        asked += 1;
        assert!(key == genesis_key);
        let good = input.answer(leaf);
        good.then_some(()).ok_or(ProfileError::Signature)
    };
    let answer = genesis::verify_genesis_with(check, leaf, genesis_key, realm, input.now);
    assert!(asked <= 1);
    let answer = answer?;

    assert!(input.answer(leaf) && asked == 1, "no good signature");
    assert!(is_during(leaf.validity(), input.now));
    assert!(leaf.validity().seconds() <= life::NODE);
    let node = authority::node(&genesis_key.to_bytes());
    assert_eq!(answer.node(), node);
    assert_eq!(leaf.subject(), leaf.issuer());
    let id = well_known::node_object(node).expect("a node's object");
    let uri = format!("spiffe://{realm}/{id}");
    assert_eq!(sole_uri(leaf.extensions()), uri);
    assert_eq!(format!("{}", answer.identity()), uri);
    assert_eq!(
        criticality(leaf.extensions()),
        [YES_, YES_, YES_, NO, NOT, NO, NOT, NOT, NO, NO, NOT]
    );
    check_end_entity(leaf);
    check_purposes(leaf.extensions(), true);
    check_keys(leaf, KeyId::of(&genesis_key.to_bytes()));
    let key = answer.key().to_bytes();
    assert_eq!(key, *leaf.public_key_octets());
    assert_ne!(key, genesis_key.to_bytes(), "it certifies itself");
    Ok(())
}

// ---- The second statement of the rules ---------------------------------

/// An extension that is critical, one that isn't, and one that is absent.
const YES_: Option<bool> = Some(true);
const NOT: Option<bool> = Some(false);
const NO: Option<bool> = None;

/// Which extensions there are, in the order of [`Extensions::known`]:
/// `basicConstraints`, `keyUsage`, `subjectAltName`, `nameConstraints`,
/// `extKeyUsage`, `certificatePolicies`, the subject's and the authority's
/// key identifiers, `authorityInfoAccess`, `cRLDistributionPoints` and
/// `noRevAvail`. There may be no other.
fn criticality(found: &Extensions) -> [Option<bool>; 11] {
    assert!(found.unknown.is_empty(), "an unknown extension");
    found
        .known()
        .map(|(_, found, _)| found.map(|(critical, _)| critical))
}

/// Whether `now` is between the first and the last second of `dates`.
fn is_during(dates: &crate::Validity, now: UnixTime) -> bool {
    dates.not_before().seconds() <= now.seconds() && now.seconds() <= dates.not_after().seconds()
}

/// Holds the path to ADR 0083's rules, from the decoded values, and gives
/// the peer's name.
fn check_path(
    leaf: &Certificate,
    ca: &Certificate,
    anchor: &TrustAnchor,
    realm: &RealmDomain,
    purpose: Purpose<'_>,
    now: UnixTime,
) -> PeerName {
    // The chain: names, key identifiers and dates.
    assert_eq!(leaf.issuer(), ca.subject());
    assert_eq!(*ca.issuer(), anchor.name().to_name());
    check_keys(leaf, ca.key_id());
    check_keys(ca, anchor.key_id());
    assert!(
        is_during(anchor.validity(), now),
        "outside the root's dates"
    );
    assert!(is_during(ca.validity(), now), "outside the CA's dates");
    assert!(is_during(leaf.validity(), now), "outside the leaf's dates");
    assert!(leaf.validity().seconds() <= life::NODE, "lives too long");

    // The CA, which is the realm's own for the purpose.
    let is_server = matches!(purpose, Purpose::HttpsServer { .. });
    let name = CaName::parse(ca.subject()).expect("a CA's name");
    let (role, file, arc) = if is_server {
        (Role::HttpsCa, "https", 2)
    } else {
        (Role::RpcCa, "rpc", 1)
    };
    assert_eq!((name.role(), name.realm()), (role, realm));
    if is_server {
        assert_eq!(realm, anchor.name().realm(), "another realm's server");
    }
    let found = ca.extensions();
    let san = if is_server { NO } else { NOT };
    assert_eq!(
        criticality(found),
        [YES_, YES_, san, YES_, NOT, NOT, NOT, NOT, NO, NOT, NO]
    );
    let basic = found.basic_constraints.as_ref().map(|e| *e.value());
    let of_ca = BasicConstraints {
        ca: true,
        path_length: Some(0),
    };
    assert_eq!(basic, Some(of_ca));
    let usage = found.key_usage.as_ref().map(|e| *e.value());
    assert_eq!(usage, Some(KeyUsage::CA));
    if !is_server {
        assert_eq!(sole_uri(found), format!("spiffe://{realm}"));
    }
    check_purposes(found, !is_server);
    // The realm's domain is a constraint, and every IPv4 and IPv6 address
    // is excluded at the end.
    let constraints = found.name_constraints.as_ref().expect("constraints");
    let constraints = constraints.as_der();
    let holds = |part: &[u8]| constraints.windows(part.len()).any(|w| w == part);
    let tag = if is_server { 0x82 } else { 0x86 };
    let len = u8::try_from(realm.as_str().len()).expect("at most 249 octets");
    let host = [&[len][..], realm.as_str().as_bytes()].concat();
    let host = match len {
        0x80.. => [&[tag, 0x81][..], &host].concat(),
        _ => [&[tag][..], &host].concat(),
    };
    assert!(holds(&host), "the realm isn't a constraint");
    assert!(holds(&[&[0x87, 8][..], &[0; 8]].concat()));
    assert!(constraints.ends_with(&[&[0x87, 32][..], &[0; 32]].concat()));
    check_crl_url(found, anchor);

    // The leaf.
    let found = leaf.extensions();
    assert!(leaf.subject().is_empty());
    assert_eq!(
        criticality(found),
        [YES_, YES_, YES_, NO, NOT, NOT, NOT, NOT, NOT, NO, NOT]
    );
    check_end_entity(leaf);
    check_purposes(found, !is_server);
    let url = format!("http://pki.{realm}/{file}-g{}.p7c", name.generation());
    let access = found.authority_info_access.as_ref().expect("a CA's URL");
    assert!(access.as_der().ends_with(url.as_bytes()));
    let policies = [leaf, ca].map(|c| {
        let list = c.extensions().certificate_policies.as_ref();
        list.expect("a policy").value().clone()
    });
    assert_eq!(policies[0], policies[1], "the policies differ");
    assert_eq!(policies[0].len(), 1);
    assert_eq!(policies[0][0].arcs().last(), Some(arc));

    let names = found.subject_alt_name.as_ref().expect("a name").value();
    match purpose {
        Purpose::HttpsServer { host } => {
            let hosts: Vec<String> = names
                .iter()
                .map(|name| match name {
                    GeneralName::Dns(host) => host.clone(),
                    _ => panic!("a server's name that isn't a host"),
                })
                .collect();
            assert!(hosts.iter().any(|h| h == host), "another host");
            for host in &hosts {
                let below = host.strip_suffix(realm.as_str());
                let below = below.expect("a host in the realm's domain");
                assert!(below.is_empty() || below.ends_with('.'));
                assert!(!host.contains('*') && host.len() <= 253);
            }
            PeerName::Server(hosts)
        }
        Purpose::RpcNode | Purpose::Workload => {
            let identity = super::identity(sole_uri(found).as_bytes()).expect("an identity");
            assert_eq!(identity.realm(), realm);
            let (id, class) = (identity.id(), identity.id().class());
            assert!(id.authority().is_v8());
            if purpose == Purpose::RpcNode {
                assert_eq!(well_known::node_object(id.authority()), Some(*id));
            } else {
                assert!(class == Class::PRINCIPAL && !id.is_well_known());
            }
            PeerName::Principal(identity)
        }
    }
}

/// The one URI that `found` name.
fn sole_uri(found: &Extensions) -> String {
    let names = found.subject_alt_name.as_ref().expect("a name");
    match &names.value()[..] {
        [GeneralName::Uri(uri)] => uri.to_owned(),
        _ => panic!("not one URI"),
    }
}

/// Checks that `certificate` isn't a CA's, and that its key signs no
/// certificate.
fn check_end_entity(certificate: &Certificate) {
    let found = certificate.extensions();
    let basic = found.basic_constraints.as_ref().map(|e| *e.value());
    let none = BasicConstraints {
        ca: false,
        path_length: None,
    };
    assert_eq!(basic, Some(none));
    let usage = found.key_usage.as_ref().map(|e| *e.value());
    assert_eq!(usage, Some(KeyUsage::DIGITAL_SIGNATURE));
}

/// Checks the key purposes: a server's, and a client's if `both`.
fn check_purposes(found: &Extensions, both: bool) {
    let purposes = found.extended_key_usage.as_ref().expect("purposes");
    let expected = [oid::SERVER_AUTH, oid::CLIENT_AUTH];
    assert_eq!(purposes.value()[..], expected[..if both { 2 } else { 1 }]);
}

/// Checks that `certificate` names its own key, and `issuer` as its
/// issuer's, by the identifier alone.
fn check_keys(certificate: &Certificate, issuer: KeyId) {
    let found = certificate.extensions();
    let own = found.subject_key_id.as_ref().expect("its key's identifier");
    assert_eq!(own.value(), certificate.key_id().as_octets());
    let of = found.authority_key_id.as_ref().expect("its issuer's");
    assert_eq!(of.value().key_id.as_deref(), Some(&issuer.as_octets()[..]));
    assert!(!of.value().names_certificate);
}

/// Checks that `found` say where the CRL of `anchor` is.
fn check_crl_url(found: &Extensions, anchor: &TrustAnchor) {
    let (realm, generation) = (anchor.name().realm(), anchor.name().generation());
    let url = format!("http://pki.{realm}/root-g{generation}.crl");
    let points = found.crl_distribution_points.as_ref().expect("a CRL's URL");
    assert!(points.as_der().ends_with(url.as_bytes()));
}

// ---- The kinds ---------------------------------------------------------

/// Generates [`path_kind`] and [`PATH_KINDS`] from one table, as `kinds!`
/// does: the validator's own refusals, and each [`ProfileError`] of a leaf
/// and of a CA's certificate. A CA's certificate can't have the errors of
/// the last list: the validator has found by then that it has the name of
/// an RPC or HTTPS CA, and a CA has no longest life.
macro_rules! path_kinds {
    (
        { $($plain:ident => $name:literal,)* }
        { $($both:ident => $leaf:literal, $ca:literal,)* }
        { $($alone:ident => $only:literal,)* }
    ) => {
        /// The kind name of a refused path.
        pub fn path_kind(error: PathError) -> &'static str {
            match error {
                $(PathError::$plain => $name,)*
                PathError::Certificate(error) => match error {
                    $(ProfileError::$both => $leaf,)*
                    $(ProfileError::$alone => $only,)*
                },
                PathError::Ca(error) => match error {
                    $(ProfileError::$both => $ca,)*
                    $(ProfileError::$alone => {
                        panic!("a CA's certificate can't have the error {error}")
                    })*
                },
            }
        }

        /// Every kind that [`path`] gives.
        pub const PATH_KINDS: &[&str] = &[
            NOT_A_CERTIFICATE,
            YES[0], YES[1], YES[2], YES[3], YES[4],
            $($name,)* $($leaf, $ca,)* $($only,)*
        ];
    };
}

path_kinds! {
    {
        TooManyCandidates => "too-many-candidates",
        RootDates => "root-dates",
        Realm => "realm",
        Principal => "principal",
        Host => "host",
        Dates => "dates",
        NoIssuer => "no-issuer",
        CaDates => "ca-dates",
        Policy => "policy",
        KeyReuse => "key-reuse",
        CaNotListed => "ca-not-listed",
        CaRevoked => "ca-revoked",
        NotListed => "not-listed",
        Revoked => "revoked",
        Crl => "crl",
    }
    {
        Key => "leaf-key", "ca-key",
        Signature => "leaf-signature", "ca-signature",
        Issuer => "leaf-issuer", "ca-issuer",
        Critical => "leaf-critical", "ca-critical",
        UnknownExtension => "leaf-unknown-extension", "ca-unknown-extension",
        BasicConstraints => "leaf-basic-constraints", "ca-basic-constraints",
        KeyUsage => "leaf-key-usage", "ca-key-usage",
        SubjectAltName => "leaf-subject-alt-name", "ca-subject-alt-name",
        NameConstraints => "leaf-name-constraints", "ca-name-constraints",
        ExtendedKeyUsage => "leaf-extended-key-usage", "ca-extended-key-usage",
        CertificatePolicies => "leaf-certificate-policies", "ca-certificate-policies",
        SubjectKeyId => "leaf-subject-key-id", "ca-subject-key-id",
        AuthorityKeyId => "leaf-authority-key-id", "ca-authority-key-id",
        AuthorityInfoAccess => "leaf-authority-info-access", "ca-authority-info-access",
        CrlDistributionPoints => "leaf-crl-distribution-points", "ca-crl-distribution-points",
        NoRevAvail => "leaf-no-rev-avail", "ca-no-rev-avail",
    }
    {
        Subject => "leaf-subject",
        Lifetime => "leaf-lifetime",
    }
}
