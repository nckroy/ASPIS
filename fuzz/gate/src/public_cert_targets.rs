// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! C34c's target `public-cert`: the check of a public time server's
//! certificates, over `aspis-public-cert` (ADR 0068, rules 4 and 5). Whoever
//! is on the path to such a server decides what these octets are.
//!
//! Octet 0 picks what the rest is, modulo 2:
//!
//! - **0: a chain's octets.** Octet 1 picks the root, one of [`roots`]
//!   (modulo 5), and octet 2 is the length of the server's name, which
//!   follows. Then comes each certificate, after its length in two octets.
//!   The signatures are RSA, and checked. The oracle is [`check_octets`]: an
//!   accepted chain is made of certificates that the seeds have, octet for
//!   octet, since nobody can sign another.
//! - **1: a description of a chain** (`aspis_public_cert::testing::Plan`),
//!   whose signatures are a stand-in. The description says whether the
//!   chain is good, and the verdict must be the same, both ways.
//!
//! The seeds are generated: every chain of the crate's own tests
//! (`crates/public-cert/tests/data`), and descriptions with each change and
//! each name.

use std::collections::BTreeSet;
use std::sync::LazyLock;

use aspis_crypto::outside::rsa::RsaVerifyingKey;
use aspis_public_cert::roots::ALL;
use aspis_public_cert::servers::SERVERS;
use aspis_public_cert::testing::{self, Change, MOST_CAS, NAME, PLAN_LEN, Plan};
use aspis_public_cert::{
    Error, MAX_CERTIFICATE, MAX_CERTIFICATES, MAX_CHAIN, Root, Span, UnixTime, verify,
};
use der::{Decode, Encode};
use x509_cert::Certificate;
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::{BasicConstraints, SubjectAltName};

use crate::KIB;

/// The files of the crate's tests.
#[path = "../../../crates/public-cert/tests/common/mod.rs"]
mod common;

/// The longest input: a chain of the longest, with its header, and 1 KiB.
pub const MAX: usize = 3 + 255 + MAX_CHAIN + 2 * MAX_CERTIFICATES + KIB;

// ---- A chain's octets --------------------------------------------------

/// A question to the verifier, as octets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Question {
    /// An index of [`roots`].
    pub root: usize,
    pub name: String,
    pub chain: Vec<Vec<u8>>,
}

/// The three public roots, then the test chains' A and B. Append new ones.
pub fn roots() -> &'static [Root<'static>; 5] {
    static TEST: LazyLock<[Vec<u8>; 2]> =
        LazyLock::new(|| ["a", "b"].map(|r| common::data(&format!("roots/root-{r}.cer"))));
    static ROOTS: LazyLock<[Root<'static>; 5]> = LazyLock::new(|| {
        let [x1, harica, g2] = ALL;
        let [a, b] = &*TEST;
        [x1, harica, g2, Root::new("A", a), Root::new("B", b)]
    });
    &ROOTS
}

impl Question {
    /// Reads `data`. Each length is cut to what is there, so every input is
    /// a question.
    pub fn read(data: &[u8]) -> Self {
        let byte = |i: usize| data.get(i).copied().map_or(0, usize::from);
        let rest = data.get(2..).unwrap_or_default();
        let (name, mut rest) = rest.split_at(byte(1).min(rest.len()));
        let name = String::from_utf8_lossy(name).into_owned();
        let mut chain = Vec::new();
        while let [high, low, after @ ..] = rest {
            let len = usize::from(u16::from_be_bytes([*high, *low])).min(after.len());
            let (one, more) = after.split_at(len);
            chain.push(one.to_vec());
            rest = more;
        }
        Self {
            root: byte(0) % roots().len(),
            name,
            chain,
        }
    }

    /// The input of the target that is read as this.
    pub fn write(&self) -> Vec<u8> {
        let mut out = vec![0, self.root as u8, self.name.len() as u8];
        out.extend(self.name.as_bytes());
        for one in &self.chain {
            out.extend((one.len() as u16).to_be_bytes());
            out.extend(one);
        }
        out
    }

    /// The verifier's answer.
    pub fn ask(&self) -> Result<Span, Error> {
        let chain = common::slices(&self.chain);
        verify(&chain, &self.name, &roots()[self.root])
    }
}

/// The seeds' certificates that break no rule by themselves and have a good
/// signature: those of good chains, and of chains whose only fault is the
/// server's name, or that a CA isn't valid when the server is or has too
/// many CAs beneath it. Such a CA may be right in another chain. What a
/// server sends above the last one that is needed isn't among them.
static GOOD: LazyLock<BTreeSet<Vec<u8>>> = LazyLock::new(|| {
    questions()
        .into_iter()
        .filter(|(_, q)| {
            matches!(
                q.ask(),
                Ok(_) | Err(Error::Name | Error::Span | Error::PathLength)
            )
        })
        .flat_map(|(_, q)| {
            let used = path(&q).expect("such a chain has a path").len();
            q.chain.into_iter().take(used)
        })
        .collect()
});

/// The certificates of `q` from the server's to the one that its root
/// signed, or `None` if a signature isn't its issuer's. This reads them with
/// `x509-cert` alone, and looks at no name.
fn path(q: &Question) -> Option<Vec<Certificate>> {
    let key = |c: &Certificate| {
        let key = c.tbs_certificate().subject_public_key_info();
        RsaVerifyingKey::from_der(key.subject_public_key.as_bytes()?).ok()
    };
    let signed = |c: &Certificate, by: &Certificate| {
        let content = c.tbs_certificate().to_der().ok()?;
        let signature = c.signature().as_bytes()?;
        key(by)?.verify_pkcs1v15(&content, signature).ok()
    };
    let root = Certificate::from_der(roots()[q.root].certificate()).ok()?;
    let mut out: Vec<Certificate> = Vec::new();
    for der in &q.chain {
        let next = Certificate::from_der(der).ok()?;
        if let Some(last) = out.last() {
            signed(last, &next)?;
        }
        let ends = signed(&next, &root).is_some();
        out.push(next);
        if ends {
            return Some(out);
        }
    }
    None
}

/// Holds an answer to what must be true of an accepted chain: its limits,
/// its signatures up to the root, its certificates, each one of the seeds',
/// how many CAs are beneath each, the server's name, and the span.
pub fn check_octets(q: &Question, answer: &Result<Span, Error>) {
    let Ok(span) = answer else { return };
    let len: usize = q.chain.iter().map(Vec::len).sum();
    assert!(q.chain.len() <= MAX_CERTIFICATES && len <= MAX_CHAIN);
    assert!(q.chain.iter().all(|c| c.len() <= MAX_CERTIFICATE));

    let path = path(q).expect("each signature is its issuer's");
    for (i, der) in q.chain.iter().take(path.len()).enumerate() {
        assert!(GOOD.contains(der), "certificate {i} is nobody's");
    }

    for (beneath, ca) in path[1..].iter().enumerate() {
        let constraints = ca.tbs_certificate().get_extension::<BasicConstraints>();
        let (_, constraints) = constraints.expect("constraints").expect("constraints");
        let most = constraints
            .path_len_constraint
            .map_or(usize::MAX, usize::from);
        assert!(constraints.ca && beneath <= most, "CA {beneath}");
    }

    let names = path[0].tbs_certificate().get_extension::<SubjectAltName>();
    let (_, names) = names.expect("names").expect("names");
    let named = |n: &GeneralName| matches!(n, GeneralName::DnsName(n) if n.as_str() == q.name);
    assert!(names.0.iter().any(named), "it isn't for {:?}", q.name);

    let root = Certificate::from_der(roots()[q.root].certificate()).expect("a root");
    let spans = path.iter().chain([&root]).map(|c| {
        let v = c.tbs_certificate().validity();
        let time = |t: &x509_cert::time::Time| t.to_unix_duration().as_secs() as i64;
        (time(&v.not_before), time(&v.not_after))
    });
    let (from, to) = spans
        .reduce(|a, b| (a.0.max(b.0), a.1.min(b.1)))
        .expect("a root");
    let time = |t| UnixTime::new(t).expect("a time");
    assert_eq!(Some(*span), Span::new(time(from), time(to)), "the span");
}

// ---- The target --------------------------------------------------------

/// `public-cert`'s kinds: what the input was, and the answer. There is none
/// for [`Error::Root`], since every root here is one.
pub const KINDS: &[&str] = &[
    "octets",
    "description",
    "accepted",
    "too-deep",
    "too-many",
    "truncated",
    "length",
    "tag",
    "object-identifier",
    "trailing",
    "syntax",
    "not-canonical",
    "no-certificate",
    "too-many-certificates",
    "certificate-too-long",
    "chain-too-long",
    "version",
    "unique-id",
    "algorithm",
    "algorithm-mismatch",
    "key-size",
    "key",
    "validity",
    "extensions",
    "duplicate-extension",
    "extension-form",
    "unknown-critical",
    "name-constraints",
    "server-is-ca",
    "not-ca",
    "path-length",
    "key-usage",
    "extended-key-usage",
    "issuer",
    "no-root",
    "signature",
    "span",
    "name",
];

/// `public-cert`: any input as a chain, or as a description of one.
pub fn public_cert(data: &[u8]) {
    kinds(data);
}

/// The kinds an input reaches in `public-cert`.
pub fn kinds(data: &[u8]) -> Vec<&'static str> {
    let (form, rest) = data.split_first().unwrap_or((&0, &[]));
    let (form, answer) = if form % 2 == 0 {
        let q = Question::read(rest);
        let answer = q.ask();
        check_octets(&q, &answer);
        ("octets", answer)
    } else {
        ("description", Plan::read(rest).build().judge())
    };
    let answer = match answer {
        Ok(_) => "accepted",
        Err(Error::Decode(why)) => aspis_x509::fuzz::decode_kind(why),
        Err(why) => testing::kind(why),
    };
    vec![form, answer]
}

/// The crate's test chains, as questions.
pub fn questions() -> Vec<(String, Question)> {
    let mut out: Vec<(String, Question)> = common::made()
        .into_iter()
        .map(|made| {
            let root = roots().iter().position(|r| r.certificate() == made.root);
            let q = Question {
                root: root.expect("a root of the table"),
                name: NAME.into(),
                chain: made.chain,
            };
            (made.name, q)
        })
        .collect();
    for name in common::REAL {
        let chain = common::real(name);
        // Its root is the one that signed it, whatever the name, or the
        // first.
        let ask = |root| Question {
            root,
            name: name.into(),
            chain: chain.clone(),
        };
        let signed = |r: &usize| matches!(ask(*r).ask(), Ok(_) | Err(Error::Name));
        let root = (0..ALL.len()).find(signed).unwrap_or(0);
        out.push((format!("real-{name}"), ask(root)));
    }
    out
}

/// `public-cert`'s generated seeds.
pub fn seeds() -> Vec<(String, Vec<u8>)> {
    let mut out: Vec<(String, Vec<u8>)> = questions()
        .into_iter()
        .map(|(name, q)| (name, q.write()))
        .collect();

    // What no test chain has.
    let one = |chain: Vec<Vec<u8>>| {
        let q = Question {
            root: 3,
            name: NAME.into(),
            chain,
        };
        q.write()
    };
    let good = common::made_one("shape-mbix").chain;
    let changed = |from: &[u8], to: &[u8]| {
        let mut chain = good.clone();
        let at = chain[0].windows(from.len()).position(|w| w == from);
        let at = at.expect("the octets are there");
        chain[0][at..at + to.len()].copy_from_slice(to);
        one(chain)
    };
    out.extend([
        ("no-certificate".into(), one(Vec::new())),
        ("no-octets".into(), one(vec![Vec::new()])),
        ("text".into(), one(vec![b"-----BEGIN".to_vec()])),
        ("null".into(), one(vec![vec![0x30, 2, 5, 0]])),
        // The key usage's OBJECT IDENTIFIER with an arc that starts with a
        // zero, and its critical flag written in another way.
        (
            "object-identifier".into(),
            changed(&[6, 3, 0x55, 0x1d, 15], &[6, 3, 0x55, 0x80, 15]),
        ),
        (
            "not-canonical".into(),
            changed(&[0x55, 0x1d, 15, 1, 1, 0xff], &[0x55, 0x1d, 15, 1, 1, 0]),
        ),
        ("long-chain".into(), one(vec![vec![0x30; 3073]; 4])),
    ]);
    let mut longest = one(good.clone());
    longest.resize(MAX, 0xff);
    out.push(("max-len".into(), longest));

    // Descriptions, as `Plan::read` has them.
    let mut plan = |name: String, sets: &[(usize, u8)]| {
        let mut input = vec![0; 1 + PLAN_LEN];
        input[0] = 1;
        for (at, value) in sets {
            input[1 + at] = *value;
        }
        out.push((format!("plan-{name}"), input));
    };
    let row = |certificate: usize| 6 + 7 * certificate;
    for cas in 0..=MOST_CAS {
        plan(format!("{cas}-cas"), &[(0, (cas + MOST_CAS) as u8 % 7)]);
    }
    for change in 0..Change::ALL.len() {
        for certificate in 0..2 {
            let set = [(row(certificate), change as u8)];
            plan(format!("change-{change}-of-{certificate}"), &set);
        }
    }
    for name in 1..16 {
        plan(format!("name-{name}"), &[(1, name)]);
    }
    for extra in 0..4 {
        plan(format!("extra-{extra}"), &[(4, 1), (5, extra)]);
    }
    plan("missing".into(), &[(0, 1), (2, 1)]);
    plan("swapped".into(), &[(0, 1), (3, 1)]);
    plan("path-length".into(), &[(0, 1), (row(2) + 1, 1)]);
    plan("no-span".into(), &[(row(0) + 2, 200), (row(1) + 3, 100)]);
    let pad = |c: usize| [(row(c) + 4, 3), (row(c) + 5, 0x0d)];
    plan("long".into(), &[&[(0, 1)][..], &pad(0), &pad(1)].concat());
    let all = [&[(0, 2)][..], &pad(0), &pad(1), &pad(2), &pad(3)].concat();
    plan("too-long".into(), &all);
    out
}

/// Pieces of these certificates for the dictionary: algorithms, a key
/// usage, purposes and names.
pub(crate) fn pieces() -> Vec<Vec<u8>> {
    let pkcs = |arc| vec![6, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, arc, 5, 0];
    let mut out = [1, 5, 10, 11, 12].map(pkcs).to_vec();
    out.extend([
        vec![3, 2, 5, 0xa0],
        vec![3, 2, 7, 0x80],
        vec![3, 2, 1, 6],
        vec![0x30, 0x82, 1, 10, 2, 0x82, 1, 1, 0],
        vec![2, 3, 1, 0, 1],
        testing::tlv(0x82, &[NAME.as_bytes()]),
        NAME.as_bytes().to_vec(),
    ]);
    out.extend(SERVERS.iter().map(|s| s.name.as_bytes().to_vec()));
    out.extend(common::REAL.map(|name| name.as_bytes().to_vec()));
    out
}
