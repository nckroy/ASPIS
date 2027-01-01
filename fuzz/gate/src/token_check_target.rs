// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! C37a's target `token-check` (ADR 0099, rules 5 to 9, 11 and 12;
//! ADR 0068, rules 1, 4 and 5): three tokens as a manager gets them at a
//! bind, put before the checker.
//!
//! **Signatures are a stand-in**, `aspis_token::testing`'s, which costs a hash
//! and which anybody can make. So the target signs whatever an input makes
//! the tokens say, and a wrong rule shows. The real algorithm has targets of
//! its own (`crypto-decode`, `crypto-differential`).
//!
//! An input is [`HEAD`] octets that say who looks, when, and who signed
//! ([`World::of`]), and then what the tokens say, by its first octet modulo 3.
//! Everything 0 is a good bind. **Change no octet's meaning, or the corpus
//! loses its own.**
//!
//! - 0: up to six lines, a header and claims for each token. An empty line is
//!   the good one. `$` starts what stands for something longer ([`fill`]).
//! - 1: pairs of octets, a member and its new value ([`EDITS`]).
//! - 2: groups of four octets, each of which changes one octet of a signed
//!   token.
//!
//! **The oracle** is a second checker, written from the record's rules over
//! [`token_model`]'s reader. Both must say the same of each token, down to the
//! reason, at the bind and at a later look; whatever is taken must say the
//! same; and the library checks at most one signature for each token, and only
//! when everything else is right.

use std::sync::LazyLock;

use aspis_crypto::composite::CompositeVerifyingKey;
use aspis_token::{Bind, Checker, Forgotten, Kind, Now, Reason, Refused, Request, Word, testing};
use aspis_x509::RealmDomain;

use crate::{
    KIB,
    token_model::{self, ALG, Said, base64url, find, get, unbase64url},
    token_read_target::{committed, counted, most_steps},
};

/// The octets before what the tokens say.
pub const HEAD: usize = 9;
/// The longest input: the octets, a scope text of the longest length with
/// what stands around it, and 1 KiB.
pub const CHECK_MAX: usize = HEAD + 8 * KIB + KIB;
/// The most octets that a line may stand for: more than the longest claims.
const LINE_MAX: usize = 16 * KIB;

/// 2026-12-22T12:00:00Z, when the good tokens were issued.
const NOW: u64 = 1_797_940_800;

kinds! {
    /// What `token-check` reaches: each token taken, a proof of a program
    /// alone, a later look that still takes them and one that doesn't, a used
    /// proof that only the manager's memory still refuses, a token with an
    /// octet changed; and each reason to refuse one.
    pub const CHECK_KINDS = [
        "access", "workload", "proof", "alone", "again", "not-again", "forgotten", "changed",
    ];
    fn reason_kind(reason: Reason) {
        Reason::NoDate => "no-date",
        Reason::TooLong => "too-long",
        Reason::Form => "form",
        Reason::Algorithm => "algorithm",
        Reason::Type => "type",
        Reason::UnknownKey => "unknown-key",
        Reason::Issuer => "issuer",
        Reason::Audience => "audience",
        Reason::Subject => "subject",
        Reason::Dates => "dates",
        Reason::NotYet => "not-yet",
        Reason::Expired => "expired",
        Reason::KeyReuse => "key-reuse",
        Reason::Signature => "signature",
        Reason::Key => "key",
        Reason::OtherKey => "other-key",
        Reason::OtherProgram => "other-program",
        Reason::OtherWorkloadToken => "other-workload-token",
        Reason::OtherAccessToken => "other-access-token",
        Reason::OtherRequest => "other-request",
    }
}

// ---- Keys and names -------------------------------------------------------

/// A key with its text and its thumbprint, as the model works them out.
struct Key {
    public: CompositeVerifyingKey,
    text: String,
    name: String,
}

/// The realm's token key, its next one, the program's, and another program's:
/// committed test keys, which protect nothing.
const KEY_NAMES: [&str; 4] = ["spare", "next-root", "workload", "server"];

static KEYS: LazyLock<Vec<Key>> = LazyLock::new(|| {
    let file = include_str!("../../../crates/x509/tests/data/keys.json");
    let file: serde_json::Value = serde_json::from_str(file).expect("JSON");
    let all = file["keys"].as_array().expect("keys");
    let key = |name: &str| {
        let key = all.iter().find(|k| k["name"] == name).expect("the key");
        let hex = key["public"].as_str().expect("hex");
        let octets: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("hex"))
            .collect();
        let text = base64url(&octets);
        Key {
            public: CompositeVerifyingKey::from_bytes(&octets).expect("a key"),
            name: thumbprint(&text),
            text,
        }
    };
    KEY_NAMES.into_iter().map(key).collect()
});

fn hash(text: &[u8]) -> String {
    base64url(&libcrux_sha2::sha256(text))
}

/// RFC 7638's name of the key with this `pub`.
fn thumbprint(text: &str) -> String {
    hash(format!(r#"{{"alg":"{ALG}","kty":"AKP","pub":"{text}"}}"#).as_bytes())
}

/// The realms that a checker may be of.
const REALMS: [&str; 2] = ["realm.test", "partner.test"];

const PERSON: &str = "5a5a5a5a-5a5a-8a5a-9a5a-5a5a5a5a5a5a-0000000000010001-01-0003-0102030405";
const PROGRAM: &str = "5a5a5a5a-5a5a-8a5a-9a5a-5a5a5a5a5a5a-0000000000010002-01-0003-0102030405";
const OBJECT: &str = "5a5a5a5a-5a5a-8a5a-9a5a-5a5a5a5a5a5a-0000000000010003-01-0008-0102030405";
const INTERFACE: &str = "5a5a5a5a-5a5a-8a5a-9a5a-5a5a5a5a5a5a-0000000000011001-01-0006-0102030405";

// ---- Who looks, and when --------------------------------------------------

/// One look at the tokens.
#[derive(Clone)]
struct World {
    realm: &'static str,
    /// The realm's token keys, by their places in [`KEYS`].
    keys: &'static [usize],
    /// The date and the leeway.
    now: Option<(u64, u64)>,
    /// The manager forgot a proof that it had to remember until then.
    forgot: u64,
    /// What the manager was asked, by its place among [`requests`].
    asked: usize,
}

/// The token keys that a checker may have. In the last ones is the program's.
const KEY_SETS: [&[usize]; 4] = [&[0], &[0, 1], &[1], &[3, 1, 2, 0]];

/// What `Now::new` makes of a date and an uncertainty (rule 7).
fn date(seconds: u64, uncertainty: u8) -> Option<(u64, u64)> {
    (uncertainty <= 60).then_some((seconds, u64::from(uncertainty.max(5))))
}

impl World {
    /// The look at the bind, from these octets of an input:
    ///
    /// - 1 and 2: the date, in seconds from [`NOW`], signed;
    /// - 3: the clock's uncertainty in seconds;
    /// - 4: no access token is shown (1); the other realm looks (2); which of
    ///   [`KEY_SETS`] it has (4 and 8); which bind (16 and 32); there is no
    ///   date (64); and the manager has another word than the good proof's
    ///   (128);
    /// - 5: what else the manager was asked (64 and 128), beside who signs.
    fn of(head: &[u8; HEAD]) -> Self {
        let offset = i64::from(i16::from_be_bytes([head[1], head[2]]));
        Self {
            realm: REALMS[usize::from(head[4] >> 1 & 1)],
            keys: KEY_SETS[usize::from(head[4] >> 2 & 3)],
            now: date(NOW.saturating_add_signed(offset), head[3]).filter(|_| head[4] & 64 == 0),
            forgot: 0,
            asked: usize::from(head[5] >> 6 | head[4] >> 7 << 2),
        }
    }

    /// A later look, from octets 6 and 7, the seconds since then; and 8, the
    /// keys (1 and 2), the other realm (4), the uncertainty (8 and 16),
    /// whether the manager forgot the first look's proof meanwhile (32), and
    /// whether the date went back by those seconds (64).
    fn later(&self, head: &[u8; HEAD]) -> Self {
        let more = u64::from(u16::from_be_bytes([head[6], head[7]]));
        let uncertainty = [0, 30, 60, 61][usize::from(head[8] >> 3 & 3)];
        Self {
            realm: REALMS[usize::from(head[8] >> 2 & 1)],
            keys: KEY_SETS[usize::from(head[8] & 3)],
            now: self.now.and_then(|(now, _)| {
                let then = if head[8] & 64 == 0 {
                    now + more
                } else {
                    now - more
                };
                date(then, uncertainty)
            }),
            forgot: 0,
            asked: self.asked,
        }
    }

    fn checker(&self) -> Checker {
        let realm = RealmDomain::parse(self.realm).expect("a name");
        let keys: Vec<_> = self.keys.iter().map(|k| KEYS[*k].public.clone()).collect();
        testing::checker(realm, &keys).expect("a checker")
    }

    /// The date as the library takes it.
    fn date(&self) -> Option<Now> {
        self.now
            .map(|(seconds, leeway)| Now::new(seconds, leeway).expect("a date"))
    }

    /// The key of this realm with this name.
    fn key(&self, name: &str) -> Option<usize> {
        self.keys.iter().copied().find(|k| KEYS[*k].name == name)
    }
}

/// What is bound: the good one, and another object, interface or minor.
fn bind(which: u8) -> (String, Bind) {
    let (object, interface, minor) = match which % 4 {
        0 => (OBJECT, INTERFACE, 0),
        1 => (PERSON, INTERFACE, 0),
        2 => (OBJECT, &*INTERFACE.replace("11001", "11002"), 0),
        _ => (OBJECT, INTERFACE, 1),
    };
    let id = |text: &str| text.parse().expect("an ID");
    let bind = Bind::new(id(object), id(interface), 1, minor).expect("a bind");
    (format!("{object}/{interface}/1.{minor}"), bind)
}

/// The words that a manager may have.
const WORDS: [[u8; 16]; 2] = [[0x77; 16], [0x78; 16]];

/// The hash of what a manager may be asked, as the model works it out (rule
/// 6): the good bind, one that leaves the groups out, one with another label,
/// and a renewal; then the same with the second word.
fn requests() -> &'static [String] {
    static ALL: LazyLock<Vec<String>> = LazyLock::new(|| {
        let of = |word: &[u8; 16]| {
            let word = base64url(word);
            [
                format!("bind\n{word}\nread\nexample"),
                format!("bind\n{word}\n*\nexample"),
                format!("bind\n{word}\nread\n"),
                format!("renew\n{word}\n1"),
            ]
        };
        let all = WORDS.iter().flat_map(of);
        all.map(|text| hash(text.as_bytes())).collect()
    });
    &ALL
}

/// The same request as the library takes it, and the memory of a manager that
/// has its word.
fn request(bind: Bind, asked: usize) -> (Request, Forgotten) {
    let word = Word::from_random(WORDS[asked / 4]);
    let read = &["read"][..];
    let (groups, label) = match asked % 4 {
        0 => (Some(read), "example"),
        1 => (None, "example"),
        2 => (Some(read), ""),
        _ => return (Request::renew(bind, word, 1), Forgotten::at_start(word)),
    };
    let request = Request::bind(bind, word, groups, label).expect("a group's name");
    (request, Forgotten::at_start(word))
}

// ---- The second checker ---------------------------------------------------

type Verdict<T> = Result<T, Reason>;

/// Goes on if `right`, and else refuses for this reason.
fn must(right: bool, reason: Reason) -> Verdict<()> {
    right.then_some(()).ok_or(reason)
}

fn number(said: &Said, path: &str) -> u128 {
    get(said, path).parse().expect("a number")
}

/// Whether an ID is a principal's that somebody minted (rule 5), by the places
/// that ADR 0070, rule 2 gives its fields.
fn is_principal(id: &str) -> bool {
    let fields: Vec<&str> = id.split('-').collect();
    let sequence = u64::from_str_radix(fields[5], 16).expect("hex");
    fields[2].starts_with('8')
        && fields[3].starts_with(['8', '9', 'a', 'b'])
        && sequence >= 1 << 16
        && fields[6] == "01"
        && fields[7] == "0003"
}

/// Rule 7: the dates are in order, and the life isn't too long.
fn sound(said: &Said, life: u128) -> Verdict<()> {
    let [issued, start, end] = ["iat", "nbf", "exp"].map(|path| number(said, path));
    must(
        issued <= start && start < end && end <= issued + life,
        Reason::Dates,
    )
}

/// Rule 7: a token of the realm holds at this date, with a key that the realm
/// still has.
fn holds(world: &World, said: &Said) -> Verdict<()> {
    let (now, leeway) = world.now.ok_or(Reason::NoDate)?;
    let issuer = format!("https://{}", world.realm);
    must(get(said, "iss") == issuer, Reason::Issuer)?;
    must(world.key(get(said, "kid")).is_some(), Reason::UnknownKey)?;
    in_time(said, now.into(), leeway.into())
}

fn in_time(said: &Said, now: u128, leeway: u128) -> Verdict<()> {
    must(now < number(said, "exp") + leeway, Reason::Expired)?;
    must(number(said, "nbf") <= now + leeway, Reason::NotYet)
}

/// Whether the stand-in for this key's signature is under a token.
fn signed(text: &[u8], key: &CompositeVerifyingKey) -> Verdict<()> {
    let parts = token_model::split(text).expect("it was read");
    let right = testing::stand_in(key, &parts.signed)[..] == parts.signature;
    must(right, Reason::Signature)
}

/// Rule 9's order, for an access token.
fn access(world: &World, text: &[u8]) -> Verdict<Said> {
    let (now, leeway) = world.now.ok_or(Reason::NoDate)?;
    let said = token_model::read(Kind::Access, text)?;
    let key = world.key(get(&said, "kid")).ok_or(Reason::UnknownKey)?;
    let realm = |scheme: &str| format!("{scheme}://{}", world.realm);
    must(get(&said, "iss") == realm("https"), Reason::Issuer)?;
    must(get(&said, "aud") == realm("spiffe"), Reason::Audience)?;
    let (person, program) = (get(&said, "sub"), get(&said, "client_id"));
    must(
        is_principal(person) && is_principal(program) && person != program,
        Reason::Subject,
    )?;
    sound(&said, 600)?;
    must(
        number(&said, "auth_time") <= number(&said, "iat"),
        Reason::Dates,
    )?;
    in_time(&said, now.into(), leeway.into())?;
    signed(text, &KEYS[key].public)?;
    Ok(said)
}

/// The realm and the ID in an identity's URI.
fn program(said: &Said) -> (&str, &str) {
    let uri = get(said, "sub").strip_prefix("spiffe://");
    uri.and_then(|uri| uri.split_once('/')).expect("a URI")
}

/// Rule 9's order, for a WIT, and the key in it.
fn workload(world: &World, text: &[u8]) -> Verdict<(Said, CompositeVerifyingKey)> {
    let (now, leeway) = world.now.ok_or(Reason::NoDate)?;
    let said = token_model::read(Kind::Workload, text)?;
    let key = world.key(get(&said, "kid")).ok_or(Reason::UnknownKey)?;
    let issuer = format!("https://{}", world.realm);
    must(get(&said, "iss") == issuer, Reason::Issuer)?;
    let (realm, id) = program(&said);
    must(is_principal(id) && realm == world.realm, Reason::Subject)?;
    sound(&said, 3_600)?;
    in_time(&said, now.into(), leeway.into())?;
    let held = get(&said, "cnf.jwk.pub");
    must(world.key(&thumbprint(held)).is_none(), Reason::KeyReuse)?;
    signed(text, &KEYS[key].public)?;
    let held = unbase64url(held.as_bytes()).expect("it was read");
    let held = CompositeVerifyingKey::from_bytes(&held).map_err(|_| Reason::Key)?;
    Ok((said, held))
}

/// A token that both checkers took.
struct Taken<'a, T> {
    text: &'a [u8],
    said: Said,
    checked: T,
}

type Person<'a> = Taken<'a, aspis_token::AccessToken>;
type Program<'a> = Taken<'a, (aspis_token::WorkloadToken, CompositeVerifyingKey)>;

/// Rules 6 to 9 for a proof, beside tokens that were taken before.
fn proof(
    world: &World,
    text: &[u8],
    wit: &Program<'_>,
    person: Option<&Person<'_>>,
    bind: &str,
) -> Result<Said, (Kind, Reason)> {
    holds(world, &wit.said).map_err(|reason| (Kind::Workload, reason))?;
    let of_proof = |reason| (Kind::Proof, reason);
    if let Some(person) = person {
        holds(world, &person.said).map_err(|reason| (Kind::Access, reason))?;
        let key = thumbprint(get(&wit.said, "cnf.jwk.pub"));
        must(get(&person.said, "cnf.jkt") == key, Reason::OtherKey).map_err(of_proof)?;
        let (_, id) = program(&wit.said);
        must(get(&person.said, "client_id") == id, Reason::OtherProgram).map_err(of_proof)?;
    }
    let judge = || {
        let (now, leeway) = world.now.expect("it held");
        let (now, leeway) = (u128::from(now), u128::from(leeway));
        let said = token_model::read(Kind::Proof, text)?;
        must(get(&said, "aud") == bind, Reason::Audience)?;
        let end = number(&said, "exp");
        must(now < end + leeway, Reason::Expired)?;
        // Rule 6: a proof that may be one that the manager forgot.
        must(end + 60 > u128::from(world.forgot), Reason::Expired)?;
        must(end <= now + leeway + 60, Reason::Dates)?;
        must(
            get(&said, "wth") == hash(wit.text),
            Reason::OtherWorkloadToken,
        )?;
        let other = person.map(|person| hash(person.text));
        must(
            find(&said, "oth.access_token") == other.as_deref(),
            Reason::OtherAccessToken,
        )?;
        must(
            get(&said, "rqh") == requests()[world.asked],
            Reason::OtherRequest,
        )?;
        signed(text, &wit.checked.1)?;
        Ok(said)
    };
    judge().map_err(of_proof)
}

/// Rule 11's table, with the numbers of `aspis.rpc`.
fn problem(kind: Kind, reason: Reason) -> u8 {
    match reason {
        Reason::Expired => 1,
        Reason::Audience => 3,
        Reason::Issuer | Reason::UnknownKey => 4,
        Reason::NoDate => 5,
        _ if kind == Kind::Proof => 2,
        _ => 5,
    }
}

// ---- What the tokens say --------------------------------------------------

/// The header and the claims of each token of a good bind. A `$` starts what
/// [`fill`] puts in.
const GOOD: [&str; 6] = [
    r#"{"alg":"urn:oid:1.3.6.1.5.5.7.6.41","kid":"$K0","typ":"at+jwt"}"#,
    concat!(
        r#"{"acr":"passphrase","aud":"spiffe://realm.test","auth_time":1797940700,"#,
        r#""client_id":"5a5a5a5a-5a5a-8a5a-9a5a-5a5a5a5a5a5a-0000000000010002-01-0003-0102030405","#,
        r#""cnf":{"jkt":"$K2"},"exp":1797941400,"iat":1797940800,"iss":"https://realm.test","#,
        r#""jti":"AQEBAQEBAQEBAQEBAQEBAQ","nbf":1797940800,"#,
        r#""scope":"aspis.directory/1/* aspis.pdp/1/@ask","#,
        r#""sub":"5a5a5a5a-5a5a-8a5a-9a5a-5a5a5a5a5a5a-0000000000010001-01-0003-0102030405"}"#
    ),
    r#"{"alg":"urn:oid:1.3.6.1.5.5.7.6.41","kid":"$K0","typ":"wit+jwt"}"#,
    concat!(
        r#"{"cnf":{"jwk":{"alg":"urn:oid:1.3.6.1.5.5.7.6.41","kty":"AKP","pub":"$P2"}},"#,
        r#""exp":1797944400,"iat":1797940800,"iss":"https://realm.test","#,
        r#""jti":"QUFBQUFBQUFBQUFBQUFBQQ","nbf":1797940800,"#,
        r#""sub":"spiffe://realm.test/5a5a5a5a-5a5a-8a5a-9a5a-5a5a5a5a5a5a-0000000000010002-01-0003-0102030405"}"#
    ),
    r#"{"alg":"urn:oid:1.3.6.1.5.5.7.6.41","typ":"wpt+jwt"}"#,
    concat!(
        r#"{"aud":"5a5a5a5a-5a5a-8a5a-9a5a-5a5a5a5a5a5a-0000000000010003-01-0008-0102030405"#,
        r#"/5a5a5a5a-5a5a-8a5a-9a5a-5a5a5a5a5a5a-0000000000011001-01-0006-0102030405/1.0","#,
        r#""exp":1797940860,"jti":"gYGBgYGBgYGBgYGBgYGBgQ","#,
        r#""oth":{"access_token":"$H"},"rqh":"$R0","wth":"$W"}"#
    ),
];

/// Puts in what a line's `$` stands for:
///
/// - `$K0` to `$K3`: a key's thumbprint, by its place in [`KEYS`];
/// - `$P0` to `$P3`: its `pub`, and `$X` one of that length that is no key;
/// - `$H` and `$W`: the hash of the access token and of the WIT, where they
///   are known;
/// - `$R0` to `$R7`: that of what a proof is for, by its place in
///   [`requests`].
///
/// Another `$` stays. A line that gets too long ends there.
fn fill(line: &[u8], hashes: [&str; 2]) -> Vec<u8> {
    let zeros = "A".repeat(3_134);
    let mut out = Vec::new();
    let mut rest = line;
    while let Some((&octet, tail)) = rest.split_first() {
        if out.len() > LINE_MAX {
            break;
        }
        let key = |at: &[u8]| {
            let at = at.first()?.checked_sub(b'0')?;
            KEYS.get(usize::from(at))
        };
        let asked = |at: &[u8]| {
            let at = at.first()?.checked_sub(b'0')?;
            requests().get(usize::from(at))
        };
        let found = match (octet, tail) {
            (b'$', [b'K', at @ ..]) => key(at).map(|key| (&*key.name, 2)),
            (b'$', [b'P', at @ ..]) => key(at).map(|key| (&*key.text, 2)),
            (b'$', [b'R', at @ ..]) => asked(at).map(|hash| (&**hash, 2)),
            (b'$', [b'X', ..]) => Some((&*zeros, 1)),
            (b'$', [b'H', ..]) => Some((hashes[0], 1)),
            (b'$', [b'W', ..]) => Some((hashes[1], 1)),
            _ => None,
        };
        if let Some((text, len)) = found {
            out.extend_from_slice(text.as_bytes());
            rest = &tail[len..];
        } else {
            out.push(octet);
            rest = tail;
        }
    }
    out
}

/// What an edit may put in place of a value.
enum To {
    Texts(&'static [&'static str]),
    /// A date, by [`date_near`].
    Date,
}

const IDS: To = To::Texts(&[
    PERSON,
    PROGRAM,
    // A third principal's, a group's, a well-known one's, one of another
    // version, and one of an authority that no node has.
    "5a5a5a5a-5a5a-8a5a-9a5a-5a5a5a5a5a5a-0000000000010009-01-0003-0102030405",
    "5a5a5a5a-5a5a-8a5a-9a5a-5a5a5a5a5a5a-0000000000010001-01-0004-0102030405",
    "5a5a5a5a-5a5a-8a5a-9a5a-5a5a5a5a5a5a-000000000000ffff-01-0003-0102030405",
    "5a5a5a5a-5a5a-8a5a-9a5a-5a5a5a5a5a5a-0000000000010001-02-0003-0102030405",
    "5a5a5a5a-5a5a-4a5a-9a5a-5a5a5a5a5a5a-0000000000010001-01-0003-0102030405",
    "5a5a5a5a-5a5a-8a5a-ca5a-5a5a5a5a5a5a-0000000000010001-01-0003-0102030405",
]);
const KIDS: To = To::Texts(&["$K1", "$K2", "$K3"]);
const ISSUERS: To = To::Texts(&["https://partner.test", "https://realm.test.evil.test"]);

/// The members that a pair's first octet picks from, modulo their count: the
/// line, what stands before the value, and what it may become, which the
/// second octet picks.
const EDITS: &[(usize, &str, To)] = &[
    (0, "\"kid\":\"", KIDS),
    (
        1,
        "\"aud\":\"",
        To::Texts(&["spiffe://partner.test", "spiffe://realm.tes"]),
    ),
    (1, "\"auth_time\":", To::Date),
    (1, "\"client_id\":\"", IDS),
    (1, "\"jkt\":\"", KIDS),
    (1, "\"exp\":", To::Date),
    (1, "\"iat\":", To::Date),
    (1, "\"iss\":\"", ISSUERS),
    (1, "\"nbf\":", To::Date),
    (
        1,
        "\"scope\":\"",
        To::Texts(&["aspis.directory/1/bind", "aspis.directory/2/@read"]),
    ),
    (1, "\"sub\":\"", IDS),
    (2, "\"kid\":\"", KIDS),
    (3, "\"pub\":\"", To::Texts(&["$P3", "$P0", "$P1", "$X"])),
    (3, "\"exp\":", To::Date),
    (3, "\"iat\":", To::Date),
    (3, "\"iss\":\"", ISSUERS),
    (3, "\"nbf\":", To::Date),
    (
        3,
        "\"sub\":\"spiffe://",
        To::Texts(&[
            "partner.test/5a5a5a5a-5a5a-8a5a-9a5a-5a5a5a5a5a5a-0000000000010002-01-0003-0102030405",
            "realm.test/5a5a5a5a-5a5a-8a5a-9a5a-5a5a5a5a5a5a-0000000000010009-01-0003-0102030405",
            "realm.test/5a5a5a5a-5a5a-8a5a-9a5a-5a5a5a5a5a5a-0000000000010002-01-0004-0102030405",
            "realm.test/5a5a5a5a-5a5a-8a5a-9a5a-5a5a5a5a5a5a-0000000000000002-01-0003-0102030405",
        ]),
    ),
    (
        5,
        "\"aud\":\"",
        To::Texts(&[
            "5a5a5a5a-5a5a-8a5a-9a5a-5a5a5a5a5a5a-0000000000010003-01-0008-0102030405/5a5a5a5a-5a5a-8a5a-9a5a-5a5a5a5a5a5a-0000000000011001-01-0006-0102030405/1.1",
            "5a5a5a5a-5a5a-8a5a-9a5a-5a5a5a5a5a5a-0000000000010003-01-0008-0102030405/5a5a5a5a-5a5a-8a5a-9a5a-5a5a5a5a5a5a-0000000000011002-01-0006-0102030405/1.0",
            "5a5a5a5a-5a5a-8a5a-9a5a-5a5a5a5a5a5a-0000000000011001-01-0006-0102030405/5a5a5a5a-5a5a-8a5a-9a5a-5a5a5a5a5a5a-0000000000010003-01-0008-0102030405/1.0",
        ]),
    ),
    (5, "\"exp\":", To::Date),
    (5, "\"access_token\":\"", To::Texts(&["$W", "$K0"])),
    (
        5,
        "\"rqh\":\"",
        To::Texts(&["$R1", "$R2", "$R3", "$R4", "$W"]),
    ),
    (5, "\"wth\":\"", To::Texts(&["$H", "$K0"])),
    // The last one takes `oth` away, whatever the second octet is.
    (5, "\"oth\":", To::Texts(&[""])),
];

/// Seconds from [`NOW`] at which something ends, and those beside them.
const NEAR: [i64; 24] = [
    0, 1, -1, 4, 5, 6, -4, -5, -6, 59, 60, 61, 65, 66, -60, -61, 599, 600, 601, 3_599, 3_600,
    3_601, 125, -3_600,
];

/// The date that an octet stands for: one of [`NEAR`], the first or the last
/// one, or the one past that.
fn date_near(octet: u8) -> String {
    match usize::from(octet) % (NEAR.len() + 3) {
        24 => "0".into(),
        25 => "9223372036854775807".into(),
        26 => "9223372036854775808".into(),
        at => NOW.saturating_add_signed(NEAR[at]).to_string(),
    }
}

/// Changes one member of the good lines, if it is still there.
fn edit(lines: &mut [Vec<u8>; 6], which: u8, value: u8) {
    let (line, before, to) = &EDITS[usize::from(which) % EDITS.len()];
    let text = String::from_utf8(lines[*line].clone()).expect("text");
    let Some(at) = text.find(before) else { return };
    let start = at + before.len();
    let changed = if *before == "\"oth\":" {
        let end = start + text[start..].find("},").expect("its end") + 2;
        format!("{}{}", &text[..at], &text[end..])
    } else {
        let ends: &[char] = match to {
            To::Texts(_) => &['"'],
            To::Date => &[',', '}'],
        };
        let end = start + text[start..].find(ends).expect("its end");
        let value = match to {
            To::Texts(texts) => texts[usize::from(value) % texts.len()].to_string(),
            To::Date => date_near(value),
        };
        format!("{}{value}{}", &text[..start], &text[end..])
    };
    lines[*line] = changed.into_bytes();
}

/// The texts of the access token, the WIT and the proof, and whether an octet
/// of one was changed after it was signed.
fn tokens(head: &[u8; HEAD], rest: &[u8]) -> ([Vec<u8>; 3], [bool; 3]) {
    let mut lines = GOOD.map(|line| line.as_bytes().to_vec());
    match head[0] % 3 {
        0 => {
            for (line, text) in lines.iter_mut().zip(rest.split(|&b| b == b'\n')) {
                if !text.is_empty() {
                    *line = text.to_vec();
                }
            }
        }
        1 => {
            for pair in rest.as_chunks::<2>().0.iter().take(16) {
                edit(&mut lines, pair[0], pair[1]);
            }
        }
        _ => {}
    }
    // Octet 5: who signs each token, two bits each. 0 is the right one.
    let token = |i: usize, hashes: [&str; 2]| {
        let part = |line: &[u8]| base64url(&fill(line, hashes));
        let signed = format!("{}.{}", part(&lines[2 * i]), part(&lines[2 * i + 1]));
        let right = [0, 0, 2][i];
        let by = (right + usize::from(head[5] >> (2 * i) & 3)) % KEYS.len();
        let signature = testing::stand_in(&KEYS[by].public, signed.as_bytes());
        format!("{signed}.{}", base64url(&signature)).into_bytes()
    };
    let access = token(0, ["", ""]);
    let workload = token(1, ["", ""]);
    let proof = token(2, [&hash(&access), &hash(&workload)]);
    let mut texts = [access, workload, proof];
    let good = texts.clone();
    if head[0] % 3 == 2 {
        for change in rest.as_chunks::<4>().0.iter().take(8) {
            let text = &mut texts[usize::from(change[0]) % 3];
            let at = usize::from(u16::from_be_bytes([change[1], change[2]])) % text.len();
            text[at] ^= change[3];
        }
    }
    let changed = std::array::from_fn(|i| texts[i] != good[i]);
    (texts, changed)
}

// ---- The entry ------------------------------------------------------------

/// What a call of the library cost: its steps are within the bound for a text
/// of this length, and a signature was looked at once if everything else was
/// right, and else never (rule 9).
fn cost<T>(
    kind: Kind,
    len: usize,
    call: impl FnOnce() -> Result<T, Refused>,
) -> Result<T, Refused> {
    let before = (testing::steps(), testing::signature_checks());
    let got = call();
    let steps = testing::steps() - before.0;
    let most = if len > kind.max_len() {
        0
    } else {
        most_steps(len)
    };
    assert!(steps <= most, "{kind:?}: {steps} steps for {len} octets");
    let looked = match &got {
        Ok(_) => true,
        Err(refused) => matches!(refused.reason, Reason::Signature | Reason::Key),
    };
    let checks = testing::signature_checks() - before.1;
    assert_eq!(checks, u64::from(looked), "{kind:?}: signature checks");
    got
}

/// The library's verdict, for the comparison: what `alter` makes of it.
fn verdict<T>(got: &Result<T, Refused>, alter: Alter<'_>) -> Result<(), (Kind, Reason)> {
    if let Err(refused) = got {
        let said = refused.problem() as u8;
        assert_eq!(said, problem(refused.kind, refused.reason), "{refused:?}");
    }
    let got = got.as_ref().map(|_| ()).map_err(|r| (r.kind, r.reason));
    alter(got)
}

type Alter<'a> = &'a dyn Fn(Result<(), (Kind, Reason)>) -> Result<(), (Kind, Reason)>;

/// Whether both checkers took a token.
fn agree<T, M>(
    kinds: &mut Vec<&'static str>,
    got: Result<T, Refused>,
    want: Result<M, (Kind, Reason)>,
    alter: Alter<'_>,
) -> Option<(T, M)> {
    let verdict = verdict(&got, alter);
    let model = want.as_ref().map(|_| ()).map_err(|refused| *refused);
    assert_eq!(verdict, model, "the library, then the model");
    if let Err((_, reason)) = verdict {
        kinds.push(reason_kind(reason));
    }
    Some((got.ok()?, want.ok()?))
}

fn text(octets: &[u8]) -> String {
    base64url(octets)
}

/// Runs the checks, and returns the kinds reached.
fn run(data: &[u8], alter: Alter<'_>) -> Vec<&'static str> {
    // Nobody else counts meanwhile.
    let _alone = counted();
    let mut head = [0; HEAD];
    let len = data.len().min(HEAD);
    head[..len].copy_from_slice(&data[..len]);
    let world = World::of(&head);
    let ([access_text, workload_text, proof_text], changed) = tokens(&head, &data[len..]);
    let (bound, bind) = bind(head[4] >> 4 & 3);
    let mut kinds = Vec::new();

    let (checker, now) = (world.checker(), world.date());

    // An access token and a WIT, each on its own.
    let got = cost(Kind::Access, access_text.len(), || {
        checker.access_token(&access_text, now)
    });
    let want = access(&world, &access_text).map_err(|reason| (Kind::Access, reason));
    let person = agree(&mut kinds, got, want, alter).map(|(checked, said)| {
        same_person(&checked, &said, &access_text);
        kinds.push("access");
        Taken {
            text: &access_text,
            said,
            checked,
        }
    });
    let got = cost(Kind::Workload, workload_text.len(), || {
        checker.workload_token(&workload_text, now)
    });
    let want = workload(&world, &workload_text).map_err(|reason| (Kind::Workload, reason));
    let wit = agree(&mut kinds, got, want, alter).map(|(checked, (said, key))| {
        same_program(&checked, &said, &workload_text);
        kinds.push("workload");
        Taken {
            text: &workload_text,
            said,
            checked: (checked, key),
        }
    });
    // An octet that was changed after the signature, anywhere.
    let mut one_changed = |changed: bool, taken: bool| {
        if changed {
            assert!(!taken, "a token with an octet changed is taken");
            kinds.push("changed");
        }
    };
    one_changed(changed[0], person.is_some());
    one_changed(changed[1], wit.is_some());
    // No token is one of another kind.
    if person.is_some() {
        assert!(checker.workload_token(&access_text, now).is_err());
    }
    if wit.is_some() {
        assert!(checker.access_token(&workload_text, now).is_err());
    }

    let Some(wit) = wit else { return kinds };
    let person = person.filter(|_| head[4] & 1 == 0);
    let shown = person.as_ref().map(|person| &person.checked);
    let (request, mut forgotten) = request(bind, world.asked);
    let got = cost(Kind::Proof, proof_text.len(), || {
        checker.proof(
            &proof_text,
            &wit.checked.0,
            shown,
            &request,
            &forgotten,
            now,
        )
    });
    let want = proof(&world, &proof_text, &wit, person.as_ref(), &bound);
    let proven = agree(&mut kinds, got, want, alter);
    if changed[2] {
        assert!(proven.is_none(), "a proof with an octet changed is taken");
        kinds.push("changed");
    }
    let later = world.later(&head);
    let mut later_forgot = 0;
    if let Some((proven, said)) = proven {
        kinds.push(if person.is_some() { "proof" } else { "alone" });
        assert_eq!(text(proven.id().octets()), get(&said, "jti"));
        assert_eq!(
            text(proven.key().octets()),
            text(wit.checked.0.key().octets())
        );
        assert!(checker.access_token(&proof_text, now).is_err());
        assert!(checker.workload_token(&proof_text, now).is_err());
        // How long the manager remembers it: at most 180 seconds, and then no
        // clock takes it again.
        let until = proven.remember_until();
        let (date, _) = world.now.expect("there is a date");
        assert_eq!(u128::from(until), number(&said, "exp") + 60);
        assert!(until <= date + 180, "{until} is far from {date}");
        let again = |forgotten: &Forgotten, date, uncertainty| {
            let then = Now::new(date, uncertainty);
            let again = checker.proof(
                &proof_text,
                &wit.checked.0,
                shown,
                &request,
                forgotten,
                then,
            );
            again.is_ok()
        };
        for uncertainty in [0, 60] {
            let taken = again(&forgotten, until, uncertainty);
            assert!(!taken, "a proof is taken after its time");
        }
        // Once it is forgotten no date takes it, this one again included.
        let mut without = forgotten.clone();
        without.forget(&proven);
        for date in [date, until - 1, until - 60, until - 120] {
            let taken = again(&without, date, 60);
            assert!(!taken, "a forgotten proof is taken");
        }
        if head[8] & 32 != 0 {
            forgotten = without;
            later_forgot = until;
        }
    }

    // A later look at the tokens that were taken, perhaps by another checker.
    let later = World {
        forgot: later_forgot,
        ..later
    };
    let (checker, now) = (later.checker(), later.date());
    if let Some(person) = &person {
        let got = checker.access_token_holds(&person.checked, now);
        let want = holds(&later, &person.said).map_err(|reason| (Kind::Access, reason));
        agree(&mut kinds, got, want, alter);
    }
    let got = checker.workload_token_holds(&wit.checked.0, now);
    let want = holds(&later, &wit.said).map_err(|reason| (Kind::Workload, reason));
    agree(&mut kinds, got, want, alter);
    let got = checker.proof(
        &proof_text,
        &wit.checked.0,
        shown,
        &request,
        &forgotten,
        now,
    );
    let want = proof(&later, &proof_text, &wit, person.as_ref(), &bound);
    let remembered = World {
        forgot: 0,
        ..later.clone()
    };
    if want.is_err() && proof(&remembered, &proof_text, &wit, person.as_ref(), &bound).is_ok() {
        kinds.push("forgotten");
    }
    let again = agree(&mut kinds, got, want, alter).is_some();
    kinds.push(if again { "again" } else { "not-again" });
    kinds
}

/// What the library gives of an access token is what it says.
fn same_person(checked: &aspis_token::AccessToken, said: &Said, token: &[u8]) {
    let login = match checked.login() {
        aspis_token::Login::Passphrase => "passphrase",
        _ => "another",
    };
    for (path, value) in [
        ("sub", checked.person().to_string()),
        ("client_id", checked.program().to_string()),
        ("scope", checked.scopes().as_str().into()),
        ("acr", login.into()),
        ("auth_time", checked.authenticated().to_string()),
        ("exp", checked.end().to_string()),
        ("jti", text(checked.id().octets())),
        ("cnf.jkt", text(checked.key().octets())),
    ] {
        assert_eq!(value, get(said, path), "{path}");
    }
    assert_eq!(text(checked.hash().octets()), hash(token));
}

/// What the library gives of a WIT is what it says.
fn same_program(checked: &aspis_token::WorkloadToken, said: &Said, token: &[u8]) {
    for (path, value) in [
        ("sub", checked.program().to_string()),
        ("exp", checked.end().to_string()),
        ("jti", text(checked.id().octets())),
    ] {
        assert_eq!(value, get(said, path), "{path}");
    }
    let name = thumbprint(get(said, "cnf.jwk.pub"));
    assert_eq!(text(checked.key().octets()), name);
    assert_eq!(text(checked.hash().octets()), hash(token));
}

/// `token-check`: who looks at which tokens.
pub fn check(data: &[u8]) {
    run(data, &|got| got);
}

/// The kinds an input reaches in `token-check`.
pub fn check_kinds(data: &[u8]) -> Vec<&'static str> {
    let mut kinds = run(data, &|got| got);
    kinds.sort_unstable();
    kinds.dedup();
    kinds
}

/// Runs an input with the library's verdicts changed by `alter`, so
/// `tests/oracles.rs` can show that the model catches a broken checker.
pub fn judge_broken(data: &[u8], alter: Alter<'_>) {
    run(data, alter);
}

/// `token-check`'s generated seeds: the good bind; each way to look at it;
/// each edit alone; the crate's committed tokens, signed again with the
/// stand-in, each beside the good others; the edges of each token's time; and
/// an octet changed in each part of each token.
pub fn check_seeds() -> Vec<(String, Vec<u8>)> {
    let mut out: Vec<(String, Vec<u8>)> = Vec::new();
    let mut add = |name: String, head: [u8; HEAD], rest: &[u8]| {
        out.push((name, [&head[..], rest].concat()));
    };
    let with = |changes: &[(usize, u8)]| {
        let mut head = [0; HEAD];
        for (at, value) in changes {
            head[*at] = *value;
        }
        head
    };
    add("good".into(), with(&[]), &[]);
    for bits in [1, 2, 4, 8, 12, 16, 32, 48, 64, 128] {
        add(format!("look-{bits}"), with(&[(4, bits)]), &[]);
    }
    // Everything that a manager may be asked, each with its own proof.
    for asked in 1..8u8 {
        let head = with(&[(0, 1), (4, asked >> 2 << 7), (5, asked << 6)]);
        add(format!("asked-{asked}"), head, &[]);
        let line = format!(
            "\n\n\n\n\n{}",
            GOOD[5].replace("$R0", &format!("$R{asked}"))
        );
        let head = with(&[(4, asked >> 2 << 7), (5, asked << 6)]);
        add(format!("asked-right-{asked}"), head, line.as_bytes());
    }
    for uncertainty in [5, 6, 60, 61, 255] {
        let name = format!("uncertain-{uncertainty}");
        add(name, with(&[(3, uncertainty)]), &[]);
    }
    for by in [1, 4, 16, 63] {
        add(format!("signed-by-{by}"), with(&[(5, by)]), &[]);
    }
    for bits in 1..32 {
        add(format!("later-{bits}"), with(&[(8, bits)]), &[]);
    }
    // The proof is forgotten, and the date is the same, later, or has stepped
    // back past the proof's end.
    for (name, seconds, bits) in [
        ("same", 0, 32),
        ("later", 64, 32),
        ("back", 30, 96),
        ("remembered-back", 30, 64),
        ("back-before-all", 300, 96),
    ] {
        let [high, low] = i16::to_be_bytes(seconds);
        let at = with(&[(2, 50), (6, high), (7, low), (8, bits)]);
        add(format!("forgotten-{name}"), at, &[]);
    }
    // The first look at each edge, and the later one. The proof ends after
    // 60 seconds, the access token after 600, the WIT after 3,600.
    let edges = [60, 600, 3_600].map(|end| [end + 4, end + 5, end + 59, end + 60]);
    for seconds in edges.concat() {
        let [high, low] = i16::to_be_bytes(seconds);
        let at = with(&[(1, high), (2, low)]);
        add(format!("at-{seconds}"), at, &[]);
        let at = with(&[(6, high), (7, low), (8, 16)]);
        add(format!("later-at-{seconds}"), at, &[]);
    }
    for seconds in [-5i16, -6, -60, -61] {
        let [high, low] = seconds.to_be_bytes();
        for uncertainty in [0, 60] {
            let at = with(&[(1, high), (2, low), (3, uncertainty)]);
            add(format!("before{seconds}-{uncertainty}"), at, &[]);
        }
    }
    let edits = with(&[(0, 1)]);
    for (which, (.., to)) in EDITS.iter().enumerate() {
        let count = match to {
            To::Texts(texts) => texts.len(),
            To::Date => NEAR.len() + 3,
        };
        for value in 0..count {
            let pair = [which as u8, value as u8];
            add(format!("edit-{which}-{value}"), edits, &pair);
        }
    }
    // A life of just the longest, that starts later, for both tokens.
    add("starts-later".into(), edits, &[8, 4, 16, 4]);
    // A program alone, whose proof has no `oth`.
    let alone = with(&[(0, 1), (4, 1)]);
    add("alone".into(), alone, &[EDITS.len() as u8 - 1, 0]);

    let flips = with(&[(0, 2)]);
    for token in 0..3u8 {
        for at in [0u16, 90, 200, 2_000, 5_000, 65_535] {
            for how in [1, 0x20, 0x80] {
                let [high, low] = at.to_be_bytes();
                let name = format!("change-{token}-{at}-{how}");
                add(name, flips, &[token, high, low, how]);
            }
        }
    }

    // The committed tokens' hashes and keys in short.
    let all = committed();
    let whole = |of| all.iter().find(|(name, ..)| name == of).map(|(.., t)| t);
    let short = |text: Vec<u8>| {
        let mut text = String::from_utf8(text).unwrap_or_default();
        for (whole, short) in [
            (hash(whole("access").expect("it").as_bytes()), "$H"),
            (hash(whole("workload").expect("it").as_bytes()), "$W"),
            (requests()[0].clone(), "$R0"),
        ] {
            text = text.replace(&whole, short);
        }
        for (i, key) in KEYS.iter().enumerate() {
            text = text.replace(&key.text, &format!("$P{i}"));
            text = text.replace(&key.name, &format!("$K{i}"));
        }
        text.into_bytes()
    };
    for (name, of, text) in &all {
        let Some(parts) = token_model::split(text.as_bytes()) else {
            continue;
        };
        let before = match of {
            Kind::Access => "",
            Kind::Workload => "\n\n",
            Kind::Proof => "\n\n\n\n",
        };
        let lines = [
            before.as_bytes(),
            &short(parts.header),
            b"\n",
            &short(parts.claims),
        ];
        add(format!("token-{name}"), with(&[]), &lines.concat());
    }
    // Each token too long, of another type, and by another algorithm.
    for (i, header) in GOOD.iter().step_by(2).enumerate() {
        let before = "\n".repeat(2 * i);
        let long = format!("{before}\n{}", "x".repeat(9_000));
        add(format!("too-long-{i}"), with(&[]), long.as_bytes());
        for (name, from, to) in [
            ("type", "\"typ\":\"", "\"typ\":\"x"),
            ("algorithm", "\"alg\":\"", "\"alg\":\"x"),
        ] {
            let line = format!("{before}{}", header.replace(from, to));
            add(format!("{name}-{i}"), with(&[]), line.as_bytes());
        }
    }
    out
}
