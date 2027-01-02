// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Tokens for a bind (ADR 0099; C39a), until there is a provider
//! that issues them and a service that holds a program's key. One signer has
//! both keys here: the realm's for tokens, and a program's own.
//!
//! **Both are committed ones,** like all of the library's, so what they sign
//! says nothing about anybody ([`crate::MARKER`]).

use alloc::{string::String, vec::Vec};

use aspis_crypto::{
    composite::{CompositeSigningKey, RANDOMNESS_LEN},
    hash::sha3_256,
};
use aspis_object_id::ObjectId;
use aspis_token::{
    AccessSpec, Login, ProofSpec, Request, Scopes, Thumbprint, Token, TokenHash, TokenId, Unsigned,
    WorkloadSpec,
};
use aspis_tree::{
    Key,
    key::TokenSlot,
    record::{Entry, TokenKey},
};
use aspis_x509::{Identity, RealmDomain};
use idl_rt::view::{Bytes, Unknown};

use crate::{
    papers::{DOMAIN, Failed, key, need},
    realm::{Change, record},
};

/// How long the realm's tokens hold, in seconds.
const LIFE: u64 = 3_600;
/// How long a proof does.
const PROOF_LIFE: u64 = 60;

/// What a person's access token lets a program do for the person: all of the
/// test's interface, and to be told of an object. **Without the second a token
/// is good for no bind,** because the policy that holds tokens to their scopes
/// holds that question to them too.
pub const SCOPES: [&str; 2] = ["aspis.catalog/1/discover", "org.example.shelf/1/*"];

/// This fragment of the schema, which says of the test's boxes and what is in
/// them that somebody may be told of them. `aspis.pdp/1`'s has the list of all
/// types for that, and no test's is among them. A fragment without the list
/// stays as it is.
pub fn discoverable(fragment: &str) -> String {
    let all = "resource: [aspis::ca, aspis::directory,";
    let more =
        "resource: [aspis::ca, org::example::box, org::example::box::item, aspis::directory,";
    fragment.replace(all, more)
}

/// The realm's record of the provider's key.
pub(crate) fn token_key() -> Result<Change, Failed> {
    let signer = Signer::committed(DOMAIN).ok_or(Failed("the keys"))?;
    let key = signer.provider_key();
    let slot = TokenSlot::new(1).ok_or(Failed("a key's slot"))?;
    let entry = Entry::TokenKey(TokenKey {
        slot: 1,
        key: Bytes::from(&key[..]),
        unknown_: Unknown::default(),
    });
    record(Key::TokenKey(slot).path(), &entry)
}

/// The keys of one program and of the realm's provider.
#[derive(Debug)]
pub struct Signer {
    provider: CompositeSigningKey,
    program: CompositeSigningKey,
    realm: RealmDomain,
    /// How many tokens it has made, so that each has a name of its own.
    made: u64,
    /// What a person's token lets the program do.
    scopes: &'static [&'static str],
}

impl Signer {
    /// The committed ones, for a realm with this domain. None if the file with
    /// the keys isn't as it was.
    pub fn committed(domain: &str) -> Option<Self> {
        Some(Self {
            provider: key("spare")?,
            program: key("workload")?,
            realm: RealmDomain::parse(domain).ok()?,
            made: 0,
            scopes: &SCOPES,
        })
    }

    /// The same, whose tokens for people have these scopes and not [`SCOPES`].
    #[must_use]
    pub const fn with_scopes(mut self, scopes: &'static [&'static str]) -> Self {
        self.scopes = scopes;
        self
    }

    /// The octets of the key that the realm's tree has for tokens.
    pub fn provider_key(&self) -> Vec<u8> {
        self.provider.verifying_key().to_bytes().to_vec()
    }

    /// Counts from here. A manager may still remember the proofs of an earlier
    /// run, and takes no name twice.
    pub const fn count_from(&mut self, count: u64) {
        self.made = count;
    }

    fn name(&mut self) -> TokenId {
        self.made += 1;
        let hash = sha3_256(&self.made.to_be_bytes());
        let mut name = [0; 16];
        for (to, octet) in name.iter_mut().zip(hash) {
            *to = octet;
        }
        TokenId::from_random(name)
    }

    /// The token that says which program holds the program's key, issued at
    /// this date.
    pub fn workload(&mut self, program: ObjectId, now: u64) -> Result<String, Failed> {
        let id = self.name();
        let spec = WorkloadSpec {
            program: &Identity::new(self.realm.clone(), program),
            key: self.program.verifying_key(),
            issued: now,
            life: LIFE,
            id,
        };
        let unsigned = spec.unsigned(self.provider.verifying_key());
        let token = sign(need("a workload token", unsigned)?, &self.provider)?;
        Ok(token.into_string())
    }

    /// The token that says that a person uses the program.
    pub fn access(
        &mut self,
        person: ObjectId,
        program: ObjectId,
        now: u64,
        life: u64,
    ) -> Result<String, Failed> {
        let id = self.name();
        let spec = AccessSpec {
            realm: &self.realm,
            person,
            program,
            key: Thumbprint::of(self.program.verifying_key()),
            scopes: &need("scopes", Scopes::new(self.scopes.iter().copied()))?,
            login: Login::Passphrase,
            authenticated: now,
            issued: now,
            life,
            id,
        };
        let unsigned = spec.unsigned(self.provider.verifying_key());
        let token = sign(need("an access token", unsigned)?, &self.provider)?;
        Ok(token.into_string())
    }

    /// The program's proof for one request, which goes with these tokens.
    pub fn proof(
        &mut self,
        request: &Request,
        workload: &str,
        access: Option<&str>,
        now: u64,
    ) -> Result<String, Failed> {
        let id = self.name();
        let spec = ProofSpec {
            request,
            workload_token: TokenHash::of(workload.as_bytes()),
            access_token: access.map(|text| TokenHash::of(text.as_bytes())),
            issued: now,
            life: PROOF_LIFE,
            id,
        };
        let unsigned = spec.unsigned(self.program.verifying_key());
        let token = sign(need("a proof", unsigned)?, &self.program)?;
        Ok(token.into_string())
    }
}

/// A program with its tokens, for `aspis-session`'s binder.
#[cfg(feature = "prover")]
#[derive(Debug)]
pub struct Program {
    signer: Signer,
    /// The date, in seconds since 1970, for the next proof.
    pub now: u64,
    workload: String,
    access: Option<String>,
    proof: String,
}

#[cfg(feature = "prover")]
impl Program {
    /// With new tokens for this program, and for the person who uses it, if
    /// somebody does.
    pub fn new(
        mut signer: Signer,
        program: ObjectId,
        person: Option<ObjectId>,
        now: u64,
        life: u64,
    ) -> Result<Self, Failed> {
        let workload = signer.workload(program, now)?;
        let access = person.map(|person| signer.access(person, program, now, life));
        Ok(Self {
            workload,
            access: access.transpose()?,
            proof: String::new(),
            signer,
            now,
        })
    }

    fn prove(&mut self, ask: &aspis_session::shown::Ask<'_>) -> Option<String> {
        use aspis_session::shown::Purpose;

        // The test binds nothing whose object isn't named.
        let object = ObjectId::from_octets(ask.object?);
        let meta = ask.interface;
        let interface = ObjectId::from_octets(meta.id);
        let bind = aspis_token::Bind::new(object, interface, meta.major, 0)?;
        let word = aspis_token::Word::from_random(*ask.word);
        let request = match ask.purpose {
            Purpose::Bind { groups, label } => {
                let groups: Option<Vec<&str>> =
                    groups.map(|all| all.iter().map(|group| &**group).collect());
                Request::bind(bind, word, groups.as_deref(), label)?
            }
            Purpose::Renew { session } => Request::renew(bind, word, session),
        };
        let access = self.access.as_deref();
        self.signer
            .proof(&request, &self.workload, access, self.now)
            .ok()
    }
}

#[cfg(feature = "prover")]
impl aspis_session::Prover for Program {
    fn show(
        &mut self,
        ask: &aspis_session::shown::Ask<'_>,
    ) -> Option<aspis_session::shown::Shown<'_>> {
        self.proof = self.prove(ask)?;
        Some(aspis_session::shown::Shown {
            access: self.access.as_deref(),
            wit: &self.workload,
            proof: &self.proof,
        })
    }
}

fn sign(unsigned: Unsigned, by: &CompositeSigningKey) -> Result<Token, Failed> {
    let random = [7; RANDOMNESS_LEN];
    let signature = by.sign_prehashed(&unsigned.prehash(), b"", &random);
    need("a token", unsigned.finish(&need("a signature", signature)?))
}
