// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The tokens that a login gives: `renew` and `renew_program` of
//! `aspis.login/1` (ADR 0099, rules 21 and 22).
//!
//! **No token without a date, and none for somebody who isn't active.** The
//! provider looks at the tree when it is asked, and again when the signature
//! is there. A token that is refused then is cleared as any other.
//!
//! **And none while the date went back** and the realm has no other key yet
//! (`replace`).

use alloc::string::String;

use aspis_crypto::{
    Zeroizing,
    composite::{CompositeSignature, CompositeVerifyingKey},
};
use aspis_interfaces::aspis::login::v1::types::{Ending, WaitsFor};
use aspis_object_id::ObjectId;
use aspis_policy::records::{At, read};
use aspis_token::{
    AccessSpec, Login as Proof, Scopes, Thumbprint, TokenId, Unsigned, WorkloadSpec, WriteError,
};
use aspis_tree::{
    key::{Key, TokenSlot},
    record::Entry,
};
use aspis_x509::{Identity, RealmDomain};

use crate::{
    login::Refused,
    logins::Login,
    look,
    numbers::{ACCESS_S, LOGIN_S, PROGRAM_S, SECOND},
    outside::{NoAnswer, NotSigned, Note, Outside, Trouble},
    service::{CALL_LIMIT, Caller, NotReady, Provider},
};

/// A token. It prints nothing of itself, and clears itself.
#[derive(Clone, PartialEq, Eq)]
pub struct Token {
    /// Its text.
    pub text: Zeroizing<String>,
    /// From then on nobody takes it, in seconds since 1970.
    pub ends: i64,
}

impl core::fmt::Debug for Token {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Token(.., {})", self.ends)
    }
}

/// What a token rests on.
struct Asked {
    login: Login,
    /// The realm's domain name, which issues its tokens.
    realm: RealmDomain,
    /// The program's principal.
    program: ObjectId,
    /// The date.
    issued: u64,
    /// Seconds since the passphrase was typed.
    typed_ago: u64,
}

impl<O: Outside> Provider<O> {
    /// `renew`: an access token for the person who is logged in, bound to
    /// `key`, the caller's public key, and good for `scopes` at the most, which
    /// have to cover [`DISCOVER`](aspis_token::DISCOVER).
    pub fn renew(
        &mut self,
        caller: &Caller,
        login: u64,
        key: &[u8],
        scopes: &str,
    ) -> Result<Token, Refused> {
        let asked = self.asked(caller, login)?;
        let scopes = Scopes::new(scopes.split(' ')).map_err(|_| Refused::BadScopes)?;
        // Such a token would be good for no bind. **Nothing is added to what was
        // asked for:** a token never says more than that.
        if !scopes.may_discover() {
            return Err(Refused::BadScopes);
        }
        let key = self.key(key)?;
        // No token outlives the login that it comes from.
        let life = ACCESS_S.min(LOGIN_S.saturating_sub(asked.typed_ago));
        if life == 0 {
            return Err(Refused::Ended(Ending::TOO_OLD));
        }
        let spec = AccessSpec {
            realm: &asked.realm,
            person: asked.login.person,
            program: asked.program,
            key: Thumbprint::of(&key),
            scopes: &scopes,
            login: Proof::Passphrase,
            authenticated: asked.issued.saturating_sub(asked.typed_ago),
            issued: asked.issued,
            life,
            id: self.token_id()?,
        };
        let text = self.signed(|signer| spec.unsigned(signer))?;
        self.still_holds(caller, &asked)?;
        Ok(token(text, asked.issued, life))
    }

    /// `renew_program`: the workload identity token of the program that asks,
    /// for `key`. **It names the principal of the caller's grant and no
    /// other.**
    pub fn renew_program(
        &mut self,
        caller: &Caller,
        login: u64,
        key: &[u8],
    ) -> Result<Token, Refused> {
        let asked = self.asked(caller, login)?;
        let key = self.key(key)?;
        let spec = WorkloadSpec {
            program: &Identity::new(asked.realm.clone(), asked.program),
            key: &key,
            issued: asked.issued,
            life: PROGRAM_S,
            id: self.token_id()?,
        };
        let text = self.signed(|signer| spec.unsigned(signer))?;
        self.still_holds(caller, &asked)?;
        Ok(token(text, asked.issued, PROGRAM_S))
    }

    /// Everything that both rest on but the key and the scopes.
    fn asked(&mut self, caller: &Caller, login: u64) -> Result<Asked, Refused> {
        self.is_not_restored_or_starting()?;
        let login = self.login(caller, login)?;
        let (realm, program) = self.program_of(caller)?;
        // Rounded so that no token makes a login younger than it is.
        let date = self.date().ok_or(Refused::NoDate)?;
        if self.needs_new_key() {
            // If it can't be stored now, the provider's own work does it.
            let _ = self.mark();
            return Err(Refused::NotNow(WaitsFor::KEYS));
        }
        let now = self.outside.now();
        let issued = u64::try_from(date).map_err(|_| Refused::NoDate)?;
        Ok(Asked {
            typed_ago: now.since(login.typed).div_ceil(SECOND),
            login,
            realm,
            program,
            issued,
        })
    }

    fn is_not_restored_or_starting(&mut self) -> Result<(), Refused> {
        if !self.serves() {
            return Err(NotReady::Start.into());
        }
        self.is_not_restored()
    }

    /// The realm's domain name, and the principal that the caller's grant
    /// stands for: a service in the tree that may act.
    fn program_of(&self, caller: &Caller) -> Result<(RealmDomain, ObjectId), Refused> {
        let row = self.programs.iter().find(|p| Some(p.role) == caller.role);
        let place = row.ok_or(Refused::NotAProgram)?.place;
        let tree = self.tree()?;
        let found = look::realm(tree.records).and_then(|(realm, domain)| {
            Ok((domain, look::service_at(tree.records, &realm, place)?))
        });
        let (domain, program) = found.map_err(|_| NotReady::Tree)?;
        Ok((domain, program.ok_or(Refused::NotAProgram)?))
    }

    /// The caller's key. The realm's own is nobody's.
    fn key(&self, key: &[u8]) -> Result<CompositeVerifyingKey, Refused> {
        let read = CompositeVerifyingKey::from_bytes(key).map_err(|_| Refused::BadKey)?;
        if self.is_token_key(key)? {
            return Err(Refused::BadKey);
        }
        Ok(read)
    }

    /// Whether the tree has this as one of the realm's keys for tokens.
    pub(crate) fn is_token_key(&self, key: &[u8]) -> Result<bool, NotReady> {
        let tree = self.tree()?;
        let mut found = false;
        for slot in TokenSlot::all() {
            let at = read(tree.records, &Key::TokenKey(slot)).map_err(|_| NotReady::Tree)?;
            if let At::Entry(Entry::TokenKey(record)) = at {
                found |= record.key.iter().eq(key);
            }
        }
        Ok(found)
    }

    fn token_id(&mut self) -> Result<TokenId, Refused> {
        Ok(TokenId::from_random(*self.random()?))
    }

    /// The token's text, signed with the realm's key for tokens. **A key that
    /// isn't in the tree makes no token:** nobody would take it.
    fn signed(
        &mut self,
        write: impl FnOnce(&CompositeVerifyingKey) -> Result<Unsigned, WriteError>,
    ) -> Result<Zeroizing<String>, Refused> {
        let until = self.outside.now().after(CALL_LIMIT);
        let octets = self.outside.token_key(until);
        let octets = octets.map_err(|NoAnswer| self.no_signature(Trouble::Keys))?;
        if !self.is_token_key(&octets)? {
            return Err(self.no_signature(Trouble::OtherKey));
        }
        let key = CompositeVerifyingKey::from_bytes(&octets);
        let key = key.map_err(|_| self.no_signature(Trouble::Keys))?;
        // What is in it was checked here. A date that no token can have is
        // left.
        let unsigned = write(&key).map_err(|_| Refused::NoDate)?;
        let signature = match self.outside.sign(&unsigned.prehash(), until) {
            Ok(signature) => signature,
            Err(NotSigned::Locked) => return Err(Refused::Restored),
            Err(NotSigned::NoAnswer) => return Err(self.no_signature(Trouble::Keys)),
        };
        // `finish` checks the signature, so a wrong one gives no token.
        CompositeSignature::from_bytes(&signature)
            .ok()
            .and_then(|signature| unsigned.finish(&signature).ok())
            .map(|token| Zeroizing::new(token.into_string()))
            .ok_or_else(|| self.no_signature(Trouble::Keys))
    }

    fn no_signature(&mut self, why: Trouble) -> Refused {
        self.outside.note(Note::Trouble(why));
        Refused::NotNow(WaitsFor::KEYS)
    }

    /// The signature took a while. Whether the person and the program may
    /// still act.
    fn still_holds(&mut self, caller: &Caller, asked: &Asked) -> Result<(), Refused> {
        self.login(caller, asked.login.number)?;
        self.program_of(caller)?;
        Ok(())
    }
}

fn token(text: Zeroizing<String>, issued: u64, life: u64) -> Token {
    Token {
        text,
        ends: i64::try_from(issued.saturating_add(life)).unwrap_or(i64::MAX),
    }
}
