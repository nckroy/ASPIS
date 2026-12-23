// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Step 6: the realm's certificates and its first revocation list (CRL),
//! and step 8: the founding node's certificate. Each has its dates from the
//! clock at that moment, and each signature is verified before the next step.

use alloc::boxed::Box;

use aspis_crypto::composite::CompositeSignature;
use aspis_x509::{
    Certificate, Crl, EnterpriseNumber, RealmDomain, Request, Role, Serial, TrustAnchor,
    issue::{Signable, Unsigned},
};

use super::{
    cx::Cx,
    end::{Awaited, Service, Stop},
    keys::{Made, draw},
    save::Erased,
};
use crate::{
    certificates::{Error, Keys, Realm},
    questions::Purpose,
    world::{Digest, KeyError, KeyService, Point, RootError, RootKey, SignError, Signature, World},
};

/// What the root and the two certificate authorities (CAs) signed.
pub(super) struct Signed {
    pub realm: Realm,
    pub anchor: TrustAnchor,
    pub root: Certificate,
    pub rpc_ca: Certificate,
    pub https_ca: Certificate,
    pub tree: Certificate,
    pub crl: Crl,
    pub rpc_request: Request,
    pub https_request: Request,
}

fn bad(error: impl Into<Error>) -> Stop {
    Stop::Certificate(error.into())
}

/// Step 6.
pub(super) fn sign<W: World>(
    cx: &mut Cx<'_, W>,
    domain: &RealmDomain,
    number: EnterpriseNumber,
    made: &Made,
    keys: Keys,
) -> Result<Signed, Stop> {
    let realm =
        Realm::new(domain.clone(), &made.ids.realm, number, keys).map_err(Stop::Certificate)?;
    let mut serials = [const { None }; 4];
    for (serial, random) in serials.iter_mut().zip(draw::<W, { Serial::LEN }, 4>(cx)?) {
        *serial = Some(Serial::from_random(&random).map_err(bad)?);
    }
    let [Some(first), Some(second), Some(third), Some(fourth)] = serials else {
        return Err(Stop::Zeros);
    };

    let now = cx.unix_time()?;
    let root = realm.root(first, now).map_err(Stop::Certificate)?;
    let root = by_root(cx, &root)?;
    let anchor = realm.anchor(&root).map_err(Stop::Certificate)?;

    let mut request = |role, purpose, key| {
        let request = realm.request(role).map_err(Stop::Certificate)?;
        by_ca(cx, purpose, key, &request)
    };
    let rpc_request = request(Role::RpcCa, Purpose::RPC_CA, &made.stored.rpc_ca)?;
    let https_request = request(Role::HttpsCa, Purpose::HTTPS_CA, &made.stored.https_ca)?;

    let mut ca = |role, request: &Request, serial| {
        let now = cx.unix_time()?;
        // From the request's octets, as the root of a later realm will get
        // them (ADR 0029).
        let unsigned = realm.ca(role, request.as_der(), &anchor, serial, now);
        by_root(cx, &unsigned.map_err(Stop::Certificate)?)
    };
    let rpc_ca = ca(Role::RpcCa, &rpc_request, second)?;
    let https_ca = ca(Role::HttpsCa, &https_request, third)?;

    let now = cx.unix_time()?;
    let tree = realm
        .tree(&anchor, fourth, now)
        .map_err(Stop::Certificate)?;
    let tree = by_root(cx, &tree)?;
    let now = cx.unix_time()?;
    let crl = realm.crl(&anchor, 1, &[], now).map_err(Stop::Certificate)?;
    let crl = by_root(cx, &crl)?;
    Ok(Signed {
        realm,
        anchor,
        root,
        rpc_ca,
        https_ca,
        tree,
        crl,
        rpc_request,
        https_request,
    })
}

/// Has the root key sign.
pub(super) fn by_root<W: World, T: Signable>(
    cx: &mut Cx<'_, W>,
    unsigned: &Unsigned<T>,
) -> Result<T, Stop> {
    let digest: Digest = unsigned.prehash();
    let until = cx.until(cx.limits.call)?;
    let signature = cx.wait(Point::Keys, until, |cx| {
        let signature = cx.call_before(Service::Keys, until, |w, until| {
            RootKey::sign(w, &digest, until)
        })?;
        match signature {
            Ok(signature) => Ok(Some(signature)),
            Err(RootError::NotNow(_)) => Ok(None),
            Err(error) => Err(Stop::Root(error)),
        }
    })?;
    finish(unsigned, signature)
}

/// Has a CA's key sign.
fn by_ca<W: World, T: Signable>(
    cx: &mut Cx<'_, W>,
    purpose: Purpose,
    key: &aspis_object_id::ObjectId,
    unsigned: &Unsigned<T>,
) -> Result<T, Stop> {
    let digest: Digest = unsigned.prehash();
    let until = cx.until(cx.limits.call)?;
    let signature = cx.wait(Point::Keys, until, |cx| {
        let signature = cx.call_before(Service::Keys, until, |w, until| {
            KeyService::sign(w, purpose, key, &digest, until)
        })?;
        match signature {
            Ok(signature) => Ok(Some(signature)),
            Err(SignError::NotNow(_)) => Ok(None),
            Err(error) => Err(Stop::Sign(error)),
        }
    })?;
    finish(unsigned, signature)
}

/// Verifies the signature, and gives what was signed.
fn finish<T: Signable>(
    unsigned: &Unsigned<T>,
    signature: Option<Box<Signature>>,
) -> Result<T, Stop> {
    let signature = signature.ok_or(Stop::Late(Awaited::Change))?;
    let signature =
        CompositeSignature::from_bytes(&*signature).map_err(|_| Stop::Certificate(Error::Key))?;
    unsigned.finish(&signature).map_err(bad)
}

/// Step 8. **It binds the node's identity to the realm's name for good,** so
/// it comes after everything that can go wrong before the commit. The key
/// service refuses it beside a root key, whose end `erased` proves. **The same
/// write gives the node the root key's emergency key,** which `erased` names.
/// If the key service has lost it, the node is bound to nothing.
pub(super) fn node<W: World>(
    cx: &mut Cx<'_, W>,
    signed: &Signed,
    domain: &RealmDomain,
    erased: &Erased,
) -> Result<Certificate, Stop> {
    let until = cx.until(cx.limits.call)?;
    let made = cx.wait(Point::Keys, until, |cx| {
        let date = cx.date()?;
        let certificate = cx.call_before(Service::Keys, until, |w, until| {
            w.certify_node(domain, date, Some(erased.emergency()), until)
        })?;
        match certificate {
            Ok(certificate) => Ok(Some(certificate)),
            // The next call says what became of an unfinished one.
            Err(KeyError::NotNow(_) | KeyError::NoSpare | KeyError::Unfinished) => Ok(None),
            Err(KeyError::NoEmergency) => Err(Stop::NoEmergency),
            Err(error) => Err(Stop::Keys(error)),
        }
    })?;
    let certificate = made.ok_or(Stop::Late(Awaited::Change))?;
    let certificate = Certificate::decode(&certificate).map_err(Error::Request);
    let certificate = certificate.map_err(Stop::Certificate)?;
    let now = cx.unix_time()?;
    let checked = signed.realm.check_node(&certificate, now);
    checked.map_err(Stop::Certificate)?;
    Ok(certificate)
}
