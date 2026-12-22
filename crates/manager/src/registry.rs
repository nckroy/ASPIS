// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! `aspis.base/1`: what an object is, and which interfaces it serves (ADR
//! 0014, rule 5; ADR 0079, rules 1 and 2).
//!
//! A manager says what it knows of an object in one place, [`Presents`].
//! [`Base`] answers `describe` and `supports` from that, so the two never
//! contradict each other.

use core::marker::PhantomData;

use aspis_call::session::Object;
use aspis_interfaces::aspis::base::v1::{
    Server, errors,
    methods::{describe, supports},
    types::{InterfaceVersion, ObjectInfo},
};
use aspis_object_id::ObjectId;
use idl_rt::{
    channel::{Ctx, Fail},
    rpc::v1::errors::{Error as RpcError, detail},
    view::{Bytes, Seq, Unknown},
};

/// An object's type, and its attributes, which only the type explains.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Type<'a> {
    pub id: [u8; 32],
    /// The attributes, encoded as the type's struct (ADR 0067, rule 3): at
    /// most [`MAX_ATTRIBUTES`](aspis_interfaces::aspis::base::v1::consts::MAX_ATTRIBUTES)
    /// octets.
    pub attributes: Option<&'a [u8]>,
}

/// What a manager says of an object. Its class isn't here: the ID has it.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Info<'a> {
    pub object: [u8; 32],
    pub ty: Option<Type<'a>>,
    pub publisher: Option<[u8; 32]>,
    pub catalog_entry: Option<[u8; 32]>,
    /// The interfaces it serves, each major once, with the highest minor: at
    /// most [`MAX_INTERFACES`](aspis_interfaces::aspis::base::v1::consts::MAX_INTERFACES).
    /// A manager that serves more, or longer attributes, has its `describe`
    /// answered with `internal`.
    pub interfaces: &'a [InterfaceVersion],
}

/// A manager's objects.
pub trait Presents {
    /// What the object of a session is. None when there is no such object any
    /// more, or when it has no ID: an object reached only by a capability
    /// isn't described (ADR 0050, rule 7).
    fn info(&self, object: &Object) -> Option<Info<'_>>;
}

impl<P: Presents + ?Sized> Presents for &P {
    fn info(&self, object: &Object) -> Option<Info<'_>> {
        (**self).info(object)
    }
}

/// A server of `aspis.base/1` for one request: the manager's objects, and
/// the object that the request's session is on. `C` is the server's
/// capability address, of which it uses none.
#[derive(Debug)]
pub struct Base<P, C> {
    presents: P,
    object: Object,
    cap: PhantomData<fn() -> C>,
}

impl<P: Presents, C> Base<P, C> {
    pub fn new(presents: P, object: Object) -> Self {
        Base {
            presents,
            object,
            cap: PhantomData,
        }
    }

    fn info(&self) -> Result<Info<'_>, Fail<'_, errors::Error<'_>>> {
        self.presents.info(&self.object).ok_or_else(|| {
            Fail::rpc(RpcError::NoSuchObject(detail::NoSuchObject {
                unknown_: Unknown::default(),
            }))
        })
    }
}

impl<P: Presents, C: Clone + 'static> Server for Base<P, C> {
    type Cap = C;

    fn describe<'a>(
        &'a mut self,
        _: &Ctx<'a, C>,
        _: describe::Request<'a>,
    ) -> Result<describe::Reply<'a>, Fail<'a, errors::Error<'a>>> {
        let i = self.info()?;
        let attributes = i.ty.and_then(|t| t.attributes);
        Ok(describe::Reply {
            info: ObjectInfo {
                object: i.object,
                class: ObjectId::from_octets(i.object).class().0,
                r#type: i.ty.map(|t| t.id),
                publisher: i.publisher,
                catalog_entry: i.catalog_entry,
                interfaces: Seq::Slice(i.interfaces),
                attributes: attributes.map(Bytes::Borrowed),
                unknown_: Unknown::default(),
            },
            unknown_: Unknown::default(),
        })
    }

    fn supports<'a>(
        &'a mut self,
        _: &Ctx<'a, C>,
        req: supports::Request<'a>,
    ) -> Result<supports::Reply<'a>, Fail<'a, errors::Error<'a>>> {
        let q = req.req;
        let served = self.info()?.interfaces.iter();
        let served = served.filter(|v| v.interface == q.interface && v.major == q.major);
        let highest = served.map(|v| v.highest_minor).max();
        Ok(supports::Reply {
            minor: highest.filter(|m| *m >= q.min_minor),
            unknown_: Unknown::default(),
        })
    }
}
