// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! `aspis.policy/1` over the generated binding: each request becomes a call of
//! [`Service`], and each result a reply or an error of the interface.
//!
//! **Whether a session may call a method isn't asked here.** The call runtime
//! asks it before, by the groups that the session's bind granted. What is
//! asked here is who the caller is: `pass_on` is for a principal.

use std::{marker::PhantomData, time::Duration};

use aspis_interfaces::aspis::policy::v1::{
    Server, consts,
    errors::{Error, detail},
    methods,
    types::{Joined, u1::Date, u2},
};
use aspis_object_id::ObjectId;
use aspis_policy_load::growth;
use aspis_tree::{Hash, Path};
use idl_rt::{
    channel::{Ctx, Fail},
    rpc::v1::errors::{self as rpc, Error as RpcError},
    view::{Array, Seq, Str, Unknown},
};

use crate::{
    look::{hash_of, path_of},
    outside::Outside,
    refusal::{Refusal, Stop},
    service::Service,
};

/// The service for one call.
#[derive(Debug)]
pub struct Handler<'s, O, C> {
    service: &'s mut Service<O>,
    /// The principal that the session was bound for. **In M4 no session has
    /// one:** they come with C39.
    caller: Option<ObjectId>,
    cap: PhantomData<C>,
}

impl<'s, O, C> Handler<'s, O, C> {
    /// Answers for a caller.
    pub fn new(service: &'s mut Service<O>, caller: Option<ObjectId>) -> Self {
        let cap = PhantomData;
        Self {
            service,
            caller,
            cap,
        }
    }
}

type Answer<'a, T> = Result<T, Fail<'a, Error<'a>>>;

fn hash(of: &Hash) -> u2::Hash<'static> {
    Array(Seq::Owned(of.octets().to_vec()))
}

fn path(of: &Path) -> u2::Path<'static> {
    Array(Seq::Owned(of.octets().to_vec()))
}

/// The first methods that joined a group, and how many there are.
fn widened(all: Vec<growth::Joined>) -> (Seq<'static, Joined<'static>>, u32) {
    let count = u32::try_from(all.len()).unwrap_or(u32::MAX);
    let first = all.into_iter().take(consts::MAX_JOINED as usize);
    let first = first.map(|joined| Joined {
        method: Str::Owned(joined.method),
        group: Str::Owned(joined.group),
    });
    (Seq::Owned(first.collect()), count)
}

impl<O: Outside, C: Clone + 'static> Server for Handler<'_, O, C> {
    type Cap = C;

    fn check<'a>(
        &'a mut self,
        _: &Ctx<'a, C>,
        req: methods::check::Request<'a>,
    ) -> Answer<'a, methods::check::Reply<'a>> {
        let (widened, widened_all) = widened(self.service.check(&req.change)?);
        Ok(methods::check::Reply {
            widened,
            widened_all,
            unknown_: Unknown::default(),
        })
    }

    fn put_policy<'a>(
        &'a mut self,
        _: &Ctx<'a, C>,
        req: methods::put_policy::Request<'a>,
    ) -> Answer<'a, methods::put_policy::Reply<'a>> {
        Ok(methods::put_policy::Reply {
            epoch: self.service.put_policy(&req.policy)?.epoch,
            unknown_: Unknown::default(),
        })
    }

    fn remove_policy<'a>(
        &'a mut self,
        _: &Ctx<'a, C>,
        req: methods::remove_policy::Request<'a>,
    ) -> Answer<'a, methods::remove_policy::Reply<'a>> {
        Ok(methods::remove_policy::Reply {
            epoch: self.service.remove_policy(&req.policy)?.epoch,
            unknown_: Unknown::default(),
        })
    }

    fn put_template<'a>(
        &'a mut self,
        _: &Ctx<'a, C>,
        req: methods::put_template::Request<'a>,
    ) -> Answer<'a, methods::put_template::Reply<'a>> {
        let done = self.service.put_template(&req.template)?;
        Ok(methods::put_template::Reply {
            epoch: done.epoch,
            template: hash(&done.answer),
            unknown_: Unknown::default(),
        })
    }

    fn remove_template<'a>(
        &'a mut self,
        _: &Ctx<'a, C>,
        req: methods::remove_template::Request<'a>,
    ) -> Answer<'a, methods::remove_template::Reply<'a>> {
        let template = hash_of(&req.template)?;
        Ok(methods::remove_template::Reply {
            epoch: self.service.remove_template(&template)?.epoch,
            unknown_: Unknown::default(),
        })
    }

    fn put_fragment<'a>(
        &'a mut self,
        _: &Ctx<'a, C>,
        req: methods::put_fragment::Request<'a>,
    ) -> Answer<'a, methods::put_fragment::Reply<'a>> {
        let done = self.service.put_fragments(&req.fragments)?;
        let (widened, widened_all) = widened(done.answer);
        Ok(methods::put_fragment::Reply {
            epoch: done.epoch,
            widened,
            widened_all,
            unknown_: Unknown::default(),
        })
    }

    fn grant<'a>(
        &'a mut self,
        _: &Ctx<'a, C>,
        req: methods::grant::Request<'a>,
    ) -> Answer<'a, methods::grant::Reply<'a>> {
        let done = self.service.grant(&req.grant)?;
        Ok(methods::grant::Reply {
            epoch: done.epoch,
            grant: path(&done.answer),
            unknown_: Unknown::default(),
        })
    }

    fn revoke<'a>(
        &'a mut self,
        _: &Ctx<'a, C>,
        req: methods::revoke::Request<'a>,
    ) -> Answer<'a, methods::revoke::Reply<'a>> {
        let done = self.service.revoke(&req.grants)?;
        Ok(methods::revoke::Reply {
            epoch: done.epoch,
            changed: done.changed,
            unknown_: Unknown::default(),
        })
    }

    fn pass_on<'a>(
        &'a mut self,
        _: &Ctx<'a, C>,
        req: methods::pass_on::Request<'a>,
    ) -> Answer<'a, methods::pass_on::Reply<'a>> {
        let done = self.service.pass_on(self.caller.as_ref(), &req.grant)?;
        Ok(methods::pass_on::Reply {
            epoch: done.epoch,
            grant: path(&done.answer),
            unknown_: Unknown::default(),
        })
    }

    fn start_over<'a>(
        &'a mut self,
        _: &Ctx<'a, C>,
        req: methods::start_over::Request<'a>,
    ) -> Answer<'a, methods::start_over::Reply<'a>> {
        let object = ObjectId::from_octets(req.object);
        Ok(methods::start_over::Reply {
            epoch: self.service.start_over(&object)?.epoch,
            unknown_: Unknown::default(),
        })
    }

    fn passed_on<'a>(
        &'a mut self,
        _: &Ctx<'a, C>,
        req: methods::passed_on::Request<'a>,
    ) -> Answer<'a, methods::passed_on::Reply<'a>> {
        let after = req.after.as_ref().map(path_of).transpose()?;
        let issuer = ObjectId::from_octets(req.issuer);
        let page = self.service.passed_on(&issuer, after)?;
        Ok(methods::passed_on::Reply {
            epoch: page.epoch,
            rows: Seq::Owned(page.rows),
            next: page.next.as_ref().map(path),
            unknown_: Unknown::default(),
        })
    }
}

impl From<Stop> for Fail<'_, Error<'_>> {
    fn from(stop: Stop) -> Self {
        let fail = match error(stop.why) {
            Some(error) => Fail::app(error),
            None => Fail::rpc(RpcError::TreeTooStale(rpc::detail::TreeTooStale {
                unknown_: Unknown::default(),
            })),
        };
        let nanos = |after: Duration| u64::try_from(after.as_nanos()).unwrap_or(u64::MAX);
        match stop.retry_after {
            Some(after) => fail.after(nanos(after)),
            None => fail,
        }
    }
}

/// The interface's error. None for the one that isn't its own.
fn error(why: Refusal) -> Option<Error<'static>> {
    let unknown_ = Unknown::default();
    Some(match why {
        Refusal::NotValid { at, why } => Error::NotValid(detail::NotValid {
            at: at.as_ref().map(path),
            why: Str::Owned(why),
            unknown_,
        }),
        Refusal::NotATemplate { misfit, name } => Error::NotATemplate(detail::NotATemplate {
            misfit,
            name: name.map(Str::Owned),
            unknown_,
        }),
        Refusal::OpenPermit => Error::OpenPermit(detail::OpenPermit { unknown_ }),
        Refusal::Protected => Error::Protected(detail::Protected { unknown_ }),
        Refusal::ExternalGrantee => Error::ExternalGrantee(detail::ExternalGrantee { unknown_ }),
        Refusal::LocksOut { how, add } => Error::LocksOut(detail::LocksOut {
            how,
            add: add.map(Str::Owned),
            unknown_,
        }),
        Refusal::Unusable { part, state } => Error::Unusable(detail::Unusable {
            part,
            state,
            unknown_,
        }),
        Refusal::Exceeds(how) => Error::Exceeds(detail::Exceeds { how, unknown_ }),
        Refusal::NotLoaded { what, why } => Error::NotLoaded(detail::NotLoaded {
            what,
            why: Str::Owned(why),
            unknown_,
        }),
        Refusal::UnknownAbove { left } => Error::UnknownAbove(detail::UnknownAbove {
            left: Str::Owned(left),
            unknown_,
        }),
        Refusal::NoSuchValue {
            how,
            attribute,
            name,
        } => Error::NoSuchValue(detail::NoSuchValue {
            how,
            attribute: Str::Owned(attribute),
            name: name.map(Str::Owned),
            unknown_,
        }),
        Refusal::TooManyGrants(limit) => {
            Error::TooManyGrants(detail::TooManyGrants { limit, unknown_ })
        }
        Refusal::BadEnd { how, latest } => Error::BadEnd(detail::BadEnd {
            how,
            latest: latest.map(|end| Date {
                seconds: end.seconds,
                nanos: end.nanos,
            }),
            unknown_,
        }),
        Refusal::NoPrincipal => Error::NoPrincipal(detail::NoPrincipal { unknown_ }),
        Refusal::Needed => Error::Needed(detail::Needed { unknown_ }),
        Refusal::Conflict { index } => Error::Conflict(detail::Conflict { index, unknown_ }),
        Refusal::Covered => Error::Covered(detail::Covered { unknown_ }),
        Refusal::InUse { grant } => Error::InUse(detail::InUse {
            grant: path(&grant),
            unknown_,
        }),
        Refusal::BadFragment { index, why, name } => Error::BadFragment(detail::BadFragment {
            index,
            why,
            name: name.map(Str::Owned),
            unknown_,
        }),
        Refusal::BadChange => Error::BadChange(detail::BadChange { unknown_ }),
        Refusal::UsedUp => Error::UsedUp(detail::UsedUp { unknown_ }),
        Refusal::NoSpace => Error::NoSpace(detail::NoSpace { unknown_ }),
        Refusal::NotNow(waits_for) => Error::NotNow(detail::NotNow {
            waits_for,
            unknown_,
        }),
        Refusal::Unsigned { epoch } => Error::Unsigned(detail::Unsigned { epoch, unknown_ }),
        Refusal::Unfinished => Error::Unfinished(detail::Unfinished { unknown_ }),
        Refusal::Internal => Error::Internal(detail::Internal { unknown_ }),
        Refusal::TreeTooStale => return None,
    })
}
