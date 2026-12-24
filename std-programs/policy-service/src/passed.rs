// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What one principal issued or passed on, for whoever has to clean up after a
//! stolen account (ADR 0092, rule 10). **It finds the grants of a revoked
//! principal too,** since revoking somebody ends none of them.

use std::ops::ControlFlow;

use aspis_interfaces::aspis::policy::v1::{
    consts,
    types::{Row, u1::Date},
};
use aspis_object_id::ObjectId;
use aspis_policy::records::Place;
use aspis_tree::{
    Path,
    record::{Entry, check},
};
use idl_rt::view::{Array, Seq};

use crate::{
    look::Look,
    refusal::{Checked, Refusal},
    templates::all_grants,
};

/// Rows on one page.
pub const ROWS: usize = consts::MAX_ROWS as usize;
/// Records and markers that one page looks at, at most. So no call takes long,
/// whatever the tree holds.
pub const LOOKED_AT: usize = 4_096;

/// One page.
#[derive(Clone, PartialEq, Debug)]
pub struct Page {
    /// The tree's epoch.
    pub epoch: u64,
    /// The rows.
    pub rows: Vec<Row<'static>>,
    /// Where the next page goes on, or `None` at the end.
    pub next: Option<Path>,
}

/// The grants that `issuer` issued, from after `after` on.
pub fn page(look: &Look<'_>, issuer: &ObjectId, after: Option<Path>) -> Checked<Page> {
    let under = all_grants()?;
    if after.is_some_and(|after| !under.covers(&after)) {
        return Err(Refusal::BadChange.into());
    }
    let mut rows = Vec::new();
    let (mut looked, mut last, mut more) = (0, after, false);
    look.tree.walk(under, after, &mut |place| {
        if rows.len() == ROWS || looked == LOOKED_AT {
            more = true;
            return ControlFlow::Break(());
        }
        looked += 1;
        last = Some(place.prefix().last());
        if let Place::Record { path, octets } = place
            && let Ok(Entry::Grant(grant)) = check(&path, octets)
            && grant.issuer == issuer.octets()
        {
            rows.push(Row {
                grant: Array(Seq::Owned(path.octets().to_vec())),
                object: grant.object,
                grantee: grant.grantee,
                template: Array(Seq::Owned(grant.template.iter().collect())),
                epoch: grant.epoch,
                may_pass_on: grant.may_pass_on,
                expires: grant.expires.map(|end| Date {
                    seconds: end.seconds,
                    nanos: end.nanos,
                }),
            });
        }
        ControlFlow::Continue(())
    })?;
    Ok(Page {
        epoch: look.epoch,
        rows,
        next: last.filter(|_| more),
    })
}
