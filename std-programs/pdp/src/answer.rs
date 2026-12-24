// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The one writer of answers (ADR 0085, rules 6 and 8). `grammars/authzen.abnf`
//! has their form, and `aspis-authzen` reads them.
//!
//! **An answer that doesn't fit isn't shortened:** then there is none.

use core::num::NonZeroU64;

use aspis_authzen::{MAX_TEXT, PRINCIPAL};
use aspis_object_id::ObjectId;
use aspis_policy_load::tree::name_of;
use aspis_tree::Path;
use idl_rt::json::JsonWriter;

use crate::decide::{Decided, Permit};

/// The answer would be over [`MAX_TEXT`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct TooLong;

fn written(write: impl FnOnce(&mut JsonWriter<'_>)) -> Result<String, TooLong> {
    let mut buf = vec![0; MAX_TEXT];
    let mut w = JsonWriter::new(&mut buf);
    write(&mut w);
    let len = w.finish().map_err(|_| TooLong)?.len();
    buf.truncate(len);
    String::from_utf8(buf).map_err(|_| TooLong)
}

/// The answer to one question.
pub(crate) fn decision(decided: &Decided, epoch: NonZeroU64) -> Result<String, TooLong> {
    written(|w| one(w, decided, epoch))
}

/// The answers to a batch, in the order of its questions.
pub(crate) fn decisions(decided: &[Decided], epoch: NonZeroU64) -> Result<String, TooLong> {
    written(|w| {
        w.begin_object();
        w.key("evaluations");
        w.begin_array();
        decided.iter().for_each(|d| one(w, d, epoch));
        w.end_array();
        w.end_object();
    })
}

/// A page of principals.
pub(crate) fn subjects(found: &[ObjectId], next: Option<&str>) -> Result<String, TooLong> {
    page(next, |w| {
        for id in found {
            w.begin_object();
            w.key("type");
            w.string(PRINCIPAL);
            w.key("id");
            w.id(id.as_octets());
            w.end_object();
        }
    })
}

/// A page of actions.
pub(crate) fn actions(found: &[&str], next: Option<&str>) -> Result<String, TooLong> {
    page(next, |w| {
        for name in found {
            w.begin_object();
            w.key("name");
            w.string(name);
            w.end_object();
        }
    })
}

fn page(next: Option<&str>, results: impl FnOnce(&mut JsonWriter<'_>)) -> Result<String, TooLong> {
    written(|w| {
        w.begin_object();
        if let Some(next) = next {
            w.key("page");
            w.begin_object();
            w.key("next_token");
            w.string(next);
            w.end_object();
        }
        w.key("results");
        w.begin_array();
        results(w);
        w.end_array();
        w.end_object();
    })
}

fn one(w: &mut JsonWriter<'_>, decided: &Decided, epoch: NonZeroU64) {
    w.begin_object();
    w.key("decision");
    w.bool(matches!(decided, Decided::Permitted(_)));
    w.key("context");
    w.begin_object();
    w.key("aspis");
    w.begin_object();
    if let Decided::Permitted(Permit {
        policies, depends, ..
    }) = decided
    {
        paths(w, "policies", policies.iter());
        paths(w, "depends", depends.iter());
    }
    w.key("epoch");
    w.u64_string(epoch.get());
    if let Decided::Permitted(Permit {
        expires: Some(expires),
        ..
    }) = decided
    {
        w.key("expires");
        w.u64_string(*expires);
    }
    w.end_object();
    w.end_object();
    w.end_object();
}

fn paths<'a>(w: &mut JsonWriter<'_>, name: &str, paths: impl Iterator<Item = &'a Path>) {
    w.key(name);
    w.begin_array();
    paths.for_each(|path| w.string(&name_of(path)));
    w.end_array();
}
