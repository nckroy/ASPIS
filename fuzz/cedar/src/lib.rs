// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What Cedar judges (ADR 0085, rule 12): the interface sets, and the
//! schema texts that `idl::cedar` writes for them. The tests load those
//! texts with unmodified `cedar-policy`, which is a dependency of the tests
//! alone. If Cedar disagrees with the back end, the back end is wrong.

#![forbid(unsafe_code)]

use fuzz_gate::idl_repo::{Interface, LOADED};
use idl::{Checked, cedar};

/// The interfaces whose schemas are joined together.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Set {
    /// `interfaces/`, as a realm joins them.
    System,
    /// The compiler's fixtures, `crates/idl/tests/data/interfaces/`.
    Fixtures,
    /// Both: a realm with an application's interfaces beside its own.
    Both,
}

/// Every set.
pub const SETS: [Set; 3] = [Set::System, Set::Fixtures, Set::Both];

/// The name of the built-in part, in a set that lacks `aspis.pdp/1`.
pub const BASE: &str = "the built-in part";

impl Set {
    /// Its interfaces, in the order the harness lists them.
    pub fn interfaces(self) -> Vec<&'static Interface> {
        LOADED
            .iter()
            .filter(|i| match self {
                Set::System => i.repo.path.starts_with("interfaces/"),
                Set::Fixtures => !i.repo.path.starts_with("interfaces/"),
                Set::Both => true,
            })
            .collect()
    }

    /// Its schema's texts.
    pub fn texts(self) -> Vec<Text> {
        let checked: Vec<&Checked> = self.interfaces().iter().map(|i| &i.checked).collect();
        texts(&checked)
    }
}

/// One text of a schema: an interface major's fragment, or the built-in
/// part.
#[derive(Debug, Clone)]
pub struct Text {
    /// `name/major`, or [`BASE`].
    pub of: String,
    pub text: String,
}

/// Every text that Cedar needs for a set: each major's fragment, and the
/// built-in part when no `aspis.pdp/1` in the set brings it.
pub fn texts(set: &[&Checked]) -> Vec<Text> {
    let problems = |p: Vec<cedar::Problem>| -> ! { panic!("the set doesn't join: {p:#?}") };
    let mut out: Vec<Text> = cedar::schema(set)
        .unwrap_or_else(|p| problems(p))
        .into_iter()
        .map(|f| Text {
            of: format!("{}/{}", f.interface, f.major),
            text: f.text,
        })
        .collect();
    if !out.iter().any(|t| t.of == "aspis.pdp/1") {
        out.push(Text {
            of: BASE.into(),
            text: cedar::base(set).unwrap_or_else(|p| problems(p)),
        });
    }
    out
}
