// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the tests of schemas, templates, the static set and questions share.

#![allow(dead_code)] // Each test file uses its own part of it.

use std::{fs, path::Path, sync::LazyLock};

use aspis_policy_load::{Kind, Policies, Schemas};
use cedar_policy::{Authorizer, Decision, Entities, PolicySet, Request, Schema, SchemaFragment};

/// The tree in memory, IDs and records of `crates/policy`'s own tests.
#[path = "../../../../crates/policy/tests/common/mod.rs"]
pub mod realm;

/// `aspis.policy/1` as C33 may write it: the policies that ship name it.
pub const POLICY: &str = r#"namespace aspis {
  entity policy;
  action "aspis.policy/1/@administer";
  action "aspis.policy/1/put_policy" in ["aspis.policy/1/@administer"] appliesTo {
    principal: [aspis::principal],
    resource: [aspis::policy],
    context: aspis::Context
  };
}"#;

/// Every fragment below a folder of the product workspace, by its name.
fn beneath(folder: &str) -> Vec<(String, String)> {
    let mut found = Vec::new();
    let top = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(folder);
    // Folders of interfaces are few, and none is a link.
    let mut open = vec![top];
    while let Some(folder) = open.pop() {
        for entry in fs::read_dir(folder).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                open.push(path);
            } else if path
                .file_name()
                .is_some_and(|name| name == "v1.cedarschema")
            {
                found.push((
                    path.display().to_string(),
                    fs::read_to_string(path).unwrap(),
                ));
            }
        }
    }
    found.sort();
    assert!(!found.is_empty());
    found
}

/// Every committed fragment, and the stand-in for `aspis.policy/1`.
pub fn committed() -> Vec<String> {
    let mut texts: Vec<_> = beneath("interfaces").into_iter().map(|f| f.1).collect();
    texts.push(POLICY.into());
    texts
}

/// The compiler's fixtures, which have an attribute of every type.
pub fn fixtures() -> Vec<String> {
    let texts = beneath("crates/idl/tests/data/interfaces");
    texts.into_iter().map(|f| f.1).collect()
}

/// All of them, joined.
pub static SCHEMAS: LazyLock<Schemas> = LazyLock::new(|| {
    let texts = [committed(), fixtures()].concat();
    Schemas::join(texts.iter().map(|t| &**t)).unwrap()
});

/// The same by Cedar's own functions, to compare with.
#[expect(clippy::disallowed_methods, reason = "to compare with, without limits")]
pub fn joined_by_cedar() -> Schema {
    let texts = [committed(), fixtures()].concat();
    let read = texts
        .iter()
        .map(|text| SchemaFragment::from_cedarschema_str(text).unwrap().0);
    Schema::from_schema_fragments(read).unwrap()
}

pub const LOOK: &str = "org.example.shelf/1/look";
pub const SHAKE: &str = "org.example.shelf/1/shake";
pub const READ: &str = "org.example.shelf/1/@read";

/// Cedar's decision, and the errors that policies raised.
pub fn decide(request: &Request, set: &PolicySet, entities: &Entities) -> (Decision, usize) {
    let answer = Authorizer::new().is_authorized(request, set, entities);
    (answer.decision(), answer.diagnostics().errors().count())
}

/// One policy.
pub fn one(text: &str) -> Policies {
    let mut policies = Policies::new();
    policies.load(Kind::Policy, "p", text).unwrap();
    policies
}
