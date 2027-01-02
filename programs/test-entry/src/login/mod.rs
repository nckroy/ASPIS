// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What only the boot test `login` has (C38; ADR 0099): a program
//! that logs people in at the real provider, and what its realm needs besides
//! that of the boot test `chain`. The founder stands in for the realm's ceremony, whose
//! program these images don't have.
//!
//! - [`founding`]: the provider's key, its first contents, and a few records.
//! - [`user`]: the program, and all that happens.
//! - [`pad`]: a session of `aspis.login/1`.
//! - [`people`]: what a person sees at `aspis.people/1`.
//! - [`secret`]: what people type.
//! - [`tokens`]: the tokens that it gives, with proofs by the program's key,
//!   which the key service has.
//!
//! **Every name, code and passphrase here is public,** and no image that ships
//! may have this program (`aspis_test_tree::MARKER`).

pub mod founding;
pub mod pad;
pub mod people;
pub mod secret;
pub mod tokens;
pub mod user;

extern crate alloc;

use aspis_ceremony::{code::Code, ids::Ids};
use aspis_object_id::ObjectId;

use crate::{authz::founding::ids, chain::Cast};

/// The first administrator, whose name the test's genesis has.
pub const NAME: &str = "test-administrator";

/// The administrator's code.
pub fn code() -> Code {
    match secret::CODE.with(|text| Code::read(text.as_bytes())) {
        Some(code) => code,
        None => panic!("no code"),
    }
}

/// The IDs of the realm that `founder` makes on this node.
pub fn of(realm: &ObjectId) -> Ids {
    ids(realm.authority())
}

/// Who and what is in the realm. Ann is the administrator, the one person who
/// can log in. The program that logs her in is the window manager's principal,
/// which the first tree has. The provider's row says its place among the realm's
/// objects (`tools/boot-manifest/src/test_login.rs`).
pub fn cast(realm: &ObjectId, chains: Cast) -> Cast {
    let ids = of(realm);
    Cast {
        ann: ids.administrator,
        program: ids.dm,
        ..chains
    }
}
