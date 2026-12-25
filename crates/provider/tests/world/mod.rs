// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The world of the provider's tests, with the weak cost that only they and
//! aspis-seal's own may have.
#![allow(dead_code)] // Each test file uses its own part of it.

use aspis_provider::login::Refused;
use aspis_seal::SealCost;

mod outside;

pub use outside::*;

/// The interface's name of an error.
fn name_of(why: &Refused) -> &'static str {
    match why {
        Refused::NotNow(_) => "not_now",
        Refused::Unfinished => "unfinished",
        Refused::Wrong(_) => "wrong",
        Refused::Wait(_) => "wait",
        Refused::Suspended => "suspended",
        Refused::Restored => "restored",
        Refused::BadPassphrase(_) => "bad_passphrase",
        Refused::CodeUsed => "code_used",
        Refused::CodeEnded => "code_ended",
        Refused::Ended(_) => "ended",
        Refused::NoDate => "no_date",
        Refused::NotAdministrator => "not_administrator",
        Refused::BeforeBuild(_) => "before_build",
        Refused::BeforeFloor(_) => "before_floor",
        Refused::ClockMoved(_) => "clock_moved",
        Refused::BadScopes => "bad_scopes",
        Refused::BadKey => "bad_key",
        Refused::NotAProgram => "not_a_program",
    }
}

/// **Each method gives only the errors that `aspis.login/1` declares for
/// it.** This reads them in the interface's own text.
pub fn is_declared(method: &str, why: &Refused) {
    let text = include_str!("../../../../interfaces/aspis/login/v1.idl");
    let (_, rest) = text.split_once(&format!(" {method}(")).unwrap();
    let (method_text, _) = rest.split_once(';').unwrap();
    let (_, errors) = method_text.split_once("error(").expect("it has errors");
    let mut names = errors.trim_end_matches(')').split(',').map(str::trim);
    let name = name_of(why);
    assert!(names.any(|n| n == name), "{method} doesn't declare {name}");
}

impl Stand {
    pub fn new(seed: u64) -> Self {
        Self::over(World::new(seed), SealCost::weak_for_tests())
    }

    /// Ada has used her code.
    pub fn founded(seed: u64) -> Self {
        Self::founded_over(World::new(seed), SealCost::weak_for_tests())
    }
}
