// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The commands, each a function that gets a [`Run`]. Its row in `aspis-words`'
//! table says what it is called, what it takes and shows, and what it asks of
//! whom.

mod entries;
mod fonts;
mod node;
mod people;
mod terms;

use aspis_session::Kernel;

use crate::{
    run::{Halt, Run},
    world::World,
};

pub use fonts::problem as font_problem;
pub use terms::ALL as TERMS;

/// Runs a command to its end. None for the filters, and for those that are the
/// shell's own: `wd`, `help`, `stcode` and `lo`.
pub fn call<'a, K: Kernel + 'a, W: World<'a, K>>(
    run: &mut Run<'_, 'a, K, W>,
) -> Option<Result<(), Halt>> {
    Some(match run.asked().command.name {
        "ld" => entries::ld(run),
        "crd" => entries::crd(run),
        "chn" => entries::chn(run),
        "dlt" => entries::dlt(run),
        "crl" => entries::crl(run),
        "dll" => entries::dll(run),
        "obty" => entries::obty(run),
        "date" => node::date(run),
        "calendar" => node::calendar(run),
        "netstat" => node::netstat(run),
        "pst" => node::pst(run),
        "logs" => node::logs(run),
        "lfont" => fonts::lfont(run),
        "fl" => fonts::fl(run),
        "stfont" => fonts::stfont(run),
        "dlfont" => fonts::dlfont(run),
        "shut" => node::shut(run),
        "lusr" => people::lusr(run),
        _ => return None,
    })
}
