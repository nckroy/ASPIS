// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The steps of an entry's start and end, as the boot's plan names them
//! (`aspis_boot::plan::Step`). B does them all.

use aspis_boot::badge::Run;
use aspis_boot::cells::Work;
use aspis_boot::manifest::types::Manifest;
use aspis_boot::plan::{Outcome, Step};

use crate::cells;
use crate::routes::{self, Answer};
use crate::{devices, entropy, grants, jobs};

/// What a step gets that a later step of C19, or a later chunk, builds. The
/// plan logs the number as an error's.
pub const NOT_YET: Outcome = Outcome::Failed(u32::MAX);

/// `Done`, or a failure that has no number.
fn done(ok: bool) -> Outcome {
    if ok {
        Outcome::Done
    } else {
        Outcome::Failed(0)
    }
}

/// Does `next` if `first` was done.
fn then(first: Outcome, next: impl FnOnce() -> Outcome) -> Outcome {
    if first == Outcome::Done {
        next()
    } else {
        first
    }
}

/// Does one step.
pub fn step(m: &Manifest<'_>, step: Step) -> Outcome {
    match step {
        Step::Check { entry } => check(m, entry),
        Step::MakeJob { run, first } => {
            devices::starting(run);
            let made = then(jobs::start(run, first), || jobs::cache_start(run));
            // A step that fails undoes its own part.
            if made != Outcome::Done {
                devices::ended(run);
            }
            made
        }
        Step::Adopt(run) => done(cells::KERNEL.ask(Work::Adopt, run)),
        Step::Lend(run) => jobs::lend(run),
        Step::Issue(run) => done(cells::SERVE.ask(Work::Issue, run)),
        Step::Mint { client, grant, .. } => grants::mint(client, grant),
        Step::Allow {
            client,
            grant,
            allow,
            ..
        } => grants::allow(client, grant, allow),
        Step::Duplicate { client, route, .. } => grants::duplicate(client, route),
        Step::Spawn { run, spawn } => start(run, spawn),
        Step::DropGiven { entry } => {
            // Step 4: the seed, once it was given.
            let _ = entry;
            Outcome::Done
        }

        Step::StopJob(run) => jobs::stop(run),
        Step::Release(run) => done(cells::KERNEL.ask(Work::Drop, run)),
        // Step 4: the main thread's registers.
        Step::ReadExit(_) => Outcome::Exit(None),
        Step::EndSessions(run) => done(cells::end_sessions(run)),
        Step::CloseSession { client, route, .. } => grants::close(client, route),
        Step::EndSessionsAt { client, grant, .. } => grants::end_sessions(client, grant),
        // Step 4: the spawn engine's teardown.
        Step::Teardown(_) => NOT_YET,
        Step::EndJob(run) => {
            let ended = then(jobs::end(run), || jobs::cache_end(run));
            devices::ended(run);
            ended
        }
    }
}

/// Checks that the entry can start. Step 4 adds its executable's digest and
/// the pages that its spawn writes.
fn check(m: &Manifest<'_>, entry: usize) -> Outcome {
    let Some(e) = m.entries.iter().nth(entry) else {
        return Outcome::Failed(0);
    };
    for route in e.routes.iter() {
        let (name, resource) = (&*route.name, route.resource);
        match routes::find(&route) {
            Answer::Given { .. } => {}
            Answer::Absent => log!(
                NOTICE,
                "{} starts without {name}: this machine has no {resource:?}",
                &*e.name
            ),
            Answer::NotYet => {
                log!(
                    ERROR,
                    "{} asks for {name}: {resource:?} isn't built yet",
                    &*e.name
                );
                return NOT_YET;
            }
        }
    }
    Outcome::Done
}

/// Spawns the run's process, this boot's `spawn`th. Step 4.
fn start(run: Run, spawn: u64) -> Outcome {
    let Some(prefix) = entropy::prefix(spawn) else {
        return Outcome::Failed(0);
    };
    let _ = (run, prefix);
    NOT_YET
}
