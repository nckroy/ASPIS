// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The grants and the offered sessions of an entry (ADR 0072, rules 4 and
//! 5): B's calls to the servers that give them.
//!
//! Step 5 of C19 makes the calls.

use aspis_boot::plan::Outcome;

use crate::entry::NOT_YET;

/// `mint`: the capability of a grant, from its manager.
pub fn mint(client: usize, grant: usize) -> Outcome {
    let _ = (client, grant);
    NOT_YET
}

/// `allow`: one interface of the grant.
pub fn allow(client: usize, grant: usize, allow: usize) -> Outcome {
    let _ = (client, grant, allow);
    NOT_YET
}

/// `session_dup`: a duplicate of an offered session, for one run.
pub fn duplicate(client: usize, route: usize) -> Outcome {
    let _ = (client, route);
    NOT_YET
}

/// `session_close`: gives the duplicate up.
pub fn close(client: usize, route: usize) -> Outcome {
    let _ = (client, route);
    NOT_YET
}

/// `end_sessions`: ends what the client opened with the grant.
pub fn end_sessions(client: usize, grant: usize) -> Outcome {
    let _ = (client, grant);
    NOT_YET
}
