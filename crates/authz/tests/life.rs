// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Whole lives of the service, from seeds: writers and readers, on a machine
//! that is slow, refuses, never answers, loses answers, signs wrongly and
//! stops, at any call. After each start and at the end:
//!
//! - every epoch has had one body, ever (`Sim::commit_now`);
//! - the tree is what a plain map is, and the log's chain holds;
//! - no slot is both free and used, nor used by nothing (`check::disk`).
//!
//! `AUTHZ_RUNS_SCALE` or `KSCHED_RUNS_SCALE` multiplies the runs, and
//! `AUTHZ_SEED` runs one seed alone.

mod common;

use common::{lives::lives, model::cheap, runs, sim::Cheap};

#[test]
fn every_life_leaves_one_history() {
    lives::<Cheap>(runs(500), cheap);
}
