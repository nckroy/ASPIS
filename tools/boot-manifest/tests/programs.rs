// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The job for programs in the tables (ADR 0113, proposed): which entries have
//! one, and what the builder writes.

use aspis_boot::check::{Cores, Flavor, Inputs, MAX_CORES, Reason, check, service_limit};
use aspis_boot::manifest::types::{Manifest, ProgramsJob, Resource};
use aspis_boot::programs::{programs_share_on, service_share_on};
use boot_manifest::table::{Entry, manifest};
use boot_manifest::test_entries::Table;
use boot_manifest::{entries, test_programs};
use idl_rt::view::Seq;

/// The names of the entries that have such a job.
fn with_programs(m: &Manifest<'_>) -> Vec<String> {
    let has = m.entries.iter().filter(|e| e.jobs.programs.is_some());
    has.map(|e| e.name.to_string()).collect()
}

fn checked(m: &Manifest<'_>, cores: usize, flavor: Flavor) -> Result<(), Reason> {
    let inputs = Inputs {
        executable: &|_| true,
        data: &|_| true,
        cores: Cores::Online(cores),
        flavor,
        spawn: None,
    };
    check(m, &inputs).map(drop).map_err(|r| r.reason)
}

/// No production image has one yet, and of the test images only the two that are
/// about it.
#[test]
fn who_has_a_job_for_programs() {
    let none: [String; 0] = [];
    assert_eq!(with_programs(&manifest(entries::production())), none);
    for table in Table::ALL {
        let want: &[&str] = match table {
            Table::JobHanded => &["job-handed"],
            Table::Failures => &["short"],
            Table::Dm | Table::DmClients | Table::LoginWindow | Table::LoginHostile => {
                &["processes"]
            }
            _ => &[],
        };
        assert_eq!(with_programs(&table.manifest()), want, "{}", table.name());
    }
}

#[test]
fn what_the_table_says_of_it() {
    let m = Table::JobHanded.manifest();
    let e = m.entries.iter().next().expect("an entry");
    let share = aspis_boot::manifest::types::Share {
        core: 1,
        budget_us: 5_000,
        period_us: 40_000,
    };
    let want = ProgramsJob {
        pages: 512,
        limit_pages: 512,
        piece_bits: 17,
        shares: Seq::Slice(&[share]),
    };
    assert_eq!(e.jobs.programs, Some(want));
    let controls = e
        .routes
        .iter()
        .filter(|r| r.resource == Resource::SchedControl);
    let controls: Vec<_> = controls.map(|r| (r.name.to_string(), r.core)).collect();
    assert_eq!(controls, [("control_1".to_owned(), Some(1))]);
    // The run's limit, the programs', and the piece of 2^19 octets.
    assert_eq!(service_limit(&e), 512 + 512 + 128);
    for cores in 1..=MAX_CORES {
        assert_eq!(checked(&m, cores, Flavor::Test), Ok(()), "{cores} cores");
        let core = 1 % cores;
        assert_eq!(programs_share_on(&e, core, cores), Some((5_000, 40_000)));
        // Its own 10% are there too.
        assert_eq!(service_share_on(&e, core, cores), Some((9_000, 40_000)));
    }
}

/// A production root server refuses what the test's entry has.
#[test]
fn production_refuses_the_tests_entry() {
    let m = Table::JobHanded.manifest();
    let refused = checked(&m, 4, Flavor::Production);
    assert_eq!(refused, Err(Reason::NotProcessManager));
    let named = |e: Entry| e.executable("process-manager");
    let m = manifest(test_programs::table().into_iter().map(named).collect());
    assert_eq!(checked(&m, 4, Flavor::Production), Ok(()));
}
