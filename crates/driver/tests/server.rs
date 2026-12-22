// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The small server's limits add up, for the interfaces that use them.

use aspis_call::limits::{Served, Tables, Timing, check};
use aspis_driver::server::{GRANTS, LIMITS};
use aspis_interfaces::aspis::{devices::v1 as devices, watchdog::v1 as watchdog};

#[test]
fn the_limits_fit_what_is_served() {
    let tables = Tables::for_limits(&LIMITS).expect("the limits add up");
    assert_eq!((tables.grants, tables.badges), (GRANTS, 5 * 4));
    for served in [
        Served {
            meta: &devices::META,
            highest_minor: devices::MINOR,
        },
        Served {
            meta: &watchdog::META,
            highest_minor: watchdog::MINOR,
        },
    ] {
        for hz in [62_500_000, 1_000_000_000] {
            let name = served.meta.name;
            check(&LIMITS, &Timing::at(hz), &tables, &[served])
                .unwrap_or_else(|e| panic!("{name}: {e:?}"));
        }
    }
}
