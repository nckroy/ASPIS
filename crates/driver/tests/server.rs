// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The small server's limits add up, for the interfaces that use them.

use aspis_call::limits::{Served, Tables, Timing, check};
use aspis_driver::server::{GRANTS, LIFECYCLE, LIMITS, giving};
use aspis_interfaces::aspis::{
    block::v1 as block, devices::v1 as devices, entropy::source::v1 as source,
    net::link::v1 as link, pci::v1 as pci, watchdog::v1 as watchdog,
};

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
        // What the boot test serves in the entropy service's place.
        Served {
            meta: &source::META,
            highest_minor: source::MINOR,
        },
    ] {
        for hz in [62_500_000, 1_000_000_000] {
            let name = served.meta.name;
            check(&LIMITS, &Timing::at(hz), &tables, &[served])
                .unwrap_or_else(|e| panic!("{name}: {e:?}"));
        }
    }
}

/// Every answer that carries a capability is kept for a while. The main
/// stack holds the tables four times when the server starts, and has 512 KiB
/// (`programs/pcie/build.rs`).
#[test]
fn the_limits_of_a_server_that_gives() {
    use giving::{LIMITS, Tables as Whole};
    let tables = Tables::for_limits(&LIMITS).expect("the limits add up");
    assert_eq!((tables.grants, tables.badges), (giving::GRANTS, 10 * 4));
    let served = [Served {
        meta: &pci::META,
        highest_minor: pci::MINOR,
    }];
    check(
        &LIMITS,
        &Timing::at(62_500_000),
        &tables,
        &[served[0], LIFECYCLE],
    )
    .expect("the root server's question fits too");
    check(&LIMITS, &Timing::at(62_500_000), &tables, &served).expect("they fit");
    // The disk's driver and the network's give one and two.
    for served in [
        Served {
            meta: &block::META,
            highest_minor: block::MINOR,
        },
        Served {
            meta: &link::META,
            highest_minor: link::MINOR,
        },
    ] {
        let name = served.meta.name;
        check(&LIMITS, &Timing::at(62_500_000), &tables, &[served])
            .unwrap_or_else(|e| panic!("{name}: {e:?}"));
    }
    // No server without room for capabilities serves this.
    let few = Tables::for_limits(&aspis_driver::server::LIMITS).expect("they add up");
    let refused = check(
        &aspis_driver::server::LIMITS,
        &Timing::at(62_500_000),
        &few,
        &served,
    );
    assert!(refused.is_err());
    // A driver's whole setup: the function, two BARs and three interrupts.
    const { assert!(LIMITS.held.max >= 6) };
    let octets = size_of::<Whole<'_>>();
    assert!(octets <= 64 << 10, "{octets} octets of tables");
}
