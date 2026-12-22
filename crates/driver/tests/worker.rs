// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The two shares of an entry with a worker.

use aspis_driver::net;
use aspis_driver::worker::{Budget, IDLE, Share};

/// Together they are at most the whole, and less by under a part in 10,000.
#[test]
fn the_shares_add_up() {
    let part = |b: Budget| b.budget_us as f64 / b.period_us as f64;
    let of = |budget_us, period_us| Share {
        whole: Budget {
            budget_us,
            period_us,
        },
        ..net::SHARE
    };
    for share in [
        net::SHARE,
        of(1_000, 100_000),
        of(1_000, 20_000),
        of(5_000, 10_000),
        of(1_000, 999_999),
    ] {
        let rest = share.rest();
        let both = part(rest) + part(IDLE);
        assert!(both <= part(share.whole) + 1e-15, "{share:?} {rest:?}");
        if share.whole.period_us < 500_000 {
            assert!(both > part(share.whole) * 0.9999, "{share:?} {rest:?}");
        }
    }
    assert_eq!(net::SHARE.rest().period_us, 52_632);
}
