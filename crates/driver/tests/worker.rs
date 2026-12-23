// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The two shares of an entry with a worker, and the core that they are on.

use aspis_driver::worker::{Budget, IDLE, Said, Share, core_of};
use aspis_driver::{net, storage};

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

/// The storage server's main thread keeps 2 of its 10 parts in a hundred.
#[test]
fn a_share_for_a_main_thread_that_works() {
    let rest = storage::SHARE.rest_beside(storage::EAR);
    let eight = Budget {
        budget_us: 2_500,
        period_us: 31_250,
    };
    assert_eq!(rest, eight);
}

/// As the root server answers, on a machine with so many cores online, when
/// the entry's share is on the core `ours`.
fn root(online: u16, ours: u16) -> impl Fn(u16) -> Said {
    move |core| match core {
        c if c >= online => Said::Invalid,
        c if c == ours => Said::Given,
        _ => Said::TooMuch,
    }
}

#[test]
fn the_core_is_modulo_those_online() {
    for online in 1..=8 {
        for core in 0..=8 {
            let place = core % online;
            let mut asked = Vec::new();
            let answer = root(online, place);
            let got = core_of(core, |c| {
                asked.push(c);
                answer(c)
            });
            assert_eq!(got, Some(place), "core {core} of {online}");
            assert_eq!(asked.last(), Some(&place));
            if core < online {
                assert_eq!(asked, [core], "the first question is enough");
            }
            // Another share than that is none.
            if online > 1 {
                assert_eq!(core_of(core, root(online, (place + 1) % online)), None);
            }
        }
    }
    assert_eq!(core_of(3, |_| Said::Invalid), None);
}
