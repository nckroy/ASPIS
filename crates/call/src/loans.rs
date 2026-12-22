// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Who has a server's buffers (docs/design/call-language.md, "Spilling").
//!
//! A reply or a stream item that is too long for a message goes in one of
//! the server's own buffers, which the client reads. The client never says
//! that it is done. So the server lends the buffer for a time, and takes it
//! back when it needs it next ([`Port::ready`](crate::port::Port::ready)).
//! A client that is slower than its loan gets an error, and never the
//! octets of another body.
//!
//! The first [`floor`](Table::floor) rows for each client account are that
//! account's own. The rest are shared: any account may borrow them, up to
//! [`max`](Table::max) with its own. That is the rule of every other limit
//! ([`crate::accounts`]), but worked out from the rows, so nothing is
//! charged or released.

use crate::{accounts::Payer, badge::Badge, limits::Table};

/// What became of one buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Loan {
    /// Nobody has it.
    #[default]
    Free,
    /// It holds the last long body for this badge. It is the badge's until
    /// this count, and after that until somebody needs it.
    Lent {
        payer: Payer,
        badge: Badge,
        until: u64,
    },
    /// The kernel didn't take it back, so it is never written again.
    Lost,
}

/// The most rows that count.
pub const MAX_LOANS: usize = u8::MAX as usize;

/// The buffer for the next long body on `badge`, whose account is `payer`.
/// The first of these that there is:
///
/// 1. the one last lent to this badge, which has finished with it: a client
///    makes one call at a time on a badge. A shared one whose loan is over
///    is no longer the account's, so it must be free to borrow it again, as
///    in 3. Otherwise an account could gather all the shared ones, one at the
///    end of each loan, and keep them;
/// 2. an idle one of the account's own. Idle is free, or lent to a badge
///    that has ended, or lent until a count that has come. Of several, a
///    free one or one whose badge has ended, else the one whose loan ended
///    first;
/// 3. an idle shared one, in the same order, if the account has fewer than
///    `max - floor` shared ones on loan;
/// 4. none. The error is how many counts are left until the first one that
///    the account could use is idle, or None when it has none to wait for.
///
/// `clients` is how many client accounts there are: all but the server's
/// own, which has no buffers of its own here. `alive` says whether a badge
/// is anybody's now.
pub fn pick(
    loans: &[Loan],
    shares: &Table,
    clients: u16,
    payer: Payer,
    badge: Badge,
    now: u64,
    alive: impl Fn(Badge) -> bool,
) -> Result<u8, Option<u64>> {
    let rows = || (0..u8::MAX).zip(loans.iter().copied());
    let lent_to = |l: Loan| match l {
        Loan::Lent { badge, .. } => Some(badge),
        _ => None,
    };
    let floor = u32::from(shares.floor);
    let own = payer.client().filter(|c| *c < clients);
    let own = own.map(|c| u32::from(c) * floor..(u32::from(c) + 1) * floor);
    let is_own = |i: u8| own.as_ref().is_some_and(|o| o.contains(&u32::from(i)));
    let is_shared = |i: u8| u32::from(i) >= u32::from(clients) * floor;
    // An idle row's place in the order, or none while it is on loan.
    let idle = |l: Loan| match l {
        Loan::Free => Some(None),
        Loan::Lent { badge, .. } if !alive(badge) => Some(None),
        Loan::Lent { until, .. } if until <= now => Some(Some(until)),
        Loan::Lent { .. } | Loan::Lost => None,
    };
    let borrows = |i: u8, l: Loan| {
        is_shared(i) && idle(l).is_none() && matches!(l, Loan::Lent { payer: p, .. } if p == payer)
    };
    let borrowed = rows().filter(|(i, l)| borrows(*i, *l)).count();
    let more = borrowed < usize::from(shares.max.saturating_sub(shares.floor));
    // A shared row that is still on loan to the badge is among `borrowed`.
    let its =
        |i: u8, l: Loan| lent_to(l) == Some(badge) && (more || !is_shared(i) || idle(l).is_none());
    if let Some((i, _)) = rows().find(|(i, l)| its(*i, *l)) {
        return Ok(i);
    }

    let best = |of: &dyn Fn(u8) -> bool| {
        rows()
            .filter(|(i, _)| of(*i))
            .filter_map(|(i, l)| Some((idle(l)?, i)))
            .min_by_key(|(order, _)| *order)
            .map(|(_, i)| i)
    };
    if let Some(i) = best(&is_own) {
        return Ok(i);
    }
    if more && let Some(i) = best(&is_shared) {
        return Ok(i);
    }

    // With no more to borrow, one that it has must come back first.
    let could = |i: u8, l: Loan| is_own(i) || if more { is_shared(i) } else { borrows(i, l) };
    let ends = rows().filter_map(|(i, l)| match l {
        Loan::Lent { until, .. } if could(i, l) => Some(until),
        _ => None,
    });
    Err(ends.min().map(|until| until.saturating_sub(now)))
}
