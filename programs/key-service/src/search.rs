// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! W: the search for a key's primes, and nothing else. Its time depends on
//! the primes, so it has a thread of its own, and a core where there is one
//! to spare. It gets a seed of 80 octets and gives a key, both in
//! [`crate::JOB`], and calls no server.
//!
//! What the search leaves on the stack is cleared before S hears that it is
//! over, and what it leaves on the heap when that is freed.

use aspis_crypto::stack;
use aspis_driver::Process;
use aspis_session::{Kernel as _, Rt};
use aspis_startup_block::layout::DEFAULT_STACK;

use crate::setup::Points;
use crate::{HEAP, JOB};

/// How much of the stack is cleared after a search, which goes less deep. The
/// thread has 256 KiB.
const WIPED: usize = 192 << 10;
// All but a quarter: `wiped` can't tell that it clears too little.
const _: () = assert!(4 * WIPED as u64 >= 3 * DEFAULT_STACK);

/// What W has once the process is S's.
pub struct Search {
    kernel: Rt,
    points: Points,
    #[cfg(aspis_test_build)]
    stock: Option<crate::test_keys::Stock>,
}

impl Search {
    pub fn new(p: &Process<'_, '_>, points: Points) -> Search {
        Search {
            kernel: p.caller.kernel,
            points,
            #[cfg(aspis_test_build)]
            stock: crate::test_keys::Stock::named(p),
        }
    }

    /// Waits until S has advanced `go` past `seen`, and gives its count.
    fn wait(&self, seen: u64) -> u64 {
        match self.kernel.wait_count(self.points.go, seen + 1, None) {
            Ok(count) => count,
            Err(e) => panic!("the search can't wait: {e:?}"),
        }
    }

    /// One search, if one was asked for.
    // Its frame has to be below the caller's, for the caller to clear.
    #[inline(never)]
    fn once(&mut self) -> bool {
        #[cfg(aspis_test_build)]
        if let Some(stock) = &mut self.stock {
            return stock.search(&JOB);
        }
        JOB.run()
    }
}

/// Searches whenever S asks, for good.
pub fn run(mut search: Search) -> ! {
    let mut seen = search.wait(0);
    let arena = HEAP.inner().claim();
    assert_eq!(arena, Some(1), "the search has no arena");
    loop {
        seen = search.wait(seen);
        while stack::wiped::<WIPED, _>(|| search.once()) {
            assert!(search.kernel.advance(search.points.done), "S isn't told");
        }
    }
}
