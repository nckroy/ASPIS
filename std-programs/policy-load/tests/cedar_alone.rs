// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Cedar without `aspis-policy-load`'s count: a text of open brackets as long
//! as the format allows, on a stack of 1 MiB. Cedar gives an error, and the
//! stack holds. That is why the count is there for memory alone, and nothing
//! looks for brackets. Each update of Cedar has to pass this again.

use std::thread;

use aspis_policy_load::{DEPTH, TEXT};
use aspis_rt::thread::{install_main_stack, stack_left};
use cedar_policy::Policy;

const STACK: usize = 1 << 20;
/// What the thread's own start may have used by the time that it asks.
const START: usize = 32 << 10;

#[test]
fn brackets_never_overflow_the_stack() {
    let inside = "permit(principal, action, resource) when { ";
    for start in ["", inside] {
        for close in [false, true] {
            thread::Builder::new()
                .stack_size(STACK)
                .spawn(move || {
                    let here = 0u8;
                    let here = std::ptr::from_ref(&here).addr();
                    install_main_stack((here + START - STACK) as u64, STACK as u64);
                    assert!(stack_left().is_some());
                    let mut text = start.to_string();
                    if close {
                        let deep = (TEXT - start.len() - 8) / 2;
                        text += &("(".repeat(deep) + "1" + &")".repeat(deep) + " };");
                    } else {
                        text += &"(".repeat(TEXT - start.len());
                    }
                    assert!(text.len() <= TEXT);
                    #[expect(
                        clippy::disallowed_methods,
                        reason = "the test is of Cedar without the count"
                    )]
                    let answer = Policy::parse_with_depth_limit(None, &text, DEPTH);
                    assert!(answer.is_err());
                })
                .unwrap()
                .join()
                .unwrap();
        }
    }
}
