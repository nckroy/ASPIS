// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The policy decision point as it will ship, which has no enterprise number:
//! there is a tree, and it takes none (the boot test `pdp-production`). The
//! root server asks it more than once meanwhile whether it still takes calls.

use super::{
    Asker, Method, No, Orders, Thing, one,
    who::{ANN, BOOK, ITEM, WHOLE},
};
use crate::{Process, sleep_ms, stay};

/// How long it asks, a question a second.
const SECONDS: u64 = 15;

pub fn run(p: &mut Process<'_, '_>) -> ! {
    let mut asker: Asker<'_> = Asker::new(p, ("policies", &["decide"]));
    p.ready();
    Orders(None).serve(p, WHOLE);
    let mut text = [0; 1_024];
    let question = one(&mut text, ANN, Thing(ITEM, BOOK), 0);
    for second in 0..SECONDS {
        match asker.once(p, Method::One, question, |_| ()) {
            Err((No::Stale, _)) => {}
            other => panic!("after {second} s: {other:?}"),
        }
        sleep_ms(1_000);
    }
    say!(
        p,
        "there is a tree, and after {SECONDS} s still tree_too_stale"
    );
    stay()
}
