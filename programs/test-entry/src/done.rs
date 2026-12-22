// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The last of the entries of `main`: asks `store` what the others did
//! through it, and says whether the test passed.

use aspis_session::{Binder, Want};
use idl_rt::view::Unknown;

use crate::interfaces::org::example::store::v1::{self as store, methods};
use crate::{Process, limit, opts, stay};

/// `EXPECT`: what must have been done, as `client:number` with commas
/// between. Empty when `store` isn't in the image.
pub fn run(p: &Process<'_, '_>) -> ! {
    let expected = p.text("EXPECT");
    if !expected.is_empty() {
        check(p, expected);
    }
    say!(p, "boot-test: passed");
    p.ready();
    stay()
}

fn check(p: &Process<'_, '_>, expected: &str) {
    let mut b = Binder::new(p.caller, p.named("store"));
    // The grant has `read` alone, so all of the interface is too much.
    let groups = ["read".into()];
    let want = Want {
        groups: Some(&groups),
        ..Want::all(&store::META, "done")
    };
    let channel = match b.bind(&want, limit()) {
        Ok(s) => s,
        Err(e) => panic!("bind: {e:?}"),
    };
    let mut store = store::Client { channel };
    let mut missing = 0;
    for one in expected.split(',') {
        let Some((label, what)) = one.split_once(':') else {
            panic!("EXPECT: {one}");
        };
        let req = methods::has_done::Request {
            label: label.into(),
            what: what.parse().unwrap_or(0),
            unknown_: Unknown::default(),
        };
        let yes = match store.has_done(&opts(), req) {
            Ok(r) => r.yes,
            Err(e) => panic!("has_done {one}: {e:?}"),
        };
        if !yes {
            say!(p, "boot-test: FAILED: {one} is missing");
            missing += 1;
        }
    }
    assert_eq!(missing, 0, "the test failed");
}
