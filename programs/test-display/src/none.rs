// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A client on a machine without a framebuffer. The driver runs there too,
//! and has no output.

use aspis_driver::{Process, limit, opts, say, stay};
use aspis_interfaces::aspis::display::v1 as display;
use aspis_session::{Binder, Want};
use idl_rt::view::{Seq, Unknown};

use display::errors::Error;
use display::methods::{claim, outputs, points, present};

pub fn run(p: &mut Process<'_, '_>) -> u64 {
    let mut binder = Binder::new(p.caller, p.named("display"));
    let channel = match binder.bind(&Want::all(&display::META, "none"), limit()) {
        Ok(c) => c,
        Err(e) => panic!("bind: {e:?}"),
    };
    let mut c = display::Client { channel };
    let unknown = Unknown::default;

    let request = outputs::Request {
        unknown_: unknown(),
    };
    match c.outputs(&opts(), request) {
        Ok(r) => assert_eq!(r.outputs.iter().count(), 0, "outputs"),
        Err(e) => panic!("outputs: {e:?}"),
    }
    for output in [0, 1, u32::MAX] {
        let request = claim::Request {
            output,
            unknown_: unknown(),
        };
        let e = c.claim(&opts(), request).expect_err("claimed nothing");
        assert!(matches!(e.app(), Some(Error::NoSuchOutput(_))), "{e:?}");
        let request = points::Request {
            output,
            unknown_: unknown(),
        };
        let e = c
            .points(&opts(), request)
            .expect_err("the points of nothing");
        assert!(matches!(e.app(), Some(Error::NoSuchOutput(_))), "{e:?}");
        let request = present::Request {
            output,
            buffer: 1,
            damage: Seq::default(),
            unknown_: unknown(),
        };
        let e = c.present(&opts(), request).expect_err("a frame on nothing");
        assert!(matches!(e.app(), Some(Error::NoSuchOutput(_))), "{e:?}");
    }
    // First, since the run ends with the boot, which waits for this one.
    say!(p, "the driver has no output, and refuses each");
    p.ready();
    stay()
}
