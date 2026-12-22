// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A client of the PCIe driver whose grant has a role that no function has.
//! It gets nothing.

use aspis_driver::pci::Function;
use aspis_driver::{Process, opts, say, stay};
use aspis_interfaces::aspis::pci::v1 as pci;
use idl_rt::view::Unknown;

use pci::errors::Error;
use pci::methods::{bar, info, open, read_config};

pub fn run(p: &mut Process<'_, '_>) -> u64 {
    let mut f = Function::bind(p, "pci");
    let c = &mut f.client;
    let unknown = Unknown::default;
    let r = c.info(
        &opts(),
        info::Request {
            unknown_: unknown(),
        },
    );
    let e = r.expect_err("info of no function");
    assert!(matches!(e.app(), Some(Error::NoFunction(_))), "{e:?}");
    let r = c.open(
        &opts(),
        open::Request {
            unknown_: unknown(),
        },
    );
    let e = r.expect_err("no function opened");
    assert!(matches!(e.app(), Some(Error::NoFunction(_))), "{e:?}");
    let request = read_config::Request {
        offset: 0,
        size: 4,
        unknown_: unknown(),
    };
    let e = c.read_config(&opts(), request);
    let e = e.expect_err("the space of no function");
    assert!(matches!(e.app(), Some(Error::NoFunction(_))), "{e:?}");
    // It never opened one, so it has no registers.
    let r = c.bar(
        &opts(),
        bar::Request {
            index: 4,
            unknown_: unknown(),
        },
    );
    let e = r.expect_err("registers of no function");
    assert!(matches!(e.app(), Some(Error::NotOpen(_))), "{e:?}");
    p.ready();
    say!(p, "the role 99 has no function");
    stay()
}
