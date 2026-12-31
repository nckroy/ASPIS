// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The driver of a virtio random number generator (ADR 0075, rule 6). It is
//! a source of the entropy service, and serves nobody (ADR 0076, rules 3 to
//! 5): how it is one is [`aspis_driver::source`]'s, and how the device is
//! asked [`aspis_driver::rng`]'s, which clears the copy that the device wrote.

#![no_std]
#![no_main]
#![forbid(unsafe_code)]

use aspis_driver::pci::Function;
use aspis_driver::rng::{self, Rng};
use aspis_driver::source::{Generator, OCTETS, Source};
use aspis_driver::virtio::Virtio;
use aspis_driver::{Device as _, Process, say, with};
use aspis_rt::start::Start;

const _: () = assert!(rng::OCTETS == OCTETS);

/// The device.
struct Virtual<'c>(Rng<Virtio<'c, 1>>);

impl Generator for Virtual<'_> {
    fn read_or_end(&mut self, out: &mut [u8; OCTETS]) -> usize {
        self.0.read_or_end(out)
    }

    fn gave(&self, p: &Process<'_, '_>, times: u64) {
        let interrupts = self.0.interrupts();
        say!(
            p,
            "gave samples {times} times, with {interrupts} interrupts"
        );
    }
}

fn run(p: &mut Process<'_, '_>) -> u64 {
    let mut function = Function::bind(p, "pci");
    let requester = function.info().requester;
    let mut rng = Rng::open(p, function);
    rng.start_or_end();
    let source = Source::find(p);
    p.ready();
    say!(
        p,
        "ready: the device {requester:#06x} is {}",
        if rng.device.translated() {
            "behind an IOMMU"
        } else {
            "not behind an IOMMU"
        }
    );
    source.feed(p, &mut Virtual(rng))
}

fn main(start: &mut Start<'_>) -> u64 {
    with(start, "virtio-rng", run)
}

aspis_rt::entry!(main);
