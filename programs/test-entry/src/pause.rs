// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A process's own generator over a restore (C21; ADR 0076, rule 8), on a
//! machine where the virtio device's driver alone can end the pause. The
//! script has stopped that driver, and starts it again once this entry says
//! that its generator gave nothing.
//!
//! What the generator gives afterwards is from a new seed: it isn't what the
//! old state would have given, which this entry keeps a copy of.

use aspis_crypto::drbg::HmacDrbg;
use aspis_random::{DRAW, Error, Mapped, RECORD, Random, STATE_NAME, Service, State, Waits};
use aspis_rt::window::Rw;
use aspis_session::Kernel;

use crate::{Process, prefix, stay};

/// The deadline of the request in the pause. The service has to answer within
/// it that there is nothing, which took up to 142 ms here. An answer that
/// comes after it is `Late` and not `NotYet`.
const SHORT_MS: u64 = 2_000;
/// And that of the others, on a machine that may be slow. The script says
/// how soon the output has to be back.
const LONG_MS: u64 = 60_000;

/// A look at the generator's state from outside.
fn state(there: &Rw) -> [u8; RECORD] {
    let mut record = [0; RECORD];
    assert!(there.load(&mut record), "the state isn't mapped");
    record
}

pub fn run(p: &mut Process<'_, '_>) -> ! {
    assert!(!prefix::is_tagged(), "a number after the gate");
    let restore = p.named("restore");
    let kernel = p.caller.kernel;
    let object = p.memory(1);
    let (own, seen) = (p.map(object, 1), p.map(object, 1));
    let page = Mapped::new(p.addresses(1));
    let service = Service::new(p.caller, p.named("entropy"), DRAW, p.name, page);
    let mut random = Random::new(service, own);

    let (mut first, mut second) = ([0; 64], [0; 64]);
    let by = random.service().within(LONG_MS);
    assert_eq!(random.fill(&mut first, Some(by)), Ok(()));
    let old = state(&seen);
    assert_ne!(old, [0; RECORD], "no state in {STATE_NAME}");

    assert!(kernel.advance(restore), "no restore");
    let by = random.service().within(SHORT_MS);
    let refused = Err(Error::NotYet(Waits::Reseed));
    assert_eq!(random.fill(&mut second, Some(by)), refused);
    assert_eq!(second, [0; 64], "octets in the pause");
    assert_eq!(state(&seen), [0; RECORD], "the old state is still there");
    say!(p, "a fill within {SHORT_MS} ms got nothing in the pause");

    let refused = kernel.now();
    let by = random.service().within(LONG_MS);
    assert_eq!(random.fill(&mut second, Some(by)), Ok(()));
    let mut would = [0; 64];
    match old.first_chunk().and_then(HmacDrbg::import) {
        Some(mut old) => assert!(old.generate(&mut would, &[]).is_ok(), "the old state"),
        None => panic!("the old state is none"),
    }
    assert!(second != would && second != first, "the old state's octets");
    // The seed's generation and the count of restores are at the end.
    let (new, old) = (state(&seen), old);
    assert_ne!(new.last_chunk::<16>(), old.last_chunk::<16>());
    let ms = (kernel.now() - refused) * 1_000 / p.caller.timing.hz;
    say!(p, "the output is back, from a new seed, {ms} ms later");
    p.ready();
    stay()
}
