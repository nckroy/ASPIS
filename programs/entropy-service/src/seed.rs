// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The firmware's seed (ADR 0076, rule 1), and the seed hook's.

use aspis_driver::Process;
#[cfg(feature = "hook")]
use aspis_driver::say;
use aspis_rt::handoff::InPlace;
use aspis_rt::interfaces::memory::v1 as memory;
use aspis_rt::kernel::Memory;
use aspis_rt::window::Rw;
use idl_rt::kernel::Slot;

/// The seed's page is one page (ADR 0041, rule 4).
const PAGE: usize = 4096;

/// The service's copy, in a place of its own, so that none is ever on a
/// stack. The worker clears it.
static COPY: InPlace<[u8; PAGE]> = InPlace::new([0; PAGE]);

/// Moves the seed out of its page. None when the machine's firmware gave
/// none, or when it isn't one page.
///
/// The page is then all zeros, isn't mapped, and the service has no
/// capability to it. Nobody else had one.
///
/// It is the whole page: nothing tells the service how much of it is the
/// seed. The rest is zeros, and it earns nothing.
pub fn take(p: &mut Process<'_, '_>) -> Option<&'static mut [u8]> {
    let slot = p.start.cap("seed").and_then(|a| p.start.slot(a))?;
    let object = Memory::from(Slot(slot.address));
    let pages = match memory::Calls::info(&object) {
        Ok(i) => i.pages,
        Err(e) => panic!("the seed isn't memory: {e:?}"),
    };
    let mut seed = None;
    if pages == 1 {
        let page = match Rw::map_in(p.addresses(1), object, 0) {
            Ok(w) => w,
            Err((_, e)) => panic!("can't map the seed: {e:?}"),
        };
        let Some(copy) = COPY.take() else {
            panic!("a second seed");
        };
        let read = page.read(0, copy) && page.zero(0, PAGE as u64);
        assert!(read, "the seed's page is too short");
        if let Err(e) = page.unmap() {
            panic!("can't unmap the seed: {e:?}");
        }
        seed = Some(&mut copy[..]);
    }
    let deleted = aspis_session::Kernel::delete(&p.caller.kernel, slot);
    assert!(deleted, "the seed's capability is still there");
    seed
}

/// The seed hook's seed, from the variable `seed` of the environment: 32 to
/// 64 octets in hexadecimal. None when there is no such variable.
///
/// # Panics
///
/// On any other value. A test that asks for a run that replays must not get
/// one that doesn't. The service says why itself, since the root server says
/// only the place of a panic in an entry that holds secrets.
#[cfg(feature = "hook")]
pub fn hook(p: &Process<'_, '_>) -> Option<Hook> {
    let text = p.text("seed").as_bytes();
    if text.is_empty() {
        return None;
    }
    let hook = in_hexadecimal(text);
    if hook.is_none() {
        say!(p, "root.entropy.seed isn't 32 to 64 octets in hexadecimal");
        panic!("a bad seed");
    }
    hook
}

#[cfg(feature = "hook")]
fn in_hexadecimal(text: &[u8]) -> Option<Hook> {
    let mut h = Hook {
        octets: [0; 64],
        len: text.len() / 2,
    };
    let (pairs, []) = text.as_chunks::<2>() else {
        return None;
    };
    if !aspis_entropy::hook::SEED.contains(&h.len) {
        return None;
    }
    let digit = |c: u8| char::from(c).to_digit(16).map(|d| d as u8);
    for (to, [high, low]) in h.octets.iter_mut().zip(pairs) {
        *to = digit(*high)? << 4 | digit(*low)?;
    }
    Some(h)
}

/// The seed hook's seed. It is on the kernel's command line, so it is no
/// secret.
#[cfg(feature = "hook")]
pub struct Hook {
    octets: [u8; 64],
    len: usize,
}

#[cfg(feature = "hook")]
impl Hook {
    pub fn seed(&self) -> &[u8] {
        self.octets.get(..self.len).unwrap_or(&[])
    }
}
