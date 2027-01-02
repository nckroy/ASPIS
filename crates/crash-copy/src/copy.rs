// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Makes one copy, from a stopped server to an encrypted place.

use aspis_core_dump::{Run, Snapshot, Written};
use aspis_crypto::aead::ChaCha20Poly1305Key;
use aspis_crypto::stack;
use aspis_crypto::xwing::{CIPHERTEXT_LEN, XWingPublicKey};
use idl_rt::view::{Array, Bytes, Seq, Str};
use zeroize::Zeroize;

use crate::derive::{Moment, Secrets, Spare, WRAP_NONCE, wrap_key};
use crate::medium::{Failed, Medium, Place};
use crate::page;
use crate::sink::{Pieces, Refused};
use crate::types::{CrashHead, Date, EndKind, KeyKind, Method, SealedKey};
use crate::{CORE_LIMIT, MAX_SEQUENCE, Name, PAGE, RUNS, SEALED, TAG, WRAPPED};

/// How much stack below its own frame [`copy`] overwrites, in octets.
///
/// `crates/rt/tests/crash_stack.rs` measures how deep a copy goes on the host,
/// and checks that it is less than a third of this: 41,272 octets at most, in a
/// debug and a release build, for either key and for both. What a copier does on
/// the disk goes less deep, 29,464 octets with 64 places. A copier's
/// stack needs this much, a little more for its own frames, and whatever its
/// [`Snapshot`] and [`Medium`] use.
pub const STACK: usize = 160 << 10;

/// The memory that a copy is made in, which holds the server's octets for a
/// time: 228 KiB. The copier has one, for good.
pub struct Room {
    pub(crate) buffers: [[u8; SEALED]; 3],
    pub(crate) page: [u8; PAGE],
    runs: [Run; RUNS],
}

const _: () = assert!(size_of::<Room>() <= 229 << 10);

impl Room {
    /// Zeros.
    pub const fn new() -> Self {
        Self {
            buffers: [[0; SEALED]; 3],
            page: [0; PAGE],
            runs: [Run::EMPTY; RUNS],
        }
    }

    /// Overwrites everything in it.
    pub fn clear(&mut self) {
        for buffer in &mut self.buffers {
            buffer.zeroize();
        }
        self.page.zeroize();
        // Addresses and lengths of the server's memory, which no key opens
        // but which are nobody's business either.
        self.runs.fill(Run::EMPTY);
        core::hint::black_box(&mut self.runs);
    }

    /// Whether everything in it is zeros, for tests.
    pub fn is_clear(&self) -> bool {
        self.buffers.iter().flatten().all(|o| *o == 0)
            && self.page.iter().all(|o| *o == 0)
            && self.runs.iter().all(|run| *run == Run::EMPTY)
    }
}

impl Default for Room {
    fn default() -> Self {
        Self::new()
    }
}

/// What the head says of the server that crashed.
#[derive(Clone, Debug)]
pub struct About {
    /// The server's name.
    pub server: Name,
    /// Which run of it this was.
    pub run: u32,
    /// How it ended.
    pub ended: EndKind,
    /// The time, if the clock is trusted.
    pub time: Option<Date>,
    /// How many of its threads the snapshot leaves out.
    pub threads_left_out: u32,
    /// The initial image's SHA3-256.
    pub image: [u8; 32],
    /// The SHA3-256 of the server's program.
    pub program: [u8; 32],
}

/// Who can open the copies, and how the administrator's pair was made.
#[derive(Clone, Debug)]
pub struct Recipients {
    /// The passphrase's salt.
    pub salt: [u8; 16],
    /// Argon2id's memory in KiB.
    pub memory_kib: u32,
    /// Argon2id's passes.
    pub passes: u32,
    /// The administrator's public key.
    pub administrator: Option<XWingPublicKey>,
    /// The emergency public key.
    pub emergency: Option<XWingPublicKey>,
}

impl Recipients {
    fn each(&self) -> [(KeyKind, Option<&XWingPublicKey>); 2] {
        [
            (KeyKind::Administrator, self.administrator.as_ref()),
            (KeyKind::Emergency, self.emergency.as_ref()),
        ]
    }
}

/// A copy that was made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Copied {
    /// The hash in the head's page, which tells the copy from every other.
    pub head: [u8; 32],
    /// How many pieces it has.
    pub pieces: u16,
    /// What the core file holds and leaves out.
    pub core: Written,
}

/// Why there is no copy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CopyError {
    /// There are no random octets to make its keys of.
    NoRandom,
    /// Nobody could open it.
    NoKey,
    /// The sequence number is out of its bounds.
    Sequence,
    /// A public key that nothing can be encrypted to.
    BadKey(KeyKind),
    /// The core file can't be written: what the snapshot says doesn't fit
    /// together, or the limit is too small for the threads' registers.
    Core(aspis_core_dump::Error),
    /// The place couldn't be written or read.
    Medium,
    /// A head that this version can't write. It can't happen with what this
    /// module puts in.
    Head,
}

impl CopyError {
    /// Whether the place had been touched.
    fn is_late(self) -> bool {
        !matches!(self, Self::NoRandom | Self::NoKey | Self::Sequence)
    }
}

impl From<Failed> for CopyError {
    fn from(_: Failed) -> Self {
        CopyError::Medium
    }
}

/// Makes a copy of a stopped server in `place`: the region, as a rule.
///
/// Whatever was in the place is gone once the first three errors of
/// [`CopyError`] are ruled out. The caller looks before
/// ([`crate::places::waiting`]), since the first copy is to stay.
/// The order is: the place's head is cleared, the body written, then the
/// head, with a flush after each. So a place never has a head whose body isn't
/// whole.
///
/// `sequence` is [`crate::places::Places::next_sequence`], and `clock` the
/// clock's count now.
///
/// **However it ends,** `spare` is spent and cleared, `room` is zeros, and so
/// is the stack that it used, down to [`STACK`] octets. If it fails after it
/// touched the place, the place has no head, unless it can't be cleared any
/// more either: then it may have the head of a whole copy.
pub fn copy<S, M>(
    snapshot: &mut S,
    place: &mut Place<'_, M>,
    about: &About,
    recipients: &Recipients,
    numbers: (u64, u64),
    spare: &mut Spare,
    room: &mut Room,
) -> Result<Copied, CopyError>
where
    S: Snapshot + ?Sized,
    M: Medium + ?Sized,
{
    copy_wiping::<STACK, S, M>(snapshot, place, about, recipients, numbers, spare, room)
}

/// [`copy`], overwriting `OCTETS` octets of the stack. Only for the test that
/// measures how deep a copy goes, and looks for what it would leave there.
#[doc(hidden)]
pub fn copy_wiping<const OCTETS: usize, S, M>(
    snapshot: &mut S,
    place: &mut Place<'_, M>,
    about: &About,
    recipients: &Recipients,
    (sequence, clock): (u64, u64),
    spare: &mut Spare,
    room: &mut Room,
) -> Result<Copied, CopyError>
where
    S: Snapshot + ?Sized,
    M: Medium + ?Sized,
{
    let done = stack::wiped::<OCTETS, _>(|| {
        let moment = Moment {
            server: &about.server,
            run: about.run,
            sequence,
            clock,
        };
        let done = made(snapshot, place, about, recipients, &moment, spare, room);
        if done.is_err_and(CopyError::is_late) {
            // The head is written last, so there is one only if its own
            // write or flush failed. If this fails too, what is there is a
            // whole copy or an empty place.
            let _ = place.clear();
        }
        done
    });
    spare.clear();
    room.clear();
    done
}

#[inline(never)]
fn made<S, M>(
    snapshot: &mut S,
    place: &mut Place<'_, M>,
    about: &About,
    recipients: &Recipients,
    moment: &Moment<'_>,
    spare: &Spare,
    room: &mut Room,
) -> Result<Copied, CopyError>
where
    S: Snapshot + ?Sized,
    M: Medium + ?Sized,
{
    if recipients.each().iter().all(|(_, key)| key.is_none()) {
        return Err(CopyError::NoKey);
    }
    if !(1..=MAX_SEQUENCE).contains(&moment.sequence) {
        return Err(CopyError::Sequence);
    }
    let secrets = Secrets::draw(spare.random().ok_or(CopyError::NoRandom)?, moment);
    place.clear()?;

    // The body.
    let (core, pieces) = {
        let cipher = ChaCha20Poly1305Key::from_bytes(&secrets.key());
        let mut sink = Pieces::new(place, &cipher, &mut room.buffers);
        let core = match aspis_core_dump::write(snapshot, &mut sink, CORE_LIMIT, &mut room.runs) {
            Ok(core) => core,
            Err(e) => {
                return Err(match sink.refused() {
                    Some(Refused::Medium) => CopyError::Medium,
                    _ => CopyError::Core(e),
                });
            }
        };
        let pieces = sink.finish(core.size).map_err(|refused| match refused {
            Refused::Medium => CopyError::Medium,
            Refused::Order => CopyError::Core(aspis_core_dump::Error::Sink),
        })?;
        (core, pieces)
    };
    place.flush()?;
    let core_length = u32::try_from(core.size).map_err(|_| CopyError::Head)?;
    let body_length = u32::from(pieces)
        .checked_mul(TAG as u32)
        .and_then(|tags| tags.checked_add(core_length))
        .ok_or(CopyError::Head)?;
    // No plain octet is left in the buffers now: each piece was encrypted
    // where it lay. What a shorter last piece left behind it is an older
    // piece's end.
    let [buffer, second, _] = &mut room.buffers;
    let body_hash = place.body_hash(body_length, buffer)?;

    // Each key pair's ciphertext, and what the copy's key is encrypted under
    // for it.
    let mut ciphertexts = [[0; CIPHERTEXT_LEN]; 2];
    let mut wrap_keys = [const { None }; 2];
    let given = recipients
        .each()
        .into_iter()
        .filter_map(|(kind, key)| Some((kind, key?)));
    for ((kind, key), (ciphertext, wrap)) in given.zip(ciphertexts.iter_mut().zip(&mut wrap_keys)) {
        let (made, shared) = key
            .encapsulate(&secrets.encapsulation(kind))
            .map_err(|_| CopyError::BadKey(kind))?;
        *ciphertext = made.to_bytes();
        *wrap = Some((kind, wrap_key(kind, shared.as_bytes())));
    }

    // The head without what is encrypted, then with it.
    let mut wrapped = [[0; WRAPPED]; 2];
    let mut keys = ciphertexts.each_ref().map(|ciphertext| SealedKey {
        kind: KeyKind::Administrator,
        ciphertext: Array(Seq::Slice(ciphertext)),
        wrapped: Bytes::Borrowed(&[]),
    });
    let mut count = 0usize;
    for (key, (kind, _)) in keys.iter_mut().zip(wrap_keys.iter().flatten()) {
        key.kind = *kind;
        count = count.saturating_add(1);
    }
    let bare = CrashHead {
        format: page::FORMAT,
        method: Method::XWing,
        sequence: moment.sequence,
        server: Str::Borrowed(about.server.as_str()),
        run: about.run,
        ended: about.ended,
        time: about.time.clone(),
        core_length,
        body_length,
        pieces,
        pages_left_out: core.left_out,
        holes: core.holes,
        threads_left_out: about.threads_left_out,
        image: Array(Seq::Slice(&about.image)),
        program: Array(Seq::Slice(&about.program)),
        salt: Array(Seq::Slice(&recipients.salt)),
        memory_kib: recipients.memory_kib,
        passes: recipients.passes,
        keys: Seq::Slice(keys.get(..count).ok_or(CopyError::Head)?),
        body_hash: Array(Seq::Slice(&body_hash)),
    };
    let data = page::associated_data(&bare, second).ok_or(CopyError::Head)?;
    for ((_, key), out) in wrap_keys.iter().flatten().zip(&mut wrapped) {
        ChaCha20Poly1305Key::from_bytes(key)
            .seal(&WRAP_NONCE, data, &secrets.key()[..], out)
            .map_err(|_| CopyError::Head)?;
    }
    let mut full = keys.clone();
    for (key, wrapped) in full.iter_mut().zip(&wrapped) {
        key.wrapped = Bytes::Borrowed(wrapped);
    }
    let head = CrashHead {
        keys: Seq::Slice(full.get(..count).ok_or(CopyError::Head)?),
        ..bare.clone()
    };
    let page = &mut room.page;
    page::write(&head, page).map_err(|_| CopyError::Head)?;
    place.write(0, page)?;
    place.flush()?;
    Ok(Copied {
        head: page::digest(page),
        pieces,
        core,
    })
}
