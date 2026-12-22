// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Why the driver says no.

use aspis_interfaces::aspis::display::v1::errors::{Error, detail};

/// The errors of `aspis.display`, by name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    NoSuchOutput,
    AlreadyClaimed,
    NotClaimed,
    BadBuffer,
    /// Every place that can hold a buffer does. `maximum` is how many can.
    TooManyBuffers {
        maximum: u32,
    },
    NoSuchBuffer,
    BadDamage,
    NotSupported,
    /// Part of a frame's damage may have been written, and a claim that the
    /// session had may be gone.
    OutputGone,
    /// Part of the damage may be on the screen.
    BufferLost,
    NoMemory,
}

impl From<Refusal> for Error<'_> {
    fn from(r: Refusal) -> Self {
        let unknown_ = Default::default();
        match r {
            Refusal::NoSuchOutput => Error::NoSuchOutput(detail::NoSuchOutput { unknown_ }),
            Refusal::AlreadyClaimed => Error::AlreadyClaimed(detail::AlreadyClaimed { unknown_ }),
            Refusal::NotClaimed => Error::NotClaimed(detail::NotClaimed { unknown_ }),
            Refusal::BadBuffer => Error::BadBuffer(detail::BadBuffer { unknown_ }),
            Refusal::TooManyBuffers { maximum } => {
                Error::TooManyBuffers(detail::TooManyBuffers { maximum, unknown_ })
            }
            Refusal::NoSuchBuffer => Error::NoSuchBuffer(detail::NoSuchBuffer { unknown_ }),
            Refusal::BadDamage => Error::BadDamage(detail::BadDamage { unknown_ }),
            Refusal::NotSupported => Error::NotSupported(detail::NotSupported { unknown_ }),
            Refusal::OutputGone => Error::OutputGone(detail::OutputGone { unknown_ }),
            Refusal::BufferLost => Error::BufferLost(detail::BufferLost { unknown_ }),
            Refusal::NoMemory => Error::NoMemory(detail::NoMemory { unknown_ }),
        }
    }
}
