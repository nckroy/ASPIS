// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a surface is for.

use aspis_interfaces::aspis::surface::v1::types::SurfaceKind;

/// The client that is the window manager itself.
pub const MANAGER: u32 = 0;

/// What a surface is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// The window manager's document, which places all the others.
    Root,
    /// A window's content.
    Window,
    /// Where a passphrase is typed. The window manager's.
    Pad,
    /// The kernel's console. Step D2 makes it. The window manager can't.
    Console,
}

impl Kind {
    /// None for one that this server doesn't know.
    pub fn of(k: SurfaceKind) -> Option<Kind> {
        Some(match k {
            SurfaceKind::ROOT => Kind::Root,
            SurfaceKind::WINDOW => Kind::Window,
            SurfaceKind::PAD => Kind::Pad,
            SurfaceKind::CONSOLE => Kind::Console,
            _ => return None,
        })
    }

    /// Whether the window manager may make one for this client.
    pub(crate) fn made_for(self, client: u32) -> bool {
        match self {
            Kind::Root | Kind::Pad => client == MANAGER,
            Kind::Window => true,
            Kind::Console => false,
        }
    }

    /// Whether there may be only so many ([`OF_ONE_KIND`]).
    ///
    /// [`OF_ONE_KIND`]: crate::limits::OF_ONE_KIND
    pub(crate) fn is_rare(self) -> bool {
        matches!(self, Kind::Root | Kind::Pad)
    }
}

impl From<Kind> for SurfaceKind {
    fn from(k: Kind) -> SurfaceKind {
        match k {
            Kind::Root => SurfaceKind::ROOT,
            Kind::Window => SurfaceKind::WINDOW,
            Kind::Pad => SurfaceKind::PAD,
            Kind::Console => SurfaceKind::CONSOLE,
        }
    }
}
