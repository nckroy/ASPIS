// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The logic of the driver of a virtio-gpu device, in its 2D mode (C48;
//! ADR 0108; VIRTIO 1.4, section 5.7), tested on the host against a device
//! that also lies.
//!
//! | Module | What |
//! |---|---|
//! | [`wire`] | The commands and answers in octets |
//! | [`link`] | Batches of commands, each with an answer or a failure, and the memory that the device shares with the driver |
//! | [`screen`] | The pictures on the device: how a buffer gets into one, and that onto the screen |
//! | [`damage`] | What a picture lacks |
//! | [`pointer`] | The pointer's own layer |
//! | [`modes`] | The sizes that the output can have |
//! | [`mod@panic`] | What shows the kernel's report after a panic, when the driver no longer runs |
//!
//! [`Gpu`] is all of it, as the methods of `aspis.display` need it. The rules of
//! claims, buffers and damage are those of every display driver
//! ([`aspis_display::claims`]).
//!
//! **The driver touches no pixel of a client's.** The device reads the client's
//! memory by itself, through a mapping that lets it only read.
//!
//! **A device is not trusted** any more than a client. No number that it gives
//! is used as a size, a place or a count before it was held against what the
//! driver knows. One that hangs, or answers what makes no sense, is reset, and
//! all of the driver's calls end in time.
//!
//! Nothing here calls the kernel, allocates, or panics on what a client or the
//! device says.

#![no_std]
#![forbid(unsafe_code)]
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic
)]

pub mod damage;
pub mod link;
pub mod modes;
pub mod panic;
pub mod pointer;
pub mod screen;
pub mod wire;

use aspis_display::claims::{self, Claims, Limits};
use aspis_display::{OUTPUT, Owner, PixelFormat, Rect, Refusal};
use aspis_driver::Device;
use aspis_driver::worker::{Budget, Share};
use aspis_interfaces::aspis::display::v1::consts::MAX_POINTER;
use aspis_virtio::restart::Restart;

use modes::{Mode, Modes, Set};
use pointer::Pointer;
use screen::{Copied, Down, Ended, Health, NotShown, Outside, Screen};
use wire::{Command, Format};

/// Where the driver runs, above every client.
pub const PRIORITY: u8 = 150;

/// The entry's share, 10% of core 3, Display SVG's, which the worker gets nearly
/// whole. Core 1 has no room for it beside the programs of a login (ADR 0113). The
/// driver moves no pixels, so a frame costs it the same at every size: some
/// ten commands, and without an IOMMU a list of the buffer's pages.
///
/// Measured under emulation (`cargo xtask boot-test gpu-times`): 0.7 to 1.1 ms
/// for a frame, 1.4 in the slowest run, and 0.4 ms for a place of the pointer. So
/// one period's budget holds a usual frame also on a machine 1.6 times slower. One
/// that it doesn't hold waits for the next period.
pub const SHARE: Share = Share {
    core: 3,
    whole: Budget {
        budget_us: 2_000,
        period_us: 20_000,
    },
    priority: PRIORITY,
};

/// The format that clients draw in.
pub const FORMAT: PixelFormat = PixelFormat::BGRX8888;

/// Why a call did nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fail {
    No(Refusal),
    /// Nor will any other do something: the run ends.
    Over(Ended),
}

impl From<Refusal> for Fail {
    fn from(why: Refusal) -> Fail {
        Fail::No(why)
    }
}

/// An output of a virtio-gpu device, and all that its clients have there. `G`
/// stands for a client's grant.
#[derive(Debug)]
pub struct Gpu<D, O, G> {
    claims: Claims<G>,
    screen: Screen<D, O>,
    pointer: Pointer,
    /// None for a device without a screen: then there is no output.
    modes: Option<Modes>,
    gone: Option<Gone>,
}

/// The session whose claim ended because the device failed. Its next call says so.
#[derive(Clone, Copy, Debug)]
struct Gone {
    badge: u64,
    /// A call has said it. Until then a claim isn't answered as one that the session
    /// still has: a client that only asks whether the output is its own would take
    /// that for a yes, and wait before a screen that shows nothing of it.
    is_told: bool,
}

impl<D: Device<2>, O: Outside, G: Copy + Eq> Gpu<D, O, G> {
    /// Starts the device, and asks it for the modes of its screen. The output
    /// has the mode `first`, or [`modes::FALLBACK`]. Nothing is on the screen
    /// yet.
    pub fn start(device: D, outside: O, first: Option<Mode>) -> Result<Self, Ended> {
        let mut gpu = Gpu {
            claims: Claims::new(),
            screen: Screen::start(device, outside)?,
            pointer: Pointer::new(),
            modes: None,
            gone: None,
        };
        let screens = gpu.screen.link().screens();
        if screens.map_err(Ended::Fault)? > 0 {
            let offered = gpu.offered();
            gpu.screen.works()?;
            gpu.modes = Some(Modes::new(offered, first.unwrap_or(modes::FALLBACK)));
        }
        Ok(gpu)
    }

    /// The modes that the screen names, if it names any.
    fn offered(&mut self) -> Option<Set> {
        if !self.screen.link().has_edid() {
            return None;
        }
        let edid = self.screen.link().edid();
        let (all, octets) = self.screen.did(edid).ok()?;
        modes::read(all.get(..octets)?)
    }

    /// The mode of the output, if there is one.
    pub fn mode(&self) -> Option<Mode> {
        self.modes.map(|m| m.current())
    }

    pub fn owner(&self) -> Option<Owner<G>> {
        self.claims.owner()
    }

    /// The last frame's number, 0 before the first.
    pub fn frame(&self) -> u64 {
        self.claims.frame()
    }

    /// The register accesses that show a panic's report on the device, for the
    /// kernel to keep. None if the device can't read the framebuffer that the
    /// report is drawn on, or the accesses are more than the kernel makes.
    pub fn for_panic(&self) -> Option<&Restart> {
        self.screen.for_panic()
    }

    /// What the device copied for it.
    pub fn copied(&self) -> Copied {
        self.screen.copied()
    }

    pub fn outside(&mut self) -> &mut O {
        &mut self.screen.outside
    }

    pub fn device(&mut self) -> &mut D {
        self.screen.link().device()
    }

    /// The output that a method names.
    fn named(&self, output: u32) -> Result<Modes, Refusal> {
        match self.modes {
            Some(m) if output == OUTPUT => Ok(m),
            _ => Err(Refusal::NoSuchOutput),
        }
    }

    /// The same, if the session with this badge has it.
    fn claimed(&mut self, badge: u64, output: u32) -> Result<Modes, Refusal> {
        let modes = self.named(output)?;
        self.has_claim(badge)?;
        Ok(modes)
    }

    fn has_claim(&mut self, badge: u64) -> Result<(), Refusal> {
        let claimed = self.claims.claimed_by(badge);
        claimed.map_err(|no| match &mut self.gone {
            Some(gone) if gone.badge == badge => {
                gone.is_told = true;
                Refusal::OutputGone
            }
            _ => no,
        })
    }

    /// Does `f`, and then what follows if the device failed in it or just before
    /// it: the client has nothing any more, and claims again. The answer to its call
    /// says so.
    fn try_to<T>(&mut self, f: impl FnOnce(&mut Self) -> Result<T, Down>) -> Result<T, Fail> {
        self.tries(true, f)
    }

    /// For what nobody waits for, or what succeeds even if the device had to be started
    /// anew. The client's next call says that.
    fn quietly(&mut self, f: impl FnOnce(&mut Self) -> Result<(), Down>) -> Result<(), Ended> {
        match self.tries(false, f) {
            Err(Fail::Over(why)) => Err(why),
            _ => Ok(()),
        }
    }

    fn tries<T>(
        &mut self,
        is_told: bool,
        f: impl FnOnce(&mut Self) -> Result<T, Down>,
    ) -> Result<T, Fail> {
        let done = match self.screen.health() {
            Health::Works => f(self),
            // It failed before this.
            _ => Err(Down),
        };
        match self.screen.health() {
            Health::Works => done.map_err(|Down| Fail::No(Refusal::OutputGone)),
            Health::Restarted => {
                self.pointer.is_gone();
                if let Some(Owner { badge, .. }) = self.claims.owner() {
                    self.gone = Some(Gone { badge, is_told });
                }
                self.claims.end(&mut self.screen);
                self.screen.works().map_err(Fail::Over)?;
                Err(Fail::No(Refusal::OutputGone))
            }
            Health::Over(why) => Err(Fail::Over(why)),
        }
    }

    /// `points`: refused for an output that there isn't.
    pub fn points(&self, output: u32) -> Result<(), Refusal> {
        self.named(output).map(|_| ())
    }

    /// `modes`: the current one first.
    pub fn modes(&self, output: u32) -> Result<impl Iterator<Item = Mode> + use<D, O, G>, Refusal> {
        let modes = self.named(output)?;
        Ok((0..modes::MODES).map_while(move |n| modes.all().nth(n)))
    }

    /// `claim`. The console is there only if the kernel drew it until this
    /// call. A session that lost the output and hasn't heard of it hears it now, and
    /// has a claim from its next one on.
    pub fn claim(&mut self, by: Owner<G>, output: u32) -> Result<Option<O::Console>, Fail> {
        self.screen.link().begins();
        let modes = self.named(output)?;
        if let Some(gone) = &mut self.gone
            && gone.badge == by.badge
            && !gone.is_told
        {
            gone.is_told = true;
            return Err(Fail::No(Refusal::OutputGone));
        }
        let given = self.claims.claim(&mut self.screen, by);
        // It may have taken the output from another session.
        self.try_to(|g| {
            if given == Ok(true) {
                g.pointer.end(&mut g.screen)?;
                g.screen.fresh(modes.current());
            }
            Ok(())
        })?;
        given?;
        self.gone = self.gone.filter(|gone| gone.badge != by.badge);
        let console = self.screen.outside.claim();
        if console.is_some() {
            // The kernel drew until now, so this is the last of its text. If somebody
            // claimed that framebuffer before, through the driver that draws on it,
            // another client's pixels may be there.
            self.quietly(|g| g.screen.refresh()).map_err(Fail::Over)?;
        }
        Ok(console)
    }

    /// Shows the kernel's console as it is now, while nobody has claimed the
    /// output and the kernel draws. Whether it did. The program calls it every
    /// [`screen::MIRROR_MS`] until it says no. If somebody claimed the kernel's
    /// framebuffer through another driver, the old text goes from this screen.
    pub fn mirror(&mut self) -> Result<bool, Ended> {
        self.screen.link().begins();
        let mut shown = true;
        self.quietly(|g| {
            shown = g.screen.mirror()?;
            match shown || g.claims.owner().is_some() || !g.screen.has_mirror() {
                true => Ok(()),
                false => g.blacken(),
            }
        })?;
        Ok(shown)
    }

    /// `import_buffer`: `memory` has `height` rows of `width` pixels, a row
    /// every `stride` octets. Returns the buffer's ID.
    pub fn import(
        &mut self,
        badge: u64,
        memory: O::Memory,
        format: PixelFormat,
        size: (u32, u32, u32),
    ) -> Result<u32, Fail> {
        self.screen.link().begins();
        self.has_claim(badge)?;
        let mode = self.modes.ok_or(Refusal::BadBuffer)?.current();
        let limits = Limits {
            format: FORMAT,
            most: mode.octets(),
            dense: true,
        };
        let screen = &mut self.screen;
        let id = (self.claims).import(screen, badge, memory, &limits, format, size)?;
        if self.try_to(|g| g.screen.ready(mode))? {
            return Ok(id);
        }
        self.drop_buffer(badge, id)?;
        Err(Fail::No(Refusal::NoMemory))
    }

    /// `drop_buffer`. The device has forgotten it when this returns.
    pub fn drop_buffer(&mut self, badge: u64, buffer: u32) -> Result<(), Fail> {
        self.screen.link().begins();
        self.claims.drop_buffer(&mut self.screen, badge, buffer)?;
        self.quietly(|_| Ok(())).map_err(Fail::Over)
    }

    /// `present`: shows the buffer, and returns the frame's number.
    pub fn present(
        &mut self,
        badge: u64,
        output: u32,
        buffer: u32,
        damage: impl IntoIterator<Item = Rect>,
    ) -> Result<u64, Fail> {
        self.screen.link().begins();
        let mode = self.claimed(badge, output)?.current();
        let (place, buffer) = self.claims.buffer(buffer)?;
        let damage = claims::damage((mode.width, mode.height), &buffer, damage)?;
        let shown = self.try_to(|g| match g.screen.show(place, &damage, mode) {
            Ok(()) => Ok(true),
            Err(NotShown::Lost) => Ok(false),
            Err(NotShown::Down) => Err(Down),
        })?;
        if !shown {
            return Err(Fail::No(Refusal::BufferLost));
        }
        let frame = self.claims.count();
        self.screen.outside.presented(frame);
        Ok(frame)
    }

    /// `set_mode`: returns once the screen has the new size, and is black.
    pub fn set_mode(
        &mut self,
        badge: u64,
        output: u32,
        width: u32,
        height: u32,
    ) -> Result<(), Fail> {
        self.screen.link().begins();
        let modes = self.claimed(badge, output)?;
        let mode = modes.find(width, height).ok_or(Refusal::NotSupported)?;
        if mode == modes.current() {
            return Ok(());
        }
        // Nothing has changed if there is no memory for it.
        let new = self.try_to(|g| g.screen.create(Format::Bgrx, mode))?;
        let new = new.ok_or(Refusal::NoMemory)?;
        self.try_to(|g| {
            g.pointer.end(&mut g.screen)?;
            g.screen.blank(new, mode)?;
            g.claims.drop_all(&mut g.screen);
            Ok(())
        })?;
        if let Some(m) = &mut self.modes {
            m.change(mode);
        }
        Ok(())
    }

    /// `flip`, which this device can't do: it only shows pictures of its own.
    pub fn flip(&self, badge: u64, output: u32, buffer: u32) -> Refusal {
        let allowed = self.named(output);
        allowed
            .and_then(|_| self.claims.claimed_by(badge))
            .and_then(|()| self.claims.buffer(buffer))
            .err()
            .unwrap_or(Refusal::NotSupported)
    }

    /// `set_pointer`: `pixels` in `height` rows of `width`, or none.
    pub fn set_pointer(
        &mut self,
        badge: u64,
        output: u32,
        pixels: Option<&[u8]>,
        (width, height): (u32, u32),
        hot: (u32, u32),
    ) -> Result<(), Fail> {
        self.screen.link().begins();
        self.claimed(badge, output)?;
        let Some(pixels) = pixels else {
            self.pointer.clear();
            return self.look_at_pointer();
        };
        let side = 1..=MAX_POINTER.min(pointer::SIDE);
        if !side.contains(&width)
            || !side.contains(&height)
            || pixels.len() as u64 != u64::from(width) * u64::from(height) * 4
            || hot.0 >= width
            || hot.1 >= height
        {
            return Err(Fail::No(Refusal::BadPointer));
        }
        if !self.try_to(|g| g.pointer.looks(&mut g.screen, pixels, width, hot))? {
            return Err(Fail::No(Refusal::NoMemory));
        }
        self.look_at_pointer()
    }

    /// `move_pointer`.
    pub fn move_pointer(
        &mut self,
        badge: u64,
        output: u32,
        place: (u32, u32),
        shown: bool,
    ) -> Result<(), Fail> {
        self.screen.link().begins();
        let mode = self.claimed(badge, output)?.current();
        self.pointer.moves(place, shown, mode);
        self.look_at_pointer()
    }

    fn look_at_pointer(&mut self) -> Result<(), Fail> {
        self.try_to(|g| g.pointer.tend(&mut g.screen))
    }

    /// Ends the claim of a session that has ended. The screen keeps its
    /// picture. The program calls it after each request.
    pub fn settle(&mut self, lives: impl Fn(u64) -> bool) -> Result<(), Ended> {
        self.screen.link().begins();
        // Its badge may be another session's later.
        self.gone = self.gone.filter(|gone| lives(gone.badge));
        let ended = self.claims.settle(&mut self.screen, lives);
        self.quietly(|g| match ended {
            true => g.pointer.end(&mut g.screen),
            false => Ok(()),
        })
    }

    /// The node goes off. The claim ends, so the pointer goes and none comes back,
    /// also if a client's last call is still on its way. The screen keeps its
    /// picture.
    pub fn stop(&mut self) -> Result<(), Ended> {
        self.settle(|_| false)
    }

    /// Looks whether the device has done what it was told of the pointer, and
    /// tells it the last place. The program calls it when something woke it,
    /// and at [`Gpu::due`].
    pub fn look(&mut self) -> Result<(), Ended> {
        self.screen.link().begins();
        self.quietly(|g| g.pointer.tend(&mut g.screen))
    }

    /// When [`Gpu::look`] is due, in milliseconds, if nothing comes before.
    pub fn due(&mut self) -> Option<u64> {
        self.screen.link().due()
    }

    /// Makes the screen black: nobody has claimed it again for a while, and
    /// the picture that is there may be private.
    pub fn darken(&mut self) -> Result<(), Ended> {
        self.screen.link().begins();
        self.quietly(Self::blacken)
    }

    fn blacken(&mut self) -> Result<(), Down> {
        let Some(mode) = self.mode() else {
            return Ok(());
        };
        self.pointer.end(&mut self.screen)?;
        match self.screen.create(Format::Bgrx, mode)? {
            Some(new) => self.screen.blank(new, mode),
            None => self.screen.off(),
        }
    }

    /// Has the device do one more thing, for a test.
    #[doc(hidden)]
    pub fn does(&mut self, command: Command) -> Result<(), Fail> {
        self.try_to(|g| g.screen.send(&[command].into()))
    }
}
