// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The pictures on the device, and how a client's buffer gets into them.
//!
//! **A frame is never drawn where one can see it.** There are [`RESOURCES`]
//! pictures of the output's size, and one of them is on the screen. The device
//! copies what changed from the client's buffer to another one, and only when
//! that is done, the screen gets that one instead. So a frame is there whole or
//! not at all. A picture that wasn't on the screen for a frame lacks its
//! damage, which the next copy brings along.
//!
//! **Somebody else's memory is never shown.** A client can take a buffer's
//! memory away at any moment. The kernel then ends the device's mapping, but an
//! emulator may still read the pages where they were, though they are another
//! process's by now (ADR 0075, Consequences). So the mapping is looked at once
//! more after the copy. If it is gone, the picture is destroyed, and nobody has
//! seen it.
//!
//! **Until the first frame it shows what the kernel draws** ([`Screen::mirror`]).
//! The kernel's console is on the framebuffer that the firmware set up, which is
//! another screen. The device copies that memory by itself into a picture of its
//! own, again and again, and nobody draws anything twice.
//!
//! **Memory goes back only after the device has let go of it:** it has
//! answered that it forgets the pages, or it was reset. If it can't be reset
//! either, the memory isn't given back at all, and the run is over.

use core::fmt;

use aspis_display::claims::{Damage, Mapper};
use aspis_display::{BUFFERS, NotMapped, PAGE, StillMapped};
use aspis_driver::Device;
use aspis_virtio::Fault;
use aspis_virtio::restart::Restart;

use crate::damage::{Parts, Rect, whole};
use crate::link::{Batch, Failed, Link};
use crate::modes::Mode;
use crate::wire::{Command, Cursor, Format, Resource, Wrong};

/// How many pictures of the output's size the device keeps. Two mean one copy
/// of each frame's damage more. A third would leave the one that went off the
/// screen alone for a frame.
pub const RESOURCES: usize = 2;

/// Most octets of all buffers together: the driver's window in the device's
/// address space.
pub const WINDOW: u64 = 12 * 1024 * 1024;

/// A device that fails twice in this time isn't started anew by this run.
pub const AGAIN_MS: u64 = 60_000;

/// How often the kernel's console is copied, in milliseconds.
pub const MIRROR_MS: u64 = 100;

/// When the kernel's console is copied to the screen again.
///
/// **A driver without an output never has to wake up for it.** A time that has
/// passed and that nobody moves on keeps the driver's thread awake, so it uses its
/// whole share of a core for nothing, and whatever shares that core is late: keys
/// too.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mirror(Option<u64>);

impl Mirror {
    /// Due at once, if there is an output.
    pub fn of<T>(output: &Option<T>) -> Mirror {
        Mirror(output.as_ref().map(|_| 0))
    }

    /// When to copy it again, in milliseconds. None for never.
    pub fn due(&self) -> Option<u64> {
        self.0
    }

    pub fn is_due(&self, now_ms: u64) -> bool {
        self.0.is_some_and(|at| at <= now_ms)
    }

    /// It was copied, or it is `shown` no more, and then never again.
    pub fn did(&mut self, shown: bool, now_ms: u64) {
        self.0 = shown.then(|| now_ms.saturating_add(MIRROR_MS));
    }
}

/// What the logic needs of the program around it, besides the device. A place
/// is a number below [`BUFFERS`].
pub trait Outside {
    /// A client's memory, as its request gave it.
    type Memory;
    /// The kernel console's state, as the kernel's claim returns it.
    type Console;

    /// The kernel stops drawing its console. Returns the console's state if it
    /// drew until this call.
    fn claim(&mut self) -> Option<Self::Console>;

    /// The size of the framebuffer that the kernel draws its console on, if the
    /// device can read that: row after row without a gap, in this driver's
    /// format. None once anybody has claimed the display.
    fn kernels(&mut self) -> Option<Mode>;

    /// The size of that framebuffer whoever draws there, since a panic's report is
    /// drawn on it after a claim too.
    fn framebuffer(&mut self) -> Option<Mode>;

    /// Where the device finds the octet `at` of that framebuffer, as
    /// [`Outside::find`].
    fn find_kernels(&mut self, at: u64) -> Option<(u64, u64)>;

    /// The pages of `memory`, if the device can read it: it is anonymous, no
    /// clone, and not destroyed.
    fn pages(&mut self, memory: &Self::Memory) -> Option<u64>;

    /// Keeps `memory`, and maps its first `pages` pages for the device to
    /// read, `at` octets from the start of the window ([`WINDOW`]).
    fn map(
        &mut self,
        place: usize,
        at: u64,
        memory: Self::Memory,
        pages: u64,
    ) -> Result<(), NotMapped>;

    /// Ends the mapping, if it is still there, and gives up the memory.
    fn unmap(&mut self, place: usize) -> Result<(), StillMapped>;

    /// Whether the mapping is there, and has been since [`Outside::map`].
    fn is_mapped(&mut self, place: usize) -> bool;

    /// Where the device finds the octet `at` of the mapping, a multiple of the
    /// page's size, and how many octets follow it there.
    fn find(&mut self, place: usize, at: u64) -> Option<(u64, u64)>;

    /// Frame `frame` is on the screen, and its buffer free again.
    fn presented(&mut self, frame: u64);
}

/// The device doesn't work, and the run ends. The root server decides when the
/// next one begins.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ended {
    /// It can't be started.
    Fault(Fault),
    /// It failed a second time in [`AGAIN_MS`].
    Again,
}

impl fmt::Display for Ended {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Ended::Fault(e) => write!(f, "the device can't be started: {e}"),
            Ended::Again => f.write_str("the device failed again"),
        }
    }
}

/// The device failed during this. It has no pictures any more, and
/// [`Screen::health`] says whether it works again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Down;

/// How the device is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Health {
    Works,
    /// It was reset and works again, but all that it had is gone.
    Restarted,
    Over(Ended),
}

/// Why a frame isn't on the screen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotShown {
    /// The client took the buffer's memory away.
    Lost,
    Down,
}

impl From<Down> for NotShown {
    fn from(Down: Down) -> NotShown {
        NotShown::Down
    }
}

/// What the device copied for the last frame.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Copied {
    pub rectangles: u32,
    pub pixels: u64,
}

/// A picture that the device keeps.
#[derive(Clone, Copy, Debug)]
struct Picture {
    resource: Resource,
    /// The place of the buffer that the device copies from.
    buffer: Option<usize>,
    /// What it lacks of the client's last frame.
    lacks: Parts,
}

/// Which part of the window each place has: where it begins, and how long it
/// is, in octets.
#[derive(Clone, Copy, Debug, Default)]
struct Window([Option<(u64, u64)>; BUFFERS]);

impl Window {
    /// The first gap that is long enough.
    fn take(&mut self, place: usize, octets: u64) -> Option<u64> {
        let taken = self.0;
        let fits = |at: u64| {
            let apart = |&(from, long): &(u64, u64)| at + octets <= from || from + long <= at;
            octets <= WINDOW && at + octets <= WINDOW && taken.iter().flatten().all(apart)
        };
        // It begins at the window's start, or where another one ends.
        let ends = taken.iter().flatten().map(|(from, long)| from + long);
        let at = core::iter::once(0)
            .chain(ends)
            .filter(|at| fits(*at))
            .min()?;
        *self.0.get_mut(place)? = Some((at, octets));
        Some(at)
    }

    fn give_back(&mut self, place: usize) {
        if let Some(p) = self.0.get_mut(place) {
            *p = None;
        }
    }
}

/// The device's pictures, and the clients' buffers.
#[derive(Debug)]
pub struct Screen<D, O> {
    link: Link<D>,
    pub outside: O,
    window: Window,
    pictures: [Option<Picture>; RESOURCES],
    /// Which one is on the screen.
    front: Option<usize>,
    /// The picture of the kernel's console, and its size. It is there until
    /// another one is on the screen.
    mirror: Option<(Resource, Mode)>,
    for_panic: Option<Restart>,
    /// The number of the last resource.
    last: Resource,
    health: Health,
    /// When the device failed last.
    failed: Option<u64>,
    copied: Copied,
}

impl<D: Device<2>, O: Outside> Screen<D, O> {
    /// Starts the device.
    pub fn start(device: D, outside: O) -> Result<Screen<D, O>, Ended> {
        let mut screen = Screen {
            link: Link::new(device),
            outside,
            window: Window::default(),
            pictures: [None; RESOURCES],
            front: None,
            mirror: None,
            for_panic: None,
            last: 0,
            health: Health::Works,
            failed: None,
            copied: Copied::default(),
        };
        screen.link.reset().map_err(Ended::Fault)?;
        // Whoever had the device before may have left a pointer.
        let hidden = screen.link.point(&Cursor::NONE);
        match screen.did(hidden) {
            Err(Down) => screen.works().map(|()| screen),
            Ok(()) => {
                screen.leave_for_panic();
                Ok(screen)
            }
        }
    }

    /// Leaves what shows a panic's report, after each start of the device: a start
    /// clears the driver's memory.
    fn leave_for_panic(&mut self) {
        let (link, outside) = (&mut self.link, &mut self.outside);
        self.for_panic = outside.framebuffer().and_then(|mode| {
            let mut n = 0;
            let is_listed = pieces(
                mode,
                |at| outside.find_kernels(at),
                |address, octets| {
                    n += 1;
                    link.list_for_panic(n - 1, address, octets)
                },
            );
            is_listed.then(|| link.leave_for_panic(mode, n)).flatten()
        });
    }

    /// The register accesses that show a panic's report on the device, if they
    /// can. They are the same after each start of the device.
    pub fn for_panic(&self) -> Option<&Restart> {
        self.for_panic.as_ref()
    }

    pub fn link(&mut self) -> &mut Link<D> {
        &mut self.link
    }

    /// How the device is.
    pub fn health(&self) -> Health {
        self.health
    }

    /// The restart is known to whoever has to know. If the run is over, it
    /// stays so.
    pub fn works(&mut self) -> Result<(), Ended> {
        match self.health {
            Health::Over(why) => Err(why),
            _ => {
                self.health = Health::Works;
                Ok(())
            }
        }
    }

    /// What was copied for the last frame.
    pub fn copied(&self) -> Copied {
        self.copied
    }

    /// Handles what the device did. If it failed, it is started anew here,
    /// once in [`AGAIN_MS`], and nothing that it had is there any more.
    pub fn did<T>(&mut self, what: Result<T, Failed>) -> Result<T, Down> {
        let why = match what {
            Ok(done) => return Ok(done),
            Err(why) => why,
        };
        if let Health::Over(_) = self.health {
            return Err(Down);
        }
        self.link.device().failed(&why);
        self.pictures = [None; RESOURCES];
        self.front = None;
        self.mirror = None;
        let now = self.link.now();
        let before = self.failed.replace(now);
        self.health = if before.is_some_and(|b| now.saturating_sub(b) < AGAIN_MS) {
            Health::Over(Ended::Again)
        } else {
            match self.restart() {
                Ok(()) => Health::Restarted,
                Err(Failed::Fault(e)) => Health::Over(Ended::Fault(e)),
                Err(_) => Health::Over(Ended::Again),
            }
        };
        Err(Down)
    }

    fn restart(&mut self) -> Result<(), Failed> {
        self.link.reset()?;
        self.leave_for_panic();
        self.link.point(&Cursor::NONE)?;
        self.link.pointed()
    }

    pub fn send(&mut self, batch: &Batch) -> Result<(), Down> {
        let sent = self.link.send(batch);
        self.did(sent)
    }

    /// Makes a picture of this size. None: the device has no memory for it.
    pub fn create(&mut self, format: Format, size: Mode) -> Result<Option<Resource>, Down> {
        // Numbers aren't used again, but for one that 2^32 others came after.
        self.last = self.last.wrapping_add(1).max(1);
        let made = self.link.send(&Batch::from([Command::Create {
            resource: self.last,
            format,
            width: size.width,
            height: size.height,
        }]));
        match made {
            Err(Failed::Wrong(Wrong::OutOfMemory)) => Ok(None),
            made => self.did(made).map(|()| Some(self.last)),
        }
    }

    /// Makes the pictures that aren't there. Whether the device had memory.
    pub fn ready(&mut self, mode: Mode) -> Result<bool, Down> {
        for n in 0..RESOURCES {
            if self.picture(n).is_some() {
                continue;
            }
            let Some(resource) = self.create(Format::Bgrx, mode)? else {
                return Ok(false);
            };
            self.keep(n, resource, mode);
        }
        Ok(true)
    }

    fn picture(&mut self, n: usize) -> Option<&mut Picture> {
        self.pictures.get_mut(n)?.as_mut()
    }

    fn keep(&mut self, n: usize, resource: Resource, mode: Mode) {
        if let Some(to) = self.pictures.get_mut(n) {
            *to = Some(Picture {
                resource,
                buffer: None,
                lacks: Parts::whole(mode),
            });
        }
    }

    /// The next frame is the first of a client: no picture has anything of
    /// it.
    pub fn fresh(&mut self, mode: Mode) {
        for p in self.pictures.iter_mut().flatten() {
            p.lacks = Parts::whole(mode);
        }
    }

    /// Shows the buffer at `place`, which is as large as the output, and in
    /// which `damage` changed since the last frame.
    pub fn show(&mut self, place: usize, damage: &Damage, mode: Mode) -> Result<(), NotShown> {
        self.copied = Copied::default();
        for p in self.pictures.iter_mut().flatten() {
            p.lacks.add_all(damage);
        }
        // What changes on the screen.
        let front = self.front.and_then(|n| *self.pictures.get(n)?);
        let changed = match front {
            Some(p) => p.lacks.around(),
            None => Some(whole(mode)),
        };
        let Some(changed) = changed else {
            return Ok(());
        };
        if !self.outside.is_mapped(place) {
            self.lost(place)?;
            return Err(NotShown::Lost);
        }
        let back = self.front.map_or(0, |n| (n + 1) % RESOURCES);
        if !self.ready(mode)? {
            // It had memory for them once.
            self.did(Err(Failed::Wrong(Wrong::OutOfMemory)))?;
        }
        let Some(picture) = self.picture(back).copied() else {
            return Err(NotShown::Down);
        };

        let resource = picture.resource;
        let mut batch = Batch::default();
        if picture.buffer != Some(place) {
            if picture.buffer.is_some() {
                batch.push(Command::Detach(resource));
            }
            if !self.list(mode, |outside, at| outside.find(place, at)) {
                self.lost(place)?;
                return Err(NotShown::Lost);
            }
            let entries = self.link.listed();
            batch.push(Command::Attach { resource, entries });
        }
        for &rect in picture.lacks.as_slice() {
            batch.push(Command::Transfer {
                resource,
                rect,
                offset: u64::from(rect.y) * mode.row()
                    + u64::from(rect.x) * u64::from(aspis_display::PIXEL),
            });
        }
        let sent = self.link.send(&batch);
        if let Err(Failed::Wrong(Wrong::Error(_))) = sent
            && !self.outside.is_mapped(place)
        {
            // The device didn't find the memory: the client took it away just
            // before. That is no fault of the device's.
            if let Some(p) = self.pictures.get_mut(back) {
                *p = None;
            }
            self.send(&Batch::from([Command::Unref(resource)]))?;
            self.lost(place)?;
            return Err(NotShown::Lost);
        }
        self.did(sent)?;
        self.copied = Copied {
            rectangles: picture.lacks.as_slice().len() as u32,
            pixels: picture.lacks.pixels(),
        };
        if let Some(p) = self.picture(back) {
            p.buffer = Some(place);
            p.lacks = Parts::NONE;
        }
        // Now nothing reads the buffer any more. If it was there until now, it
        // was the client's while it was read.
        if !self.outside.is_mapped(place) {
            self.lost(place)?;
            return Err(NotShown::Lost);
        }
        self.flip(back, resource, changed, mode)?;
        Ok(())
    }

    /// Puts a picture on the screen, on which so much changes.
    fn flip(
        &mut self,
        n: usize,
        resource: Resource,
        changed: Rect,
        mode: Mode,
    ) -> Result<(), Down> {
        self.send(&Batch::from([
            Command::SetScanout {
                resource,
                rect: whole(mode),
            },
            Command::Flush {
                resource,
                rect: changed,
            },
        ]))?;
        self.front = Some(n);
        let Some((mirror, _)) = self.mirror.take() else {
            return Ok(());
        };
        self.send(&Batch::from([
            Command::Detach(mirror),
            Command::Unref(mirror),
        ]))
    }

    /// Shows what the kernel has drawn, if it still draws. Whether it did. Nobody
    /// has claimed the output then, so no other picture is there.
    pub fn mirror(&mut self) -> Result<bool, Down> {
        let Some(mode) = self.outside.kernels() else {
            return Ok(false);
        };
        if self.mirror.is_some_and(|(_, m)| m == mode) {
            self.refresh()?;
            return Ok(true);
        }
        let Some(resource) = self.create(Format::Bgrx, mode)? else {
            return Ok(false);
        };
        if !self.list(mode, |outside, at| outside.find_kernels(at)) {
            self.send(&Batch::from([Command::Unref(resource)]))?;
            return Ok(false);
        }
        let (entries, rect) = (self.link.listed(), whole(mode));
        self.send(&Batch::from([
            Command::Attach { resource, entries },
            Command::Transfer {
                resource,
                rect,
                offset: 0,
            },
            Command::SetScanout { resource, rect },
            Command::Flush { resource, rect },
        ]))?;
        self.mirror = Some((resource, mode));
        Ok(true)
    }

    /// Whether a picture of the kernel's console is on the screen.
    pub fn has_mirror(&self) -> bool {
        self.mirror.is_some()
    }

    /// Copies the kernel's console once more, if it is on the screen. For the claim
    /// that ended the kernel's drawing: nobody has drawn there since.
    pub fn refresh(&mut self) -> Result<(), Down> {
        let Some((resource, mode)) = self.mirror else {
            return Ok(());
        };
        let rect = whole(mode);
        self.send(&Batch::from([
            Command::Transfer {
                resource,
                rect,
                offset: 0,
            },
            Command::Flush { resource, rect },
        ]))
    }

    /// Makes the list of where the device finds a picture of this size.
    fn list(&mut self, mode: Mode, find: impl Fn(&mut O, u64) -> Option<(u64, u64)>) -> bool {
        self.link.clear_list();
        let (link, outside) = (&mut self.link, &mut self.outside);
        pieces(
            mode,
            |at| find(outside, at),
            |address, octets| link.list(address, octets),
        )
    }

    /// The buffer's memory is gone. What was copied from it may be somebody
    /// else's, so a picture that isn't on the screen goes too. The one that is
    /// there was copied while the memory was the client's.
    fn lost(&mut self, place: usize) -> Result<(), Down> {
        let mut batch = Batch::default();
        for (n, p) in self.pictures.iter_mut().enumerate() {
            let Some(picture) = p else { continue };
            if picture.buffer != Some(place) {
                continue;
            }
            picture.buffer = None;
            batch.push(Command::Detach(picture.resource));
            if self.front != Some(n) {
                batch.push(Command::Unref(picture.resource));
                *p = None;
            }
        }
        match batch.is_empty() {
            true => Ok(()),
            false => self.send(&batch),
        }
    }

    /// Has the device forget the memory at `place`.
    fn let_go(&mut self, place: usize) -> Result<(), Down> {
        let mut batch = Batch::default();
        for picture in self.pictures.iter_mut().flatten() {
            if picture.buffer == Some(place) {
                picture.buffer = None;
                batch.push(Command::Detach(picture.resource));
            }
        }
        match batch.is_empty() {
            true => Ok(()),
            false => self.send(&batch),
        }
    }

    /// Shows the new picture `resource`, which has this size and becomes black
    /// first, and destroys all others.
    pub fn blank(&mut self, resource: Resource, mode: Mode) -> Result<(), Down> {
        // Not every device clears a new picture.
        if !self.link.list_zeros(mode.octets()) {
            return Err(Down);
        }
        let entries = self.link.listed();
        self.send(&Batch::from([
            Command::Attach { resource, entries },
            Command::Transfer {
                resource,
                rect: whole(mode),
                offset: 0,
            },
        ]))?;
        self.flip(0, resource, whole(mode), mode)?;
        // Not before: a device shows no picture that has no memory.
        let mut batch = Batch::from([Command::Detach(resource)]);
        for picture in core::mem::take(&mut self.pictures).iter().flatten() {
            if picture.buffer.is_some() {
                batch.push(Command::Detach(picture.resource));
            }
            batch.push(Command::Unref(picture.resource));
        }
        self.keep(0, resource, mode);
        self.send(&batch)
    }

    /// Shows nothing at all.
    pub fn off(&mut self) -> Result<(), Down> {
        self.front = None;
        self.mirror = None;
        self.send(&Batch::from([Command::SetScanout {
            resource: 0,
            rect: Rect::default(),
        }]))
    }
}

/// Finds a picture of this size piece by piece, and puts each piece into a list.
/// Whether the device can read all of it, and the list had room.
fn pieces(
    mode: Mode,
    mut find: impl FnMut(u64) -> Option<(u64, u64)>,
    mut put: impl FnMut(u64, u32) -> bool,
) -> bool {
    /// The longest entry, of whole pages.
    const LONGEST: u64 = u32::MAX as u64 / PAGE * PAGE;
    let (mut at, all) = (0, mode.octets());
    while at < all {
        let Some((address, octets)) = find(at) else {
            return false;
        };
        let part = octets.min(all - at).min(LONGEST);
        if !put(address, part as u32) {
            return false;
        }
        at += part;
    }
    true
}

impl<D: Device<2>, O: Outside> Mapper for Screen<D, O> {
    type Memory = O::Memory;

    fn pages(&mut self, memory: &O::Memory) -> Option<u64> {
        self.outside.pages(memory)
    }

    fn map(&mut self, place: usize, memory: O::Memory, pages: u64) -> Result<(), NotMapped> {
        let octets = pages.checked_mul(PAGE).ok_or(NotMapped::NoMemory)?;
        let at = self.window.take(place, octets);
        let at = at.ok_or(NotMapped::NoMemory)?;
        let mapped = self.outside.map(place, at, memory, pages);
        if mapped.is_err() {
            self.window.give_back(place);
        }
        mapped
    }

    fn unmap(&mut self, place: usize) -> Result<(), StillMapped> {
        // If this fails, the device was reset, and has forgotten it too. If
        // that failed, nobody knows what it still reads.
        let _ = self.let_go(place);
        if let Health::Over(_) = self.health {
            return Err(StillMapped);
        }
        self.outside.unmap(place)?;
        self.window.give_back(place);
        Ok(())
    }
}
