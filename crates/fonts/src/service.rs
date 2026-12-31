// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! [`FontService`], what the thread that answers has: `aspis.font/1` over a
//! [`Catalog`], and `aspis.lifecycle/1` for the root server.
//!
//! **It never checks a file.** That takes long, and somebody else's file may
//! have it end the program. Another thread does it ([`crate::loading`]),
//! and hands over what passed ([`FontService::add`]). So every call here is
//! bounded: by a font's limits, by the few entries of its lists, and by
//! [`KEPT`].
//!
//! **Clients read alone,** and nothing that one of them asks changes what
//! another one hears. The last blocks of outlines are kept, since a client gets
//! them in parts.

use alloc::{boxed::Box, vec::Vec};

use aspis_call::{
    authorize::{Bootstrap, Objects},
    limits::{Bound, Limits, Served, Table},
    server::{Host, Service},
    session::Object,
    stream::BatchWriter,
    streams::{Pulled, Source},
};
use aspis_font_info::{self as info, About, BLOCK, Name, Want};
use aspis_interfaces::aspis::{
    font::v1::{
        self as font,
        errors::{Error, detail},
        methods as m, types,
    },
    lifecycle::v1 as lifecycle,
};
use aspis_rt::slots::CSlot;
use aspis_session::{Server, lifecycle::Idle, server::RUNTIME_SLOTS};
use idl_rt::{
    cap::CapArg,
    channel::{Ctx, Fail, Request, Responder},
    view::{Array, Bytes, Seq, Str, Unknown},
};

use crate::{Catalog, Checked, Full};

/// The endpoint that it serves on, as the boot manifest names it.
pub const ENDPOINT: &str = "fonts";

const LIFECYCLE: u8 = 1;

/// What it serves. Only the root server has a session of the last.
pub static SERVED: [Served; 2] = [
    Served {
        meta: &font::META,
        highest_minor: font::MINOR,
    },
    Served {
        meta: &lifecycle::META,
        highest_minor: lifecycle::MINOR,
    },
];

/// Clients, each with a grant of its own.
pub const GRANTS: usize = 4;
/// One for each, the root server's, and the server's own.
const ACCOUNTS: usize = GRANTS + 2;
/// Sessions kept for each client, and the most that it has at once: one that
/// lost its answer may bind again before its old session is gone.
const SESSIONS: usize = 4;
/// Answers to repeat. No method here needs one, but for the root server's.
const CELLS: usize = 2 * ACCOUNTS;

/// The server's limits. No answer that is kept holds a capability, although
/// `wait_points` gives one.
pub const LIMITS: Limits = Limits {
    slots: 48,
    runtime_slots: RUNTIME_SLOTS,
    grants: GRANTS as u8,
    issued: 1,
    badges: Bound {
        floor: 2,
        max: SESSIONS as u8,
    },
    held: Bound { floor: 0, max: 0 },
    streams: Bound { floor: 0, max: 0 },
    cells: Table {
        total: CELLS as u16,
        floor: 1,
        max: 4,
    },
    marks: Table {
        total: ACCOUNTS as u16,
        floor: 1,
        max: 1,
    },
    badges_per_session: SESSIONS as u8,
    cells_per_badge: 4,
    marks_per_badge: 1,
    streams_per_session: 0,
    spilled_per_account: 0,
    spare_replies: 0,
    expiry_per_message: 4,
};

/// The server with the tables that [`LIMITS`] needs.
pub type Tables<'s, K> =
    Server<'s, K, Bootstrap, GRANTS, ACCOUNTS, { ACCOUNTS * SESSIONS }, 0, CELLS, ACCOUNTS>;

/// Most octets of the blocks that are kept, but for a single one that has more.
/// A usual block has 5 KiB, and the largest that a font may have 656.
pub const KEPT: usize = 768 << 10;
/// Most of them.
const KEPT_BLOCKS: usize = 16;
/// Most octets of outlines in an answer.
const PART: usize = 800;
/// Fonts in one answer.
const LISTED: usize = 4;
/// Families that letters come from which no other font has.
pub const FALLBACKS: usize = 5;

/// A file's SHA-512 digest.
pub type Digest = [u8; 64];

/// The last block of a font that was asked for.
#[derive(Debug)]
struct Kept {
    serial: u32,
    block: u32,
    octets: Box<[u8]>,
}

/// What the program has besides the logic.
pub trait Outside {
    /// Advances the eventcount that `wait_points` gives.
    fn changed(&mut self);
}

/// The service (module docs). `F` is whatever keeps a file's octets.
#[derive(Debug)]
pub struct FontService<F, O> {
    catalog: Catalog<F>,
    /// Of the fonts in the catalog, by their numbers.
    digests: Vec<(u32, Digest)>,
    checking: bool,
    refused: u8,
    /// The newest one last.
    kept: Vec<Kept>,
    /// The eventcount, for clients to read.
    changed: CSlot,
    pub out: O,
}

impl<F: AsRef<[u8]>, O: Outside> FontService<F, O> {
    /// Without a font yet, and with files still to be checked. `changed` is the
    /// eventcount that [`Outside::changed`] advances, with the right to read
    /// alone.
    pub fn new(catalog: Catalog<F>, changed: CSlot, out: O) -> Self {
        Self {
            catalog,
            digests: Vec::new(),
            checking: true,
            refused: 0,
            kept: Vec::new(),
            changed,
            out,
        }
    }

    /// Takes a font that has passed its check, and answers its number.
    pub fn add(
        &mut self,
        file: F,
        font: Checked,
        digest: Digest,
        shipped: bool,
    ) -> Result<u32, Full> {
        let serial = self.catalog.add(file, font, shipped)?;
        self.digests.push((serial, digest));
        self.out.changed();
        Ok(serial)
    }

    /// Another file isn't used.
    pub fn refused(&mut self) {
        self.refused = self.refused.saturating_add(1);
        self.out.changed();
    }

    /// Whether files are still being checked.
    pub fn checks(&mut self, checking: bool) {
        if self.checking != checking {
            self.checking = checking;
            self.out.changed();
        }
    }

    pub const fn catalog(&self) -> &Catalog<F> {
        &self.catalog
    }

    fn font(&self, font: &info::Font) -> types::Font<'_> {
        let digest = self.digests.iter().find(|(s, _)| *s == font.serial);
        let digest = digest.map_or(&[0; 64], |(_, digest)| digest);
        let About {
            family,
            weight,
            italic,
            monospaced,
            units,
            ascent,
            descent,
            advance,
            cell,
        } = font.about;
        types::Font {
            serial: font.serial,
            digest: Array(Seq::from(&digest[..])),
            family: owned(&family),
            weight,
            italic,
            monospaced,
            units,
            ascent,
            descent,
            advance,
            cell: cell.map(|cell| types::Frame {
                left: cell.left,
                bottom: cell.bottom,
                right: cell.right,
                top: cell.top,
            }),
            shipped: self.catalog.is_shipped(font.serial),
            unknown_: Unknown::default(),
        }
    }

    /// The outlines of a block, which are kept from now on. None if there is no
    /// such font.
    fn block(&mut self, serial: u32, block: u32) -> Option<&[u8]> {
        let is = |kept: &Kept| (kept.serial, kept.block) == (serial, block);
        let kept = match self.kept.iter().position(is) {
            Some(at) => self.kept.remove(at),
            None => {
                let octets = self.catalog.block(serial, block)?;
                let mut sum = self
                    .kept
                    .iter()
                    .map(|kept| kept.octets.len())
                    .sum::<usize>();
                while !self.kept.is_empty()
                    && (sum + octets.len() > KEPT || self.kept.len() >= KEPT_BLOCKS)
                {
                    sum -= self.kept.remove(0).octets.len();
                }
                Kept {
                    serial,
                    block,
                    octets,
                }
            }
        };
        self.kept.push(kept);
        self.kept.last().map(|kept| &*kept.octets)
    }
}

fn owned(name: &Name) -> Str<'static> {
    Str::Owned(name.as_str().into())
}

fn unknown() -> Unknown<'static> {
    Unknown::default()
}

type Refused<'a> = Fail<'a, Error<'a>>;

fn no_font() -> Refused<'static> {
    Fail::app(Error::NoFont(detail::NoFont {
        unknown_: unknown(),
    }))
}

impl<F: AsRef<[u8]>, O: Outside> font::Server for FontService<F, O> {
    type Cap = CSlot;

    fn state<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: m::state::Request<'a>,
    ) -> Result<m::state::Reply<'a>, Refused<'a>> {
        let fonts = self.catalog.fonts();
        let fallbacks = fonts.fallbacks.iter().take(FALLBACKS);
        Ok(m::state::Reply {
            generation: self.catalog.generation(),
            fonts: u8::try_from(fonts.list.len()).unwrap_or(u8::MAX),
            checking: self.checking,
            refused: self.refused,
            mono: owned(&fonts.mono),
            sans: owned(&fonts.sans),
            fallbacks: Seq::Owned(fallbacks.map(owned).collect()),
            unknown_: unknown(),
        })
    }

    fn list<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: m::list::Request<'a>,
    ) -> Result<m::list::Reply<'a>, Refused<'a>> {
        let generation = self.catalog.generation();
        if req.generation != generation {
            return Err(Fail::app(Error::Changed(detail::Changed {
                generation,
                unknown_: unknown(),
            })));
        }
        let all = self.catalog.fonts().list;
        let rest = all.get(req.from.into()..).unwrap_or(&[]);
        let fonts: Vec<_> = rest.iter().take(LISTED).map(|f| self.font(f)).collect();
        Ok(m::list::Reply {
            more: rest.len() > fonts.len(),
            fonts: Seq::Owned(fonts),
            unknown_: unknown(),
        })
    }

    fn chain<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: m::chain::Request<'a>,
    ) -> Result<m::chain::Reply<'a>, Refused<'a>> {
        let fonts = self.catalog.fonts();
        let names: Vec<_> = req.families.iter().collect();
        let chain = fonts.chain(Want {
            names: names.iter().map(|name| &**name),
            // One that this service doesn't know counts as `mono`, as in a
            // document.
            generic: match req.generic {
                types::Generic::SANS => info::Generic::Sans,
                _ => info::Generic::Mono,
            },
            weight: req.weight.clamp(1, 1_000),
        });
        let serials = chain
            .fonts()
            .filter_map(|at| Some(fonts.list.get(at)?.serial));
        Ok(m::chain::Reply {
            generation: self.catalog.generation(),
            fonts: Seq::Owned(serials.collect()),
            unknown_: unknown(),
        })
    }

    fn widths<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: m::widths::Request<'a>,
    ) -> Result<m::widths::Reply<'a>, Refused<'a>> {
        let font = self.catalog.font(req.serial).ok_or_else(no_font)?;
        let first = req.block.checked_mul(BLOCK);
        let (mut present, mut advances) = (0, Vec::with_capacity(BLOCK as usize));
        for i in 0..BLOCK {
            let letter = first.and_then(|first| char::from_u32(first.checked_add(i)?));
            let glyph = letter.and_then(|letter| font.glyph(letter));
            present |= u32::from(glyph.is_some()) << i;
            advances.push(glyph.map_or(0, |glyph| font.advance(glyph)));
        }
        Ok(m::widths::Reply {
            present,
            advances: Array(Seq::Owned(advances)),
            unknown_: unknown(),
        })
    }

    fn outlines<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: m::outlines::Request<'a>,
    ) -> Result<m::outlines::Reply<'a>, Refused<'a>> {
        let octets = self.block(req.serial, req.block).ok_or_else(no_font)?;
        let from = usize::try_from(req.from).unwrap_or(usize::MAX);
        let rest = octets.get(from..).unwrap_or(&[]);
        Ok(m::outlines::Reply {
            part: Bytes::from(rest.get(..PART).unwrap_or(rest)),
            // At most `BLOCK_OCTETS`.
            length: octets.len() as u32,
            unknown_: unknown(),
        })
    }

    fn wait_points<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: m::wait_points::Request<'a>,
    ) -> Result<m::wait_points::Reply<'a, CapArg<'a, CSlot>>, Refused<'a>> {
        Ok(m::wait_points::Reply {
            changed: CapArg::Share(&self.changed),
            unknown_: unknown(),
        })
    }
}

/// The service is one object, which has no ID.
struct Itself;

impl Objects for Itself {
    fn resolve(&self, object: Option<&[u8; 32]>) -> Option<Object> {
        object.is_none().then_some(Object::Unnamed)
    }
}

/// It has no streams.
impl<F, O> Source for FontService<F, O> {
    fn pull(&mut self, _: u64, _: u64, _: &mut BatchWriter<'_>) -> Pulled {
        Pulled::Batch
    }

    fn ended(&mut self, _: u64) {}
}

impl<F: AsRef<[u8]>, O: Outside> Service<CSlot> for FontService<F, O> {
    fn objects(&self) -> &dyn Objects {
        &Itself
    }

    fn dispatch(
        &mut self,
        _: &mut dyn Host<CSlot>,
        served: u8,
        req: Request<'_, CSlot>,
        resp: &mut dyn Responder<Cap = CSlot>,
    ) {
        match served {
            // It has nothing to finish. The thread that checks isn't asked:
            // its check may take seconds, and has an end of its own.
            LIFECYCLE => lifecycle::dispatch(&mut Idle, req, resp),
            _ => font::dispatch(self, req, resp),
        }
    }
}
