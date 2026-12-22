// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The startup block's writer (K65): the kernel's root build and the spawn
//! engine fill a block with it.

use crate::{
    CAP_ENTRY_LEN, CAPS_HEAD_LEN, CPU_FEATURES_LEN, CRITICAL, Cap, ENVIRONMENT_LEN, Environment,
    Error, HEADER_LEN, ID_EVENTCOUNT, ID_LEN_PAYLOAD, ID_OCTETS, ID_PRESENT, IMAGE_LEN, Id, Image,
    LIBRARY_LEN, Library, MAGIC, MAIN_THREAD_LEN, MAJOR, MAX_CAPS, MAX_NAME, MAX_PIECES,
    MAX_RANGES, MEMORY_ENDPOINT_LEN, MINOR, MainThread, MemoryRange, PAGE, PREFIX_LEN, Piece,
    RANGE_ENTRY_LEN, RANGES_HEAD_LEN, RECORD_HEADER_LEN, SELF_LEN, SelfRecord, UNTYPED_HEAD_LEN,
    check_untyped_range, is_name, kind,
    namespace::{MAX_PREFIXES, NAMESPACE_HEAD_LEN, PREFIX_ENTRY_LEN, Prefix, Systype},
    pad8,
};

/// What [`Writer::finish`] wrote.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Written {
    /// The block's total length.
    pub len: usize,
    /// The ID record's payload offset, for the manager's later write
    /// (K67): the present word is at `id_offset + ID_PRESENT`.
    pub id_offset: usize,
    /// The request-ID prefix's offset, 8-aligned, if it was written: the
    /// manager may store it again with the ID (K67).
    pub request_prefix_offset: Option<usize>,
    /// The feature word's offset, 8-aligned, if it was written: the kernel
    /// stores the root server's again once every core is up.
    pub cpu_features_offset: Option<usize>,
}

/// Writes a startup block into a page, one record at a time, in ascending
/// type order (the crate's docs). Each method makes the decoder's checks
/// of its record and refuses with the decoder's error, so a finished
/// block always decodes. A refusal leaves the writer as it was before the
/// call.
pub struct Writer<'a> {
    buf: &'a mut [u8; PAGE],
    minor: u16,
    /// Where the next record goes.
    pos: usize,
    /// The last record's type, 0 before the first.
    last: u32,
    count: u32,
    /// How many capabilities CAPS has: a prefix names one by its place.
    caps: usize,
    id_offset: Option<usize>,
    request_prefix_offset: Option<usize>,
    cpu_features_offset: Option<usize>,
    /// The required records written: LIBRARY, SELF, ID, MAIN_THREAD and
    /// IMAGE, a bit each.
    required: u8,
}

/// The `required` bit of each required record.
const R_LIBRARY: u8 = 1;
const R_SELF: u8 = 2;
const R_ID: u8 = 4;
const R_MAIN_THREAD: u8 = 8;
const R_IMAGE: u8 = 16;
const R_ALL: u8 = 31;

/// Writes the little-endian `v` at `at`, inside a page the caller sized.
fn put(buf: &mut [u8], at: usize, v: &[u8]) {
    if let Some(d) = at.checked_add(v.len()).and_then(|end| buf.get_mut(at..end)) {
        d.copy_from_slice(v);
    }
}

impl<'a> Writer<'a> {
    /// A writer of a version-[`MINOR`] block into `buf`, which it zeroes.
    pub fn new(buf: &'a mut [u8; PAGE]) -> Writer<'a> {
        Writer::with_minor(buf, MINOR)
    }

    /// The same, with another minor in the header: for re-encoding a block
    /// a newer writer made ([`crate::Block::encode`]).
    pub fn with_minor(buf: &'a mut [u8; PAGE], minor: u16) -> Writer<'a> {
        buf.fill(0);
        Writer {
            buf,
            minor,
            pos: HEADER_LEN,
            last: 0,
            count: 0,
            caps: 0,
            id_offset: None,
            request_prefix_offset: None,
            cpu_features_offset: None,
            required: 0,
        }
    }

    /// Starts a record of type `ty` with a payload of `len` octets, and
    /// returns its payload's offset. Checks the order and the room: types
    /// ascend, a known one at most once, and an unknown one may repeat,
    /// as the decoder accepts (K65, "Versions").
    fn begin(&mut self, ty: u32, len: usize) -> Result<usize, Error> {
        if ty < self.last || (ty == self.last && ty <= kind::LAST) {
            return Err(Error::WriteOrder);
        }
        let rlen = RECORD_HEADER_LEN.checked_add(len).ok_or(Error::TooLarge)?;
        let end = self
            .pos
            .checked_add(rlen)
            .and_then(pad8)
            .ok_or(Error::TooLarge)?;
        if end > PAGE {
            return Err(Error::TooLarge);
        }
        let rlen32 = u32::try_from(rlen).map_err(|_| Error::TooLarge)?;
        put(self.buf, self.pos, &ty.to_le_bytes());
        put(self.buf, self.pos + 4, &rlen32.to_le_bytes());
        let at = self.pos + RECORD_HEADER_LEN;
        self.pos = end;
        self.last = ty;
        self.count += 1;
        Ok(at)
    }

    /// LIBRARY.
    pub fn library(&mut self, l: Library) -> Result<(), Error> {
        l.check()?;
        let at = self.begin(kind::LIBRARY, LIBRARY_LEN)?;
        put(self.buf, at, &l.base.to_le_bytes());
        put(self.buf, at + 8, &l.size.to_le_bytes());
        self.required |= R_LIBRARY;
        Ok(())
    }

    /// CAPS: each capability, in order. Refuses more than [`MAX_CAPS`], a
    /// name that isn't a `label` of 1 to 32 octets, a repeated name and a
    /// zero address.
    pub fn caps<'n>(&mut self, caps: impl IntoIterator<Item = Cap<'n>>) -> Result<(), Error> {
        if kind::CAPS <= self.last {
            return Err(Error::WriteOrder);
        }
        // Write the entries after the record's header first, checking each
        // against those before it; the header goes in last, once the count
        // is known.
        let entries_at = self.pos + RECORD_HEADER_LEN + CAPS_HEAD_LEN;
        let mut n = 0usize;
        let result = (|| {
            for c in caps {
                if n == MAX_CAPS {
                    return Err(Error::TooManyCaps);
                }
                if c.name.is_empty() || c.name.len() > MAX_NAME || !is_name(c.name) {
                    return Err(Error::BadName);
                }
                if c.address == 0 {
                    return Err(Error::ZeroAddress);
                }
                let e = entries_at + n * CAP_ENTRY_LEN;
                if e + CAP_ENTRY_LEN > PAGE {
                    return Err(Error::TooLarge);
                }
                let before = self.buf.get(entries_at..e).unwrap_or(&[]);
                if before
                    .as_chunks::<CAP_ENTRY_LEN>()
                    .0
                    .iter()
                    .any(|o| crate::cap_entry(o).is_some_and(|o| o.name == c.name))
                {
                    return Err(Error::DuplicateName);
                }
                put(self.buf, e, &c.address.to_le_bytes());
                put(self.buf, e + 8, &[c.name.len() as u8]);
                put(self.buf, e + 9, c.name);
                n += 1;
            }
            Ok(())
        })();
        if let Err(e) = result {
            self.clear(self.pos);
            return Err(e);
        }
        let at = match self.begin(kind::CAPS, CAPS_HEAD_LEN + n * CAP_ENTRY_LEN) {
            Ok(at) => at,
            Err(e) => {
                self.clear(self.pos);
                return Err(e);
            }
        };
        put(self.buf, at, &(n as u32).to_le_bytes());
        self.caps = n;
        Ok(())
    }

    /// MEMORY_ENDPOINT.
    pub fn memory_endpoint(&mut self, address: u64) -> Result<(), Error> {
        if address == 0 {
            return Err(Error::ZeroAddress);
        }
        let at = self.begin(kind::MEMORY_ENDPOINT, MEMORY_ENDPOINT_LEN)?;
        put(self.buf, at, &address.to_le_bytes());
        Ok(())
    }

    /// SELF.
    pub fn self_record(&mut self, s: &SelfRecord) -> Result<(), Error> {
        s.check()?;
        let at = self.begin(kind::SELF, SELF_LEN)?;
        put(self.buf, at, &s.root_cnode.to_le_bytes());
        put(self.buf, at + 8, &[s.radix, s.guard_size]);
        for (o, v) in [
            (16, s.guard),
            (24, s.address_space),
            (32, s.main_thread),
            (40, s.main_sc),
            (48, s.fault_endpoint),
            (56, s.manager_session),
            (64, s.first_free),
        ] {
            put(self.buf, at + o, &v.to_le_bytes());
        }
        self.required |= R_SELF;
        Ok(())
    }

    /// UNTYPED: the pieces, piece `k` at address `first + k`. Refuses more
    /// than [`MAX_PIECES`] and a piece out of range.
    pub fn untyped(
        &mut self,
        first: u64,
        pieces: impl ExactSizeIterator<Item = Piece>,
    ) -> Result<(), Error> {
        let n = pieces.len();
        if n > MAX_PIECES {
            return Err(Error::TooManyPieces);
        }
        check_untyped_range(first, n)?;
        if kind::UNTYPED <= self.last {
            return Err(Error::WriteOrder);
        }
        let start = self.pos;
        let at = self.begin(kind::UNTYPED, UNTYPED_HEAD_LEN + n)?;
        put(self.buf, at, &first.to_le_bytes());
        put(self.buf, at + 8, &(n as u32).to_le_bytes());
        for (k, p) in pieces.enumerate().take(n) {
            let Some(o) = p.octet() else {
                self.undo(start);
                return Err(Error::BadPiece);
            };
            put(self.buf, at + UNTYPED_HEAD_LEN + k, &[o]);
        }
        Ok(())
    }

    /// ENVIRONMENT.
    pub fn environment(&mut self, e: Environment) -> Result<(), Error> {
        e.check()?;
        let at = self.begin(kind::ENVIRONMENT, ENVIRONMENT_LEN)?;
        put(self.buf, at, &e.address.to_le_bytes());
        put(self.buf, at + 8, &e.length.to_le_bytes());
        Ok(())
    }

    /// ID, reserved at full size whether or not the ID is present (K67).
    /// Returns the record's payload offset.
    pub fn id(&mut self, id: &Id) -> Result<usize, Error> {
        let at = self.begin(kind::ID, ID_LEN_PAYLOAD)?;
        put(
            self.buf,
            at + ID_PRESENT,
            &u64::from(id.present).to_le_bytes(),
        );
        put(self.buf, at + ID_OCTETS, &id.id);
        put(self.buf, at + ID_EVENTCOUNT, &id.eventcount.to_le_bytes());
        self.id_offset = Some(at);
        self.required |= R_ID;
        Ok(at)
    }

    /// MAIN_THREAD.
    pub fn main_thread(&mut self, m: &MainThread) -> Result<(), Error> {
        m.check()?;
        let at = self.begin(kind::MAIN_THREAD, MAIN_THREAD_LEN)?;
        for (i, v) in [
            m.stack_base,
            m.stack_size,
            m.guard_size,
            m.ipc_buffer,
            m.thread_pointer,
            m.tls_template,
            m.tls_filesz,
            m.tls_memsz,
            m.tls_align,
        ]
        .into_iter()
        .enumerate()
        {
            put(self.buf, at + 8 * i, &v.to_le_bytes());
        }
        self.required |= R_MAIN_THREAD;
        Ok(())
    }

    /// IMAGE.
    pub fn image(&mut self, i: &Image) -> Result<(), Error> {
        i.check()?;
        let at = self.begin(kind::IMAGE, IMAGE_LEN)?;
        for (k, v) in [i.base, i.phdrs, i.phentsize, i.phnum]
            .into_iter()
            .enumerate()
        {
            put(self.buf, at + 8 * k, &v.to_le_bytes());
        }
        self.required |= R_IMAGE;
        Ok(())
    }

    /// REQUEST_ID_PREFIX. Returns the prefix's offset.
    pub fn request_prefix(&mut self, prefix: [u8; PREFIX_LEN]) -> Result<usize, Error> {
        let at = self.begin(kind::REQUEST_ID_PREFIX, PREFIX_LEN)?;
        put(self.buf, at, &prefix);
        self.request_prefix_offset = Some(at);
        Ok(at)
    }

    /// RANGES: each range, in order: RAM, then device memory, ascending and
    /// disjoint within each. Refuses none at all, more than
    /// [`MAX_RANGES`], and a range the decoder would refuse.
    pub fn ranges(&mut self, ranges: impl IntoIterator<Item = MemoryRange>) -> Result<(), Error> {
        if kind::RANGES <= self.last {
            return Err(Error::WriteOrder);
        }
        // The entries first, then the record's header, once the count is
        // known, as CAPS is written.
        let entries_at = self.pos + RECORD_HEADER_LEN + RANGES_HEAD_LEN;
        let mut n = 0usize;
        let mut before = None;
        let result = (|| {
            for r in ranges {
                if n == MAX_RANGES {
                    return Err(Error::TooManyRanges);
                }
                r.check(before.as_ref())?;
                before = Some(r);
                let e = entries_at + n * RANGE_ENTRY_LEN;
                if e + RANGE_ENTRY_LEN > PAGE {
                    return Err(Error::TooLarge);
                }
                let (base, size) = r.words();
                put(self.buf, e, &base.to_le_bytes());
                put(self.buf, e + 8, &size.to_le_bytes());
                n += 1;
            }
            if n == 0 {
                return Err(Error::BadRanges);
            }
            self.begin(kind::RANGES, RANGES_HEAD_LEN + n * RANGE_ENTRY_LEN)
        })();
        match result {
            Ok(at) => {
                put(self.buf, at, &(n as u32).to_le_bytes());
                Ok(())
            }
            Err(e) => {
                self.clear(self.pos);
                Err(e)
            }
        }
    }

    /// CPU_FEATURES. Returns the feature word's offset.
    pub fn cpu_features(&mut self, features: u64) -> Result<usize, Error> {
        let at = self.begin(kind::CPU_FEATURES, CPU_FEATURES_LEN)?;
        put(self.buf, at, &features.to_le_bytes());
        self.cpu_features_offset = Some(at);
        Ok(at)
    }

    /// NAMESPACE: the value of `SYSTYPE`, if there is one, and each prefix,
    /// ascending in the order of their octets. Refuses none at all, more
    /// than [`MAX_PREFIXES`], and a prefix the decoder would refuse: CAPS
    /// goes before it, with the capabilities that the prefixes name by their
    /// places.
    pub fn namespace<'n>(
        &mut self,
        systype: Option<Systype>,
        prefixes: impl IntoIterator<Item = Prefix<'n>>,
    ) -> Result<(), Error> {
        if kind::NAMESPACE <= self.last {
            return Err(Error::WriteOrder);
        }
        // The entries first, then the record's header, once the count is
        // known, as CAPS is written.
        let entries_at = self.pos + RECORD_HEADER_LEN + NAMESPACE_HEAD_LEN;
        let mut n = 0usize;
        let mut before = None;
        let result = (|| {
            for p in prefixes {
                if n == MAX_PREFIXES {
                    return Err(Error::TooManyPrefixes);
                }
                p.check(before, self.caps)?;
                before = Some(p.path);
                let e = entries_at + n * PREFIX_ENTRY_LEN;
                if e + PREFIX_ENTRY_LEN > PAGE {
                    return Err(Error::TooLarge);
                }
                put(self.buf, e, &p.head());
                put(self.buf, e + 8, p.path);
                n += 1;
            }
            if n == 0 {
                return Err(Error::BadNamespace);
            }
            self.begin(kind::NAMESPACE, NAMESPACE_HEAD_LEN + n * PREFIX_ENTRY_LEN)
        })();
        match result {
            Ok(at) => {
                put(self.buf, at, &(n as u32).to_le_bytes());
                put(self.buf, at + 4, &[Systype::octet(systype)]);
                Ok(())
            }
            Err(e) => {
                self.clear(self.pos);
                Err(e)
            }
        }
    }

    /// A record of a type this crate doesn't know: a later minor's, kept
    /// as read when a block is re-encoded, or a test's. Refuses a known
    /// type, type 0 and a critical type, which a reader of this version
    /// would refuse.
    pub fn record(&mut self, ty: u32, payload: &[u8]) -> Result<(), Error> {
        if ty <= kind::LAST {
            return Err(Error::WriteOrder);
        }
        if ty & CRITICAL != 0 {
            return Err(Error::UnknownCritical);
        }
        let at = self.begin(ty, payload.len())?;
        put(self.buf, at, payload);
        Ok(())
    }

    /// Writes the header, after checking that every required record is
    /// there.
    pub fn finish(self) -> Result<Written, Error> {
        if self.required != R_ALL {
            return Err(Error::Missing);
        }
        let id_offset = self.id_offset.ok_or(Error::Missing)?;
        let total = u32::try_from(self.pos).map_err(|_| Error::TooLarge)?;
        put(self.buf, 0, &MAGIC);
        put(self.buf, 8, &MAJOR.to_le_bytes());
        put(self.buf, 10, &self.minor.to_le_bytes());
        put(self.buf, 12, &(HEADER_LEN as u16).to_le_bytes());
        put(self.buf, 16, &total.to_le_bytes());
        put(self.buf, 20, &self.count.to_le_bytes());
        Ok(Written {
            len: self.pos,
            id_offset,
            request_prefix_offset: self.request_prefix_offset,
            cpu_features_offset: self.cpu_features_offset,
        })
    }

    /// Takes back the record begun at `start`: zeroes it and forgets it.
    fn undo(&mut self, start: usize) {
        self.clear(start);
        self.pos = start;
        self.count -= 1;
        // The record before it, if any, is the last again. Its type is in
        // its header; walk the records to find it.
        let mut last = 0;
        let mut p = HEADER_LEN;
        while p < start {
            let ty = crate::u32_at(self.buf.as_slice(), p).unwrap_or(0);
            let len = crate::u32_at(self.buf.as_slice(), p + 4).unwrap_or(0) as usize;
            last = ty;
            match p.checked_add(len).and_then(pad8) {
                Some(n) if n > p => p = n,
                _ => break,
            }
        }
        self.last = last;
    }

    /// Zeroes the page from `from`.
    fn clear(&mut self, from: usize) {
        if let Some(rest) = self.buf.get_mut(from..) {
            rest.fill(0);
        }
    }
}
