// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The key service's records' reference model (C25; the root key's file,
//! C35), which [`crate::key_targets`] holds `aspis-keys` to.
//!
//! It is written from `interfaces/aspis/keys/record/v1.idl`'s comments,
//! which ADR 0086, rules 2 to 4 cite, and ADR 0070, rules 1, 3, 7 and 8, slow
//! and plain. It takes nothing from `aspis-keys`, the generated binding,
//! `aspis-object-id`, `aspis-x509` or `aspis-crypto`: whether a record has the
//! right form is the generated grammar's to say, and the hash is libcrux's.

/// The longest slot.
pub const SLOT_MAX: usize = 8_192;
/// A page of the key table.
pub const PAGE: usize = 4_096;

/// What a slot, a page or a file is, by the names of `key-record`'s kinds.
pub type Verdict = &'static str;

/// Reads fields one after another. The grammar took the octets, so every
/// field is there.
struct Fields<'a>(&'a [u8]);

impl<'a> Fields<'a> {
    fn take(&mut self, len: usize) -> &'a [u8] {
        let (now, later) = self.0.split_at(len);
        self.0 = later;
        now
    }

    fn number(&mut self, len: usize) -> u64 {
        self.take(len).iter().fold(0, |n, b| n << 8 | u64::from(*b))
    }

    fn long(&mut self) -> &'a [u8] {
        let len = self.number(4) as usize;
        self.take(len)
    }

    /// The optional fields at the end: tags and values.
    fn tail(&mut self) -> Vec<(u64, &'a [u8])> {
        (0..self.number(4))
            .map(|_| (self.number(2), self.long()))
            .collect()
    }
}

/// The value of a tail's field, without its own length.
fn bare(value: &[u8]) -> &[u8] {
    Fields(value).long()
}

/// An authority that a key gives: a version 8 UUID.
pub(crate) fn is_v8(uuid: &[u8]) -> bool {
    uuid[6] >> 4 == 8 && uuid[8] >> 6 == 2
}

/// An object ID that a node made, of this class: version 1, by a node's
/// authority, with a number from 2^16 on (ADR 0070, rules 1, 3 and 7).
fn is_minted(id: &[u8], class: u8) -> bool {
    is_v8(id) && id[24] == 1 && id[25..27] == [0, class] && id[16..22].iter().any(|b| *b != 0)
}

/// ADR 0070, rule 8.
pub fn authority(public_key: &[u8]) -> [u8; 16] {
    let long = |x: &[u8]| [&(x.len() as u32).to_be_bytes()[..], x].concat();
    let oid = [6, 8, 0x2b, 6, 1, 5, 5, 7, 6, 0x29];
    let hash = libcrux_sha3::sha256(
        &[
            long(b"aspis.authority/1"),
            long(b"node"),
            long(&oid),
            long(public_key),
        ]
        .concat(),
    );
    let mut out: [u8; 16] = hash[..16].try_into().expect("16 octets");
    out[6] = 0x80 | (out[6] & 0x0f);
    out[8] = 0x80 | (out[8] & 0x3f);
    out
}

/// A public key of X-Wing, which has 1,216 octets: ML-KEM-768's, then
/// X25519's. The first 1,152 are numbers of 12 bits, two in every three
/// octets, the low bits first, and each is below 3,329 (FIPS 203, section 7.2).
fn is_xwing_public(key: &[u8]) -> bool {
    key.len() == 1_216
        && key[..1_152].chunks(3).all(|three| {
            let bits = three.iter().rev().fold(0, |n, b| n << 8 | u32::from(*b));
            bits % 4_096 < 3_329 && bits / 4_096 < 3_329
        })
}

/// A realm's domain name (ADR 0083): 2 to 8 labels.
pub(crate) fn is_domain(name: &[u8]) -> bool {
    let labels: Vec<&[u8]> = name.split(|b| *b == b'.').collect();
    let label = |l: &&[u8]| {
        (1..=63).contains(&l.len())
            && l.iter()
                .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
            && l[0] != b'-'
            && l[l.len() - 1] != b'-'
    };
    name.len() <= 249
        && (2..=8).contains(&labels.len())
        && labels.iter().all(label)
        && labels[labels.len() - 1][0].is_ascii_lowercase()
        && name != b"none.invalid"
}

/// What the first octets say, of a slot or of a row: a version, a method or
/// state, or an algorithm that isn't version 1's.
fn unknown(octets: &[u8], method: u8, name: Verdict) -> Option<Verdict> {
    let head = octets.get(..5)?;
    if head[..2] != [0, 1] {
        Some("unknown-format")
    } else if head[2] != method {
        Some(name)
    } else if head[3..] != [0, 1] {
        Some("unknown-algorithm")
    } else {
        None
    }
}

/// What a slot is. `formed` is whether the grammar takes it.
pub fn slot(octets: &[u8], formed: impl Fn(&[u8]) -> bool) -> Verdict {
    if octets.len() > SLOT_MAX {
        return "length";
    }
    if let Some(name) = unknown(octets, 0, "unknown-sealing") {
        return name;
    }
    if !formed(octets) {
        return "malformed";
    }
    let mut f = Fields(&octets[5..]);
    let own = f.take(16);
    let (private, public) = (f.long(), f.long());
    let mut sound = private.len() == 416 && public.len() == 2_350;
    let mut rows = Vec::new();
    for _ in 0..f.number(4) {
        rows.push(f.number(1));
        sound &= f.take(32).iter().any(|b| *b != 0);
    }
    sound &= rows.iter().all(|r| *r < 8) && rows.windows(2).all(|w| w[0] < w[1]);
    let incarnation = f.number(4);
    f.take(9);
    let former = f.number(4);
    sound &= former < incarnation;
    for _ in 0..former {
        let uuid = f.take(16);
        sound &= is_v8(uuid) && uuid != own;
    }
    for (tag, value) in f.tail() {
        sound &= match tag {
            12 => !bare(value).is_empty(),
            13 => bare(value).len() == 16,
            15 => is_domain(bare(value)),
            16 => {
                let mut held = Fields(value);
                is_domain(held.long()) && is_xwing_public(held.long())
            }
            // The next operational key's row.
            17 => value[0] < 8,
            _ => true,
        };
    }
    if !sound {
        "malformed"
    } else if authority(public) != own {
        "authority"
    } else {
        "slot"
    }
}

/// Where the last fields are of a row, or of a root key's file, that the
/// grammar takes. Both end alike.
pub struct SealedFields<'a> {
    pub public_key: &'a [u8],
    pub nonce: &'a [u8],
    /// Everything but the encrypted key: what the encryption covers.
    pub covered: Vec<u8>,
    /// Where the encrypted key is, without its length.
    pub wrapped: std::ops::Range<usize>,
}

/// The fields of a row that the grammar takes.
pub fn row_fields(row: &[u8]) -> SealedFields<'_> {
    sealed_fields(row, 42)
}

/// The fields of a root key's file that the grammar takes.
pub fn file_fields(file: &[u8]) -> SealedFields<'_> {
    sealed_fields(file, 41)
}

/// `at` is where the public key begins, with its length.
fn sealed_fields(record: &[u8], at: usize) -> SealedFields<'_> {
    let mut f = Fields(&record[at..]);
    let public_key = f.long();
    let nonce = f.take(12);
    let len = f.number(4) as usize;
    let start = record.len() - f.0.len();
    let end = start + len;
    SealedFields {
        public_key,
        nonce,
        covered: [&record[..start - 4], &[0; 4], &record[end..]].concat(),
        wrapped: start..end,
    }
}

/// The octets of a page's row, if it has one length, and zeros after it.
pub fn page_row(page: &[u8]) -> Option<&[u8]> {
    if page.len() != PAGE {
        return None;
    }
    let len = Fields(page).number(4) as usize;
    if len > PAGE - 4 || page[4 + len..].iter().any(|b| *b != 0) {
        return None;
    }
    Some(&page[4..4 + len])
}

/// What a page of the key table is. `has_key` is whether the slot has a
/// wrapping key for it, and `formed` whether the grammar takes a row.
pub fn page(page: &[u8], has_key: bool, formed: impl Fn(&[u8]) -> bool) -> Verdict {
    if page.len() == PAGE && page.iter().all(|b| *b == 0) {
        return "empty";
    }
    let row = page_row(page);
    let well_formed = row.is_some_and(&formed);
    if page.len() == PAGE
        && let Some(row) = row
    {
        if let Some(name) = unknown(row, 1, "unknown-state") {
            return name;
        }
        if well_formed && !(1..=4).contains(&row[5]) {
            return "unknown-purpose";
        }
    }
    if page.len() == PAGE && !has_key {
        return "destroyed";
    }
    if well_formed && row.is_some_and(row_is_sound) {
        "key"
    } else {
        "damaged"
    }
}

/// Whether a well-formed row's fields are within their bounds.
fn row_is_sound(row: &[u8]) -> bool {
    let id = &row[10..42];
    let fields = row_fields(row);
    let mut tail = Fields(&row[fields.wrapped.end..]);
    let dates = tail
        .tail()
        .iter()
        .all(|(_, value)| Fields(&value[8..]).number(4) < 1_000_000_000);
    is_minted(id, 0x0f)
        && fields.public_key.len() == 2_350
        && fields.nonce != [0; 12]
        && fields.wrapped.len() == 432
        && dates
}

/// What a root key's file is. `formed` is whether the grammar takes it.
pub fn root_file(octets: &[u8], formed: impl Fn(&[u8]) -> bool) -> Verdict {
    if let [f0, f1, a0, a1, protection, ..] = octets {
        if [*f0, *f1] != [0, 1] {
            return "unknown-format";
        }
        if [*a0, *a1] != [0, 1] {
            return "unknown-algorithm";
        }
        if *protection != 1 {
            return "unknown-protection";
        }
    }
    if formed(octets) && file_is_sound(octets) {
        "file"
    } else {
        "damaged"
    }
}

/// Whether a well-formed file's fields are within their bounds. A realm's
/// class is 2. What is encrypted is the private key's 416 octets and the
/// emergency secret's 32, with a tag of 16.
fn file_is_sound(file: &[u8]) -> bool {
    let (generation, realm) = (&file[5..9], &file[9..41]);
    let fields = file_fields(file);
    generation != [0; 4]
        && is_minted(realm, 2)
        && fields.public_key.len() == 2_350
        && fields.nonce != [0; 12]
        && fields.wrapped.len() == 464
}
