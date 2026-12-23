// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The crash copies' reference model, which [`crate::crash_targets`] holds
//! `aspis-crash-copy` to: a second reader and writer of a head's page, a
//! second opener, and a second choice of a place.
//!
//! It is written from the proposed record 0098 and the tables on the crate's
//! first page, slow and plain. It takes nothing from `aspis-crash-copy`, the
//! generated binding or `aspis-crypto`: whether a head has the right form is
//! the generated grammar's to say, the hash and the cipher are libcrux's, and
//! what X-Wing gives is handed in, from libcrux's parts too.

/// A page.
pub const PAGE: usize = 4_096;
/// A piece without its tag.
pub const PIECE: usize = 65_536;
/// What is encrypted, with its tag of 16 octets.
pub const SEALED: usize = PIECE + 16;
/// The most pieces.
pub const PIECES: usize = 127;
/// The places of a disk.
pub const PLACES: usize = 16;
/// 30 days in seconds.
pub const KEPT: i128 = 30 * 86_400;

/// What a page or a copy is, by the names of `crash-copy`'s kinds.
pub type Verdict = &'static str;

/// One key pair's entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Key {
    pub kind: u8,
    pub ciphertext: Vec<u8>,
    pub wrapped: Vec<u8>,
}

/// A head: every field, in its order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Head {
    pub format: u16,
    pub method: u8,
    pub sequence: u64,
    pub server: Vec<u8>,
    pub run: u32,
    pub ended: u8,
    pub time: Option<(i64, u32)>,
    pub core_length: u32,
    pub body_length: u32,
    pub pieces: u16,
    pub pages_left_out: u64,
    pub holes: u64,
    pub threads_left_out: u32,
    pub image: Vec<u8>,
    pub program: Vec<u8>,
    pub salt: Vec<u8>,
    pub memory_kib: u32,
    pub passes: u32,
    pub keys: Vec<Key>,
    pub body_hash: Vec<u8>,
}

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

    fn short(&mut self) -> u32 {
        self.number(4) as u32
    }

    fn long(&mut self) -> Vec<u8> {
        let len = self.number(4) as usize;
        self.take(len).to_vec()
    }
}

impl Head {
    fn read(octets: &[u8]) -> Self {
        let mut f = Fields(octets);
        let head = Self {
            format: f.number(2) as u16,
            method: f.number(1) as u8,
            sequence: f.number(8),
            server: f.long(),
            run: f.short(),
            ended: f.number(1) as u8,
            time: (f.number(1) == 1).then(|| (f.number(8) as i64, f.short())),
            core_length: f.short(),
            body_length: f.short(),
            pieces: f.number(2) as u16,
            pages_left_out: f.number(8),
            holes: f.number(8),
            threads_left_out: f.short(),
            image: f.take(32).to_vec(),
            program: f.take(32).to_vec(),
            salt: f.take(16).to_vec(),
            memory_kib: f.short(),
            passes: f.short(),
            keys: (0..f.number(4))
                .map(|_| Key {
                    kind: f.number(1) as u8,
                    ciphertext: f.take(1_120).to_vec(),
                    wrapped: f.long(),
                })
                .collect(),
            body_hash: f.take(32).to_vec(),
        };
        assert!(f.0.is_empty(), "the grammar took more than a head");
        head
    }

    /// The head's octets.
    pub fn octets(&self) -> Vec<u8> {
        let mut out = Vec::new();
        let long = |out: &mut Vec<u8>, octets: &[u8]| {
            out.extend((octets.len() as u32).to_be_bytes());
            out.extend(octets);
        };
        out.extend(self.format.to_be_bytes());
        out.push(self.method);
        out.extend(self.sequence.to_be_bytes());
        long(&mut out, &self.server);
        out.extend(self.run.to_be_bytes());
        out.push(self.ended);
        match self.time {
            None => out.push(0),
            Some((seconds, nanos)) => {
                out.push(1);
                out.extend(seconds.to_be_bytes());
                out.extend(nanos.to_be_bytes());
            }
        }
        out.extend(self.core_length.to_be_bytes());
        out.extend(self.body_length.to_be_bytes());
        out.extend(self.pieces.to_be_bytes());
        out.extend(self.pages_left_out.to_be_bytes());
        out.extend(self.holes.to_be_bytes());
        out.extend(self.threads_left_out.to_be_bytes());
        out.extend([&self.image[..], &self.program, &self.salt].concat());
        out.extend(self.memory_kib.to_be_bytes());
        out.extend(self.passes.to_be_bytes());
        out.extend((self.keys.len() as u32).to_be_bytes());
        for key in &self.keys {
            out.push(key.kind);
            out.extend(&key.ciphertext);
            long(&mut out, &key.wrapped);
        }
        out.extend(&self.body_hash);
        out
    }

    /// What the tag of each `wrapped` covers: the head with none of them.
    pub fn covered(&self) -> Vec<u8> {
        let mut bare = self.clone();
        for key in &mut bare.keys {
            key.wrapped.clear();
        }
        bare.octets()
    }

    /// The rules that no type says.
    fn is_sound(&self) -> bool {
        let core = self.core_length as usize;
        let pieces = usize::from(self.pieces);
        let kinds: Vec<u8> = self.keys.iter().map(|key| key.kind).collect();
        self.sequence < 1 << 63
            && !self.server.is_empty()
            && self.time.is_none_or(|(_, nanos)| nanos < 1_000_000_000)
            && (1..=PIECES).contains(&pieces)
            // A full piece but for the last, which has an octet at least.
            && core > (pieces - 1) * PIECE
            && core <= pieces * PIECE
            && self.body_length as usize == core + 16 * pieces
            && [&[1][..], &[2], &[1, 2]].contains(&&kinds[..])
            && self.keys.iter().all(|key| key.wrapped.len() == 48)
    }
}

/// Where a page has the copy's number in the disk's order.
const ORDER: std::ops::Range<usize> = 4_056..4_064;

/// A page with these octets as its head: the length before them, zeros
/// behind, the number 0 in the disk's order, and the hash. At most 4,052 fit.
pub fn page(head: &[u8]) -> [u8; PAGE] {
    let mut page = [0; PAGE];
    page[..4].copy_from_slice(&(head.len() as u32).to_be_bytes());
    page[4..4 + head.len()].copy_from_slice(head);
    seal_page(&mut page);
    page
}

/// Makes a page's hash right.
pub fn seal_page(page: &mut [u8; PAGE]) {
    let hash = libcrux_sha3::sha256(&page[..4_064]);
    page[4_064..].copy_from_slice(&hash);
}

/// A page's number in the disk's order.
pub fn order(page: &[u8; PAGE]) -> u64 {
    page[ORDER].iter().fold(0, |n, b| n << 8 | u64::from(*b))
}

/// The page with another number in the disk's order.
pub fn numbered(page: &[u8; PAGE], order: u64) -> [u8; PAGE] {
    let mut page = *page;
    page[ORDER].copy_from_slice(&order.to_be_bytes());
    seal_page(&mut page);
    page
}

/// Where a page's head lies, if its length can be true.
pub fn head_at(page: &[u8; PAGE]) -> Option<std::ops::Range<usize>> {
    let length = u32::from_be_bytes([page[0], page[1], page[2], page[3]]) as usize;
    (length <= 4_052).then_some(4..4 + length)
}

/// What a head's page is: a head, or "empty", "later-format",
/// "later-method" or "damaged". `formed` is whether the grammar takes the
/// octets as a head.
pub fn head(page: &[u8; PAGE], formed: impl Fn(&[u8]) -> bool) -> Result<Head, Verdict> {
    if *page == [0; PAGE] {
        return Err("empty");
    }
    let whole = libcrux_sha3::sha256(&page[..4_064]) == page[4_064..];
    let at = head_at(page).filter(|at| at.len() >= 3 && whole);
    let at = at.ok_or("damaged")?;
    if page[at.end..ORDER.start].iter().any(|octet| *octet != 0) {
        return Err("damaged");
    }
    let octets = &page[at];
    if octets[..2] != [0, 1] {
        Err("later-format")
    } else if octets[2] != 1 {
        Err("later-method")
    } else if !formed(octets) {
        Err("damaged")
    } else {
        Some(Head::read(octets))
            .filter(Head::is_sound)
            .ok_or("damaged")
    }
}

/// The key that a copy's key is encrypted under.
pub fn wrap_key(kind: u8, shared: &[u8; 32]) -> [u8; 32] {
    libcrux_sha3::sha256(&[&b"aspis-crash1-wrp"[..], &[kind], shared].concat())
}

/// Decrypts, or None if the tag is wrong.
fn unseal(key: &[u8; 32], nonce: &[u8; 12], covered: &[u8], sealed: &[u8]) -> Option<Vec<u8>> {
    let mut out = vec![0; sealed.len().checked_sub(16)?];
    libcrux_chacha20poly1305::decrypt(key, &mut out, sealed, covered, nonce).ok()?;
    Some(out)
}

/// Encrypts a copy's key.
pub fn wrap(key: &[u8; 32], shared: &[u8; 32], kind: u8, covered: &[u8]) -> Vec<u8> {
    let mut out = vec![0; 48];
    libcrux_chacha20poly1305::encrypt(&wrap_key(kind, shared), key, &mut out, covered, &[0; 12])
        .expect("32 octets");
    out
}

/// Opens the copy in a place with the key pair of `kind`. `shared` is what
/// X-Wing gives for a ciphertext, or None if it refuses it. The answer is the
/// core file, or why there is none, and for a piece which one.
///
/// `place` is the start of the place, in whole pages. What lies behind it
/// can't be read.
pub fn open(
    place: &[u8],
    kind: u8,
    formed: impl Fn(&[u8]) -> bool,
    shared: impl Fn(&[u8]) -> Option<[u8; 32]>,
) -> Result<Vec<u8>, (Verdict, usize)> {
    let whole = |verdict| (verdict, 0);
    let head = head(&place[..PAGE].try_into().expect("a page"), formed).map_err(whole)?;
    let body = place[PAGE..].get(..head.body_length as usize);
    let body = body.ok_or(whole("medium"))?;
    if libcrux_sha3::sha256(body)[..] != head.body_hash {
        return Err(whole("body"));
    }
    let entry = head.keys.iter().find(|key| key.kind == kind);
    let entry = entry.ok_or(whole("no-such-key"))?;
    let key = shared(&entry.ciphertext)
        .and_then(|shared| {
            let wrap_key = wrap_key(kind, &shared);
            unseal(&wrap_key, &[0; 12], &head.covered(), &entry.wrapped)
        })
        .ok_or(whole("refused"))?;
    let key: [u8; 32] = key.try_into().expect("32 octets");
    let pieces: Vec<&[u8]> = body.chunks(SEALED).collect();
    let mut core = Vec::new();
    for (i, piece) in pieces.iter().enumerate() {
        let mut nonce = [0; 12];
        nonce[7] = i as u8;
        nonce[11] = u8::from(i + 1 == pieces.len());
        core.extend(unseal(&key, &nonce, &[], piece).ok_or(("piece", i))?);
    }
    Ok(core)
}

/// What a place has, as far as the choice goes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Place {
    Empty,
    /// Neither zeros nor a head.
    Damaged,
    /// Of a later format or method.
    Later,
    Copy {
        order: u64,
        sequence: u64,
        server: Vec<u8>,
        seconds: Option<i64>,
    },
}

/// What a place has, whose head's page this is.
pub fn place(page: &[u8; PAGE], formed: impl Fn(&[u8]) -> bool) -> Place {
    match head(page, formed) {
        Ok(head) => Place::Copy {
            order: order(page),
            sequence: head.sequence,
            server: head.server,
            seconds: head.time.map(|(seconds, _)| seconds),
        },
        Err("later-format" | "later-method") => Place::Later,
        Err("empty") => Place::Empty,
        Err(_) => Place::Damaged,
    }
}

/// The numbers in the disk's order that are there, each once, from the oldest
/// copy's to the newest's. After 2^64 - 1 comes 0, so they lie on a circle, and
/// it is cut open where the widest gap is. Of two such gaps it is the one
/// behind the higher number.
pub fn by_age(places: &[Place]) -> Vec<u64> {
    let mut numbers: Vec<u64> = places
        .iter()
        .filter_map(|place| match place {
            Place::Copy { order, .. } => Some(*order),
            _ => None,
        })
        .collect();
    numbers.sort_unstable();
    numbers.dedup();
    let next = |i: usize| match numbers.get(i + 1) {
        Some(next) => u128::from(*next),
        None => u128::from(numbers[0]) + (1 << 64),
    };
    let gaps = (0..numbers.len()).map(|i| (next(i) - u128::from(numbers[i]), i));
    if let Some((_, newest)) = gaps.max() {
        let first = (newest + 1) % numbers.len();
        numbers.rotate_left(first);
    }
    numbers
}

/// The next copy's number in the disk's order.
pub fn next_order(places: &[Place]) -> u64 {
    by_age(places).last().map_or(1, |n| n.wrapping_add(1))
}

/// The place that the next copy of `server` takes, and by which rule. Every
/// place gets a rank, and the lowest wins: the rule, the copy's age, then the
/// place's number.
pub fn choose(places: &[Place], server: &[u8]) -> (usize, Verdict) {
    let copies_of = |of: &[u8]| {
        let same = |p: &&Place| matches!(p, Place::Copy { server, .. } if server == of);
        places.iter().filter(same).count()
    };
    let ages = by_age(places);
    let rank = |place: &Place| match place {
        Place::Empty | Place::Damaged => (1, 0),
        Place::Later => (4, 0),
        Place::Copy {
            order, server: of, ..
        } => {
            let age = ages.iter().position(|n| n == order).expect("its number");
            match copies_of(of) >= 2 {
                true if of == server => (0, age),
                true => (2, age),
                false => (3, age),
            }
        }
    };
    let ranks = places.iter().enumerate().map(|(at, p)| (rank(p), at));
    let ((rule, _), at) = ranks.min().expect("16 places");
    let rules = ["own", "free", "doubled", "oldest", "all-later"];
    (at, rules[rule])
}

/// The next copy's sequence number.
pub fn next_sequence(places: &[Place]) -> u64 {
    let numbers = places.iter().map(|place| match place {
        Place::Copy { sequence, .. } => *sequence,
        _ => 0,
    });
    (numbers.max().unwrap_or(0) + 1).min((1 << 63) - 1)
}

/// Which places lose their copy when the time is `now`: those with one that
/// is 30 days old or older, and those with a damaged head. An age of 2^63 seconds or more is no clock's, and
/// that copy stays, as one from the future does.
pub fn expired(places: &[Place], now: i64) -> Vec<usize> {
    let old = |place: &Place| match place {
        Place::Copy {
            seconds: Some(made),
            ..
        } => (KEPT..1 << 63).contains(&(i128::from(now) - i128::from(*made))),
        Place::Damaged => true,
        _ => false,
    };
    let all = places.iter().enumerate();
    all.filter(|(_, p)| old(p)).map(|(at, _)| at).collect()
}

/// The key of a copy's body: the first 32 octets of what its random octets,
/// its server and its numbers give.
pub fn copy_key(random: &[u8; 32], server: &[u8], run: u32, sequence: u64, clock: u64) -> [u8; 32] {
    let mut input = b"aspis-crash1-drw".to_vec();
    input.extend(random);
    input.push(server.len() as u8);
    input.extend(server);
    input.resize(16 + 32 + 1 + 32, 0);
    input.extend(run.to_be_bytes());
    input.extend(sequence.to_be_bytes());
    input.extend(clock.to_be_bytes());
    libcrux_sha3::shake256(&input)
}

/// A head's fields, if its form is right, sound or not.
pub fn fields(octets: &[u8], formed: impl Fn(&[u8]) -> bool) -> Option<Head> {
    formed(octets).then(|| Head::read(octets))
}
