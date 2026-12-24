// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The layouts of `aspis.ca/1`, read and written by the text of its
//! interface, for the oracle of `ca-request`: a request, an answer, and the
//! statement of an earlier key. Nothing here calls the generated binding.

use crate::key_model::{is_domain, is_v8};

/// The longest request, and the longest answer, in octets.
pub const REQUEST_MAX: usize = 32 << 10;
pub const ANSWER_MAX: usize = 192 << 10;

/// The octets that are left to read.
struct Left<'a>(&'a [u8]);

impl<'a> Left<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (now, later) = self.0.split_at_checked(n)?;
        self.0 = later;
        Some(now)
    }

    fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.take(N)?.try_into().ok()
    }

    fn u16(&mut self) -> Option<u16> {
        self.array().map(u16::from_be_bytes)
    }

    fn u32(&mut self) -> Option<usize> {
        self.array().map(|b| u32::from_be_bytes(b) as usize)
    }

    fn bool(&mut self) -> Option<bool> {
        match self.take(1)? {
            [0] => Some(false),
            [1] => Some(true),
            _ => None,
        }
    }

    /// `bytes<max>`.
    fn long(&mut self, max: usize) -> Option<&'a [u8]> {
        let len = self.u32().filter(|len| *len <= max)?;
        self.take(len)
    }

    /// The end of an open struct whose first `known` tags are its required
    /// fields': the one optional field, `known + 1`, if there is one, and
    /// fields that nobody knows. Tags ascend.
    fn tail(&mut self, known: u16, optional: bool) -> Option<Option<&'a [u8]>> {
        let (mut last, mut found) = (0, None);
        for _ in 0..self.u32().filter(|n| *n <= 65_535)? {
            let tag = self.u16()?;
            let body = self.long(usize::MAX)?;
            if tag <= known || tag <= last {
                return None;
            }
            if optional && tag == known + 1 {
                found = Some(body);
            }
            last = tag;
        }
        Some(found)
    }

    fn end(&self) -> Option<()> {
        self.0.is_empty().then_some(())
    }
}

/// An `earlier_key`.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Shown {
    pub statement: Vec<u8>,
    pub public_key: Vec<u8>,
    pub signature: Vec<u8>,
}

/// A `request`.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Request {
    pub genesis_key: Vec<u8>,
    pub genesis_certificate: Vec<u8>,
    pub signing_request: Vec<u8>,
    pub asking: Vec<u8>,
    pub boots: u64,
    pub counted: bool,
    pub addresses: Vec<([u8; 16], u16)>,
    pub earlier: Option<Shown>,
}

fn put(out: &mut Vec<u8>, octets: &[u8]) {
    out.extend((octets.len() as u32).to_be_bytes());
    out.extend(octets);
}

/// The end of a struct: its fields, and one more that nobody knows if `pad`
/// isn't 0.
fn put_tail(out: &mut Vec<u8>, field: Option<(u16, Vec<u8>)>, pad: usize) {
    let unknown = (pad > 0).then(|| (0x0900, vec![0; pad]));
    let fields: Vec<_> = field.into_iter().chain(unknown).collect();
    out.extend((fields.len() as u32).to_be_bytes());
    for (tag, body) in fields {
        out.extend(tag.to_be_bytes());
        put(out, &body);
    }
}

impl Request {
    /// None if the octets aren't one.
    pub fn read(octets: &[u8]) -> Option<Self> {
        let mut left = Left(octets);
        let mut request = Self {
            genesis_key: left.long(2_350)?.to_vec(),
            genesis_certificate: left.long(7_168)?.to_vec(),
            signing_request: left.long(7_168)?.to_vec(),
            asking: left.long(3_693)?.to_vec(),
            boots: u64::from_be_bytes(left.array()?),
            counted: left.bool()?,
            addresses: Vec::new(),
            earlier: None,
        };
        for _ in 0..left.u32().filter(|n| *n <= 4)? {
            request.addresses.push((left.array()?, left.u16()?));
        }
        if let Some(body) = left.tail(7, true)? {
            let mut left = Left(body);
            request.earlier = Some(Shown {
                statement: left.long(319)?.to_vec(),
                public_key: left.long(2_350)?.to_vec(),
                signature: left.long(3_693)?.to_vec(),
            });
            left.end()?;
        }
        left.end()?;
        Some(request)
    }

    /// The octets, with `pad` octets in a field that nobody knows.
    pub fn write(&self, pad: usize) -> Vec<u8> {
        let mut out = Vec::new();
        put(&mut out, &self.genesis_key);
        put(&mut out, &self.genesis_certificate);
        put(&mut out, &self.signing_request);
        put(&mut out, &self.asking);
        out.extend(self.boots.to_be_bytes());
        out.push(self.counted.into());
        out.extend((self.addresses.len() as u32).to_be_bytes());
        for (ip, port) in &self.addresses {
            out.extend(ip);
            out.extend(port.to_be_bytes());
        }
        let earlier = self.earlier.as_ref().map(|shown| {
            let mut body = Vec::new();
            put(&mut body, &shown.statement);
            put(&mut body, &shown.public_key);
            put(&mut body, &shown.signature);
            (8, body)
        });
        put_tail(&mut out, earlier, pad);
        out
    }
}

/// An `asking`, of version 1: the CA's node, the node that asks, and the hash
/// of the new key.
pub fn asking(ca: &[u8; 16], node: &[u8; 16], key: &[u8; 32]) -> Vec<u8> {
    [&[0, 1][..], ca, node, key].concat()
}

/// A `statement`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Statement {
    pub realm: Vec<u8>,
    pub earlier: [u8; 16],
    pub present: [u8; 16],
    pub key: [u8; 32],
}

impl Statement {
    /// None if the octets aren't one of version 1, or the realm or an
    /// authority can't be one (ADR 0083; ADR 0070, rule 8).
    pub fn read(octets: &[u8]) -> Option<Self> {
        let mut left = Left(octets);
        let version = left.u16()?;
        let statement = Self {
            realm: left.long(249)?.to_vec(),
            earlier: left.array()?,
            present: left.array()?,
            key: left.array()?,
        };
        left.end()?;
        let sound = version == 1
            && is_domain(&statement.realm)
            && is_v8(&statement.earlier)
            && is_v8(&statement.present);
        sound.then_some(statement)
    }

    pub fn write(&self) -> Vec<u8> {
        let mut out = vec![0, 1];
        put(&mut out, &self.realm);
        out.extend(self.earlier);
        out.extend(self.present);
        out.extend(self.key);
        out
    }
}

/// A `proof`: the path, the record and the proof.
pub type Proof = ([u8; 33], Option<Vec<u8>>, Vec<u8>);

/// How many of an answer's parts are plain octets.
pub const PARTS: usize = 6;
/// Their places in [`Answer::parts`].
pub const LEAF: usize = 0;
pub const CA: usize = 1;
pub const ROOT: usize = 2;
pub const TREE: usize = 3;
pub const CRL: usize = 4;
pub const SIGNED: usize = 5;

/// An `answer`.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Answer {
    /// The node's certificate, the CA's, the root's, that of the tree's key,
    /// the CRL and the signed root.
    pub parts: [Vec<u8>; PARTS],
    pub proofs: Vec<Proof>,
}

impl Answer {
    /// None if the octets aren't one.
    pub fn read(octets: &[u8]) -> Option<Self> {
        let mut left = Left(octets);
        let mut answer = Self::default();
        let most = [10_240, 10_240, 10_240, 10_240, 65_536, 3_898];
        for (part, max) in answer.parts.iter_mut().zip(most) {
            *part = left.long(max)?.to_vec();
        }
        for _ in 0..left.u32().filter(|n| *n <= 7)? {
            let path = left.array()?;
            let record = match left.bool()? {
                true => Some(left.long(3_072)?.to_vec()),
                false => None,
            };
            answer
                .proofs
                .push((path, record, left.long(8_876)?.to_vec()));
        }
        left.tail(7, false)?;
        left.end()?;
        Some(answer)
    }

    /// The octets, with `pad` octets in a field that nobody knows.
    pub fn write(&self, pad: usize) -> Vec<u8> {
        let mut out = Vec::new();
        for part in &self.parts {
            put(&mut out, part);
        }
        out.extend((self.proofs.len() as u32).to_be_bytes());
        for (path, record, proof) in &self.proofs {
            out.extend(path);
            out.push(record.is_some().into());
            if let Some(record) = record {
                put(&mut out, record);
            }
            put(&mut out, proof);
        }
        put_tail(&mut out, None, pad);
        out
    }

    /// The first proof of this path.
    pub fn proof(&self, path: &[u8; 33]) -> Option<&Proof> {
        self.proofs.iter().find(|(at, ..)| at == path)
    }
}
