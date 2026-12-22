// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Proofs (ADR 0084, rule 8): the honest ones, and attacks on them. A
//! proof that is accepted is the only one for its path, and says what the
//! model says.

mod common;

use aspis_tree::{
    Addr, Answer, Hash, Link, Node, Path, Prefix, Proof, ProofError, RecordRef,
    proof::{MAX_LEN, MAX_STEPS},
    prove, root,
};
use common::{
    Rng, model, runs,
    world::{World, flip, some_world},
};

fn proof(world: &mut World, path: &Path) -> Vec<u8> {
    prove(&mut world.store, world.top, path).unwrap()
}

fn check(proof: &[u8], root: &Hash, path: &Path) -> Result<Answer, ProofError> {
    Proof::decode(proof)?.check(root, path)
}

/// The library's answer as the model writes it.
fn plain(answer: Answer, path: &Path) -> model::Answer {
    match answer {
        Answer::Present(record) => model::Answer::Present(record.octets()),
        Answer::Revoked { prefix, epoch } => {
            assert!(prefix.covers(path));
            model::Answer::Revoked(epoch)
        }
        Answer::Absent => model::Answer::Absent,
    }
}

#[test]
fn proofs_say_what_the_model_says() {
    let mut said = [0; 3];
    for seed in 0..runs() {
        let mut rng = Rng::seeded(seed ^ 0x7072_6f6f);
        let mut world = some_world(&mut rng);
        let root = root(world.top);
        for path in world.paths(&mut rng, true) {
            let octets = proof(&mut world, &path);
            assert!(octets.len() <= MAX_LEN);
            assert_eq!(Proof::decode(&octets).unwrap().encode(), octets);
            let answer = plain(check(&octets, &root, &path).unwrap(), &path);
            assert_eq!(answer, world.answer(&path), "seed {seed}");
            said[match answer {
                model::Answer::Present(_) => 0,
                model::Answer::Revoked(_) => 1,
                model::Answer::Absent => 2,
            }] += 1;
        }
    }
    assert!(said.iter().all(|&n| n > 2 * runs()), "{said:?}");
}

/// Every proof cut short at each length, with an octet more, and with each
/// octet changed: none is accepted.
#[test]
fn no_changed_octet_is_accepted() {
    let mut tried = 0;
    for seed in 0..runs() / 30 {
        let mut rng = Rng::seeded(seed ^ 0x6f63_7465);
        let mut world = some_world(&mut rng);
        let root = root(world.top);
        for path in world.paths(&mut rng, true) {
            let octets = proof(&mut world, &path);
            for n in 0..octets.len() {
                assert_eq!(Proof::decode(&octets[..n]), Err(ProofError::Truncated));
            }
            for more in [0, 1, 0xff] {
                let longer = [&octets[..], &[more]].concat();
                assert_eq!(Proof::decode(&longer), Err(ProofError::Trailing));
            }
            for at in 0..octets.len() {
                let mut other = octets.clone();
                other[at] ^= 1 << rng.below(8);
                let got = check(&other, &root, &path);
                assert!(got.is_err(), "seed {seed}, octet {at}: {got:?}");
                tried += 1;
            }
        }
    }
    assert!(tried > 20_000, "{tried}");
}

/// A proof in its parts, to be put together wrongly.
#[derive(Clone)]
struct Parts {
    steps: Vec<[u8; 34]>,
    end: Vec<u8>,
}

impl Parts {
    fn of(proof: &[u8]) -> Self {
        let count = usize::from(u16::from_be_bytes([proof[1], proof[2]]));
        let (steps, end) = proof[3..].split_at(34 * count);
        Self {
            steps: steps.as_chunks().0.to_vec(),
            end: end.to_vec(),
        }
    }

    fn octets(&self) -> Vec<u8> {
        let mut octets = vec![1];
        octets.extend((self.steps.len() as u16).to_be_bytes());
        octets.extend(self.steps.concat());
        octets.extend(&self.end);
        octets
    }
}

/// Proofs for one path tried for another, and edited and spliced from two:
/// one that is accepted is that path's own proof.
#[test]
fn splices() {
    let (mut accepted, mut refused) = (0, 0);
    for seed in 0..runs() {
        let mut rng = Rng::seeded(seed ^ 0x7370_6c69);
        let mut world = some_world(&mut rng);
        let root = root(world.top);
        let paths = world.paths(&mut rng, true);
        let own: Vec<_> = paths.iter().map(|p| proof(&mut world, p)).collect();
        let parts: Vec<_> = own.iter().map(|p| Parts::of(p)).collect();
        for _ in 0..300 {
            let i = rng.below(paths.len() as u64) as usize;
            // Half start from the path's own proof, half from another's.
            let from = [i, rng.below(paths.len() as u64) as usize][rng.below(2) as usize];
            let mut p = parts[from].clone();
            let other = rng.pick(&parts);
            let steps = p.steps.len() as u64;
            match rng.below(9) {
                0 if steps > 0 => {
                    p.steps.remove(rng.below(steps) as usize);
                }
                1 if steps > 0 => {
                    let bit = 4 + rng.below(260) as u16;
                    p.steps[rng.below(steps) as usize][..2].copy_from_slice(&bit.to_be_bytes());
                }
                2 => p.end = other.end.clone(),
                3 => p.steps.truncate(rng.below(steps + 1) as usize),
                4 if steps > 0 && !other.steps.is_empty() => {
                    p.steps[rng.below(steps) as usize] = *rng.pick(&other.steps);
                }
                5 if !other.steps.is_empty() => {
                    let step = *rng.pick(&other.steps);
                    p.steps.insert(rng.below(steps + 1) as usize, step);
                }
                // The first steps of one and the rest of another.
                6 => {
                    let n = rng.below(steps + 1) as usize;
                    p.steps.truncate(n);
                    p.steps.extend(other.steps.iter().skip(n));
                    p.end = other.end.clone();
                }
                // A present record shown as another leaf, and the like.
                7 if p.end[0] == 1 => {
                    let place = rng.pick(&paths).octets();
                    p.end = [&[3], &place[..], &p.end[1..]].concat();
                }
                7 if p.end[0] == 3 => p.end = [&[1], &p.end[34..]].concat(),
                7 if p.end[0] == 4 => p.end = [&[2, p.end[1]], &p.end[35..]].concat(),
                7 if p.end[0] == 2 => {
                    let mut place = rng.pick(&paths).octets();
                    place[usize::from(p.end[1])..].fill(0);
                    p.end = [&[4, p.end[1]], &place[..], &p.end[2..]].concat();
                }
                _ => {}
            }
            let octets = p.octets();
            match check(&octets, &root, &paths[i]) {
                Ok(answer) => {
                    assert_eq!(octets, own[i], "seed {seed}: a second proof");
                    assert_eq!(plain(answer, &paths[i]), world.answer(&paths[i]));
                    accepted += 1;
                }
                Err(_) => refused += 1,
            }
        }
    }
    let runs = runs();
    assert!(
        accepted > 20 * runs && refused > 100 * runs,
        "{accepted}, {refused}"
    );
}

/// A proof from another tree, or from the same one before a change.
#[test]
fn another_root() {
    let mut checked = 0;
    for seed in 0..runs() / 3 {
        let mut rng = Rng::seeded(seed ^ 0x726f_6f74);
        let mut world = some_world(&mut rng);
        let mut other = some_world(&mut rng);
        let (ours, theirs) = (root(world.top), root(other.top));
        if ours == theirs {
            continue;
        }
        for path in world.paths(&mut rng, true) {
            let octets = proof(&mut other, &path);
            assert_eq!(check(&octets, &ours, &path), Err(ProofError::Root));
            let octets = proof(&mut world, &path);
            assert_eq!(check(&octets, &theirs, &path), Err(ProofError::Root));
            checked += 1;
        }
    }
    assert!(checked > 500, "{checked}");
}

/// A tree that breaks the rules, so that a revoked record shows as absent
/// or a marker covers what it doesn't: the hashes agree and the ends are in
/// the wrong place.
#[test]
fn ends_in_the_wrong_place() {
    let path = Path::new(1, [0x55; 32]).unwrap();
    let link = |hash| Link { hash, at: Addr(0) };
    let sibling = Hash::from_octets([9; 32]);
    let record = Hash::from_octets([7; 32]);
    // One step at a bit of the path, over a hash that isn't checked.
    let over = |bit: u16, node: Node| {
        let (mut left, mut right) = (link(node.hash().unwrap()), link(sibling));
        if path.bit(bit) {
            (left, right) = (right, left);
        }
        let prefix = Prefix::new(&path, bit).unwrap();
        Node::Branch {
            prefix,
            left,
            right,
        }
        .hash()
        .unwrap()
    };
    let proof = |bit: u16, end: &[&[u8]]| {
        let mut octets = vec![1, 0, 1];
        octets.extend(bit.to_be_bytes());
        octets.extend(sibling.octets());
        octets.extend(end.concat());
        octets
    };
    let place = Err(ProofError::Place);
    let epoch = 5u64.to_be_bytes();

    // 02: a marker of 10 octets, above, at and below the step's bit.
    let prefix = Prefix::new(&path, 80).unwrap();
    let marker = Node::Marker { prefix, epoch: 5 };
    let covers = Ok(Answer::Revoked { prefix, epoch: 5 });
    for (bit, want) in [(78, covers), (79, covers), (80, place), (81, place)] {
        let octets = proof(bit, &[&[2, 10], &epoch]);
        assert_eq!(check(&octets, &over(bit, marker), &path), want, "{bit}");
    }
    // 03: a leaf that leaves the path at bit 80.
    let at = flip(&path, 80);
    let leaf = Node::Leaf {
        path: at,
        record: RecordRef {
            hash: record,
            len: 0,
            at: Addr(0),
        },
    };
    let absent = Ok(Answer::Absent);
    for (bit, want) in [(79, absent), (80, place), (81, place)] {
        let octets = proof(bit, &[&[3], &at.octets(), &record.octets()]);
        assert_eq!(check(&octets, &over(bit, leaf), &path), want, "{bit}");
    }
    // 03: the path's own leaf, which shows nothing absent.
    let own = Node::Leaf {
        path,
        record: RecordRef {
            hash: record,
            len: 0,
            at: Addr(0),
        },
    };
    let octets = proof(79, &[&[3], &path.octets(), &record.octets()]);
    assert_eq!(check(&octets, &over(79, own), &path), place);
    let octets = proof(79, &[&[1], &record.octets()]);
    let present = Ok(Answer::Present(record));
    assert_eq!(check(&octets, &over(79, own), &path), present);
    // 04: a marker that leaves the path at bit 80, and one that covers it.
    let prefix = Prefix::new(&at, 88).unwrap();
    let marker = Node::Marker { prefix, epoch: 5 };
    for (bit, want) in [(79, absent), (80, place), (87, place)] {
        let octets = proof(bit, &[&[4, 11], &prefix.octets(), &epoch]);
        assert_eq!(check(&octets, &over(bit, marker), &path), want, "{bit}");
    }
    let prefix = Prefix::new(&path, 88).unwrap();
    let marker = Node::Marker { prefix, epoch: 5 };
    let octets = proof(79, &[&[4, 11], &prefix.octets(), &epoch]);
    assert_eq!(check(&octets, &over(79, marker), &path), place);
    // 05: a branch that the path leaves at bit 80, and one it goes through.
    let [a, b] = [1, 2].map(|n| Hash::from_octets([n; 32]));
    let branch = |prefix| Node::Branch {
        prefix,
        left: link(a),
        right: link(b),
    };
    let end = |prefix: &Prefix| {
        let octets = prefix.octets();
        [
            &[5],
            &prefix.bits().to_be_bytes()[..],
            &octets,
            &[1; 32],
            &[2; 32],
        ]
        .concat()
    };
    let prefix = Prefix::new(&at, 90).unwrap();
    for (bit, want) in [(79, absent), (80, place), (89, place)] {
        let octets = proof(bit, &[&end(&prefix)]);
        assert_eq!(check(&octets, &over(bit, branch(prefix)), &path), want);
    }
    for bits in [80, 81, 90, 263] {
        let prefix = Prefix::new(&path, bits).unwrap();
        let octets = proof(79, &[&end(&prefix)]);
        assert_eq!(check(&octets, &over(79, branch(prefix)), &path), place);
    }
}

/// Each refusal of form, by its reason.
#[test]
fn refused_by_form() {
    let step = |bit: u16| [&bit.to_be_bytes()[..], &[0x11; 32]].concat();
    let steps = |bits: &[u16]| {
        let mut octets = vec![1];
        octets.extend((bits.len() as u16).to_be_bytes());
        bits.iter().for_each(|&b| octets.extend(step(b)));
        octets
    };
    let record = [&[1][..], &[0x22; 32]].concat();
    let with = |bits: &[u16], end: &[u8]| [&steps(bits), end].concat();
    let refused = |octets: &[u8], want| {
        assert_eq!(Proof::decode(octets), Err(want), "{octets:02x?}");
    };
    let taken = |octets: &[u8]| {
        assert_eq!(Proof::decode(octets).unwrap().encode(), octets);
    };
    taken(&[1, 0, 0, 0]);
    refused(&[], ProofError::Truncated);
    refused(&[0, 0, 0, 0], ProofError::Format);
    refused(&[2, 0, 0, 0], ProofError::Format);
    refused(&[1, 0, 0, 6], ProofError::End);
    refused(&with(&[4], &[0]), ProofError::End);
    // Steps: the whole range, one more, out of range, out of order, twice.
    let all: Vec<u16> = (4..264).collect();
    assert_eq!(all.len(), MAX_STEPS);
    taken(&with(&all, &record));
    assert_eq!(with(&all, &record).len(), MAX_LEN);
    let more: Vec<u16> = (3..264).collect();
    assert_eq!(more.len(), 261);
    refused(&with(&more, &record), ProofError::Steps);
    refused(
        &[&[1, 0xff, 0xff][..], &[0; 99]].concat(),
        ProofError::Steps,
    );
    for bits in [
        &[3][..],
        &[0],
        &[264],
        &[u16::MAX],
        &[9, 8],
        &[8, 8],
        &[4, 9, 9],
    ] {
        refused(&with(bits, &record), ProofError::Steps);
    }
    // Markers' lengths and epochs.
    let epoch = |n: u64| n.to_be_bytes();
    for length in [2, 33] {
        taken(&with(&[], &[&[2, length][..], &epoch(1)].concat()));
        let end = [&[4, length][..], &[0; 33], &epoch(1)].concat();
        taken(&with(&[], &end));
        refused(
            &with(&[], &[&[2, length][..], &epoch(0)].concat()),
            ProofError::Epoch,
        );
        let end = [&[4, length][..], &[0; 33], &epoch(0)].concat();
        refused(&with(&[], &end), ProofError::Epoch);
    }
    for length in [0, 1, 34, 0xff] {
        refused(
            &with(&[], &[&[2, length][..], &epoch(1)].concat()),
            ProofError::Bits,
        );
        let end = [&[4, length][..], &[0; 33], &epoch(1)].concat();
        refused(&with(&[], &end), ProofError::Bits);
    }
    // Places: tree 16, and a bit after the prefix's end.
    let place = |at: usize, octet: u8| {
        let mut place = [0; 33];
        place[at] = octet;
        place
    };
    let leaf = |p: [u8; 33]| with(&[], &[&[3][..], &p, &[5; 32]].concat());
    let marker = |p: [u8; 33]| with(&[], &[&[4, 10][..], &p, &epoch(1)].concat());
    let branch = |bits: u16, p: [u8; 33]| {
        let bits = bits.to_be_bytes();
        with(&[], &[&[5][..], &bits, &p, &[5; 64]].concat())
    };
    taken(&leaf(place(32, 1)));
    refused(&leaf(place(0, 16)), ProofError::Path);
    refused(&marker(place(0, 16)), ProofError::Path);
    refused(&branch(12, place(0, 16)), ProofError::Path);
    taken(&marker(place(9, 1)));
    refused(&marker(place(10, 0x80)), ProofError::Padding);
    refused(&marker(place(32, 1)), ProofError::Padding);
    taken(&branch(12, place(1, 0x10)));
    refused(&branch(12, place(1, 0x08)), ProofError::Padding);
    refused(&branch(263, place(32, 1)), ProofError::Padding);
    taken(&branch(263, place(32, 2)));
    taken(&branch(4, place(0, 0)));
    for bits in [0, 3, 264, u16::MAX] {
        refused(&branch(bits, place(0, 0)), ProofError::Bits);
    }
}
