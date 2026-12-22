// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Frames: a head that comes in pieces, and the limits (ADR 0064, rules 12
//! and 14).

mod common;

use core::num::NonZeroU64;

use aspis_call::{
    MAX_MESSAGE,
    extension::Extensions,
    header::{Answer, Info, RequestId, ResponseHead},
};
use aspis_rpc::{
    BODY_LIMIT, Error, MAX_HEADER,
    cap::{CapDesc, Caps},
    frame::{Frame, FrameHead, Front, HeadReader, MAX_FRAME},
    message::{Head, MAX_EXTENSIONS, Message, RequestHead},
};
use common::{Rng, encoded, mutate};
use idl_rt::{cap::Rights, wire::EncodeError};

const SENDER: CapDesc = CapDesc::Sender {
    export: 5,
    rights: Rights(2),
};

fn request(extensions: Extensions<'_>) -> Head<'_> {
    Head::Request(RequestHead {
        info: Info::NONE,
        method: 0x0102,
        remaining: NonZeroU64::new(1_000_000_000).unwrap(),
        id: RequestId([7; 16]),
        session: 9,
        extensions,
    })
}

fn answer(answer: Answer) -> Head<'static> {
    Head::Answer(ResponseHead {
        answer,
        info: Info::NONE,
        method: 0x0102,
    })
}

const REPLY: Answer = Answer::Reply { stream: false };

/// The front of a frame whose body has `body` octets, which aren't there.
fn front(caps: usize, head: Head<'_>, body: usize) -> Vec<u8> {
    let caps = Caps::new(&vec![SENDER; caps]).unwrap();
    encoded(Front::MAX_LEN, |w| Front { caps, head, body }.encode(w)).unwrap()
}

/// What a reader makes of `octets` in pieces of `size`: how many it took, and
/// the head or the refusal.
fn in_pieces(octets: &[u8], size: usize, limit: u32) -> (usize, Result<Option<FrameHead>, Error>) {
    let mut r = HeadReader::new(limit);
    let mut taken = 0;
    for piece in octets.chunks(size) {
        match r.read(piece) {
            Err(e) => {
                assert_eq!(r.read(octets), Err(e), "it stays refused");
                return (taken, Err(e));
            }
            Ok((n, None)) => {
                assert_eq!(n, piece.len(), "it takes all that it needs");
                taken += n;
            }
            Ok((n, Some(head))) => {
                assert_eq!(r.read(octets), Ok((0, Some(head))), "it takes no more");
                return (taken + n, Ok(Some(head)));
            }
        }
    }
    (taken, Ok(None))
}

#[test]
fn a_frame_in_pieces_of_every_size() {
    let blocks = [[0x7F, 1].as_slice(), &[3; 14]].concat();
    let extensions = Extensions::decode(&blocks).unwrap();
    for caps in 0..=3 {
        for head in [
            request(extensions),
            request(Extensions::NONE),
            answer(REPLY),
        ] {
            let mut octets = front(caps, head, 40);
            octets.extend([0x5A; 40]);
            let start = 8 + 24 * caps;
            for size in 1..=octets.len() {
                let (taken, got) = in_pieces(&octets, size, BODY_LIMIT);
                let got = got.unwrap().unwrap();
                assert_eq!(taken, start + 8);
                assert_eq!(usize::from(got.caps().count()), caps);
                assert_eq!(got.first_octets()[..], octets[start..start + 8]);
                assert_eq!(got.message_len(), octets.len() - start);
                assert_eq!(got.rest(), octets.len() - taken);
                assert_eq!(got.body_len(), 40);
            }
            let whole = Frame::decode(&octets, BODY_LIMIT).unwrap();
            assert_eq!(
                (whole.message.head, whole.message.body),
                (head, &[0x5A; 40][..])
            );
        }
    }
}

/// The verdict on a head doesn't depend on where it was cut.
#[test]
fn the_same_refusal_wherever_it_is_cut() {
    let mut rng = Rng(0x00C2_9F4A);
    let good = [
        front(3, request(Extensions::NONE), 4),
        front(1, answer(REPLY), 4),
    ];
    let mut refused = 0;
    for i in 0..5_000 {
        let mut octets = good[i % 2].clone();
        mutate(&mut rng, &mut octets);
        let (_, whole) = in_pieces(&octets, octets.len().max(1), BODY_LIMIT);
        refused += usize::from(whole.is_err());
        for size in [1, 2, 3, 5, 7, 8, 11, 24, 25] {
            assert_eq!(
                in_pieces(&octets, size, BODY_LIMIT).1,
                whole,
                "{octets:02x?}"
            );
        }
    }
    assert!(refused > 1_000, "{refused}");
}

/// A length that isn't admitted is refused from the frame's first four
/// octets, and one that the capabilities or the header make too long as soon
/// as they are there.
#[test]
fn a_length_is_refused_before_the_body() {
    let mut r = HeadReader::new(BODY_LIMIT);
    let over = (4 + 72 + MAX_HEADER + BODY_LIMIT + 1).to_be_bytes();
    assert_eq!(r.read(&over), Err(Error::TooLarge));
    let mut r = HeadReader::new(MAX_MESSAGE);
    assert_eq!(r.read(&(MAX_FRAME + 1).to_be_bytes()), Err(Error::TooLarge));
    let mut r = HeadReader::new(u32::MAX);
    assert_eq!(r.read(&u32::MAX.to_be_bytes()), Err(Error::TooLarge));
    // A frame with no capability has no use for the room of three.
    let mut r = HeadReader::new(MAX_MESSAGE);
    let long = [&(4 + MAX_MESSAGE + 1).to_be_bytes()[..], &[0; 4]].concat();
    assert_eq!(r.read(&long), Err(Error::TooLarge));
}

/// Bodies at the limit and one octet past it, behind each kind of header, for
/// the network server's limit, a small one and the protocol's.
#[test]
fn bodies_at_the_limit_and_one_past() {
    let blocks: Vec<u8> = [2, 0, 0, 0, 0, 0, 0, 0].repeat(MAX_EXTENSIONS / 8);
    let longest = Extensions::decode(&blocks).unwrap();
    for limit in [0, 952, BODY_LIMIT] {
        for head in [request(longest), request(Extensions::NONE), answer(REPLY)] {
            for caps in [0, 3] {
                let read = |body: u32| {
                    let octets = front(caps, head, body as usize);
                    in_pieces(&octets, octets.len(), limit).1
                };
                let at = read(limit).unwrap().unwrap();
                assert_eq!(at.body_len(), limit as usize);
                assert_eq!(read(limit + 1), Err(Error::TooLarge), "{limit}");
            }
        }
    }
    // The protocol's limit counts the header.
    for head in [request(Extensions::NONE), answer(REPLY)] {
        let most = MAX_MESSAGE as usize - head.octets();
        for caps in [0, 3] {
            let octets = front(caps, head, most);
            let at = in_pieces(&octets, 9, MAX_MESSAGE).1.unwrap().unwrap();
            assert_eq!(at.message_len(), MAX_MESSAGE as usize);
            let caps = Caps::new(&vec![SENDER; caps]).unwrap();
            let body = most + 1;
            let over = encoded(Front::MAX_LEN, |w| Front { caps, head, body }.encode(w));
            assert_eq!(over, Err(EncodeError::Bounds));
        }
    }
}

/// The octets of a whole frame at the limit, and what a wrong length says.
#[test]
fn a_whole_frame() {
    let body = vec![0x5A; BODY_LIMIT as usize];
    let frame = Frame {
        caps: Caps::NONE,
        message: Message {
            head: request(Extensions::NONE),
            body: &body,
        },
    };
    let mut octets = encoded(body.len() + Front::MAX_LEN, |w| frame.encode(w)).unwrap();
    assert_eq!(Frame::decode(&octets, BODY_LIMIT), Ok(frame));
    assert_eq!(Frame::decode(&octets, BODY_LIMIT - 1), Err(Error::TooLarge));
    octets.push(0);
    assert_eq!(Frame::decode(&octets, BODY_LIMIT), Err(Error::Trailing));
    octets.truncate(octets.len() - 2);
    assert_eq!(Frame::decode(&octets, BODY_LIMIT), Err(Error::Truncated));
}

/// What a sender can't write.
#[test]
fn what_no_sender_writes() {
    assert_eq!(Caps::new(&[SENDER; 4]), None);
    let write = |caps: &[CapDesc], head| {
        let caps = Caps::new(caps).unwrap();
        encoded(Front::MAX_LEN, |w| {
            Front {
                caps,
                head,
                body: 0,
            }
            .encode(w)
        })
        .map(drop)
    };
    for a in [Answer::Error, Answer::Item, Answer::End] {
        assert_eq!(write(&[SENDER], answer(a)), Err(EncodeError::Bounds));
        assert_eq!(write(&[], answer(a)), Ok(()));
    }
    let read = CapDesc::Sender {
        export: 5,
        rights: Rights::READ,
    };
    assert_eq!(write(&[read], answer(REPLY)), Err(EncodeError::Bounds));
    let Head::Request(good) = request(Extensions::NONE) else {
        unreachable!()
    };
    let kernel = RequestHead {
        id: RequestId::KERNEL,
        ..good
    };
    assert_eq!(write(&[], Head::Request(kernel)), Err(EncodeError::Bounds));
    let unnamed = RequestHead { method: 0, ..good };
    assert_eq!(write(&[], Head::Request(unnamed)), Err(EncodeError::Bounds));
    // 28 words of extensions fit kernel IPC, and not a frame.
    let blocks = [2, 0, 0, 0, 0, 0, 0, 0].repeat(28);
    let full = request(Extensions::decode(&blocks).unwrap());
    assert_eq!(write(&[], full), Err(EncodeError::Bounds));
}
