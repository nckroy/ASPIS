// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Known answers for HMAC_DRBG with SHA-512 (NIST SP 800-90A; ADR 0069,
//! rule 7), from NIST's ACVP vectors, and the limits it keeps. The reseed
//! interval's test is in `src/kat.rs`, since only the crate can reach the
//! counter.

mod common;

use aspis_crypto::Error;
use aspis_crypto::drbg::HmacDrbg;
use common::{field, vectors};

const ACVP: &str = include_str!("data/acvp/hmac-drbg-sha2-512.json");

/// Test group 16: instantiate with a personalization string, reseed, then
/// two requests with additional input, of which the second's output is
/// given.
#[test]
fn acvp() {
    let v = vectors(ACVP);
    let groups = v.get("testGroups").as_array();
    assert_eq!(groups.len(), 1);
    let g = &groups[0];
    assert_eq!(g.get("mode").as_str(), "SHA2-512");
    assert!(!g.get("predResistance").as_bool());
    let len = usize::try_from(g.get("returnedBitsLen").as_u64()).unwrap() / 8;
    let tests = g.get("tests").as_array();
    assert_eq!(tests.len(), 15);
    for t in tests {
        let mut drbg = HmacDrbg::new(
            &field(t, "entropyInput"),
            &field(t, "nonce"),
            &field(t, "persoString"),
        )
        .unwrap();
        let mut out = vec![0; len];
        let mut steps = Vec::new();
        for step in t.get("otherInput").as_array() {
            let additional = field(step, "additionalInput");
            let entropy = field(step, "entropyInput");
            match step.get("intendedUse").as_str() {
                "reSeed" => drbg.reseed(&entropy, &additional).unwrap(),
                "generate" => {
                    assert!(entropy.is_empty());
                    drbg.generate(&mut out, &additional).unwrap();
                }
                other => panic!("unknown step {other:?}"),
            }
            steps.push(step.get("intendedUse").as_str());
        }
        assert_eq!(steps, ["reSeed", "generate", "generate"]);
        assert_eq!(
            out,
            field(t, "returnedBits"),
            "tcId {}",
            t.get("tcId").as_u64()
        );
    }
}

/// Too little entropy or nonce is refused, and a refused reseeding leaves
/// the state as it was.
#[test]
fn short_input_refused() {
    let (entropy, nonce) = ([1; 32], [2; 16]);
    assert_eq!(
        HmacDrbg::new(&entropy[..31], &nonce, b"").err(),
        Some(Error::Length)
    );
    assert_eq!(
        HmacDrbg::new(&entropy, &nonce[..15], b"").err(),
        Some(Error::Length)
    );
    let mut a = HmacDrbg::new(&entropy, &nonce, b"").unwrap();
    let mut b = HmacDrbg::new(&entropy, &nonce, b"").unwrap();
    assert_eq!(b.reseed(&entropy[..31], b""), Err(Error::Length));
    assert_eq!(output(&mut a), output(&mut b));
}

/// A request over 2^16 octets is refused, and leaves the buffer and the
/// state as they were. One of exactly 2^16 is served.
#[test]
fn request_limit() {
    let mut a = HmacDrbg::new(&[1; 32], &[2; 16], b"").unwrap();
    let mut b = HmacDrbg::new(&[1; 32], &[2; 16], b"").unwrap();
    let mut big = vec![0x5a; HmacDrbg::MAX_REQUEST + 1];
    assert_eq!(b.generate(&mut big, b""), Err(Error::OutputLength));
    assert!(big.iter().all(|&o| o == 0x5a));
    assert_eq!(output(&mut a), output(&mut b));
    big.pop();
    assert_eq!(b.generate(&mut big, b""), Ok(()));
}

/// Each input changes the output: the entropy, the nonce, the
/// personalization string, additional input and reseeding.
#[test]
fn inputs_matter() {
    let new = |e: u8, n: u8, p: &[u8]| HmacDrbg::new(&[e; 32], &[n; 16], p).unwrap();
    let mut outs = vec![
        output(&mut new(1, 2, b"")),
        output(&mut new(3, 2, b"")),
        output(&mut new(1, 3, b"")),
        output(&mut new(1, 2, b"a")),
    ];
    let mut out = [0; 40];
    new(1, 2, b"").generate(&mut out, b"x").unwrap();
    outs.push(out);
    let mut reseeded = new(1, 2, b"");
    reseeded.reseed(&[4; 32], b"").unwrap();
    outs.push(output(&mut reseeded));
    // A second request differs from the first.
    outs.push(output(&mut reseeded));
    for (i, a) in outs.iter().enumerate() {
        assert!(outs[i + 1..].iter().all(|b| a != b), "output {i}");
    }
}

/// The state clears itself on drop, and `Debug` prints none of it (ADR
/// 0069, rule 5).
#[test]
fn state_is_secret() {
    fn zod<T: zeroize::ZeroizeOnDrop>() {}
    zod::<HmacDrbg>();
    let drbg = HmacDrbg::new(&[1; 32], &[2; 16], b"").unwrap();
    assert_eq!(format!("{drbg:?}"), "HmacDrbg(..)");
}

fn output(drbg: &mut HmacDrbg) -> [u8; 40] {
    let mut out = [0; 40];
    drbg.generate(&mut out, b"").unwrap();
    out
}

/// A generator that is exported and imported before each request gives what
/// one gives that never left, after a reseeding too.
#[test]
fn an_exported_state_goes_on() {
    let new = || HmacDrbg::new(&[1; 32], &[2; 16], b"a").unwrap();
    let (mut stays, mut leaves) = (new(), new());
    for n in 0..20u8 {
        let mut state = [0; HmacDrbg::STATE_LEN];
        leaves.export(&mut state);
        // The requests since the last seeding, plus one.
        let served = if n < 10 { n } else { n - 10 };
        assert_eq!(state[128..], (u64::from(served) + 1).to_be_bytes());
        leaves = HmacDrbg::import(&state).unwrap();
        assert_eq!(output(&mut leaves), output(&mut stays), "request {n}");
        if n == 9 {
            for g in [&mut stays, &mut leaves] {
                g.reseed(&[4; 32], b"").unwrap();
            }
        }
    }
}

/// Memory of zeros is no generator, and neither is a count that none has.
/// The last count that one has is refused by the next request, not here.
#[test]
fn an_impossible_state_is_refused() {
    let zeros = [0; HmacDrbg::STATE_LEN];
    assert!(HmacDrbg::import(&zeros).is_none());
    let mut state = [7; HmacDrbg::STATE_LEN];
    assert!(HmacDrbg::import(&state).is_none());
    let mut with = |count: u64| {
        state[128..].copy_from_slice(&count.to_be_bytes());
        HmacDrbg::import(&state)
    };
    assert!(with(0).is_none());
    assert!(with(HmacDrbg::RESEED_INTERVAL + 2).is_none());
    assert!(with(1).is_some());
    let mut last = with(HmacDrbg::RESEED_INTERVAL + 1).unwrap();
    assert_eq!(last.generate(&mut [0; 8], b""), Err(Error::ReseedRequired));
}
