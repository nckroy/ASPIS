// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! [`verify_server`] gives [`verify`]'s answer, and the key of the server's
//! own certificate.

mod common;

use aspis_public_cert::testing::NAME;
use aspis_public_cert::{Root, verify, verify_server};
use common::{Made, made, made_one, slices};

const SIGNED: &[u8] = b"the server has the key";
/// `openssl dgst -sha256 -sign server.key`, with RSASSA-PSS and a salt of 32
/// octets, over [`SIGNED`].
const SIGNATURE: &str = "\
     6e249a3c752c30464adcd305e094a8af0aca01d724e95de3918eff2daa33cc93\
     2d0fc2058e375a876d63c01431089de22e00d4aa6dd0227ff712179604dbe121\
     a5b4b16b1e5ac5d4d824f3bbde6799b5ea1d135da84a5a325b5bbf06ccb6fbb1\
     c681b1afff71da7eec51866cf491f4049762443dc00ac14129b38408ded1a36d\
     70c3e25d35ced94478a4fa106a0fa5209798ffa2ebe4f87b5ec35f720f89dc81\
     76eb140cc28dd323bec22946847eea46030d1b09ef7c44442e1a8e73690c2baf\
     8772b4eb7e74fe4a9bc2d3b4909187ace220a4dcfd44b4c1c96f5a81b80ce232\
     697e5ac20b105cecc21f0a6748c57f303551388c1fce34864fac4f7ad3f8d983";

fn signature() -> Vec<u8> {
    let digits = SIGNATURE.as_bytes().chunks(2);
    let octet = |two| u8::from_str_radix(std::str::from_utf8(two).unwrap(), 16).unwrap();
    digits.map(octet).collect()
}

/// Whether the key it gives is that of `server.key`.
fn has_the_key(m: &Made) -> bool {
    let root = Root::new("a test root", &m.root);
    let (_, key) = verify_server(&slices(&m.chain), NAME, &root).unwrap();
    key.verify_pss(SIGNED, &signature()).is_ok()
}

#[test]
fn the_same_answer_as_verify() {
    let mut good = 0;
    for m in made() {
        let root = Root::new("a test root", &m.root);
        let chain = slices(&m.chain);
        let answer = verify(&chain, NAME, &root);
        good += usize::from(answer.is_ok());
        let with_key = verify_server(&chain, NAME, &root).map(|(span, _)| span);
        assert_eq!(with_key, answer, "{}", m.name);
    }
    assert!(good >= 8, "{good} good chains");
}

/// Not that of a CA above it, nor the root's.
#[test]
fn the_key_is_the_servers() {
    for with_it in ["shape-mbix", "root-alone", "root-sent", "five-certificates"] {
        assert!(has_the_key(&made_one(with_it)), "{with_it}");
    }
    // It has a key of its own, of another length.
    assert!(!has_the_key(&made_one("shape-ptb")));
}
