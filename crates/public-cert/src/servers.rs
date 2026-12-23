// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The list of public time servers. **This is the one place that has it:**
//! a server is added, removed or replaced here and nowhere else.
//!
//! **The list is Claude's proposal,** with the reasons for each choice in
//! C34c's plan. The names go into ASPIS's images, and RFC 8633, section 6.2
//! says that a vendor "MUST only preconfigure NTP servers that they have
//! permission to use". **So no release that others can install may go out
//! before each operator here has agreed,** and asking them is the project
//! owner's to do.
//!
//! An image keeps the list it was built with. `cargo xtask time-servers`
//! looks after it before a release.

use crate::roots::{DIGICERT_GLOBAL_G2, HARICA_TLS_RSA_2021, ISRG_ROOT_X1};
use crate::{Root, is_server_name};

/// A public time server that speaks Network Time Security.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Server<'a> {
    /// Its DNS name, which its certificate must have.
    pub name: &'a str,
    /// Who runs it.
    pub operator: &'a str,
    /// The one root that may vouch for it. None of the others can.
    pub root: Root<'a>,
}

/// How many servers there are.
pub const COUNT: usize = 5;

/// How many of them must agree on a time before it counts. It is more than
/// half of the list, not of those that answer, so whoever blocks the honest
/// ones gains nothing.
pub const AGREE: usize = 3;

/// How many roots must vouch for the servers that agree, so that no one CA
/// can set a node's clock.
pub const AGREE_ROOTS: usize = 2;

/// The servers.
pub const SERVERS: [Server<'static>; COUNT] = [
    Server {
        name: "nts.netnod.se",
        operator: "Netnod, Sweden",
        root: ISRG_ROOT_X1,
    },
    Server {
        name: "ptbtime1.ptb.de",
        operator: "Physikalisch-Technische Bundesanstalt (PTB), Germany",
        root: ISRG_ROOT_X1,
    },
    Server {
        name: "any.time.nl",
        operator: "SIDN Labs, Netherlands",
        root: HARICA_TLS_RSA_2021,
    },
    Server {
        name: "time1.mbix.ca",
        operator: "Manitoba Internet Exchange, Canada",
        root: ISRG_ROOT_X1,
    },
    Server {
        name: "ntp0.cam.ac.uk",
        operator: "University of Cambridge, United Kingdom",
        root: DIGICERT_GLOBAL_G2,
    },
];

const _: () = {
    assert!(COUNT == 5 && AGREE == 3 && AGREE_ROOTS == 2);
    // Two groups that agree on different times would share a server.
    assert!(2 * AGREE > COUNT && AGREE <= COUNT);
    assert!(AGREE_ROOTS <= AGREE);
    let mut rest: &[Server<'_>] = &SERVERS;
    while let [server, more @ ..] = rest {
        assert!(is_server_name(server.name));
        rest = more;
    }
};

#[cfg(test)]
mod tests {
    use super::*;

    /// No name and no operator is there twice, and the rule of the roots can
    /// be met, even without any one server.
    #[test]
    fn the_list_can_agree() {
        for (i, a) in SERVERS.iter().enumerate() {
            for b in SERVERS.iter().skip(i + 1) {
                assert_ne!(a.name, b.name);
                assert_ne!(a.operator, b.operator);
            }
            let left = || SERVERS.iter().filter(|s| s.name != a.name);
            assert!(left().count() >= AGREE);
            let vouched = crate::roots::ALL
                .iter()
                .filter(|root| left().any(|s| s.root == **root));
            assert!(vouched.count() >= AGREE_ROOTS, "without {}", a.name);
        }
        for root in crate::roots::ALL {
            assert!(SERVERS.iter().any(|s| s.root == root), "{root:?} is unused");
        }
    }
}
