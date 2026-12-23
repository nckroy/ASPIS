// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The check of a chain. The crate's documentation has its rules.

use aspis_crypto::outside::rsa::RsaVerifyingKey;
use aspis_x509::Validity;
use x509_cert::ext::pkix::KeyUsages;

use crate::certificate::Certificate;
use crate::{Error, Root, Span};

/// The most certificates a chain may have, the server's included. The
/// longest seen has 4.
pub const MAX_CERTIFICATES: usize = 5;
/// The most octets a certificate may have. The largest seen has 1,988.
pub const MAX_CERTIFICATE: usize = 4 * 1024;
/// The most octets a chain may have. The largest seen has 5,265.
pub const MAX_CHAIN: usize = 12 * 1024;
/// The most extensions a certificate may have.
pub const MAX_EXTENSIONS: usize = 16;

/// A signature to check, for [`crate::testing::verify_with`].
#[derive(Clone, Copy, Debug)]
pub struct Signed<'a> {
    /// The issuer's key.
    pub key: &'a RsaVerifyingKey,
    /// The same as the DER of an `RSAPublicKey`.
    pub key_der: &'a [u8],
    /// The octets that were signed.
    pub content: &'a [u8],
    /// The signature.
    pub signature: &'a [u8],
}

/// Checks that `root` vouches for the server `name` by the certificates
/// `chain`, in the order the server sends them: its own first.
///
/// It gives the time in which all of them, and the root, are valid. **It
/// doesn't look at a clock, so the caller must check that the time it
/// believes is in that span.**
///
/// `name` is a DNS name in lower case, as [`is_server_name`] has it. No
/// certificate is good for anything else.
pub fn verify(chain: &[&[u8]], name: &str, root: &Root<'_>) -> Result<Span, Error> {
    let (span, _) = verify_server(chain, name, root)?;
    Ok(span)
}

/// [`verify`], which also gives the key in the server's own certificate. TLS
/// checks with it that the server has the private key.
pub fn verify_server(
    chain: &[&[u8]],
    name: &str,
    root: &Root<'_>,
) -> Result<(Span, RsaVerifyingKey), Error> {
    let good = |s: &Signed<'_>| s.key.verify_pkcs1v15(s.content, s.signature).is_ok();
    check(good, chain, name, root)
}

/// [`verify`], with `good` in place of the RSA signature check.
#[cfg(feature = "test-chains")]
pub(crate) fn verify_with(
    good: impl FnMut(&Signed<'_>) -> bool,
    chain: &[&[u8]],
    name: &str,
    root: &Root<'_>,
) -> Result<Span, Error> {
    let (span, _) = check(good, chain, name, root)?;
    Ok(span)
}

fn check(
    mut good: impl FnMut(&Signed<'_>) -> bool,
    chain: &[&[u8]],
    name: &str,
    root: &Root<'_>,
) -> Result<(Span, RsaVerifyingKey), Error> {
    if chain.len() > MAX_CERTIFICATES {
        return Err(Error::TooManyCertificates);
    }
    if chain.iter().any(|der| der.len() > MAX_CERTIFICATE) {
        return Err(Error::CertificateTooLong);
    }
    // At most 5 times 4 KiB, so the sum can't overflow.
    if chain.iter().map(|der| der.len()).sum::<usize>() > MAX_CHAIN {
        return Err(Error::ChainTooLong);
    }
    let root = root.read()?;

    let (first, above) = chain.split_first().ok_or(Error::Empty)?;
    let server = Certificate::read(first)?;
    check_server(&server)?;
    let mut span = overlap(&server.span, &root.span)?;

    let mut signed = |c: &Certificate, issuer: &Certificate| {
        good(&Signed {
            key: &issuer.key,
            key_der: &issuer.key_der,
            content: &c.content,
            signature: &c.signature,
        })
        .then_some(())
        .ok_or(Error::Signature)
    };
    // The CAs between the root and the server, as far as they are needed.
    let mut ca: Option<Certificate> = None;
    let mut beneath = 0;
    let mut above = above.iter();
    loop {
        let last = ca.as_ref().unwrap_or(&server);
        if last.issuer == root.subject {
            signed(last, &root)?;
            break;
        }
        let next = Certificate::read(above.next().ok_or(Error::NoRoot)?)?;
        if next.subject != last.issuer {
            return Err(Error::Issuer);
        }
        check_ca(&next, beneath)?;
        signed(last, &next)?;
        span = overlap(&span, &next.span)?;
        ca = Some(next);
        beneath += 1;
    }

    if !is_server_name(name) || !server.extensions.names(name) {
        return Err(Error::Name);
    }
    Ok((span, server.key))
}

/// The rules for the server's own certificate, but for its name.
fn check_server(server: &Certificate) -> Result<(), Error> {
    let e = &server.extensions;
    if e.is_ca() {
        return Err(Error::ServerIsCa);
    }
    allows(server, KeyUsages::DigitalSignature)?;
    if e.serves_tls() != Some(true) {
        return Err(Error::ExtendedKeyUsage);
    }
    Ok(())
}

/// The rules for a CA's certificate with `beneath` CAs under it. RFC 5280
/// doesn't count those that a CA issued to itself. This counts them too, so
/// it refuses more.
fn check_ca(ca: &Certificate, beneath: usize) -> Result<(), Error> {
    let e = &ca.extensions;
    if !e.is_ca() {
        return Err(Error::NotCa);
    }
    if !e.allows_beneath(beneath) {
        return Err(Error::PathLength);
    }
    allows(ca, KeyUsages::KeyCertSign)?;
    if e.serves_tls() == Some(false) {
        return Err(Error::ExtendedKeyUsage);
    }
    Ok(())
}

/// Refuses a certificate whose key usage is missing or lacks `usage`.
fn allows(c: &Certificate, usage: KeyUsages) -> Result<(), Error> {
    match &c.extensions.key_usage {
        Some(allowed) if allowed.0.contains(usage) => Ok(()),
        _ => Err(Error::KeyUsage),
    }
}

/// The time that is in both spans.
fn overlap(a: &Span, b: &Span) -> Result<Span, Error> {
    Validity::new(
        a.not_before().max(b.not_before()),
        a.not_after().min(b.not_after()),
    )
    .ok_or(Error::Span)
}

/// Whether `name` is a name that a server of the list may have: labels of
/// lower-case letters, digits and hyphens, at least two, with dots between
/// them and at most 253 octets in all (RFC 1035, section 2.3.4), and a
/// letter at the end. So it is no wildcard, no address and nothing with a
/// dot at its end.
pub const fn is_server_name(name: &str) -> bool {
    let mut rest = name.as_bytes();
    if rest.len() > 253 {
        return false;
    }
    let (mut dots, mut label) = (0usize, 0usize);
    let mut last = b'.';
    while let [octet, more @ ..] = rest {
        match *octet {
            b'.' if label > 0 && last != b'-' => {
                dots += 1;
                label = 0;
            }
            b'a'..=b'z' | b'0'..=b'9' => label += 1,
            b'-' if label > 0 => label += 1,
            _ => return false,
        }
        if label > 63 {
            return false;
        }
        last = *octet;
        rest = more;
    }
    dots > 0 && last.is_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_servers_name() {
        for good in ["a.b", "time1.example.test", "x-1.y", "1.2.3.d"] {
            assert!(is_server_name(good), "{good}");
        }
        for bad in [
            "",
            ".",
            "a",
            "a.",
            ".a",
            "a..b",
            "A.b",
            "a.B",
            "*.a.b",
            "a_b.c",
            "-a.b",
            "a-.b",
            "a.b-",
            "a b.c",
            "192.0.2.1",
            "a.b\0",
            "\u{e9}.b",
            "[::1]",
        ] {
            assert!(!is_server_name(bad), "{bad:?}");
        }
        let label = "a".repeat(63);
        assert!(is_server_name(&alloc::format!("{label}.b")));
        assert!(!is_server_name(&alloc::format!("{label}a.b")));
        let long = alloc::format!("{label}.{label}.{label}.{}", "b".repeat(61));
        assert_eq!(long.len(), 253);
        assert!(is_server_name(&long));
        assert!(!is_server_name(&alloc::format!("{long}b")));
    }
}
