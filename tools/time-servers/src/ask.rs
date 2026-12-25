// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Asks one time server, with `openssl s_client` for TLS. One connection
//! gets its certificates and its group, and one for each cipher asks whether
//! it has it.
//!
//! The server sees what a node of ASPIS would send, and nothing more: its
//! own name, TLS 1.3 with ChaCha20-Poly1305, the hybrid key exchange first
//! and X25519 after it, and the name `ntske/1`.
//!
//! **A server's IPv6 address can go dark for minutes,** between two of these
//! connections too: nobody answers the first segment. That was seen of
//! several on 2026-12-24, while IPv4 worked. So when no TCP connection comes
//! about, the next family is asked, and [`Seen::missed`] says so. Whatever
//! goes wrong after that is the server's.

use std::process::Command;
use std::thread;
use std::time::Duration;

use aspis_public_cert::servers::Server;
use aspis_public_cert::{Span, UnixTime, verify};

use crate::expected::Facts;
use crate::{day, ke, run};

/// The version of the `openssl` program that this needs: X25519MLKEM768
/// came with it. macOS's own `/usr/bin/openssl` is LibreSSL, which won't do.
pub const NEEDS: &str = "OpenSSL 3.5 or newer";

/// The port of NTS key establishment (RFC 8915, section 7.1).
pub const PORT: u16 = 4460;

/// How long one connection may take.
pub const LIMIT: Duration = Duration::from_secs(12);
/// The pause before each connection to a server but the first.
pub const PAUSE: Duration = Duration::from_secs(1);

/// The version of `openssl`, if it is one that will do.
pub fn version(openssl: &str) -> Result<String, String> {
    let output = run::run(
        Command::new(openssl).arg("version"),
        b"",
        false,
        LIMIT,
        |_| false,
    )
    .map_err(|e| e.why)?;
    let text = String::from_utf8_lossy(&output.out).trim().to_owned();
    let new_enough = text
        .strip_prefix("OpenSSL ")
        .and_then(|rest| {
            let mut numbers = rest.split(['.', ' ', '-']).map(str::parse::<u32>);
            Some((numbers.next()?.ok()?, numbers.next()?.ok()?) >= (3, 5))
        })
        .unwrap_or(false);
    if new_enough {
        Ok(text)
    } else {
        Err(format!("{openssl} is {text:?}: this needs {NEEDS}"))
    }
}

/// Where a server is.
#[derive(Clone, Copy, Debug)]
pub struct Place<'a> {
    /// `openssl s_client`'s `-connect`: a name or an address, and a port.
    pub connect: &'a str,
    /// The families of addresses to try, in order: `-6`, `-4`.
    pub families: &'a [&'a str],
}

/// What a server was seen to have.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Seen {
    /// The family that it answered over, or both: `6, 4`.
    pub family: String,
    /// The connections that another family had to take the place of, and why.
    pub missed: Vec<String>,
    /// Its certificates, in DER.
    pub chain: Vec<Vec<u8>>,
    /// The type and bits of its key, as OpenSSL prints them: `RSA`, 4096.
    pub key: (String, u32),
    /// Whether it took the hybrid key exchange.
    pub hybrid: bool,
    /// Which of [`ke::AEADS`] it granted, by number.
    pub aeads: Vec<u16>,
}

/// How far a connection came.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    /// Nobody answered at the address, or it has none.
    Nothing,
    /// There was a TCP connection.
    Tcp,
    /// The TLS handshake was over.
    Tls,
}

/// How far `s_client -state` came, from its error output. It names each step
/// of the handshake, and the first of them once TCP is connected.
fn stage(err: &[u8]) -> Stage {
    let text = String::from_utf8_lossy(err);
    if text.contains("SSL_connect:SSL negotiation finished successfully") {
        Stage::Tls
    } else if text.contains("SSL_connect:") {
        Stage::Tcp
    } else {
        Stage::Nothing
    }
}

/// Why `s_client` got nothing, by how far it came.
fn why(failed: &run::Failed) -> String {
    if !failed.late {
        return failed.why.clone();
    }
    let what = match stage(&failed.err) {
        Stage::Nothing => "no TCP connection",
        Stage::Tcp => "no end of the TLS handshake",
        Stage::Tls => "no answer to the request",
    };
    format!("{what} in {} s", LIMIT.as_secs())
}

/// Asks the server `name` at `place`. It makes one connection for the
/// certificates and one for each cipher, and at most one more for each
/// family but the last.
pub fn ask(openssl: &str, name: &str, place: Place<'_>, pause: Duration) -> Result<Seen, String> {
    let client = |family: &str| {
        let mut c = Command::new(openssl);
        c.args(["s_client", family, "-connect", place.connect])
            .args(["-servername", name, "-alpn", "ntske/1", "-tls1_3"])
            .args(["-groups", "X25519MLKEM768:X25519"])
            .args(["-ciphersuites", "TLS_CHACHA20_POLY1305_SHA256", "-state"]);
        c
    };

    let mut missed = Vec::new();
    let mut first = None;
    // A family that failed isn't asked again.
    let mut families = place.families.iter();
    for family in families.by_ref() {
        let mut c = client(family);
        // `s_client` ends when its input does, after the handshake.
        let answer = run::run(c.arg("-showcerts"), b"", false, LIMIT, |_| false);
        match answer.map_err(|e| why(&e)).and_then(|o| {
            reached(family, &String::from_utf8_lossy(&o.err))?;
            handshake(&String::from_utf8_lossy(&o.out))
        }) {
            Ok(seen) => {
                first = Some((*family, seen));
                break;
            }
            Err(e) => missed.push(format!("{family}: the certificates: {e}")),
        }
        thread::sleep(pause);
    }
    let (mut family, (chain, key, hybrid)) = first.ok_or(missed.join("; "))?;
    let mut answered = vec![family.trim_start_matches('-')];

    let mut aeads = Vec::new();
    for (aead, label) in ke::AEADS {
        let answer = loop {
            thread::sleep(pause);
            let mut c = client(family);
            c.args(["-quiet", "-ign_eof"]);
            let done = |o: &[u8]| ke::records(o).is_some();
            let answer = run::run(&mut c, &ke::request(aead), true, LIMIT, done);
            let (came, e) = match &answer {
                Ok(o) => (stage(&o.err), "no TCP connection".into()),
                Err(e) => (stage(&e.err), why(e)),
            };
            match answer {
                Ok(o) if came == Stage::Tls => break o,
                Ok(_) if came == Stage::Tcp => {
                    return Err(format!("{family}: {label}: the TLS handshake failed"));
                }
                _ => missed.push(format!("{family}: {label}: {e}")),
            }
            family = match families.next() {
                Some(next) if came == Stage::Nothing => next,
                _ => return Err(missed.join("; ")),
            };
            answered.push(family.trim_start_matches('-'));
        };
        // A server that has no such cipher may say so, or just close.
        let granted = match ke::grants(&answer.out, aead) {
            Ok(granted) => granted,
            Err(_) if answer.out.is_empty() && aeads.contains(&15) => false,
            Err(e) => return Err(format!("{family}: {label}: {e}")),
        };
        if granted {
            aeads.push(aead);
        }
    }
    Ok(Seen {
        family: answered.join(", "),
        missed,
        chain,
        key,
        hybrid,
        aeads,
    })
}

/// Checks that `s_client` used an address of `family`, from its line
/// "Connecting to 192.0.2.1". With `-6` it also takes an IPv4 address, as
/// `::ffff:192.0.2.1`, and that is no sign that a server has IPv6.
fn reached(family: &str, text: &str) -> Result<(), String> {
    let address = text
        .lines()
        .find_map(|l| l.strip_prefix("Connecting to "))
        .ok_or("no connection")?;
    let is_6 = address.contains(':') && !address.starts_with("::ffff:");
    if is_6 == (family == "-6") {
        Ok(())
    } else {
        Err("it has no address of this family".into())
    }
}

/// The certificates, the first one's key and whether the group is the hybrid,
/// from what `openssl s_client -showcerts` prints.
type Handshake = (Vec<Vec<u8>>, (String, u32), bool);

fn handshake(text: &str) -> Result<Handshake, String> {
    let line = |start: &str| text.lines().find_map(|l| l.trim().strip_prefix(start));
    if line("ALPN protocol: ") != Some("ntske/1") {
        return Err(if text.contains("BEGIN CERTIFICATE") {
            "it doesn't speak NTS key establishment"
        } else {
            "no TLS connection"
        }
        .into());
    }
    // OpenSSL has a line of its own for a group that is a single curve:
    // "Peer Temp Key: X25519, 253 bits".
    let group = line("Negotiated TLS1.3 group: ")
        .or(line("Peer Temp Key: "))
        .ok_or("OpenSSL names no group")?;
    // "a:PKEY: RSA, 4096 (bit); sigalg: sha256WithRSAEncryption"
    let key = line("a:PKEY: ")
        .and_then(|l| {
            let (kind, rest) = l.split_once(", ")?;
            Some((kind.into(), rest.split(' ').next()?.parse().ok()?))
        })
        .ok_or("OpenSSL names no key")?;
    let mut chain = Vec::new();
    for part in text.split("-----BEGIN CERTIFICATE-----").skip(1) {
        let body = part
            .split_once("-----END CERTIFICATE-----")
            .and_then(|(body, _)| base64(body))
            .ok_or("a certificate isn't in PEM")?;
        chain.push(body);
    }
    Ok((chain, key, group == "X25519MLKEM768"))
}

/// The octets of `text`, in base 64 with padding, on any number of lines.
pub fn base64(text: &str) -> Option<Vec<u8>> {
    const DIGITS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let text: String = text.split_whitespace().collect();
    let digits = text.trim_end_matches('=');
    if !text.len().is_multiple_of(4) || text.len() - digits.len() > 2 {
        return None;
    }
    let mut out = Vec::new();
    let (mut value, mut bits) = (0u32, 0);
    for digit in digits.bytes() {
        let digit = DIGITS.iter().position(|d| *d == digit)?;
        value = value << 6 | digit as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((value >> bits) as u8);
            value &= (1 << bits) - 1;
        }
    }
    (value == 0).then_some(out)
}

/// What `seen` of `server` differs in from `facts`, as of `now`, and the
/// certificates' span if they are good. They are judged as a node judges
/// them, with this machine's clock in the place of the server's answer.
pub fn judge(
    server: &Server<'_>,
    seen: &Seen,
    facts: Facts,
    now: UnixTime,
) -> (Option<Span>, Vec<String>) {
    let mut wrong = Vec::new();
    let chain: Vec<&[u8]> = seen.chain.iter().map(Vec::as_slice).collect();
    let span = verify(&chain, server.name, &server.root);
    match &span {
        Ok(span) if span.contains(now) => {}
        Ok(span) => wrong.push(format!(
            "its certificates are valid from {} to {}, and not today",
            day(span.not_before()),
            day(span.not_after())
        )),
        Err(e) => wrong.push(format!("under {}: {e}", server.root.name())),
    }
    let mut differs = |what: &str, was: String, is: String| {
        if was != is {
            wrong.push(format!("{what} was {was} and is {is}"));
        }
    };
    let yes = |b: bool| if b { "yes" } else { "no" }.to_owned();
    differs(
        "the key",
        format!("RSA-{}", facts.key_bits),
        format!("{}-{}", seen.key.0, seen.key.1),
    );
    let has = |aead| yes(seen.aeads.contains(&aead));
    differs("AES-SIV-CMAC-256", yes(true), has(15));
    differs("AES-SIV-CMAC-512", yes(facts.siv_512), has(17));
    differs(
        "the hybrid key exchange",
        yes(facts.hybrid),
        yes(seen.hybrid),
    );
    (span.ok(), wrong)
}

/// The head of the table that [`row`] writes a line of.
pub const HEAD: &str = "\
| Server | Operator | Key, public root | AEADs | Hybrid key exchange | IP | Valid |
|---|---|---|---|---|---|---|";

/// A server's line of the table.
pub fn row(server: &Server<'_>, seen: &Seen, span: Option<Span>) -> String {
    let aeads: Vec<&str> = ke::AEADS
        .iter()
        .filter(|(number, _)| seen.aeads.contains(number))
        .map(|(_, label)| *label)
        .collect();
    format!(
        "| `{}` | {} | {}-{}, {} | {} | {} | {} | {} |",
        server.name,
        server.operator,
        seen.key.0,
        seen.key.1,
        server.root.name(),
        aeads.join(", "),
        if seen.hybrid { "Yes" } else { "No" },
        seen.family,
        span.map_or("No".into(), |s| format!(
            "{} to {}",
            day(s.not_before()),
            day(s.not_after())
        )),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base_64() {
        // RFC 4648, section 10.
        for (octets, text) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9v\nYmFy\n"),
        ] {
            assert_eq!(base64(text), Some(octets.into()), "{text}");
        }
        for bad in ["Z", "Zg", "Zg=", "Zh==", "Z===", "Zm9*", "Zg==Zg=="] {
            assert_eq!(base64(bad), None, "{bad}");
        }
    }

    #[test]
    fn an_address_has_its_family() {
        for (address, is_4, is_6) in [
            ("192.0.2.1", true, false),
            ("2001:db8::1", false, true),
            ("::ffff:192.0.2.1", true, false),
        ] {
            let text = format!("Connecting to {address}\nCONNECTED\n");
            assert_eq!(reached("-4", &text).is_ok(), is_4, "{address}");
            assert_eq!(reached("-6", &text).is_ok(), is_6, "{address}");
        }
        assert!(reached("-6", "BIO_lookup_ex: nodename\n").is_err());
    }

    #[test]
    fn how_far_it_came() {
        for (err, late, text) in [
            ("", true, "no TCP connection in 12 s"),
            (
                "SSL_connect:before SSL initialization\n",
                true,
                "no end of the TLS handshake in 12 s",
            ),
            (
                "SSL_connect:SSL negotiation finished successfully\n",
                true,
                "no answer to the request in 12 s",
            ),
            ("", false, "openssl: too much output"),
        ] {
            let failed = run::Failed {
                why: "openssl: too much output".into(),
                late,
                err: err.into(),
            };
            assert_eq!(why(&failed), text);
        }
    }

    #[test]
    fn a_handshake_that_failed() {
        assert_eq!(handshake(""), Err("no TLS connection".into()));
        let web = "-----BEGIN CERTIFICATE-----\nNo ALPN negotiated\n";
        assert!(handshake(web).unwrap_err().contains("doesn't speak"));
    }
}
