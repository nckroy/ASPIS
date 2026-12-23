// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Mozilla's list of roots, `certdata.txt` of Network Security Services: a
//! row of objects, each a list of `NAME TYPE VALUE` lines, where a value may
//! be octets in octal on lines of their own. A certificate and the trust in
//! it are two objects with the same issuer and serial number.

use std::collections::BTreeMap;

use aspis_public_cert::Root;

/// The longest file that is read. The one of 2026-12-22 has 1.2 MB.
pub const MAX_FILE: u64 = 16 << 20;

/// A certificate of the list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Listed {
    pub label: String,
    /// The certificate, in DER.
    pub certificate: Vec<u8>,
    /// Whether it is trusted to issue TLS servers' certificates.
    pub for_servers: bool,
    /// Whether certificates it issued after some day aren't trusted.
    pub ends_early: bool,
}

/// One object: each attribute's value, as text or as octets.
type Object = BTreeMap<String, Vec<u8>>;

/// Reads the certificates of `text`.
pub fn read(text: &str) -> Result<Vec<Listed>, String> {
    let mut objects: Vec<Object> = Vec::new();
    let mut lines = text.lines().enumerate();
    while let Some((number, line)) = lines.next() {
        let Some((name, rest)) = line.split_once(' ') else {
            continue;
        };
        if !name.starts_with("CKA_") {
            continue;
        }
        if name == "CKA_CLASS" {
            objects.push(Object::new());
        }
        let value = if rest == "MULTILINE_OCTAL" {
            let mut octets = Vec::new();
            loop {
                match lines.next() {
                    Some((_, "END")) => break,
                    Some((number, line)) => {
                        octal(line, &mut octets).ok_or(format!("line {}", number + 1))?;
                    }
                    None => return Err("it ends inside a value".into()),
                }
            }
            octets
        } else {
            let value = rest.split_once(' ').map_or("", |(_, value)| value);
            value.as_bytes().to_vec()
        };
        let object = objects
            .last_mut()
            .ok_or(format!("line {}: before any object", number + 1))?;
        if object.insert(name.into(), value).is_some() {
            return Err(format!("line {}: {name} twice", number + 1));
        }
    }

    let is = |object: &Object, name: &str, value: &str| {
        object.get(name).is_some_and(|v| v == value.as_bytes())
    };
    let id = |object: &Object| {
        Some((
            object.get("CKA_ISSUER")?.clone(),
            object.get("CKA_SERIAL_NUMBER")?.clone(),
        ))
    };
    let trusted: Vec<_> = objects
        .iter()
        .filter(|o| is(o, "CKA_CLASS", "CKO_NSS_TRUST") || is(o, "CKA_CLASS", "CKO_TRUST"))
        .filter(|o| {
            is(o, "CKA_TRUST_SERVER_AUTH", "CKT_NSS_TRUSTED_DELEGATOR")
                || is(o, "CKA_TRUST_SERVER_AUTH", "CKT_TRUST_ANCHOR")
        })
        .filter_map(id)
        .collect();
    let list: Vec<Listed> = objects
        .iter()
        .filter(|o| is(o, "CKA_CLASS", "CKO_CERTIFICATE"))
        .map(|o| {
            let label = o.get("CKA_LABEL").cloned().unwrap_or_default();
            Listed {
                label: String::from_utf8_lossy(&label).trim_matches('"').into(),
                certificate: o.get("CKA_VALUE").cloned().unwrap_or_default(),
                for_servers: id(o).is_some_and(|id| trusted.contains(&id)),
                ends_early: !is(o, "CKA_NSS_SERVER_DISTRUST_AFTER", "CK_FALSE"),
            }
        })
        .collect();
    if list.is_empty() {
        return Err("it has no certificate".into());
    }
    Ok(list)
}

/// Adds the octets of `\060\141…` to `out`.
fn octal(line: &str, out: &mut Vec<u8>) -> Option<()> {
    for digits in line.strip_prefix('\\')?.split('\\') {
        let three = digits.len() == 3 && digits.bytes().all(|d| d.is_ascii_digit());
        out.push(u8::from_str_radix(three.then_some(digits)?, 8).ok()?);
    }
    Some(())
}

/// Whether `list` has `root`, octet for octet, and trusts it for TLS servers
/// without an end.
pub fn judge(list: &[Listed], root: &Root<'_>) -> Result<(), &'static str> {
    let found = list.iter().find(|l| l.certificate == root.certificate());
    match found {
        Some(l) if !l.for_servers => Err("Mozilla no longer trusts it for TLS servers"),
        Some(l) if l.ends_early => Err("Mozilla has set a day after which it isn't trusted"),
        Some(_) => Ok(()),
        None if list.iter().any(|l| l.label == root.name()) => {
            Err("Mozilla's list has another certificate of this name")
        }
        None => Err("Mozilla's list no longer has it"),
    }
}
