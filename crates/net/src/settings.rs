// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What an operator sets: variables of a server's environment, such as
//! `address=[2001:db8::7]/64` (`grammars/net-settings.abnf`).
//!
//! A setting is configuration and never authority, since a kernel argument
//! can replace it (ADR 0073, rule 10). A server logs one that it can't read
//! and goes on without it.

use core::{net::Ipv6Addr, str::FromStr};

use aspis_object_id::Uuid;

use crate::{
    addr::{Prefix, is_node},
    addresses::DNS_SERVERS,
    locator::{Location, NODES},
};

/// One setting.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Setting {
    /// `address`: the node's fixed address, and the prefix that it is in.
    Address {
        /// The address.
        ip: Ipv6Addr,
        /// Its prefix, whose addresses are on the link.
        prefix: Prefix,
    },
    /// `gateway`: the router to try first.
    Gateway(Ipv6Addr),
    /// `dns`: name servers to ask before those that the network announces
    /// ([`Stack::name_servers`](crate::stack::Stack::name_servers)).
    Dns([Option<Ipv6Addr>; DNS_SERVERS]),
    /// `peer-1` to `peer-64`: where another node may be
    /// ([`Locator::configure`](crate::locator::Locator::configure)).
    Peer {
        /// The other node.
        authority: Uuid,
        /// A place to try.
        location: Location,
    },
}

/// Why a setting is refused.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SettingError {
    /// It isn't written as the grammar says.
    Form,
    /// Its address is one that can't be used for this: the grammar's file
    /// lists them.
    Address,
}

impl Setting {
    /// Reads one variable. None if the name isn't a network setting's.
    pub fn parse(name: &str, value: &[u8]) -> Option<Result<Self, SettingError>> {
        let read = match name {
            "address" => address,
            "gateway" => gateway,
            "dns" => dns,
            _ => {
                let number = name.strip_prefix("peer-")?;
                match decimal(number, NODES as u16) {
                    Some(_) => peer,
                    None => return Some(Err(SettingError::Form)),
                }
            }
        };
        let value = str::from_utf8(value).map_err(|_| SettingError::Form);
        Some(value.and_then(read))
    }
}

fn address(value: &str) -> Result<Setting, SettingError> {
    let (ip, length) = literal(value)?;
    let length = length
        .strip_prefix('/')
        .and_then(|length| decimal(length, 128))
        .and_then(|length| u8::try_from(length).ok())
        .ok_or(SettingError::Form)?;
    let prefix = Prefix::new(ip, length).ok_or(SettingError::Form)?;
    // A prefix's first address means any router, but for a link of two
    // (RFC 6164).
    let any_router = length <= 126 && *prefix.address() == ip;
    if !is_node(&ip) || ip.is_unicast_link_local() || any_router {
        return Err(SettingError::Address);
    }
    Ok(Setting::Address { ip, prefix })
}

fn gateway(value: &str) -> Result<Setting, SettingError> {
    match literal(value)? {
        (ip, "") if is_node(&ip) => Ok(Setting::Gateway(ip)),
        (_, "") => Err(SettingError::Address),
        _ => Err(SettingError::Form),
    }
}

fn dns(value: &str) -> Result<Setting, SettingError> {
    let mut servers = [None; DNS_SERVERS];
    let mut places = servers.iter_mut();
    for one in value.split(',') {
        let place = places.next().ok_or(SettingError::Form)?;
        match literal(one)? {
            (ip, "") => *place = Some(ip),
            _ => return Err(SettingError::Form),
        }
    }
    if servers.iter().flatten().all(is_node) {
        Ok(Setting::Dns(servers))
    } else {
        Err(SettingError::Address)
    }
}

fn peer(value: &str) -> Result<Setting, SettingError> {
    let (authority, place) = value.split_once('@').ok_or(SettingError::Form)?;
    let authority = Uuid::parse_text(authority.as_bytes())
        .ok()
        .filter(Uuid::is_v8)
        .ok_or(SettingError::Form)?;
    let (ip, port) = literal(place)?;
    let port = port
        .strip_prefix(':')
        .and_then(|port| decimal(port, u16::MAX))
        .ok_or(SettingError::Form)?;
    let location = Location::new(ip, port).ok_or(SettingError::Address)?;
    Ok(Setting::Peer {
        authority,
        location,
    })
}

/// An address in brackets, and what follows it.
fn literal(text: &str) -> Result<(Ipv6Addr, &str), SettingError> {
    let (ip, rest) = text
        .strip_prefix('[')
        .and_then(|text| text.split_once(']'))
        .ok_or(SettingError::Form)?;
    let ip = Ipv6Addr::from_str(ip).map_err(|_| SettingError::Form)?;
    Ok((ip, rest))
}

/// A number from 1 to `most`, with no sign and no leading zeros.
fn decimal(text: &str, most: u16) -> Option<u16> {
    if text.starts_with('0') || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok().filter(|n| *n <= most)
}
