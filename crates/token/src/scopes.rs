// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! An access token's scopes (ADR 0099, rule 10): the most that it is good
//! for.

use alloc::string::String;
use core::str;

use idl_rt::names::{ActionRef, parse_action_ref};

use crate::WriteError;
use crate::names::quiet;
use crate::work::step;

/// The most scopes of a token.
pub const MAX_SCOPES: usize = 64;
/// The most octets that all of them have, with the spaces between them.
pub const MAX_SCOPE_TEXT: usize = 4_096;

/// 1 to [`MAX_SCOPES`] scopes, each an action string: a method, a group or a
/// whole major. Their order and repetition mean nothing.
#[derive(Clone, PartialEq, Eq)]
pub struct Scopes(String);

impl Scopes {
    /// These scopes, each an action string such as `aspis.directory/1/*`. One
    /// that holds a space, and so would be two, is refused.
    pub fn new<'a>(scopes: impl IntoIterator<Item = &'a str>) -> Result<Self, WriteError> {
        let mut text = String::new();
        for (i, scope) in scopes.into_iter().enumerate() {
            // So that a long list ends early.
            if text.len() + scope.len() > MAX_SCOPE_TEXT {
                return Err(WriteError::Scopes);
            }
            // Each by itself: in the joined text a space would part it.
            parse_action_ref(scope.as_bytes()).map_err(|_| WriteError::Scopes)?;
            if i > 0 {
                text.push(' ');
            }
            text.push_str(scope);
        }
        Self::parse(text.as_bytes()).ok_or(WriteError::Scopes)
    }

    /// The scopes, in the token's order.
    pub fn iter(&self) -> impl Iterator<Item = ActionRef<'_>> {
        self.0
            .split(' ')
            .filter_map(|scope| parse_action_ref(scope.as_bytes()).ok())
    }

    /// Their text, as the token has it.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub(crate) fn parse(text: &[u8]) -> Option<Self> {
        step(text.len());
        if text.len() > MAX_SCOPE_TEXT {
            return None;
        }
        let mut count = 0;
        for scope in text.split(|&octet| octet == b' ') {
            count += 1;
            if count > MAX_SCOPES {
                return None;
            }
            step(scope.len());
            parse_action_ref(scope).ok()?;
        }
        Some(Self(String::from(str::from_utf8(text).ok()?)))
    }
}

quiet!(Scopes);
