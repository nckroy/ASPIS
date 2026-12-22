// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The forms of names, paths and links (ADR 0078, rules 2, 8 and 9), as
//! grammars/namespace.abnf gives them. The tests hold each function to that
//! grammar's vectors.

use aspis_interfaces::aspis::directory::v1::consts;

/// The longest name, in octets.
pub const MAX_NAME: usize = consts::MAX_NAME as usize;
/// The longest path, in octets.
pub const MAX_PATH: usize = consts::MAX_PATH as usize;
/// Most names in one path.
pub const MAX_COMPONENTS: usize = consts::MAX_COMPONENTS as usize;
/// The longest target of a link, in octets.
pub const MAX_TARGET: usize = consts::MAX_TARGET as usize;
/// The longest friendly name of a node: one DNS label.
pub const MAX_NODE_NAME: usize = 63;

/// The variables a variant link may name (ADR 0078, rule 9).
pub const VARIABLES: [&[u8]; 4] = [b"SYSTYPE", b"ARCH", b"NODE", b"REALM"];

/// Whether an entry may have this name (`entry-name`).
pub fn is_entry_name(name: &[u8]) -> bool {
    (1..=MAX_NAME).contains(&name.len())
        && !name.iter().any(|c| matches!(c, 0 | b'/'))
        && !matches!(name, b"." | b"..")
}

/// Whether a method takes this path (`walk-path`). An empty one is the
/// session's own directory.
pub fn is_walk_path(path: &[u8]) -> bool {
    path.is_empty()
        || path.len() <= MAX_PATH
            && path.split(|c| *c == b'/').all(is_entry_name)
            && path.iter().filter(|c| **c == b'/').count() < MAX_COMPONENTS
}

/// The names of a path, each with how many octets of the path end with it.
/// An empty path has none.
pub fn components(path: &[u8]) -> impl Iterator<Item = (&[u8], usize)> {
    let mut end = 0;
    path.split(|c| *c == b'/')
        .filter(|_| !path.is_empty())
        .enumerate()
        .map(move |(i, name)| {
            // Each but the first has a "/" before it.
            end += usize::from(i != 0) + name.len();
            (name, end)
        })
}

/// Whether a symbolic link may have this target. No manager reads one, so
/// only its length counts. An empty one would lead nowhere.
pub fn is_symbolic_target(target: &[u8]) -> bool {
    (1..=MAX_TARGET).contains(&target.len())
}

/// Why a variant link can't have a target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BadTarget {
    /// It isn't in the form of `variant-target`.
    Form,
    /// It is, but for a variable that there isn't.
    Variable,
}

/// Checks a variant link's target (`variant-target`). A `$` does nothing but
/// start a variable, as in `$(ARCH)`.
pub fn check_variant_target(target: &[u8]) -> Result<(), BadTarget> {
    if !(1..=MAX_TARGET).contains(&target.len()) || target.contains(&0) {
        return Err(BadTarget::Form);
    }
    let mut known = Ok(());
    // What comes before the first "$" has no variable.
    for part in target.split(|c| *c == b'$').skip(1) {
        let name = part.strip_prefix(b"(").ok_or(BadTarget::Form)?;
        let end = name.iter().position(|c| *c == b')');
        let name = end.and_then(|end| name.get(..end)).ok_or(BadTarget::Form)?;
        if !VARIABLES.contains(&name) {
            known = Err(BadTarget::Variable);
        }
    }
    known
}

/// Whether a node may have this friendly name (`node-name`; ADR 0078, rule
/// 2). C36's registry asks too.
///
/// One in the form of a UUID is refused. `nodes/` also resolves the text of
/// each node's UUID, and a friendly name in that form would hide it. The
/// grammar can't say so.
pub fn is_node_name(name: &[u8]) -> bool {
    let let_dig = |c: &u8| c.is_ascii_lowercase() || c.is_ascii_digit();
    name.len() <= MAX_NODE_NAME
        && name.iter().all(|c| let_dig(c) || *c == b'-')
        && name.first().is_some_and(let_dig)
        && name.last().is_some_and(let_dig)
        && !is_uuid_form(name)
}

/// 8-4-4-4-12 hexadecimal digits.
fn is_uuid_form(name: &[u8]) -> bool {
    let mut groups = name.split(|c| *c == b'-');
    let is = |(group, len): (Option<&[u8]>, usize)| {
        group.is_some_and(|g| g.len() == len && g.iter().all(u8::is_ascii_hexdigit))
    };
    [8, 4, 4, 4, 12].map(|len| is((groups.next(), len))) == [true; 5] && groups.next().is_none()
}
