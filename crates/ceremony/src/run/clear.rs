// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Step 4: what a person said of an earlier realm, and the end of the keys
//! that question 6 showed. **No other key is touched,** and none before it is
//! certain that there is no realm.

use aspis_interfaces::aspis::authz::v1::types as authz;
use aspis_object_id::Uuid;

use super::{
    cx::Cx,
    end::{Awaited, Stop},
    limits::TRIES,
    look::Looked,
};
use crate::{
    questions::{Before, Fate, Founding, KeyState, Row, Standing},
    world::{KeyError, Point, SetError, World},
};

/// Step 4.
pub(super) fn clear<W: World>(
    cx: &mut Cx<'_, W>,
    looked: &Looked,
    founding: &Founding,
) -> Result<(), Stop> {
    match (looked.standing, founding.before) {
        (Standing::NotKnown, Some(before)) => settle(cx, &looked.node, before)?,
        (Standing::NoRealm, None) => no_realm(cx)?,
        // `ask` gives no such plan.
        _ => return Err(Stop::Damaged),
    }
    as_shown(&cx.rows()?, &founding.leftovers)?;
    for row in &founding.leftovers {
        destroy(cx, row)?;
    }
    let until = cx.until(cx.limits.call)?;
    let cleared = cx.wait(Point::Keys, until, |cx| {
        let rows = cx.rows()?;
        // None is left, and no other has come.
        as_shown(&rows, &[])?;
        let is_clear = rows.iter().all(|row| row.fate() != Fate::Going);
        Ok(is_clear.then_some(()))
    })?;
    cleared.ok_or(Stop::Late(Awaited::Cleared))
}

/// Whether the leftovers among `rows` are the ones that `shown` has. If not,
/// the person's yes was for others.
fn as_shown(rows: &[Row], shown: &[Row]) -> Result<(), Stop> {
    let is_leftover = |row: &&Row| row.fate() == Fate::Leftover;
    let other = rows
        .iter()
        .filter(is_leftover)
        .find(|row| !shown.contains(row));
    let gone = shown.iter().find(|row| !rows.contains(row));
    match other.or(gone) {
        Some(row) => Err(Stop::Table(Some(*row))),
        None => Ok(()),
    }
}

/// Goes on only if there is no realm, and it is certain that there was none.
fn no_realm<W: World>(cx: &mut Cx<'_, W>) -> Result<(), Stop> {
    let until = cx.until(cx.limits.call)?;
    let status = cx.wait(Point::Authz, until, |cx| {
        let status = cx.authz_status()?;
        Ok((status.phase != authz::Phase::STARTING).then_some(status))
    })?;
    let status = status.ok_or(Stop::Late(Awaited::Authz))?;
    match status.phase {
        authz::Phase::NO_REALM => Ok(()),
        authz::Phase::RESTORED => Err(Stop::Restored(status.realm)),
        authz::Phase::DAMAGED => Err(Stop::Damaged),
        _ => Err(Stop::OtherRealm(status.realm)),
    }
}

fn settle<W: World>(cx: &mut Cx<'_, W>, node: &Uuid, before: Before) -> Result<(), Stop> {
    let was = match before {
        Before::Never => None,
        Before::Under(was) => Some(was),
    };
    let until = cx.until(cx.limits.call)?;
    let mut last = SetError::NoAnswer;
    for _ in 0..TRIES {
        let end = cx.call_until(until, Stop::Settle(last))?;
        match cx.w.settle(node, was.as_ref(), end) {
            Ok(()) => {}
            Err(error @ (SetError::NoAnswer | SetError::Unfinished | SetError::NotNow(_))) => {
                last = error;
            }
            Err(error) => return Err(Stop::Settle(error)),
        }
        // Whatever the answer was, the phase says what holds.
        let is_known = cx.wait(Point::Authz, until, |cx| {
            let phase = cx.authz_status()?.phase;
            Ok((phase != authz::Phase::STARTING).then_some(phase != authz::Phase::UNKNOWN))
        })?;
        match is_known {
            None => return Err(Stop::Late(Awaited::Authz)),
            Some(true) => return no_realm(cx),
            // It wasn't taken.
            Some(false) => cx.rest(Point::Authz),
        }
    }
    Err(Stop::Settle(last))
}

/// Destroys one leftover. It is over when no row of its number is left but
/// one that the key service is clearing.
fn destroy<W: World>(cx: &mut Cx<'_, W>, row: &Row) -> Result<(), Stop> {
    let changed = Stop::Table(Some(*row));
    let until = cx.until(cx.limits.call)?;
    let done = cx.wait(Point::Keys, until, |cx| {
        let end = cx.call_until(until, Stop::Late(Awaited::Change))?;
        let destroyed = match (row.state, row.key) {
            (KeyState::DAMAGED, _) => cx.w.destroy_row(row.row, end),
            (_, Some(key)) => cx.w.destroy(&key, end),
            (_, None) => return Err(changed.clone()),
        };
        match destroyed {
            Ok(()) => Ok(Some(())),
            Err(KeyError::NoSuchKey) => {
                // An earlier try did it, and its answer was lost. Or the row
                // was damaged and can be read again: then it shows other
                // facts than the person has seen.
                let rows = cx.rows()?;
                let now = rows.iter().find(|other| other.row == row.row);
                match now.map(Row::fate) {
                    None | Some(Fate::Going) => Ok(Some(())),
                    _ => Err(changed.clone()),
                }
            }
            Err(KeyError::NoAnswer | KeyError::Unfinished | KeyError::NotNow(_)) => Ok(None),
            Err(error) => Err(Stop::Keys(error)),
        }
    })?;
    done.ok_or(Stop::Late(Awaited::Change))?;
    cx.log(format_args!("row {}: its key is destroyed", row.row));
    Ok(())
}
