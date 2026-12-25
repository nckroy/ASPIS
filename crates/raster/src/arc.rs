// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! SVG's elliptical arc as cubic curves, after the notes on implementation in
//! SVG 2, appendix B.2.

use core::f64::consts::{FRAC_PI_2, TAU};

use crate::{Error, Num, Path, Point, angle};

type Curve = (Point, Point, Point);

/// The arc's ends and radii were rounded to a [`Num`] before they came here.
/// By how much that can bring the ends of a half turn together, as the square
/// of their distance over that of the diameter: each end is off by up to half
/// a part on both axes and each radius by half a part, which is 2 (1/√2 + 1/2)
/// parts of the shorter radius. An angle is off by half a part of a degree,
/// 2.13e-6 of a radian, which counts the more the longer the ellipse is.
fn slack(rx: f64, ry: f64) -> f64 {
    let part = Num::from_raw(1).to_f64();
    2.5 * part / libm::fmin(rx, ry) + 2.2e-6 * libm::fabs(rx / ry - ry / rx)
}

impl Path {
    /// SVG's `A`: an arc of an ellipse with the radii `rx` and `ry`, turned by
    /// `turn` degrees, from where the path is to `to`. It is `large` or not,
    /// and goes clockwise with `sweep`.
    ///
    /// As SVG has it: radii that are too short grow until they reach, one
    /// below zero counts without its sign, with one of zero the arc is a line,
    /// and an arc to where the path is already is left out. An arc whose ends
    /// are a diameter apart but for the rounding of its numbers is a half turn.
    pub fn arc_to(
        &mut self,
        rx: Num,
        ry: Num,
        turn: Num,
        large: bool,
        sweep: bool,
        to: Point,
    ) -> Result<(), Error> {
        let from = self.current().ok_or(Error::NoStart)?;
        if from == to {
            return Ok(());
        }
        if rx == Num::ZERO || ry == Num::ZERO {
            return self.line_to(to);
        }
        let (curves, count) = curves(from, rx, ry, turn, large, sweep, to)?;
        // All of them or none.
        self.reserve(count, 3 * count)?;
        for (first, second, end) in curves.into_iter().take(count) {
            self.cubic_to(first, second, end)?;
        }
        Ok(())
    }
}

/// The arc's one to four curves, each at most a quarter of a turn.
fn curves(
    from: Point,
    rx: Num,
    ry: Num,
    turn: Num,
    large: bool,
    sweep: bool,
    to: Point,
) -> Result<([Curve; 4], usize), Error> {
    let (x1, y1) = (from.x.to_f64(), from.y.to_f64());
    let (x2, y2) = (to.x.to_f64(), to.y.to_f64());
    let (mut rx, mut ry) = (libm::fabs(rx.to_f64()), libm::fabs(ry.to_f64()));
    let (sin, cos) = angle::sin_cos(turn);

    // From the middle between the ends, along the ellipse's own axes.
    let (dx, dy) = ((x1 - x2) / 2.0, (y1 - y2) / 2.0);
    let (x, y) = (cos * dx + sin * dy, cos * dy - sin * dx);
    let reach = (x / rx) * (x / rx) + (y / ry) * (y / ry);
    if reach > 1.0 {
        rx *= libm::sqrt(reach);
        ry *= libm::sqrt(reach);
    }

    // The ellipse's center from there. On a unit circle the ends lie at (u, v)
    // and its opposite from the middle, and the center lies across.
    let (u, v) = (x / rx, y / ry);
    let ends = u * u + v * v;
    // How far across is the root of a small difference, so what rounding took
    // from a half turn would move its center by many times as much. Within
    // that it is a half turn.
    let mut across = if 1.0 - ends <= slack(rx, ry) {
        0.0
    } else {
        libm::sqrt((1.0 - ends) / ends)
    };
    if large == sweep {
        across = -across;
    }
    let (cu, cv) = (across * v, -across * u);

    let start = libm::atan2(v - cv, u - cu);
    let mut angle = libm::atan2(-v - cv, -u - cu) - start;
    if sweep && angle < 0.0 {
        angle += TAU;
    } else if !sweep && angle > 0.0 {
        angle -= TAU;
    }

    // A hair over a quarter is a quarter.
    let quarters = libm::ceil(libm::fabs(angle) / FRAC_PI_2 - 1e-9);
    let count = libm::fmin(libm::fmax(quarters, 1.0), 4.0) as usize;
    let step = angle / count as f64;
    let handle = 4.0 / 3.0 * libm::tan(step / 4.0);

    let (mx, my) = ((x1 + x2) / 2.0, (y1 + y2) / 2.0);
    let place = |u: f64, v: f64| {
        let (x, y) = (rx * (u + cu), ry * (v + cv));
        Ok(Point::new(
            Num::from_f64(cos * x - sin * y + mx)?,
            Num::from_f64(sin * x + cos * y + my)?,
        ))
    };
    let mut curves = [(from, to, to); 4];
    for (i, curve) in curves.iter_mut().take(count).enumerate() {
        let (sin0, cos0) = libm::sincos(start + step * i as f64);
        let (sin1, cos1) = libm::sincos(start + step * (i + 1) as f64);
        *curve = (
            place(cos0 - handle * sin0, sin0 + handle * cos0)?,
            place(cos1 + handle * sin1, sin1 - handle * cos1)?,
            // The arc ends where it was told to, whatever was rounded.
            if i + 1 == count {
                to
            } else {
                place(cos1, sin1)?
            },
        );
    }
    Ok((curves, count))
}
