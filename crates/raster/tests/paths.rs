// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Paths, their limits, and the shapes and strokes made of them.

mod common;

use aspis_raster::{Error, MAX_PIECES, Num, Path, Piece, Point};
use common::{n, p};

fn pieces(path: &Path) -> Vec<Piece> {
    path.pieces().collect()
}

/// The corners of a path of lines alone.
fn corners(path: &Path) -> Vec<Point> {
    path.pieces()
        .filter_map(|piece| match piece {
            Piece::Move(at) | Piece::Line(at) => Some(at),
            Piece::Close => None,
            curve => panic!("{curve:?}"),
        })
        .collect()
}

#[test]
fn a_path_gives_back_its_pieces() {
    let mut path = Path::new();
    assert_eq!(path.current(), None);
    path.move_to(p(1.0, 2.0)).unwrap();
    path.line_to(p(3.0, 4.0)).unwrap();
    path.quad_to(p(5.0, 6.0), p(7.0, 8.0)).unwrap();
    path.cubic_to(p(9.0, 1.0), p(2.0, 3.0), p(4.0, 5.0))
        .unwrap();
    assert_eq!(path.current(), Some(p(4.0, 5.0)));
    path.close().unwrap();
    // A close leads back to where the subpath began, and the next piece may
    // start there.
    assert_eq!(path.current(), Some(p(1.0, 2.0)));
    path.line_to(p(0.0, 0.0)).unwrap();
    assert_eq!(path.len(), 6);
    let want = [
        Piece::Move(p(1.0, 2.0)),
        Piece::Line(p(3.0, 4.0)),
        Piece::Quad(p(5.0, 6.0), p(7.0, 8.0)),
        Piece::Cubic(p(9.0, 1.0), p(2.0, 3.0), p(4.0, 5.0)),
        Piece::Close,
        Piece::Line(p(0.0, 0.0)),
    ];
    assert_eq!(pieces(&path), want);
    path.clear();
    assert!(path.is_empty() && path.current().is_none() && path.octets() > 0);
    assert_eq!(path.line_to(p(0.0, 0.0)), Err(Error::NoStart));
}

#[test]
fn every_piece_but_a_move_needs_a_start() {
    let mut path = Path::new();
    let at = p(1.0, 1.0);
    assert_eq!(path.line_to(at), Err(Error::NoStart));
    assert_eq!(path.quad_to(at, at), Err(Error::NoStart));
    assert_eq!(path.cubic_to(at, at, at), Err(Error::NoStart));
    assert_eq!(path.close(), Err(Error::NoStart));
    assert!(path.is_empty() && path.octets() == 0);
}

#[test]
fn the_limit_of_pieces_holds_at_its_edge_and_bounds_the_memory() {
    let mut path = Path::new();
    path.move_to(p(0.0, 0.0)).unwrap();
    for _ in 1..MAX_PIECES {
        path.cubic_to(p(1.0, 0.0), p(1.0, 1.0), p(0.0, 1.0))
            .unwrap();
        assert!(path.octets() <= Path::MAX_OCTETS);
    }
    assert_eq!(path.len(), MAX_PIECES);
    let full = path.clone();
    let octets = path.octets();
    let at = p(5.0, 5.0);
    assert_eq!(path.move_to(at), Err(Error::TooManyPieces));
    assert_eq!(path.line_to(at), Err(Error::TooManyPieces));
    assert_eq!(path.quad_to(at, at), Err(Error::TooManyPieces));
    assert_eq!(path.cubic_to(at, at, at), Err(Error::TooManyPieces));
    assert_eq!(path.close(), Err(Error::TooManyPieces));
    // Nothing of what was refused is left.
    assert_eq!((path.octets(), path.current()), (octets, full.current()));
    assert!(path == full);

    let many = vec![at; MAX_PIECES + 1];
    assert_eq!(Path::polyline(&many[1..]).unwrap().len(), MAX_PIECES);
    assert_eq!(Path::polyline(&many), Err(Error::TooManyPieces));
    assert_eq!(Path::polygon(&many[2..]).unwrap().len(), MAX_PIECES);
    assert_eq!(Path::polygon(&many[1..]), Err(Error::TooManyPieces));
    assert_eq!(Path::MAX_OCTETS, 400 * 1024);
}

#[test]
fn lines_from_point_to_point() {
    let points = [p(1.0, 1.0), p(5.0, 1.0), p(5.0, 4.0)];
    let open = Path::polyline(&points).unwrap();
    assert_eq!(corners(&open), points);
    assert_eq!(open.len(), 3);
    let closed = Path::polygon(&points).unwrap();
    assert_eq!(corners(&closed), points);
    assert_eq!(pieces(&closed).last(), Some(&Piece::Close));
    assert!(Path::polyline(&[]).unwrap().is_empty());
    assert!(Path::polygon(&[]).unwrap().is_empty());
}

#[test]
fn a_sharp_rectangle_has_four_corners() {
    let path = Path::rect(n(1.0), n(2.0), n(10.0), n(5.0)).unwrap();
    let want = [
        p(1.0, 2.0),
        p(11.0, 2.0),
        p(11.0, 7.0),
        p(1.0, 7.0),
        p(1.0, 2.0),
    ];
    assert_eq!(corners(&path), want);
    // One radius of zero makes the corners sharp.
    let one = Path::rounded_rect(n(1.0), n(2.0), n(10.0), n(5.0), n(3.0), n(0.0));
    assert_eq!(one.unwrap(), path);
}

#[test]
fn round_corners_start_and_end_where_the_radius_says() {
    let path = Path::rounded_rect(n(0.0), n(0.0), n(20.0), n(10.0), n(4.0), n(3.0)).unwrap();
    let ends: Vec<Point> = path
        .pieces()
        .filter_map(|piece| match piece {
            Piece::Move(at) | Piece::Line(at) | Piece::Cubic(_, _, at) => Some(at),
            _ => None,
        })
        .collect();
    let want = [
        p(4.0, 0.0),
        p(16.0, 0.0),
        p(20.0, 3.0),
        p(20.0, 7.0),
        p(16.0, 10.0),
        p(4.0, 10.0),
        p(0.0, 7.0),
        p(0.0, 3.0),
        p(4.0, 0.0),
    ];
    assert_eq!(ends, want);
    // The first control point lies 4 * 0.5522847 = 2.209139 further on:
    // 9048.6 parts of 4096, and on the other axis 6786.5 (a little less).
    let Piece::Cubic(first, second, _) = pieces(&path)[2] else {
        panic!()
    };
    assert_eq!(first, Point::new(Num::from_raw(16 * 4096 + 9049), n(0.0)));
    assert_eq!(second, Point::new(n(20.0), Num::from_raw(3 * 4096 - 6786)));

    // A radius over half of the side is half of it, and then no line is left
    // between two corners.
    let oval = Path::rounded_rect(n(0.0), n(0.0), n(20.0), n(10.0), n(99.0), n(99.0)).unwrap();
    assert_eq!(
        pieces(&oval)
            .iter()
            .filter(|p| matches!(p, Piece::Line(_)))
            .count(),
        0
    );
}

#[test]
fn an_ellipse_goes_clockwise_from_the_right() {
    let path = Path::ellipse(p(10.0, 20.0), n(4.0), n(2.0)).unwrap();
    let ends: Vec<Point> = path
        .pieces()
        .filter_map(|piece| match piece {
            Piece::Move(at) | Piece::Cubic(_, _, at) => Some(at),
            _ => None,
        })
        .collect();
    let want = [
        p(14.0, 20.0),
        p(10.0, 22.0),
        p(6.0, 20.0),
        p(10.0, 18.0),
        p(14.0, 20.0),
    ];
    assert_eq!(ends, want);
}

#[test]
fn a_shape_without_a_side_is_empty_and_one_below_zero_an_error() {
    let (o, one, low) = (n(0.0), n(1.0), n(-1.0));
    assert!(Path::rect(o, o, o, one).unwrap().is_empty());
    assert!(Path::rect(o, o, one, o).unwrap().is_empty());
    assert!(Path::ellipse(p(0.0, 0.0), o, one).unwrap().is_empty());
    assert!(Path::ellipse(p(0.0, 0.0), one, o).unwrap().is_empty());
    assert!(
        Path::rect_stroke(o, o, o, one, o, o, one)
            .unwrap()
            .is_empty()
    );
    assert!(
        Path::rect_stroke(o, o, one, one, o, o, o)
            .unwrap()
            .is_empty()
    );
    assert!(
        Path::line_stroke(p(1.0, 1.0), p(1.0, 1.0), one)
            .unwrap()
            .is_empty()
    );
    assert!(
        Path::line_stroke(p(1.0, 1.0), p(2.0, 1.0), o)
            .unwrap()
            .is_empty()
    );

    assert_eq!(Path::rect(o, o, low, one), Err(Error::Negative));
    assert_eq!(Path::rect(o, o, one, low), Err(Error::Negative));
    assert_eq!(
        Path::rounded_rect(o, o, one, one, low, one),
        Err(Error::Negative)
    );
    assert_eq!(
        Path::rounded_rect(o, o, one, one, one, low),
        Err(Error::Negative)
    );
    assert_eq!(Path::ellipse(p(0.0, 0.0), low, one), Err(Error::Negative));
    assert_eq!(
        Path::rect_stroke(o, o, one, one, o, o, low),
        Err(Error::Negative)
    );
    assert_eq!(
        Path::line_stroke(p(0.0, 0.0), p(1.0, 0.0), low),
        Err(Error::Negative)
    );
}

#[test]
fn a_shape_past_the_numbers_is_an_error() {
    let (o, one) = (n(0.0), n(1.0));
    assert_eq!(Path::rect(Num::MAX, o, one, one), Err(Error::Overflow));
    assert_eq!(Path::rect(o, Num::MAX, one, one), Err(Error::Overflow));
    let edge = Point::new(Num::MIN, o);
    assert_eq!(Path::ellipse(edge, one, one), Err(Error::Overflow));
    assert_eq!(
        Path::rect_stroke(Num::MIN, o, one, one, o, o, one),
        Err(Error::Overflow)
    );
    assert_eq!(
        Path::line_stroke(edge, p(0.0, 0.0), one).map(|p| p.len()),
        Ok(6)
    );
    let up = Point::new(Num::MIN, one);
    assert_eq!(Path::line_stroke(edge, up, one), Err(Error::Overflow));
    // The largest box there is. Its sides are odd, so a line of one part is
    // left between two corners.
    let all = Path::rounded_rect(Num::MIN, Num::MIN, Num::MAX, Num::MAX, Num::MAX, Num::MAX);
    assert_eq!(all.unwrap().len(), 10);
}

#[test]
fn a_sharp_frame_is_a_box_and_a_hole_the_other_way_around() {
    let path =
        Path::rect_stroke(n(10.0), n(10.0), n(20.0), n(8.0), n(0.0), n(0.0), n(2.0)).unwrap();
    let all = pieces(&path);
    let hole = all
        .iter()
        .rposition(|p| matches!(p, Piece::Move(_)))
        .unwrap();
    let at = |p: &Piece| match p {
        Piece::Move(at) | Piece::Line(at) => Some(*at),
        _ => None,
    };
    let outer: Vec<Point> = all[..hole].iter().filter_map(at).collect();
    let inner: Vec<Point> = all[hole..].iter().filter_map(at).collect();
    assert_eq!(
        outer,
        [
            p(9.0, 9.0),
            p(31.0, 9.0),
            p(31.0, 19.0),
            p(9.0, 19.0),
            p(9.0, 9.0)
        ]
    );
    assert_eq!(
        inner,
        [
            p(29.0, 11.0),
            p(11.0, 11.0),
            p(11.0, 17.0),
            p(29.0, 17.0),
            p(29.0, 11.0)
        ]
    );
    // As wide as the box, a stroke leaves no hole.
    let full = Path::rect_stroke(n(0.0), n(0.0), n(20.0), n(8.0), n(0.0), n(0.0), n(8.0)).unwrap();
    assert_eq!(corners(&full).len(), 5);
}

#[test]
fn a_round_frame_has_the_radius_and_half_the_stroke_outside() {
    let frame = |rx: f64, ry: f64, stroke: f64| {
        Path::rect_stroke(n(0.0), n(0.0), n(40.0), n(20.0), n(rx), n(ry), n(stroke))
    };
    let path = frame(6.0, 6.0, 2.0).unwrap();
    let moves: Vec<Point> = path
        .pieces()
        .filter_map(|piece| match piece {
            Piece::Move(at) => Some(at),
            _ => None,
        })
        .collect();
    // Outside the radius is 7 from -1, inside it is 5 from 1.
    assert_eq!(moves, [p(6.0, -1.0), p(34.0, 1.0)]);
    // A stroke wider than the radius leaves a hole with sharp corners.
    let sharp = frame(2.0, 2.0, 6.0).unwrap();
    let curves = sharp.pieces().filter(|p| matches!(p, Piece::Cubic(..)));
    assert_eq!(curves.count(), 4);

    // Its edge isn't an ellipse: S4's strokes draw it.
    assert_eq!(frame(6.0, 5.0, 2.0), Err(Error::Unsupported));
    // Unlike once they are cut to half of their sides.
    assert_eq!(frame(15.0, 15.0, 2.0), Err(Error::Unsupported));
    // One of them zero is a sharp corner, which has no radius to differ.
    assert_eq!(frame(6.0, 0.0, 2.0), frame(0.0, 0.0, 2.0));
}

#[test]
fn a_bar_is_a_box_along_its_line() {
    let level = Path::line_stroke(p(8.0, 3.0), p(2.0, 3.0), n(1.0)).unwrap();
    assert_eq!(level, Path::rect(n(2.0), n(2.5), n(6.0), n(1.0)).unwrap());
    let upright = Path::line_stroke(p(8.0, 3.0), p(8.0, 9.0), n(1.5)).unwrap();
    assert_eq!(
        upright,
        Path::rect(n(7.25), n(3.0), n(1.5), n(6.0)).unwrap()
    );
    assert_eq!(
        Path::line_stroke(p(0.0, 0.0), p(5.0, 0.25), n(1.0)),
        Err(Error::Unsupported)
    );
}

#[test]
fn a_stroke_of_an_odd_width_is_one_part_wider_and_alike_on_both_sides() {
    let at = |x: i32, y: i32| Point::new(Num::from_raw(x), Num::from_raw(y));
    let boxed = |a: Point, b: Point| [a, Point::new(b.x, a.y), b, Point::new(a.x, b.y), a];
    for (width, half) in [(1, 1), (2, 1), (3, 2), (4097, 2049)] {
        let stroke = Num::from_raw(width);
        let level = Path::line_stroke(at(100, 9000), at(20_000, 9000), stroke).unwrap();
        assert_eq!(
            corners(&level),
            boxed(at(100, 9000 - half), at(20_000, 9000 + half)),
            "{width}"
        );
        let upright = Path::line_stroke(at(9000, 20_000), at(9000, 100), stroke).unwrap();
        assert_eq!(
            corners(&upright),
            boxed(at(9000 - half, 100), at(9000 + half, 20_000)),
            "{width}"
        );

        let (o, side) = (Num::ZERO, Num::from_raw(40_000));
        let frame = Path::rect_stroke(o, o, side, side, o, o, stroke).unwrap();
        let mut want = boxed(at(-half, -half), at(40_000 + half, 40_000 + half)).to_vec();
        // The hole starts at its right end and goes the other way around.
        let (low, high) = (half, 40_000 - half);
        want.extend([
            at(high, low),
            at(low, low),
            at(low, high),
            at(high, high),
            at(high, low),
        ]);
        assert_eq!(corners(&frame), want, "{width}");
    }
}
