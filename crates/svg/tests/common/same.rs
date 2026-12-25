// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the document and the model tell of the same thing.

use aspis_raster::{FillRule, Path, PixelRect, Renderer};
use aspis_svg::{Document, Handle, Ink, Kind, Letters, Name, Style, Visibility};

use super::{
    draw::surface_of,
    model::{Model, Seen},
};

/// Everything that both tell of the elements in the root.
pub fn compare(document: &Document, model: &Model, letters: &dyn Letters, when: &str) {
    assert_eq!(document.elements(), model.elements.len() - 1, "{when}");
    let seen = model.seen(letters);
    for (handle, element) in &model.elements {
        let look = document.look(*handle).expect(when);
        assert_eq!(
            (look.kind, look.parent, look.text),
            (element.kind, element.parent, element.text.as_str()),
            "{when}: {handle}"
        );
        let children: Vec<_> = document.children(*handle).take(100_000).collect();
        assert_eq!(children, element.children, "{when}: {handle}");
        let drawn = look.drawn.map(|drawn| Seen {
            style: drawn.style,
            place: drawn.place,
            covers: drawn.covers,
        });
        assert_eq!(
            drawn.as_ref(),
            seen.get(handle),
            "{when}: {handle} is {element:#?}"
        );
        if let Some(drawn) = look.drawn {
            let all = element.children.iter().fold(drawn.covers, |all, child| {
                let below = document.look(*child).unwrap().drawn;
                all.union(&below.map_or(Default::default(), |d| d.covers_all))
            });
            assert_eq!(drawn.covers_all, all, "{when}: {handle}");
        }
    }
}

/// The model's way: each element that is seen, from the last one drawn.
pub fn topmost(
    model: &Model,
    letters: &dyn Letters,
    raster: &mut dyn Renderer,
    x: i32,
    y: i32,
) -> Option<(Handle, Option<u64>)> {
    let seen = model.seen(letters);
    let pixel = PixelRect::new(x, y, x + 1, y + 1);
    let mut covers = |path: &Path, one: &Seen, rule: FillRule| {
        let mut cover = [0];
        let place = one.place.unwrap();
        (raster.cover_path(path, &place, rule, pixel, &mut cover)).unwrap();
        cover[0] >= 128
    };
    let there = |handle: &u32| {
        let (element, Some(one)) = (&model.elements[handle], seen.get(handle)) else {
            return false;
        };
        let style: &Style = &one.style;
        if one.place.is_none() || style.visibility != Visibility::Visible {
            return false;
        }
        if matches!(element.kind, Kind::Surface | Kind::Text | Kind::Tspan) {
            return one.covers.contains(&pixel);
        }
        let [fill, stroke] = model.outlines(element, style).unwrap();
        fill.is_some_and(|path| style.fill != Ink::None && covers(&path, one, style.fill_rule))
            || stroke.is_some_and(|path| covers(&path, one, FillRule::NonZero))
    };
    let handle = model.order().into_iter().rev().find(there)?;
    let element = &model.elements[&handle];
    let surface = element.set.get(&Name::Surface).map_or(0, surface_of);
    Some((handle, (element.kind == Kind::Surface).then_some(surface)))
}
