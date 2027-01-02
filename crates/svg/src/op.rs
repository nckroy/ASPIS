// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a client can say: operations, elements, attributes and style rules,
//! all of them borrowed from whoever has them.

use aspis_raster::{Color, FillRule, Num, Opacity, Point, Transform};

use crate::{List, Refused};

/// An element's number, which the client chose. It means something in its own
/// document alone.
pub type Handle = u32;

/// The root's number. It is there from the start, and stays.
pub const ROOT: Handle = 0;

/// Gives a C-like enumeration its numbers, which are those of
/// `aspis.surface`.
macro_rules! numbered {
    ($(#[$doc:meta])* $name:ident { $($(#[$one:meta])* $member:ident = $number:literal,)* }) => {
        $(#[$doc])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        #[repr(u8)]
        pub enum $name {
            $($(#[$one])* $member = $number,)*
        }

        impl $name {
            pub const ALL: &'static [Self] = &[$(Self::$member,)*];

            pub const fn number(self) -> u8 {
                self as u8
            }

            pub const fn from_number(number: u8) -> Option<Self> {
                match number {
                    $($number => Some(Self::$member),)*
                    _ => None,
                }
            }
        }
    };
}

numbered! {
    /// What an element is.
    Kind {
        /// The root, which is there from the start. None can be made.
        Svg = 0,
        Group = 1,
        /// Words about its parent, which aren't drawn.
        Title = 2,
        Desc = 3,
        Rect = 4,
        Circle = 5,
        Ellipse = 6,
        Line = 7,
        Polyline = 8,
        Polygon = 9,
        Path = 10,
        Text = 11,
        Tspan = 12,
        /// Shows a surface, in the root document of a screen alone. SVG has
        /// no such element.
        Surface = 13,
    }
}

impl Kind {
    pub(crate) const fn is_shape(self) -> bool {
        matches!(
            self,
            Self::Rect
                | Self::Circle
                | Self::Ellipse
                | Self::Line
                | Self::Polyline
                | Self::Polygon
                | Self::Path
        )
    }

    /// Whether it is `text` or lies in one.
    pub(crate) const fn is_text(self) -> bool {
        matches!(self, Self::Text | Self::Tspan)
    }

    const fn is_words(self) -> bool {
        matches!(self, Self::Title | Self::Desc)
    }

    /// Whether [`Op::Text`] may be said of it.
    pub(crate) const fn has_text(self) -> bool {
        self.is_text() || self.is_words()
    }

    pub(crate) const fn takes(self, child: Self) -> bool {
        match self {
            Self::Svg | Self::Group => !matches!(child, Self::Svg | Self::Tspan),
            Self::Text | Self::Tspan => matches!(child, Self::Tspan) || child.is_words(),
            Self::Title | Self::Desc => false,
            _ => child.is_words(),
        }
    }

    /// Whether SVG has the attribute for this kind. Those of style are
    /// everywhere, since they are handed on to what lies below.
    pub(crate) const fn has(self, name: Name) -> bool {
        use Name::*;
        match name {
            X | Y => matches!(self, Self::Rect | Self::Surface) || self.is_text(),
            Width | Height => matches!(self, Self::Svg | Self::Rect | Self::Surface),
            Rx | Ry => matches!(self, Self::Rect | Self::Ellipse),
            Cx | Cy => matches!(self, Self::Circle | Self::Ellipse),
            R => matches!(self, Self::Circle),
            X1 | Y1 | X2 | Y2 => matches!(self, Self::Line),
            Dx | Dy => self.is_text(),
            ViewBox => matches!(self, Self::Svg),
            Points => matches!(self, Self::Polyline | Self::Polygon),
            Path => matches!(self, Self::Path),
            Transform => {
                self.is_shape() || matches!(self, Self::Group | Self::Text | Self::Surface)
            }
            Surface => matches!(self, Self::Surface),
            _ => true,
        }
    }
}

numbered! {
    /// An attribute's name.
    Name {
        X = 0,
        Y = 1,
        Width = 2,
        Height = 3,
        Rx = 4,
        Ry = 5,
        Cx = 6,
        Cy = 7,
        R = 8,
        X1 = 9,
        Y1 = 10,
        X2 = 11,
        Y2 = 12,
        Dx = 13,
        Dy = 14,
        ViewBox = 15,
        Transform = 16,
        Points = 17,
        /// SVG's `d`.
        Path = 18,
        Id = 19,
        Class = 20,
        /// The number of the surface that it shows.
        Surface = 21,
        // From here on, those that a style sheet can set too.
        Color = 22,
        Fill = 23,
        FillOpacity = 24,
        FillRule = 25,
        Stroke = 26,
        StrokeOpacity = 27,
        StrokeWidth = 28,
        Display = 29,
        Visibility = 30,
        FontFamily = 31,
        FontSize = 32,
        FontWeight = 33,
        TextAnchor = 34,
        WhiteSpace = 35,
    }
}

impl Name {
    /// Whether a style sheet can set it.
    pub const fn is_style(self) -> bool {
        self.number() >= Self::Color.number()
    }
}

/// SVG's `fill` and `stroke`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Ink {
    None,
    Color(Color),
    /// What the element's own `color` is.
    CurrentColor,
}

numbered! {
    /// SVG's `display`: whether there is anything of an element and of all
    /// below it.
    Display { None = 0, Inline = 1, }
}
numbered! {
    /// SVG's `visibility`. What lies below may say otherwise.
    Visibility { Hidden = 0, Visible = 1, }
}
/// SVG's `font-family`, but for its names: those are in lists that a document
/// has once ([`Op::Families`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FontFamily {
    /// CSS's `monospace`.
    Mono,
    /// CSS's `sans-serif`.
    Sans,
    /// The letters of the kernel's console, for text that comes from there. They
    /// have three sizes, and stand upright and unscaled whatever the transform.
    /// CSS has no such family.
    Console,
    /// A list of the document's, by its place from 0 on. One that isn't there
    /// counts as [`FontFamily::Mono`].
    List(u8),
}

impl FontFamily {
    /// Lists count from here on.
    const LISTS: u8 = 16;

    pub(crate) const fn number(self) -> i32 {
        match self {
            Self::Mono => 0,
            Self::Sans => 1,
            Self::Console => 2,
            Self::List(place) => Self::LISTS as i32 + place as i32,
        }
    }

    /// None for a number that [`FontFamily::number`] never says.
    pub(crate) const fn from_number(number: i32) -> Option<Self> {
        match number {
            0 => Some(Self::Mono),
            1 => Some(Self::Sans),
            2 => Some(Self::Console),
            16..272 => Some(Self::List((number - Self::LISTS as i32) as u8)),
            _ => None,
        }
    }
}

/// What a list of families ends with.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Generic {
    #[default]
    Mono,
    Sans,
    Console,
}

/// Families in the order in which they are wanted. A letter comes from the first
/// one that is there and has it.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Families<'a> {
    /// Each has from 1 to [`limits::NAME`](crate::limits::NAME) octets and no
    /// control characters, and there are at most
    /// [`limits::NAMES`](crate::limits::NAMES). Upper and lower case are the
    /// same.
    pub names: List<'a, &'a str>,
    pub generic: Generic,
}
numbered! {
    TextAnchor { Start = 0, Middle = 1, End = 2, }
}
numbered! {
    /// SVG's `white-space`. A tab and the end of a line count as one space
    /// in both.
    WhiteSpace {
        /// Several in a row are one, and none is at the ends.
        Normal = 0,
        /// Each is kept.
        Pre = 1,
    }
}

/// SVG's `viewBox`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ViewBox {
    pub x: Num,
    pub y: Num,
    pub width: Num,
    pub height: Num,
}

/// One function of SVG's `transform`. Angles are in degrees.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Step {
    Matrix(Transform),
    Translate(Num, Num),
    Scale(aspis_raster::Factor, aspis_raster::Factor),
    Rotate(Num),
    RotateAbout(Num, Point),
    SkewX(Num),
    SkewY(Num),
}

/// One piece of a path, in the document's own places. SVG's other commands
/// (relative, `H`, `V`, `S` and `T`) are for whoever reads its text to turn
/// into these.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Segment {
    Move(Point),
    Line(Point),
    /// A quadratic curve: its control point, and its end.
    Quad(Point, Point),
    /// A cubic curve: its two control points, and its end.
    Cubic(Point, Point, Point),
    Arc {
        rx: Num,
        ry: Num,
        turn: Num,
        large: bool,
        sweep: bool,
        end: Point,
    },
    Close,
}

/// An attribute with its value. Without a unit in SVG a number is in pixels,
/// and so is every one here.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Attribute<'a> {
    X(Num),
    Y(Num),
    Width(Num),
    Height(Num),
    /// Without it, it is as long as `ry`. That is SVG's `auto`.
    Rx(Num),
    Ry(Num),
    Cx(Num),
    Cy(Num),
    R(Num),
    X1(Num),
    Y1(Num),
    X2(Num),
    Y2(Num),
    Dx(Num),
    Dy(Num),
    ViewBox(ViewBox),
    /// The first is the outermost, as SVG writes them.
    Transform(List<'a, Step>),
    Points(List<'a, Point>),
    /// SVG's `d`.
    Path(List<'a, Segment>),
    /// A number that the client keeps for the name.
    Id(u32),
    /// Numbers that the client keeps for the names. The order means nothing.
    Class(List<'a, u32>),
    Surface(u64),
    Color(Color),
    Fill(Ink),
    FillOpacity(Opacity),
    FillRule(FillRule),
    Stroke(Ink),
    StrokeOpacity(Opacity),
    StrokeWidth(Num),
    Display(Display),
    Visibility(Visibility),
    FontFamily(FontFamily),
    FontSize(Num),
    /// 1 to 1000.
    FontWeight(u16),
    TextAnchor(TextAnchor),
    WhiteSpace(WhiteSpace),
}

impl Attribute<'_> {
    pub const fn name(&self) -> Name {
        match self {
            Self::X(_) => Name::X,
            Self::Y(_) => Name::Y,
            Self::Width(_) => Name::Width,
            Self::Height(_) => Name::Height,
            Self::Rx(_) => Name::Rx,
            Self::Ry(_) => Name::Ry,
            Self::Cx(_) => Name::Cx,
            Self::Cy(_) => Name::Cy,
            Self::R(_) => Name::R,
            Self::X1(_) => Name::X1,
            Self::Y1(_) => Name::Y1,
            Self::X2(_) => Name::X2,
            Self::Y2(_) => Name::Y2,
            Self::Dx(_) => Name::Dx,
            Self::Dy(_) => Name::Dy,
            Self::ViewBox(_) => Name::ViewBox,
            Self::Transform(_) => Name::Transform,
            Self::Points(_) => Name::Points,
            Self::Path(_) => Name::Path,
            Self::Id(_) => Name::Id,
            Self::Class(_) => Name::Class,
            Self::Surface(_) => Name::Surface,
            Self::Color(_) => Name::Color,
            Self::Fill(_) => Name::Fill,
            Self::FillOpacity(_) => Name::FillOpacity,
            Self::FillRule(_) => Name::FillRule,
            Self::Stroke(_) => Name::Stroke,
            Self::StrokeOpacity(_) => Name::StrokeOpacity,
            Self::StrokeWidth(_) => Name::StrokeWidth,
            Self::Display(_) => Name::Display,
            Self::Visibility(_) => Name::Visibility,
            Self::FontFamily(_) => Name::FontFamily,
            Self::FontSize(_) => Name::FontSize,
            Self::FontWeight(_) => Name::FontWeight,
            Self::TextAnchor(_) => Name::TextAnchor,
            Self::WhiteSpace(_) => Name::WhiteSpace,
        }
    }
}

/// One rule of a style sheet: whom it is for, and what it sets.
///
/// It has one selector. A list with commas in CSS is a rule for each, one
/// after another. Without a kind, an `id` and classes it is for all.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Rule<'a> {
    pub kind: Option<Kind>,
    pub id: Option<u32>,
    /// An element needs each of them.
    pub classes: List<'a, u32>,
    /// Attributes of style alone ([`Name::is_style`]). Of two with one name
    /// the later one holds.
    pub sets: List<'a, Attribute<'a>>,
}

/// One operation.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Op<'a> {
    /// Makes an element, which lies nowhere until it is inserted.
    Create { element: Handle, kind: Kind },
    Set {
        element: Handle,
        value: Attribute<'a>,
    },
    /// Takes an attribute away. It may be one that isn't there.
    Unset { element: Handle, name: Name },
    /// Gives an element its own text, in place of what it had. It comes
    /// before the element's children.
    Text { element: Handle, text: &'a str },
    /// Puts an element into another one, before a child of that one or after
    /// all of them. It takes along what lies in it, and leaves where it was.
    Insert {
        element: Handle,
        into: Handle,
        before: Option<Handle>,
    },
    /// Takes an element away with all that lies in it.
    Remove { element: Handle },
    /// Gives the document another style sheet in place of the one it has.
    Sheet(List<'a, Rule<'a>>),
    /// Gives the document other lists of families in place of those that it has
    /// ([`FontFamily::List`]).
    Families(List<'a, Families<'a>>),
}

/// A list of operations, in whatever form somebody has it.
pub trait Batch {
    /// Hands over each operation in order with its place in the batch, until
    /// `take` refuses one, and answers what it said. A batch that can't be
    /// read answers [`Problem::Malformed`](crate::Problem::Malformed) for the
    /// place.
    fn each(&self, take: &mut dyn FnMut(u32, Op<'_>) -> Result<(), Refused>)
    -> Result<(), Refused>;

    /// The place after its last operation.
    fn end(&self) -> u32;
}

/// Places are numbers of operations.
impl Batch for [Op<'_>] {
    fn each(
        &self,
        take: &mut dyn FnMut(u32, Op<'_>) -> Result<(), Refused>,
    ) -> Result<(), Refused> {
        self.iter().zip(0..).try_for_each(|(op, at)| take(at, *op))
    }

    fn end(&self) -> u32 {
        self.len().try_into().unwrap_or(u32::MAX)
    }
}
