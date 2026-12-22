// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What quinn-proto takes from `std`, over `core` and `alloc` (C29).
//!
//! The vendored quinn-proto (`third_party/quinn-proto`) links this crate
//! under the name `std`, so its sources keep their `use std::...` lines and
//! a later version of quinn's applies with a small patch. Nothing else uses
//! this crate, and it is no general `std`: it has what quinn-proto names,
//! and where `std` would ask the system for the time or for randomness, the
//! caller gives them instead.
#![no_std]
#![forbid(unsafe_code)]
#![deny(missing_docs)]

extern crate alloc;

pub use alloc::{borrow, boxed, format, string, vec};
pub use core::{
    any, array, cmp, convert, error, f64, fmt, hash, iter, mem, net, num, ops, option, result, str,
};

/// The `std` prelude's `alloc` half, and two float methods `core` lacks.
pub mod prelude {
    /// What quinn-proto brings in with `use std::prelude::v1::*`.
    pub mod v1 {
        pub use super::super::Float;
        pub use alloc::borrow::ToOwned;
        pub use alloc::boxed::Box;
        pub use alloc::string::{String, ToString};
        pub use alloc::vec::Vec;
    }
}

/// `f64`'s methods that only `std` has. quinn's CUBIC uses them, which
/// ASPIS builds and doesn't choose.
pub trait Float {
    /// The cube root.
    fn cbrt(self) -> Self;
    /// This to the power `n`.
    fn powi(self, n: i32) -> Self;
}

impl Float for f64 {
    fn cbrt(self) -> Self {
        libm::cbrt(self)
    }
    fn powi(self, n: i32) -> Self {
        libm::pow(self, f64::from(n))
    }
}

/// Shared ownership.
pub mod sync {
    pub use alloc::sync::Arc;
}

/// Ordered maps under the hash maps' names. They need no random seed, and a
/// peer that picks its keys can't make them slow.
pub mod collections {
    pub use alloc::collections::{
        BTreeMap, BTreeMap as HashMap, BTreeSet as HashSet, BinaryHeap, VecDeque, binary_heap,
        btree_map, btree_map as hash_map,
    };
}

/// Times that the caller gives.
pub mod time {
    use core::ops::{Add, AddAssign, Sub};
    pub use core::time::Duration;

    macro_rules! clock {
        ($(#[$doc:meta])* $name:ident) => {
            $(#[$doc])*
            #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
            pub struct $name(Duration);

            impl $name {
                /// The time `since` after the origin.
                pub const fn from_origin(since: Duration) -> Self {
                    Self(since)
                }
                /// The time since the origin.
                pub const fn since_origin(self) -> Duration {
                    self.0
                }
                /// `d` later, or `None` past the last time.
                pub fn checked_add(&self, d: Duration) -> Option<Self> {
                    self.0.checked_add(d).map(Self)
                }
                /// `d` earlier, or `None` before the origin.
                pub fn checked_sub(&self, d: Duration) -> Option<Self> {
                    self.0.checked_sub(d).map(Self)
                }
            }

            impl Add<Duration> for $name {
                type Output = Self;
                fn add(self, d: Duration) -> Self {
                    Self(self.0 + d)
                }
            }
            impl AddAssign<Duration> for $name {
                fn add_assign(&mut self, d: Duration) {
                    self.0 += d;
                }
            }
            impl Sub<Duration> for $name {
                type Output = Self;
                fn sub(self, d: Duration) -> Self {
                    Self(self.0 - d)
                }
            }
        };
    }

    clock! {
        /// A monotonic instant: the time since an origin the caller chooses.
        Instant
    }
    clock! {
        /// The time since the Unix epoch.
        SystemTime
    }

    impl Instant {
        /// The time from `earlier` to this, or `None` if it is later.
        pub fn checked_duration_since(&self, earlier: Self) -> Option<Duration> {
            self.0.checked_sub(earlier.0)
        }
        /// The time from `earlier` to this, or zero if it is later.
        pub fn saturating_duration_since(&self, earlier: Self) -> Duration {
            self.0.saturating_sub(earlier.0)
        }
        /// As [`Self::saturating_duration_since`], as in `std`.
        pub fn duration_since(&self, earlier: Self) -> Duration {
            self.saturating_duration_since(earlier)
        }
    }
    impl Sub for Instant {
        type Output = Duration;
        fn sub(self, earlier: Self) -> Duration {
            self.saturating_duration_since(earlier)
        }
    }

    /// The start of 1970, UTC.
    pub const UNIX_EPOCH: SystemTime = SystemTime(Duration::ZERO);

    /// The other time was later.
    #[derive(Clone, Debug)]
    pub struct SystemTimeError;

    impl SystemTime {
        /// The time from `earlier` to this, or an error if it is later.
        pub fn duration_since(&self, earlier: Self) -> Result<Duration, SystemTimeError> {
            self.0.checked_sub(earlier.0).ok_or(SystemTimeError)
        }
    }
}

/// A cursor over octets.
pub mod io {
    /// `std::io::Cursor`, as far as packet decoding uses it.
    #[derive(Clone, Debug, Default)]
    pub struct Cursor<T> {
        inner: T,
        pos: u64,
    }

    impl<T> Cursor<T> {
        /// At the start of `inner`.
        pub const fn new(inner: T) -> Self {
            Self { inner, pos: 0 }
        }
        /// How far it is.
        pub const fn position(&self) -> u64 {
            self.pos
        }
        /// Moves it, past the end too, where nothing remains.
        pub fn set_position(&mut self, pos: u64) {
            self.pos = pos;
        }
        /// What it goes over.
        pub const fn get_ref(&self) -> &T {
            &self.inner
        }
        /// The same, to change.
        pub fn get_mut(&mut self) -> &mut T {
            &mut self.inner
        }
        /// The same, without the cursor.
        pub fn into_inner(self) -> T {
            self.inner
        }
    }

    impl<T: AsRef<[u8]>> bytes::Buf for Cursor<T> {
        fn remaining(&self) -> usize {
            self.chunk().len()
        }
        fn chunk(&self) -> &[u8] {
            let all = self.inner.as_ref();
            &all[all.len().min(self.pos as usize)..]
        }
        fn advance(&mut self, n: usize) {
            assert!(n <= self.remaining(), "advance past the end");
            self.pos += n as u64;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Float;
    use super::io::Cursor;
    use super::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
    use bytes::Buf;

    #[test]
    fn a_cursor_past_its_end_holds_nothing() {
        let mut cursor = Cursor::new([1u8, 2, 3]);
        assert_eq!(cursor.get_u8(), 1);
        assert_eq!((cursor.position(), cursor.remaining()), (1, 2));
        cursor.set_position(9);
        assert_eq!((cursor.remaining(), cursor.chunk()), (0, &[][..]));
    }

    #[test]
    fn times_stop_at_the_origin() {
        let [one, two] = [1, 2].map(|s| Instant::from_origin(Duration::from_secs(s)));
        assert_eq!(two - one, Duration::from_secs(1));
        assert_eq!(one - two, Duration::ZERO);
        assert_eq!(one.checked_duration_since(two), None);
        assert_eq!(one.checked_sub(Duration::from_secs(2)), None);
        assert!(
            UNIX_EPOCH
                .duration_since(SystemTime::from_origin(Duration::from_secs(1)))
                .is_err()
        );
    }

    #[test]
    fn powers_and_roots() {
        assert_eq!(Float::powi(3.0f64, 3), 27.0);
        assert!((Float::cbrt(27.0f64) - 3.0).abs() < 1e-12);
    }
}
