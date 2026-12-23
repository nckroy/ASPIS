// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Rust's own locks, as ASPIS's `std` has them, against a model of the
//! kernel's word waits (C26a). The code under test is what is compiled into
//! `std`: Rust's `sys/sync/*/futex.rs`, from the toolchain's source, over
//! ASPIS's `futex.rs`. The model is below them: atomics, and the glue's
//! `__aspis_std_wait` and `__aspis_std_wake` ([`model`]).
//!
//! It shows that no wake is lost and that the locks hold, whatever the order
//! of the steps. It says nothing about memory orderings: each step is seen by
//! all threads at once.

#[cfg(test)]
mod model;
#[cfg(test)]
mod tests;

// The rest of `std`, as the files under test name it.

#[cfg(test)]
use std::{cell, pin, time};

#[cfg(test)]
mod hint {
    pub use crate::model::spin_loop;
}

#[cfg(test)]
mod sync {
    pub mod atomic {
        pub use crate::model::Atomic;
        pub use std::sync::atomic::Ordering;
    }

    pub mod once {
        #[derive(Debug, PartialEq, Eq)]
        pub enum OnceExclusiveState {
            Incomplete,
            Poisoned,
            Complete,
        }
    }

    pub struct OnceState {
        pub inner: crate::sys::sync::once::OnceState,
    }
}

#[cfg(test)]
mod sys {
    pub mod pal {
        pub mod glue {
            pub use crate::model::{wait as __aspis_std_wait, wake as __aspis_std_wake};
        }
    }

    #[allow(dead_code, unused_imports, clippy::all)]
    pub mod sync {
        pub mod futex {
            include!(concat!(env!("OUT_DIR"), "/futex.rs"));
        }
        pub mod condvar {
            include!(concat!(env!("OUT_DIR"), "/condvar.rs"));
        }
        pub mod mutex {
            include!(concat!(env!("OUT_DIR"), "/mutex.rs"));
        }
        pub mod once {
            include!(concat!(env!("OUT_DIR"), "/once.rs"));
        }
        pub mod rwlock {
            include!(concat!(env!("OUT_DIR"), "/rwlock.rs"));
        }
        pub mod thread_parking {
            include!(concat!(env!("OUT_DIR"), "/thread_parking.rs"));

            impl Parker {
                /// As `new_in_place` makes it, which takes a pointer.
                pub const fn new() -> Self {
                    Self {
                        state: Futex::new(EMPTY),
                    }
                }
            }
        }
        pub use condvar::Condvar;
        pub use mutex::Mutex;
        pub use once::Once;
        pub use rwlock::RwLock;
        pub use thread_parking::Parker;
    }
}
