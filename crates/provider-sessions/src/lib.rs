// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The provider's side of the node's servers: [`Servers`] is
//! [`aspis_provider::Outside`] over sessions with them (ADR 0099).
//! And its side of its clients: [`Gate`] decides who gets a session, and
//! [`wire`] has the handlers. The program joins them with its log.
//!
//! | Server | For |
//! | --- | --- |
//! | Authorization service | The realm's tree, which this process has a copy of, and the sets that change it ([`Tree`]). |
//! | Policy decision point | Whether somebody may look at the realm's people ([`policy`]). |
//! | Key service | The realm's key for tokens, and who the node is ([`Keys`]). |
//! | Storage server | The provider's one object, and numbers for new IDs ([`Stored`]). |
//! | Time service | The date, and what an administrator vouches for ([`Dates`], [`Control`]). |
//! | Entropy service | Random octets. |
//!
//! **Each call has a limit,** and is made apart from the request that the
//! thread serves. So a client's hurry can't leave a change half known. No loop
//! here waits for another server to come back.
//!
//! **A server that started again** ended every session. The next call binds
//! another through its grant, once. A call that only reads is made again on
//! the new session. One that changes something is made again only if the server
//! can't have got it.
//!
//! **An answer that got lost is an unknown outcome,** and is said to be one.
//! The provider then looks before it goes on.
//!
//! **Secrets.** The token key's signatures are cleared from the session and the
//! thread's message buffer once they are copied. Rows with hashes go through no
//! message. The stack is the program's to clear: it passes a function that
//! does.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

mod gate;
mod keys;
mod link;
mod mapped;
pub mod policy;
mod servers;
mod stored;
mod time;
mod tree;
pub mod wire;

pub use gate::{Gate, Open};
pub use keys::{Keys, ROOM as KEYS_ROOM, ROOM_PAGES as KEYS_ROOM_PAGES, Status};
pub use link::now;
pub use mapped::Mapped;
pub use servers::{LIMIT, RANDOM, Servers, Shared};
pub use stored::{Grants, NUMBERS, PAGE, Page, Stored};
pub use time::{Control, Dates};
pub use tree::{Needs, SET, Tree, World};
