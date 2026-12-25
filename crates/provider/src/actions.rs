// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the policy decision point is asked, on the object `aspis.people`.

use aspis_interfaces::aspis::people::v1::methods::{accounts, logins, me};

/// To see who is logged in.
pub const LOGINS: &str = logins::ACTION;
/// To see who has an account.
pub const ACCOUNTS: &str = accounts::ACTION;
/// To see who one is oneself.
pub const ME: &str = me::ACTION;
/// To make and change accounts, groups and codes. **`aspis.people/1` has no
/// such group of methods yet.** The step that adds them (L10) names one action
/// for each, and this goes.
pub const MANAGE: &str = "aspis.people/1/manage";
