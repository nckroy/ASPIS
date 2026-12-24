// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0
//
// The realm's administrators may find the policy service, and change policies
// and grants with it. The group here is the one that the realm's programs
// take for the administrators.
permit (
  principal in aspis::group::"{{administrators}}",
  action in [aspis::Action::"aspis.catalog/1/discover", aspis::Action::"aspis.policy/1/@administer"],
  resource is aspis::policy
);
