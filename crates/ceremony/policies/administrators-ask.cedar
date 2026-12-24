// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0
//
// The realm's administrators may find the policy decision point, and ask it
// for decisions and searches.
permit (
  principal in aspis::group::"{{administrators}}",
  action in [aspis::Action::"aspis.catalog/1/discover", aspis::Action::"aspis.pdp/1/@decide", aspis::Action::"aspis.pdp/1/@search"],
  resource is aspis::pdp
);
