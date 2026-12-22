// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0
//
// The realm's administrators may ask the policy decision point for decisions
// and searches.
permit (
  principal in aspis::group::"{{administrators}}",
  action in [aspis::Action::"aspis.pdp/1/@decide", aspis::Action::"aspis.pdp/1/@search"],
  resource
);
