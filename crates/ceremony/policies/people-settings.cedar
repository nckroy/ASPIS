// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0
//
// Every person of the realm may find and read its settings and those of its
// nodes, which hold for them too, and choose a shorter time until their own
// screen locks. The provider changes the record of the one who asks, and nobody
// else's.
//
// The first condition is what every policy has whose head leaves the object
// open: it keeps this one out of an administrator's way to the policy service.
permit (
  principal,
  action in [aspis::Action::"aspis.catalog/1/discover", aspis::Action::"aspis.settings/1/@read", aspis::Action::"aspis.settings/1/@own"],
  resource
)
unless { principal in aspis::group::"{{administrators}}" && resource is aspis::policy }
when { principal.kind == "person" && (resource is aspis::settings || resource is aspis::node) };
