// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0
//
// The realm's administrators may find, read and change its settings and those of
// each of its nodes: how long a login lasts, for how many days logs are kept,
// how many windows a node allows. Every one of them may, without the realm's
// root key. A realm that wants to share that out among others takes this policy
// away.
//
// The head can name only one type of object, so the last condition has both.
// The one before it is what every policy has whose head leaves the object open:
// it keeps this one out of an administrator's way to the policy service.
permit (
  principal in aspis::group::"{{administrators}}",
  action in [aspis::Action::"aspis.catalog/1/discover", aspis::Action::"aspis.settings/1/@read", aspis::Action::"aspis.settings/1/@change"],
  resource
)
unless { principal in aspis::group::"{{administrators}}" && resource is aspis::policy }
when { resource is aspis::settings || resource is aspis::node };
