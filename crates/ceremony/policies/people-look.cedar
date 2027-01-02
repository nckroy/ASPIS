// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0
//
// Every person of the realm may find its nodes, and see what the date is there,
// how the network does, which servers run and which fonts there are. A program may not without a
// person, and nobody may read a log by this. A realm whose people shouldn't see
// that takes this policy away.
permit (
  principal,
  action in [aspis::Action::"aspis.catalog/1/discover", aspis::Action::"aspis.node/1/@time", aspis::Action::"aspis.node/1/@network", aspis::Action::"aspis.node/1/@servers", aspis::Action::"aspis.node/1/@fonts"],
  resource is aspis::node
)
when { principal.kind == "person" };
