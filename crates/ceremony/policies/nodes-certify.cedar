// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0
//
// Every node of the realm may ask the certificate authority (CA) for its own
// certificate, also once the last one has ended (ADR 0095). The CA asks about
// the node whose keys it has just checked, and about no other. A realm that
// wants to approve a node's return each time takes this policy away.
permit (
  principal,
  action in [aspis::Action::"aspis.ca/1/@enroll", aspis::Action::"aspis.ca/1/@renew"],
  resource is aspis::ca
)
when { principal.kind == "node" };
