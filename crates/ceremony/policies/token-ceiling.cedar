// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0
//
// The token ceiling (ADR 0085, rule 9): whoever asks may do no more than a
// token's scopes cover, and nothing without a token. A node has no token when
// it asks for its certificate, so those two actions are open to nodes without
// one. Whether they may is still for a permit to say.
forbid (principal, action, resource)
unless {
  (context has token && context.token.scopes.containsAny(context.action_scopes))
  || (!(context has token)
      && principal.kind == "node"
      && action in [aspis::Action::"aspis.ca/1/@enroll", aspis::Action::"aspis.ca/1/@renew"])
};
