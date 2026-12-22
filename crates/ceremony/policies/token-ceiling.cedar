// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0
//
// The token ceiling (ADR 0085, rule 9): whoever asks may do no more than a
// token's scopes cover, and nothing without a token.
forbid (principal, action, resource)
unless { context has token && context.token.scopes.containsAny(context.action_scopes) };
