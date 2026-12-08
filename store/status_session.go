// Copyright (c) 2026 Digiliza
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package store

import "context"

// StatusSessionSuffix marks the storage address of a status-scope pairwise
// session. It goes after the device ("user:device_status"), so prefix
// operations on "user:" (DeleteAllSessions, the PN->LID migration) cover
// both scopes.
const StatusSessionSuffix = "_status"

type statusSessionContextKey struct{}

// WithStatusSession makes the pairwise session methods of Device use the
// status scope. WhatsApp keeps a second Signal session per contact device
// for status (status_infra_1_1_session_split): decrypting a status-scope
// message with the chat session would replace that session's current state.
// Identities, prekeys and sender keys stay shared between the scopes.
func WithStatusSession(ctx context.Context) context.Context {
	return context.WithValue(ctx, statusSessionContextKey{}, true)
}

// StatusSessionAddress returns the storage address of the status-scope
// session with a Signal address.
func StatusSessionAddress(address string) string {
	return address + StatusSessionSuffix
}

func sessionAddress(ctx context.Context, address string) string {
	if scoped, _ := ctx.Value(statusSessionContextKey{}).(bool); scoped {
		return StatusSessionAddress(address)
	}
	return address
}
