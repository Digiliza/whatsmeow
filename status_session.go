// Copyright (c) 2026 Digiliza
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package whatsmeow

import "go.mau.fi/whatsmeow/types"

// usesStatusSession reports whether the pairwise payload of a stanza was
// encrypted with the sender's status session instead of the chat session.
//
// This follows WhatsApp Web (WAWebStatusSessionGatingUtils). A stanza is in a
// status context when it comes from status@broadcast, or from a group as a
// group status. In that context, meta session_scope="status" selects the
// status session. The served AB prop status_infra_1_1_session_split can also
// force the status session on unmarked stanzas (state 3); that state is not
// read here, so only the explicit marker counts.
//
// The stanza tag counts as group-status evidence too, because group statuses
// arrive as <status> stanzas.
func usesStatusSession(info *types.MessageInfo, tag string) bool {
	if info.MsgMetaInfo.SessionScope != "status" {
		return false
	}
	if info.Chat == types.StatusBroadcastJID {
		return true
	}
	return info.Chat.Server == types.GroupServer && (info.MsgMetaInfo.IsGroupStatus || tag == "status")
}
