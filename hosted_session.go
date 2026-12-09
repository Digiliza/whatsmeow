// Copyright (c) 2026 Digiliza
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package whatsmeow

import (
	"context"

	waBinary "go.mau.fi/whatsmeow/binary"
	"go.mau.fi/whatsmeow/types"
)

func isHostedJID(jid types.JID) bool {
	return jid.Server == types.HostedServer || jid.Server == types.HostedLIDServer
}

// hostedSender returns the hosted device (device 99 of an account in Cloud API
// coexistence) that sent a stanza, read from the raw participant or from
// attribute. parseMessageSource maps hosted senders to the regular servers,
// which drops the distinction the Signal address depends on.
func hostedSender(node *waBinary.Node) (types.JID, bool) {
	ag := node.AttrGetter()
	sender := ag.OptionalJIDOrEmpty("participant")
	if sender.IsEmpty() {
		sender = ag.OptionalJIDOrEmpty("from")
	}
	return sender, isHostedJID(sender)
}

// hostedSessionJID returns the JID whose Signal address holds the pairwise
// session with a hosted device. WhatsApp Web (WAWebSignalAddress) keeps it
// apart from a regular device with the same number: the address is
// <lid>_129:<device> when the account's LID is known and <pn>_128:<device>
// otherwise. Sessions stored under the phone number address move to the LID
// address once the LID is known, as with regular devices.
func (cli *Client) hostedSessionJID(ctx context.Context, jid types.JID) types.JID {
	if jid.Server != types.HostedServer {
		return jid
	}
	lid, err := cli.Store.LIDs.GetLIDForPN(ctx, types.NewJID(jid.User, types.DefaultUserServer))
	if err != nil {
		cli.Log.Warnf("Failed to get LID for hosted device %s: %v", jid, err)
		return jid
	} else if lid.IsEmpty() {
		return jid
	}
	hostedLID := types.JID{User: lid.User, Device: jid.Device, Server: types.HostedLIDServer}
	cli.migrateSessionStore(ctx, jid, hostedLID)
	return hostedLID
}
