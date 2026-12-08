// Copyright (c) 2026 Digiliza
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package whatsmeow

import (
	"bytes"
	"context"
	"fmt"
	"maps"
	"slices"
	"testing"

	"go.mau.fi/libsignal/ecc"
	"go.mau.fi/libsignal/keys/identity"
	"go.mau.fi/libsignal/keys/prekey"
	"go.mau.fi/libsignal/protocol"
	"go.mau.fi/libsignal/session"
	"go.mau.fi/libsignal/util/optional"
	"google.golang.org/protobuf/proto"

	waBinary "go.mau.fi/whatsmeow/binary"
	"go.mau.fi/whatsmeow/proto/waE2E"
	"go.mau.fi/whatsmeow/store"
	"go.mau.fi/whatsmeow/types"
	"go.mau.fi/whatsmeow/types/events"
	"go.mau.fi/whatsmeow/util/keys"
	waLog "go.mau.fi/whatsmeow/util/log"
)

// memSignalStore keeps the Signal state of a test device in memory. The
// stores a decryption does not touch stay no-ops.
type memSignalStore struct {
	*store.NoopStore
	sessions   map[string][]byte
	identities map[string][32]byte
	preKeys    map[uint32]*keys.PreKey
}

func (m *memSignalStore) GetSession(_ context.Context, address string) ([]byte, error) {
	return m.sessions[address], nil
}

func (m *memSignalStore) HasSession(_ context.Context, address string) (bool, error) {
	_, ok := m.sessions[address]
	return ok, nil
}

func (m *memSignalStore) GetManySessions(_ context.Context, addresses []string) (map[string][]byte, error) {
	found := make(map[string][]byte, len(addresses))
	for _, address := range addresses {
		found[address] = m.sessions[address]
	}
	return found, nil
}

func (m *memSignalStore) PutSession(_ context.Context, address string, session []byte) error {
	m.sessions[address] = session
	return nil
}

func (m *memSignalStore) PutManySessions(_ context.Context, sessions map[string][]byte) error {
	maps.Copy(m.sessions, sessions)
	return nil
}

func (m *memSignalStore) DeleteSession(_ context.Context, address string) error {
	delete(m.sessions, address)
	return nil
}

func (m *memSignalStore) PutIdentity(_ context.Context, address string, key [32]byte) error {
	m.identities[address] = key
	return nil
}

func (m *memSignalStore) DeleteIdentity(_ context.Context, address string) error {
	delete(m.identities, address)
	return nil
}

func (m *memSignalStore) IsTrustedIdentity(_ context.Context, address string, key [32]byte) (bool, error) {
	stored, ok := m.identities[address]
	return !ok || stored == key, nil
}

func (m *memSignalStore) GetPreKey(_ context.Context, id uint32) (*keys.PreKey, error) {
	return m.preKeys[id], nil
}

func (m *memSignalStore) RemovePreKey(_ context.Context, id uint32) error {
	delete(m.preKeys, id)
	return nil
}

func newMemSignalDevice(jid types.JID, registrationID uint32) (*store.Device, *memSignalStore) {
	mem := &memSignalStore{
		NoopStore:  &store.NoopStore{},
		sessions:   map[string][]byte{},
		identities: map[string][32]byte{},
		preKeys:    map[uint32]*keys.PreKey{},
	}
	identityKey := keys.NewKeyPair()
	noop := &store.NoopStore{}
	device := &store.Device{
		Log:            waLog.Noop,
		NoiseKey:       keys.NewKeyPair(),
		IdentityKey:    identityKey,
		SignedPreKey:   identityKey.CreateSignedPreKey(1),
		RegistrationID: registrationID,
		ID:             &jid,
		Initialized:    true,
		Identities:     mem,
		Sessions:       mem,
		PreKeys:        mem,
		SenderKeys:     noop,
		AppStateKeys:   noop,
		AppState:       noop,
		Contacts:       noop,
		ChatSettings:   noop,
		MsgSecrets:     noop,
		PrivacyTokens:  noop,
		NCTSalt:        noop,
		EventBuffer:    noop,
		LIDs:           noop,
		Container:      noop,
	}
	return device, mem
}

// preKeyBundle publishes a fresh one-time prekey of the device, as the
// server would hand it to a sender starting a session.
func preKeyBundle(device *store.Device, mem *memSignalStore, preKeyID uint32) *prekey.Bundle {
	preKey := keys.NewPreKey(preKeyID)
	mem.preKeys[preKeyID] = preKey
	return prekey.NewBundle(device.RegistrationID, uint32(device.ID.Device),
		optional.NewOptionalUint32(preKeyID), device.SignedPreKey.KeyID,
		ecc.NewDjbECPublicKey(*preKey.Pub), ecc.NewDjbECPublicKey(*device.SignedPreKey.Pub),
		*device.SignedPreKey.Signature, identity.NewKey(ecc.NewDjbECPublicKey(*device.IdentityKey.Pub)))
}

// A contact device encrypting status with its status session must not
// disturb the chat session it shares with us: WhatsApp keeps the two apart
// (status_infra_1_1_session_split) and keeps using the chat one for chats.
func TestStatusSessionKeepsChatSessionIntact(t *testing.T) {
	ctx := context.Background()
	ownPN := types.JID{User: "5511900000001", Server: types.DefaultUserServer, Device: 7}
	ownLID := types.JID{User: "100000000001", Server: types.HiddenUserServer, Device: 7}
	sender := types.JID{User: "200000000002", Server: types.HiddenUserServer, Device: 2}

	companion, ours := newMemSignalDevice(ownPN, 1001)
	companion.LID = ownLID
	peer, _ := newMemSignalDevice(sender, 2002)

	cli := NewClient(companion, waLog.Noop)
	var delivered []string
	cli.AddEventHandler(func(evt any) {
		if msg, ok := evt.(*events.Message); ok {
			delivered = append(delivered, msg.Message.GetConversation())
		}
	})

	nextPreKey := uint32(1)
	send := func(status bool, text string) {
		t.Helper()
		peerCtx := ctx
		if status {
			peerCtx = store.WithStatusSession(ctx)
		}
		builder := session.NewBuilderFromSignal(peer, ownLID.SignalAddress(), pbSerializer)
		if has, err := peer.ContainsSession(peerCtx, ownLID.SignalAddress()); err != nil {
			t.Fatal(err)
		} else if !has {
			if err = builder.ProcessBundle(peerCtx, preKeyBundle(companion, ours, nextPreKey)); err != nil {
				t.Fatal(err)
			}
			nextPreKey++
		}
		plaintext, err := proto.Marshal(&waE2E.Message{Conversation: proto.String(text)})
		if err != nil {
			t.Fatal(err)
		}
		encrypted, err := session.NewCipher(builder, ownLID.SignalAddress()).Encrypt(peerCtx, padMessage(plaintext))
		if err != nil {
			t.Fatal(err)
		}
		encType := "msg"
		if encrypted.Type() == protocol.PREKEY_TYPE {
			encType = "pkmsg"
		}
		children := []waBinary.Node{{Tag: "enc", Attrs: waBinary.Attrs{"type": encType, "v": "2"}, Content: encrypted.Serialize()}}
		attrs := waBinary.Attrs{"id": fmt.Sprintf("3EB0%012d", len(delivered)), "from": sender, "t": "1765000000", "type": "text"}
		if status {
			attrs["from"], attrs["participant"] = types.StatusBroadcastJID, sender
			children = append(children, waBinary.Node{Tag: "meta", Attrs: waBinary.Attrs{"session_scope": "status"}})
		}
		cli.handleEncryptedMessage(ctx, &waBinary.Node{Tag: "message", Attrs: attrs, Content: children})
		if len(delivered) == 0 || delivered[len(delivered)-1] != text {
			t.Fatalf("%q was not decrypted, delivered so far: %q", text, delivered)
		}
	}

	chatAddress := sender.SignalAddress().String()
	statusAddress := store.StatusSessionAddress(chatAddress)

	send(false, "chat 1")
	chatSession := bytes.Clone(ours.sessions[chatAddress])
	if chatSession == nil {
		t.Fatal("chat session not stored")
	}

	send(true, "status 1")
	if !bytes.Equal(ours.sessions[chatAddress], chatSession) {
		t.Fatal("status prekey message replaced the chat session")
	}
	if ours.sessions[statusAddress] == nil {
		t.Fatalf("status session not stored under %s", statusAddress)
	}

	send(false, "chat 2")
	send(true, "status 2")
	send(false, "chat 3")

	// The visible symptom of a mixed-up session: the contact's device could
	// not read our next chat message ("no valid sessions") and had to ask for
	// a retry.
	reply, err := session.NewCipher(session.NewBuilderFromSignal(companion, sender.SignalAddress(), pbSerializer),
		sender.SignalAddress()).Encrypt(ctx, padMessage([]byte("reply")))
	if err != nil {
		t.Fatal(err)
	}
	replyMsg, err := protocol.NewSignalMessageFromBytes(reply.Serialize(), pbSerializer.SignalMessage)
	if err != nil {
		t.Fatal(err)
	}
	_, err = session.NewCipher(session.NewBuilderFromSignal(peer, ownLID.SignalAddress(), pbSerializer),
		ownLID.SignalAddress()).Decrypt(ctx, replyMsg)
	if err != nil {
		t.Fatalf("contact cannot read our chat reply: %v", err)
	}
}

func TestUsesStatusSession(t *testing.T) {
	group := types.NewJID("120363000000001", types.GroupServer)
	user := types.NewJID("200000000002", types.HiddenUserServer)
	tests := []struct {
		name          string
		chat          types.JID
		scope         string
		isGroupStatus bool
		tag           string
		want          bool
	}{
		{"personal status marked status", types.StatusBroadcastJID, "status", false, "message", true},
		{"personal status without marker", types.StatusBroadcastJID, "", false, "message", false},
		{"group status flagged in meta", group, "status", true, "message", true},
		{"group status stanza", group, "status", false, "status", true},
		{"group status without marker", group, "", true, "status", false},
		{"group message marked status", group, "status", false, "message", false},
		{"direct chat marked status", user, "status", false, "message", false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			info := &types.MessageInfo{
				MessageSource: types.MessageSource{Chat: test.chat},
				MsgMetaInfo:   types.MsgMetaInfo{SessionScope: test.scope, IsGroupStatus: test.isGroupStatus},
			}
			if got := usesStatusSession(info, test.tag); got != test.want {
				t.Fatalf("usesStatusSession = %t, want %t", got, test.want)
			}
		})
	}
}

func TestParseMsgMetaInfoStatusScope(t *testing.T) {
	cli := &Client{}
	meta, err := cli.parseMsgMetaInfo(waBinary.Node{Tag: "message", Content: []waBinary.Node{{
		Tag: "meta", Attrs: waBinary.Attrs{"session_scope": "status", "is_group_status": "true"},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	if meta.SessionScope != "status" || !meta.IsGroupStatus {
		t.Fatalf("meta not parsed: %+v", meta)
	}

	meta, err = cli.parseMsgMetaInfo(waBinary.Node{Tag: "message", Content: []waBinary.Node{{
		Tag: "meta", Attrs: waBinary.Attrs{"is_group_status": "yes"},
	}}})
	if err != nil {
		t.Fatalf("unexpected is_group_status value failed the parse: %v", err)
	}
	if meta.IsGroupStatus {
		t.Fatal("unexpected is_group_status value read as true")
	}
}

// An identity is shared by both scopes, so replacing it invalidates both
// sessions.
func TestClearUntrustedIdentityDropsBothScopes(t *testing.T) {
	sender := types.JID{User: "200000000002", Server: types.HiddenUserServer, Device: 2}
	device, mem := newMemSignalDevice(types.JID{User: "5511900000001", Server: types.DefaultUserServer, Device: 7}, 1001)
	address := sender.SignalAddress().String()
	mem.identities[address] = [32]byte{1}
	mem.sessions[address] = []byte("chat")
	mem.sessions[store.StatusSessionAddress(address)] = []byte("status")
	mem.sessions["300000000003_1:0"] = []byte("other contact")

	if err := NewClient(device, waLog.Noop).clearUntrustedIdentity(context.Background(), sender); err != nil {
		t.Fatal(err)
	}
	if len(mem.identities) != 0 {
		t.Fatalf("identity kept: %v", mem.identities)
	}
	if len(mem.sessions) != 1 || mem.sessions["300000000003_1:0"] == nil {
		t.Fatalf("sessions left: %v", slices.Collect(maps.Keys(mem.sessions)))
	}
}
