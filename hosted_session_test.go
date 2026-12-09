// Copyright (c) 2026 Digiliza
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package whatsmeow

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"go.mau.fi/libsignal/protocol"
	"go.mau.fi/libsignal/session"
	"google.golang.org/protobuf/proto"

	waBinary "go.mau.fi/whatsmeow/binary"
	"go.mau.fi/whatsmeow/proto/waE2E"
	"go.mau.fi/whatsmeow/store"
	"go.mau.fi/whatsmeow/types"
	"go.mau.fi/whatsmeow/types/events"
	waLog "go.mau.fi/whatsmeow/util/log"
)

var (
	hostedTestOwnPN  = types.JID{User: "5511900000001", Server: types.DefaultUserServer, Device: 7}
	hostedTestOwnLID = types.JID{User: "100000000001", Server: types.HiddenUserServer, Device: 7}
	hostedTestPN     = types.NewJID("5511955554444", types.DefaultUserServer)
	hostedTestLID    = types.NewJID("300000000003", types.HiddenUserServer)
	// The business's Cloud API device, as the device list and its stanzas name it.
	hostedTestDevicePN  = types.JID{User: hostedTestPN.User, Server: types.HostedServer, Device: 99}
	hostedTestDeviceLID = types.JID{User: hostedTestLID.User, Server: types.HostedLIDServer, Device: 99}
	// A regular device 99 of the same account, which must not share the address.
	hostedTestRegularLID = types.JID{User: hostedTestLID.User, Server: types.HiddenUserServer, Device: 99}
)

// migratingStore adds the PN to LID move of the SQL store to the in-memory
// Signal store: sessions and identities under "pn:" move to "lid:".
type migratingStore struct {
	*memSignalStore
	migrations []string
}

func (s *migratingStore) MigratePNToLID(_ context.Context, pn, lid types.JID) error {
	from, to := pn.SignalAddressUser()+":", lid.SignalAddressUser()+":"
	s.migrations = append(s.migrations, pn.SignalAddressUser()+">"+lid.SignalAddressUser())
	for address, session := range maps.Clone(s.sessions) {
		if strings.HasPrefix(address, from) {
			s.sessions[to+strings.TrimPrefix(address, from)] = session
			delete(s.sessions, address)
		}
	}
	for address, key := range maps.Clone(s.identities) {
		if strings.HasPrefix(address, from) {
			s.identities[to+strings.TrimPrefix(address, from)] = key
			delete(s.identities, address)
		}
	}
	return nil
}

// signalTestPeer is a contact device talking to the companion over a real
// Signal session.
type signalTestPeer struct {
	t         *testing.T
	jid       types.JID
	device    *store.Device
	companion *store.Device
	ours      *memSignalStore
	preKeyID  uint32
}

func newSignalTestPeer(t *testing.T, jid types.JID, companion *store.Device, ours *memSignalStore) *signalTestPeer {
	device, _ := newMemSignalDevice(jid, 3003)
	return &signalTestPeer{t: t, jid: jid, device: device, companion: companion, ours: ours, preKeyID: 100}
}

func (p *signalTestPeer) cipher() (*session.Builder, *session.Cipher) {
	address := p.companion.GetLID().SignalAddress()
	builder := session.NewBuilderFromSignal(p.device, address, pbSerializer)
	return builder, session.NewCipher(builder, address)
}

// encrypt returns an enc node from the peer, starting the session with a
// fresh prekey of the companion if there is none yet.
func (p *signalTestPeer) encrypt(text string) waBinary.Node {
	p.t.Helper()
	ctx := context.Background()
	builder, cipher := p.cipher()
	if has, err := p.device.ContainsSession(ctx, p.companion.GetLID().SignalAddress()); err != nil {
		p.t.Fatal(err)
	} else if !has {
		p.preKeyID++
		if err = builder.ProcessBundle(ctx, preKeyBundle(p.companion, p.ours, p.preKeyID)); err != nil {
			p.t.Fatal(err)
		}
	}
	plaintext, err := proto.Marshal(&waE2E.Message{Conversation: proto.String(text)})
	if err != nil {
		p.t.Fatal(err)
	}
	encrypted, err := cipher.Encrypt(ctx, padMessage(plaintext))
	if err != nil {
		p.t.Fatal(err)
	}
	encType := "msg"
	if encrypted.Type() == protocol.PREKEY_TYPE {
		encType = "pkmsg"
	}
	return waBinary.Node{Tag: "enc", Attrs: waBinary.Attrs{"type": encType, "v": "2"}, Content: encrypted.Serialize()}
}

// decrypt reads an enc node the companion sent to the peer.
func (p *signalTestPeer) decrypt(enc waBinary.Node) (string, error) {
	if enc.Attrs["type"] != "msg" {
		return "", fmt.Errorf("enc type is %v, want msg on the existing session", enc.Attrs["type"])
	}
	msg, err := protocol.NewSignalMessageFromBytes(enc.Content.([]byte), pbSerializer.SignalMessage)
	if err != nil {
		return "", err
	}
	_, cipher := p.cipher()
	padded, err := cipher.Decrypt(context.Background(), msg)
	if err != nil {
		return "", err
	}
	plaintext, err := unpadMessage(padded, 2)
	if err != nil {
		return "", err
	}
	var parsed waE2E.Message
	if err = proto.Unmarshal(plaintext, &parsed); err != nil {
		return "", err
	}
	return parsed.GetConversation(), nil
}

type hostedTestClient struct {
	*Client
	sessions  *migratingStore
	delivered []string
}

func newHostedTestClient(t *testing.T, lids store.LIDStore) *hostedTestClient {
	companion, mem := newMemSignalDevice(hostedTestOwnPN, 1001)
	companion.LID = hostedTestOwnLID
	sessions := &migratingStore{memSignalStore: mem}
	companion.Sessions = sessions
	companion.LIDs = lids
	tc := &hostedTestClient{Client: NewClient(companion, waLog.Noop), sessions: sessions}
	tc.AddEventHandler(func(evt any) {
		switch e := evt.(type) {
		case *events.Message:
			tc.delivered = append(tc.delivered, e.Message.GetConversation())
		case *events.UndecryptableMessage:
			t.Errorf("message %s from %s was undecryptable", e.Info.ID, e.Info.Sender)
		}
	})
	return tc
}

func (tc *hostedTestClient) receive(t *testing.T, attrs waBinary.Attrs, enc waBinary.Node, text string) {
	t.Helper()
	attrs["id"] = fmt.Sprintf("3EB0%012d", len(tc.delivered))
	attrs["t"], attrs["type"] = "1765000000", "text"
	tc.handleEncryptedMessage(context.Background(), &waBinary.Node{Tag: "message", Attrs: attrs, Content: []waBinary.Node{enc}})
	if len(tc.delivered) == 0 || tc.delivered[len(tc.delivered)-1] != text {
		t.Fatalf("%q was not decrypted, delivered so far: %q", text, tc.delivered)
	}
}

// reply encrypts a chat message to one device through the send fanout.
func (tc *hostedTestClient) reply(t *testing.T, device types.JID, text string) waBinary.Node {
	t.Helper()
	plaintext, err := proto.Marshal(&waE2E.Message{Conversation: proto.String(text)})
	if err != nil {
		t.Fatal(err)
	}
	nodes, _, err := tc.encryptMessageForDevices(context.Background(), []types.JID{device}, "3EB0REPLY", plaintext, nil, waBinary.Attrs{})
	if err != nil {
		t.Fatal(err)
	}
	if len(nodes) != 1 {
		t.Fatalf("reply to %s was not encrypted: no session at the address we send to", device)
	}
	if to := nodes[0].AttrGetter().JID("jid"); to != device {
		t.Fatalf("reply addressed to %s, want %s", to, device)
	}
	return nodes[0].GetChildByTag("enc")
}

func (tc *hostedTestClient) addresses() []string {
	return slices.Sorted(maps.Keys(tc.sessions.sessions))
}

// A message from a hosted device must land on the session our replies use.
// Before, the receive side used the regular address (<lid>_1:99) and the send
// side the hosted one (<lid>_129:99): the reply found no session, and every
// exchange with a Cloud API coexistence account went through a new prekey
// message and a retry.
func TestHostedDeviceSessionMatchesSendAddress(t *testing.T) {
	tc := newHostedTestClient(t, mappedLIDs{NoopStore: &store.NoopStore{}, pn: hostedTestPN, lid: hostedTestLID})
	hosted := newSignalTestPeer(t, hostedTestDeviceLID, tc.Store, tc.sessions.memSignalStore)
	regular := newSignalTestPeer(t, hostedTestRegularLID, tc.Store, tc.sessions.memSignalStore)

	tc.receive(t, waBinary.Attrs{"from": hostedTestDeviceLID}, hosted.encrypt("hosted 1"), "hosted 1")
	tc.receive(t, waBinary.Attrs{"from": hostedTestRegularLID}, regular.encrypt("regular 1"), "regular 1")
	hostedAddress := hostedTestDeviceLID.SignalAddress().String()
	want := slices.Sorted(slices.Values([]string{hostedTestRegularLID.SignalAddress().String(), hostedAddress}))
	if got := tc.addresses(); !slices.Equal(got, want) {
		t.Fatalf("session addresses = %v, want %v", got, want)
	}

	// Device lists name the hosted device by LID or by phone number.
	for _, device := range []types.JID{hostedTestDeviceLID, hostedTestDevicePN} {
		if text, err := hosted.decrypt(tc.reply(t, device, "reply")); err != nil || text != "reply" {
			t.Fatalf("hosted device read %q, %v from our reply to %s", text, err, device)
		}
	}
	tc.receive(t, waBinary.Attrs{"from": hostedTestDeviceLID}, hosted.encrypt("hosted 2"), "hosted 2")
	tc.receive(t, waBinary.Attrs{"from": hostedTestRegularLID}, regular.encrypt("regular 2"), "regular 2")

	// A retry receipt from the hosted device is answered on its session,
	// without fetching prekeys. The test client has no socket, so the answer
	// stops at the send, after the encryption.
	retried := &waE2E.Message{Conversation: proto.String("retried")}
	if err := tc.addRecentMessage(context.Background(), hostedTestLID, "3EB0OUT", retried, nil); err != nil {
		t.Fatal(err)
	}
	retryNode := &waBinary.Node{
		Tag:   "receipt",
		Attrs: waBinary.Attrs{"from": hostedTestDeviceLID, "id": "3EB0OUT", "t": "1765000100", "type": "retry"},
		Content: []waBinary.Node{
			{Tag: "retry", Attrs: waBinary.Attrs{"count": "1", "id": "3EB0OUT", "t": "1765000050", "v": "1"}},
		},
	}
	receipt, _, err := tc.parseReceipt(retryNode)
	if err != nil {
		t.Fatal(err)
	}
	before := bytes.Clone(tc.sessions.sessions[hostedAddress])
	err = tc.handleRetryReceipt(context.Background(), receipt, retryNode)
	if !errors.Is(err, ErrNotConnected) || !strings.HasPrefix(err.Error(), "failed to send retry message") {
		t.Fatalf("retry stopped before the send: %v", err)
	}
	if bytes.Equal(before, tc.sessions.sessions[hostedAddress]) {
		t.Fatal("retry was not encrypted on the hosted session")
	}
	if got := tc.addresses(); !slices.Equal(got, want) {
		t.Fatalf("session addresses after the retry = %v, want %v", got, want)
	}
}

// A hosted device known only by phone number keeps its session under
// <pn>_128:99, and the session moves to <lid>_129:99 once the LID is known.
func TestHostedPNSessionMovesToLID(t *testing.T) {
	lids := &switchableLIDs{LIDStore: &store.NoopStore{}}
	tc := newHostedTestClient(t, lids)
	hosted := newSignalTestPeer(t, hostedTestDevicePN, tc.Store, tc.sessions.memSignalStore)

	tc.receive(t, waBinary.Attrs{"from": hostedTestDevicePN}, hosted.encrypt("hosted 1"), "hosted 1")
	if got, want := tc.addresses(), []string{hostedTestDevicePN.SignalAddress().String()}; !slices.Equal(got, want) {
		t.Fatalf("session addresses = %v, want %v", got, want)
	}

	lids.LIDStore = mappedLIDs{NoopStore: &store.NoopStore{}, pn: hostedTestPN, lid: hostedTestLID}
	if text, err := hosted.decrypt(tc.reply(t, hostedTestDevicePN, "reply")); err != nil || text != "reply" {
		t.Fatalf("hosted device read %q, %v from our reply", text, err)
	}
	if got, want := tc.addresses(), []string{hostedTestDeviceLID.SignalAddress().String()}; !slices.Equal(got, want) {
		t.Fatalf("session addresses after the LID = %v, want %v", got, want)
	}
	if want := hostedTestDevicePN.SignalAddressUser() + ">" + hostedTestDeviceLID.SignalAddressUser(); !slices.Contains(tc.sessions.migrations, want) {
		t.Fatalf("migrations = %v, want %s", tc.sessions.migrations, want)
	}

	// The stanza still names the phone number, with the LID beside it.
	tc.receive(t, waBinary.Attrs{"from": hostedTestDevicePN, "sender_lid": hostedTestLID}, hosted.encrypt("hosted 2"), "hosted 2")
}

type switchableLIDs struct {
	store.LIDStore
}

func TestHostedSender(t *testing.T) {
	group := types.NewJID("120363000000000001", types.GroupServer)
	for _, tc := range []struct {
		attrs waBinary.Attrs
		want  types.JID
		ok    bool
	}{
		{waBinary.Attrs{"from": hostedTestDeviceLID}, hostedTestDeviceLID, true},
		{waBinary.Attrs{"from": hostedTestDevicePN}, hostedTestDevicePN, true},
		{waBinary.Attrs{"from": group, "participant": hostedTestDeviceLID}, hostedTestDeviceLID, true},
		{waBinary.Attrs{"from": hostedTestRegularLID}, hostedTestRegularLID, false},
		{waBinary.Attrs{"from": group, "participant": hostedTestRegularLID}, hostedTestRegularLID, false},
	} {
		got, ok := hostedSender(&waBinary.Node{Tag: "message", Attrs: tc.attrs})
		if got != tc.want || ok != tc.ok {
			t.Errorf("hostedSender(%v) = %s, %v; want %s, %v", tc.attrs, got, ok, tc.want, tc.ok)
		}
	}
}

func TestHostedSessionJID(t *testing.T) {
	ctx := context.Background()
	withLID := newHostedTestClient(t, mappedLIDs{NoopStore: &store.NoopStore{}, pn: hostedTestPN, lid: hostedTestLID})
	withoutLID := newHostedTestClient(t, &store.NoopStore{})
	if got := withLID.hostedSessionJID(ctx, hostedTestDevicePN); got != hostedTestDeviceLID {
		t.Errorf("hosted PN with a known LID = %s, want %s", got, hostedTestDeviceLID)
	}
	if got := withLID.hostedSessionJID(ctx, hostedTestDeviceLID); got != hostedTestDeviceLID {
		t.Errorf("hosted LID = %s, want it unchanged", got)
	}
	if got := withoutLID.hostedSessionJID(ctx, hostedTestDevicePN); got != hostedTestDevicePN {
		t.Errorf("hosted PN without a LID = %s, want it unchanged", got)
	}
	// The hosted addresses never match a regular device with the same number.
	regularPN := types.JID{User: hostedTestPN.User, Server: types.DefaultUserServer, Device: 99}
	for _, hosted := range []types.JID{hostedTestDevicePN, hostedTestDeviceLID} {
		for _, regular := range []types.JID{regularPN, hostedTestRegularLID} {
			if hosted.SignalAddress().String() == regular.SignalAddress().String() {
				t.Errorf("%s and %s share the Signal address %s", hosted, regular, hosted.SignalAddress())
			}
		}
	}
}
