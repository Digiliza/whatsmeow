// Copyright (c) 2026 Digiliza
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package whatsmeow

import (
	"context"
	"maps"
	"slices"
	"strings"
	"testing"

	waBinary "go.mau.fi/whatsmeow/binary"
	"go.mau.fi/whatsmeow/store"
	"go.mau.fi/whatsmeow/types"
	waLog "go.mau.fi/whatsmeow/util/log"
)

// identityStore adds the prefix deletes of the SQL store ("user:%") to the
// in-memory Signal store.
type identityStore struct {
	*memSignalStore
}

func (s identityStore) DeleteAllIdentities(_ context.Context, user string) error {
	maps.DeleteFunc(s.identities, func(address string, _ [32]byte) bool { return strings.HasPrefix(address, user+":") })
	return nil
}

func (s identityStore) DeleteAllSessions(_ context.Context, user string) error {
	maps.DeleteFunc(s.sessions, func(address string, _ []byte) bool { return strings.HasPrefix(address, user+":") })
	return nil
}

type mappedLIDs struct {
	*store.NoopStore
	pn, lid types.JID
}

func (m mappedLIDs) GetLIDForPN(_ context.Context, pn types.JID) (types.JID, error) {
	if pn == m.pn {
		return m.lid, nil
	}
	return types.EmptyJID, nil
}

func (m mappedLIDs) GetPNForLID(_ context.Context, lid types.JID) (types.JID, error) {
	if lid == m.lid {
		return m.pn, nil
	}
	return types.EmptyJID, nil
}

func TestIdentityChangeClearsLIDAndMappedSessions(t *testing.T) {
	pn := types.NewJID("5511988887777", types.DefaultUserServer)
	lid := types.NewJID("200000000002", types.HiddenUserServer)
	for _, from := range []types.JID{lid, pn} {
		t.Run(from.Server, func(t *testing.T) {
			device, mem := newMemSignalDevice(types.JID{User: "5511900000001", Server: types.DefaultUserServer, Device: 7}, 1001)
			stores := identityStore{mem}
			device.Identities, device.Sessions = stores, stores
			device.LIDs = mappedLIDs{NoopStore: &store.NoopStore{}, pn: pn, lid: lid}
			for _, address := range []string{
				"200000000002_1:0", "200000000002_1:3", // LID devices
				"200000000002_1:0" + store.StatusSessionSuffix,
				"200000000002_129:99", // hosted LID device
				"5511988887777:0",     // not yet migrated to the LID
				"5511988887777_128:99",
			} {
				mem.sessions[address] = []byte("stale")
				mem.identities[address] = [32]byte{1}
			}
			others := []string{"300000000003_1:0", "5511977776666:0", "2000000000021_1:0"}
			for _, address := range others {
				mem.sessions[address] = []byte("keep")
				mem.identities[address] = [32]byte{2}
			}

			cli := NewClient(device, waLog.Noop)
			cli.handleEncryptNotification(context.Background(), &waBinary.Node{
				Tag:     "notification",
				Attrs:   waBinary.Attrs{"from": from, "type": "encrypt", "t": "1765000000", "id": "1"},
				Content: []waBinary.Node{{Tag: "identity"}},
			})

			if got := slices.Sorted(maps.Keys(mem.sessions)); !slices.Equal(got, slices.Sorted(slices.Values(others))) {
				t.Fatalf("sessions left: %v", got)
			}
			if got := slices.Sorted(maps.Keys(mem.identities)); !slices.Equal(got, slices.Sorted(slices.Values(others))) {
				t.Fatalf("identities left: %v", got)
			}
		})
	}
}
