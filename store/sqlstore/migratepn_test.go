// Copyright (c) 2026 Digiliza
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package sqlstore

import (
	"context"
	"errors"
	"testing"

	"github.com/DATA-DOG/go-sqlmock"
	"go.mau.fi/util/dbutil"

	"go.mau.fi/whatsmeow/types"
	waLog "go.mau.fi/whatsmeow/util/log"
)

func newMockStore(t *testing.T) (*SQLStore, sqlmock.Sqlmock) {
	t.Helper()
	db, mock, err := sqlmock.New(sqlmock.QueryMatcherOption(sqlmock.QueryMatcherRegexp))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	wrapped, err := dbutil.NewWithDB(db, "postgres")
	if err != nil {
		t.Fatal(err)
	}
	container := &Container{db: newSchemaStoreDB(wrapped, "session_test"), log: waLog.Noop}
	return NewSQLStore(container, types.NewJID("1234", types.DefaultUserServer)), mock
}

// expectMigration queues the six statements MigratePNToLID runs inside its
// transaction, failing the first one when failWith is non-nil.
func expectMigration(mock sqlmock.Sqlmock, failWith error) {
	mock.ExpectBegin()
	if failWith != nil {
		mock.ExpectExec("whatsmeow_sessions").WillReturnError(failWith)
		mock.ExpectRollback()
		return
	}
	for _, table := range []string{
		"whatsmeow_sessions", "whatsmeow_sessions",
		"whatsmeow_identity_keys", "whatsmeow_identity_keys",
		"whatsmeow_sender_keys", "whatsmeow_sender_keys",
	} {
		mock.ExpectExec(table).WillReturnResult(sqlmock.NewResult(0, 1))
	}
	mock.ExpectCommit()
}

// A failed migration must not be remembered as done. The cache entry is
// claimed before the transaction so concurrent calls don't duplicate the
// work, and it used to be left behind on failure — which silently stranded
// that contact's Signal sessions on the PN address until the process
// restarted, since every later attempt returned early.
func TestMigratePNToLIDRetriesAfterFailure(t *testing.T) {
	store, mock := newMockStore(t)
	ctx := context.Background()
	pn := types.NewJID("5511999999999", types.DefaultUserServer)
	lid := types.NewJID("112233445566778", types.HiddenUserServer)

	failure := errors.New("deadlock detected")
	expectMigration(mock, failure)
	if err := store.MigratePNToLID(ctx, pn, lid); !errors.Is(err, failure) {
		t.Fatalf("expected the transaction error, got %v", err)
	}
	if store.migratedPNSessionsCache.Has(pn.SignalAddressUser()) {
		t.Fatal("failed migration was cached as done, so it would never be retried")
	}

	// Second attempt: same PN, this time the transaction commits.
	expectMigration(mock, nil)
	if err := store.MigratePNToLID(ctx, pn, lid); err != nil {
		t.Fatalf("retry failed: %v", err)
	}
	if !store.migratedPNSessionsCache.Has(pn.SignalAddressUser()) {
		t.Fatal("successful migration was not cached")
	}

	// Third attempt is a no-op: any DB call here fails the expectations.
	if err := store.MigratePNToLID(ctx, pn, lid); err != nil {
		t.Fatalf("third call should be a no-op, got %v", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}
