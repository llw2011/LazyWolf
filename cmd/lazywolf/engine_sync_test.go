package main

import (
	"errors"
	"testing"
)

type fakeSyncEngine struct {
	err    error
	closed int
}

func (e *fakeSyncEngine) Sync() error  { return e.err }
func (e *fakeSyncEngine) Close() error { e.closed++; return nil }

func TestSyncFailureClosesOnlyWhenStateUncertain(t *testing.T) {
	for _, tc := range []struct {
		name      string
		syncErr   error
		uncertain bool
		wantClose int
	}{
		{"healthy", nil, false, 0},
		{"uncertain sync succeeds", nil, true, 0},
		{"ordinary sync error", errors.New("sync"), false, 0},
		{"uncertain sync error", errors.New("sync"), true, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			eng := &fakeSyncEngine{err: tc.syncErr}
			syncAfterStoreChange(eng, func() bool { return tc.uncertain }, func(string, ...any) {})
			if eng.closed != tc.wantClose {
				t.Fatalf("Close called %d times, want %d", eng.closed, tc.wantClose)
			}
		})
	}
}
