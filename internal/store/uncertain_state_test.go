package store

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func failAfterStateReplacement(t *testing.T) {
	t.Helper()
	old := afterStateWrite
	afterStateWrite = func() error { return errCrash }
	t.Cleanup(func() { afterStateWrite = old })
}

func diskState(t *testing.T, dir string) State {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, FileName))
	if err != nil {
		t.Fatal(err)
	}
	st, _, err := decode(b)
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func TestSecretsFirstStateReplacementErrorCanLeaveNewDeviceOnDisk(t *testing.T) {
	s, dir := open(t)
	failAfterStateReplacement(t)
	_, err := s.AddDevice("isolated-candidate")
	var uncertain *SecretsWriteUncertainError
	var committed *CommittedError
	if !errors.Is(err, errCrash) || !errors.As(err, &uncertain) || errors.As(err, &committed) {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(s.Devices()) != 0 {
		t.Fatal("state was unexpectedly published in memory")
	}
	st := diskState(t, dir)
	if len(st.Devices) != 1 || st.Devices[0].Name != "isolated-candidate" {
		t.Fatal("state replacement was not preserved on disk")
	}
	afterStateWrite = func() error { return nil }
	s.Close()
	r, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	devs := r.Devices()
	if len(devs) != 1 || devs[0].Name != "isolated-candidate" {
		t.Fatal("device was not recovered on reopen")
	}
	psk, err := r.DevicePSK(devs[0].ID)
	if err != nil {
		t.Fatal("matching secret not recovered")
	}
	psk.Zero()
}

func TestSubsequentMutationCannotOverwriteUncertainDiskState(t *testing.T) {
	s, dir := open(t)
	failAfterStateReplacement(t)
	_, err := s.AddDevice("isolated-candidate")
	var uncertain *SecretsWriteUncertainError
	if !errors.As(err, &uncertain) || len(diskState(t, dir).Devices) != 1 || len(s.Devices()) != 0 {
		t.Fatal("expected disk and memory to diverge")
	}
	afterStateWrite = func() error { return nil }
	if err := s.UpdateSettings(s.Settings()); !errors.Is(err, ErrStateQuarantined) {
		t.Fatalf("write not refused: %v", err)
	}
	if len(diskState(t, dir).Devices) != 1 {
		t.Fatal("disk state overwritten")
	}
	s.Close()
	r, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if len(r.Devices()) != 1 || r.StateUncertain() {
		t.Fatal("reopen did not recover disk state")
	}
}

func TestStateFirstReplacementErrorCanLeaveRevocationUnpublished(t *testing.T) {
	s, dir := open(t)
	d := mustDevice(t, s, "isolated-active", true)
	changes := 0
	s.OnChange(func() { changes++ })
	failAfterStateReplacement(t)
	err := s.RevokeDevice(d.ID)
	if !errors.Is(err, errCrash) {
		t.Fatalf("expected injected write error: %v", err)
	}
	var committed *CommittedError
	var uncertain *SecretsWriteUncertainError
	if errors.As(err, &committed) || errors.As(err, &uncertain) {
		t.Fatal("state-first error unexpectedly classified")
	}
	if got, _ := s.Device(d.ID); got.Status != StatusActive || changes != 1 || !s.StateUncertain() {
		t.Fatal("quarantine not published")
	}
	var stateErr *StateWriteUncertainError
	if !errors.As(err, &stateErr) {
		t.Fatal("missing state uncertainty error")
	}
	view := s.EngineView()
	defer view.Wipe()
	if len(view.Devices) != 0 || len(view.Grants) != 0 || len(view.PSKs) != 0 || view.Settings != s.Settings() {
		t.Fatal("engine view is not fail closed")
	}
	if _, err := s.DevicePSK(d.ID); !errors.Is(err, ErrStateQuarantined) {
		t.Fatal("secret still accessible")
	}
	st := diskState(t, dir)
	if len(st.Devices) != 1 || st.Devices[0].Status != StatusRevoked {
		t.Fatal("revocation was not written to disk")
	}
	afterStateWrite = func() error { return nil }
	s.Close()
	r, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if got, _ := r.Device(d.ID); got.Status != StatusRevoked {
		t.Fatal("reopen lost the disk revocation")
	}
	if _, err := r.DevicePSK(d.ID); err == nil {
		t.Fatal("revoked secret remained usable after reopen")
	}
}

func TestQuarantineBlocksClaimsCatalogAndConcurrentMutations(t *testing.T) {
	s, dir, _ := claimStore(t)
	d := mustDevice(t, s, "pending", false)
	tok := token(t)
	c, err := s.CreateClaim(d.ID, ClaimLink, HashClaimToken(tok), "")
	if err != nil {
		t.Fatal(err)
	}
	active := mustDevice(t, s, "active", true)
	credential := catalogToken(t, s, active.ID)
	failAfterStateReplacement(t)
	delivery, err := s.ConsumeLinkClaim(HashClaimToken(tok), randKey(t), "")
	delivery.PSK.Zero()
	var uncertain *StateWriteUncertainError
	if !errors.As(err, &uncertain) || !s.StateUncertain() {
		t.Fatalf("claim not quarantined: %v", err)
	}
	if _, err := s.LinkClaim(HashClaimToken(tok)); !errors.Is(err, ErrStateQuarantined) {
		t.Fatal("link remained usable")
	}
	if _, err := s.DeviceCatalog(active.ID, credential); !errors.Is(err, ErrCatalogUnauthorized) {
		t.Fatal("catalog remained usable")
	}
	afterStateWrite = func() error { return nil }
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if e := s.UpdateSettings(s.Settings()); !errors.Is(e, ErrStateQuarantined) {
				t.Errorf("write allowed: %v", e)
			}
			if _, e := s.ConsumeLinkClaim(HashClaimToken(tok), randKey(t), ""); !errors.Is(e, ErrStateQuarantined) {
				t.Errorf("claim allowed: %v", e)
			}
		}()
	}
	wg.Wait()
	s.Close()
	r, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if r.StateUncertain() {
		t.Fatal("quarantine persisted")
	}
	got, err := r.LinkClaim(HashClaimToken(tok))
	if err != nil || got.ID != c.ID || got.UsedAt == nil {
		t.Fatal("disk claim not consumed")
	}
}

func TestQuarantineCallbackCompletesBeforeWriteReturns(t *testing.T) {
	s, _ := open(t)
	d := mustDevice(t, s, "active", true)
	entered, release, done := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	s.OnChange(func() { close(entered); <-release })
	failAfterStateReplacement(t)
	go func() { done <- s.RevokeDevice(d.ID) }()
	<-entered
	if !s.StateUncertain() {
		t.Fatal("quarantine not set before callback")
	}
	if err := s.UpdateSettings(s.Settings()); !errors.Is(err, ErrStateQuarantined) {
		t.Fatalf("write during callback: %v", err)
	}
	select {
	case <-done:
		t.Fatal("mutation returned before callback completed")
	default:
	}
	close(release)
	var uncertain *StateWriteUncertainError
	if err := <-done; !errors.As(err, &uncertain) {
		t.Fatalf("bad result: %v", err)
	}
}

func TestStateFailureBeforeReplacementDoesNotQuarantine(t *testing.T) {
	s, dir := open(t)
	d := mustDevice(t, s, "active", true)
	path := filepath.Join(dir, FileName)
	if err := os.Rename(path, path+".fixture"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	err := s.RevokeDevice(d.ID)
	var uncertain *StateWriteUncertainError
	if err == nil || errors.As(err, &uncertain) || s.StateUncertain() {
		t.Fatalf("pre-replacement failure quarantined: %v", err)
	}
	view := s.EngineView()
	defer view.Wipe()
	if len(view.Devices) != 1 || len(view.PSKs) != 1 {
		t.Fatal("ordinary failure altered engine view")
	}
}
