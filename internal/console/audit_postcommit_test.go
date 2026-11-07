package console

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"lazywolf/internal/audit"
	"lazywolf/internal/store"
)

// Make only the next secrets write fail; state.json remains writable. This
// uses a new test-only store directory, never a real service or credentials.
func blockTestSecretsWrite(t *testing.T, ts *tsrv) {
	t.Helper()
	blockTestStoreFile(t, ts, store.SecretsFile)
}

func blockTestStoreFile(t *testing.T, ts *tsrv, filename string) {
	t.Helper()
	name := filepath.Join(ts.dir, filename)
	if err := os.Rename(name, name+".test-original"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(name, 0700); err != nil {
		t.Fatal(err)
	}
}

func TestAuditDeviceCreateSecretsWriteUncertain(t *testing.T) {
	for _, filename := range []string{store.SecretsFile, store.FileName} {
		t.Run(filename, func(t *testing.T) {
			var events []audit.AuditEvent
			ts := newTS(t, true, func(c *Config) { c.Audit = func(e audit.AuditEvent) { events = append(events, e) } })
			ts.login()
			blockTestStoreFile(t, ts, filename)
			w := ts.req(http.MethodPost, "/api/devices", map[string]string{"name": "isolated-secret-name"})
			want(t, w, http.StatusInternalServerError, "write_uncertain")
			if !strings.Contains(w.Body.String(), "outcome is uncertain") {
				t.Fatal("uncertainty was not communicated")
			}
			if !strings.Contains(w.Body.String(), "stop making changes") || !strings.Contains(w.Body.String(), "do not retry") || strings.Contains(w.Body.String(), "refresh") {
				t.Fatal("uncertain result did not instruct the user to stop and inspect")
			}
			if len(ts.st.Devices()) != 0 {
				t.Fatal("failed mutation unexpectedly published in memory")
			}
			e := events[len(events)-1]
			if e.Action != audit.ActionDeviceCreate || e.Outcome != audit.OutcomeUncertain || e.PostCommitError {
				t.Fatalf("incorrect uncertain event: %+v", e)
			}
			b, err := json.Marshal(e)
			if err != nil || strings.Contains(string(b), "isolated-secret-name") || strings.Contains(string(b), "secrets.dpapi") {
				t.Fatal("sensitive data in audit event")
			}
			if strings.Contains(w.Body.String(), "isolated-secret-name") || strings.Contains(w.Body.String(), "secrets.dpapi") {
				t.Fatal("sensitive error details in response")
			}
		})
	}
}

func assertPostCommit(t *testing.T, e audit.AuditEvent, action audit.Action, dev, svc, claim string) {
	t.Helper()
	if e.Action != action || e.Outcome != audit.OutcomeSuccess || !e.PostCommitError || e.DeviceID != dev || e.ServiceID != svc || e.ClaimID != claim {
		t.Fatalf("misreported post-commit event: %+v", e)
	}
	b, err := json.Marshal(e)
	if err != nil || strings.Contains(string(b), "test-original") || strings.Contains(string(b), "secrets.dpapi") {
		t.Fatal("error detail leaked to audit")
	}
}

func TestAuditRevokeDeleteAndServiceAfterPostCommitFailure(t *testing.T) {
	var events []audit.AuditEvent
	ts := newTS(t, true, func(c *Config) { c.Audit = func(e audit.AuditEvent) { events = append(events, e) } })
	ts.login()
	d, err := ts.st.AddDevice("isolated")
	if err != nil {
		t.Fatal(err)
	}
	blockTestSecretsWrite(t, ts)
	w := ts.req(http.MethodPost, "/api/devices/"+d.ID+"/revoke", nil)
	want(t, w, http.StatusInternalServerError, "post_commit_error")
	if !strings.Contains(w.Body.String(), "operation took effect") {
		t.Fatal("user was not told the change took effect")
	}
	if got, _ := ts.st.Device(d.ID); got.Status != store.StatusRevoked {
		t.Fatal("revoke did not publish")
	}
	assertPostCommit(t, events[len(events)-1], audit.ActionDeviceRevoke, d.ID, "", "")

	w = ts.req(http.MethodDelete, "/api/devices/"+d.ID, nil)
	want(t, w, http.StatusInternalServerError, "post_commit_error")
	if _, err := ts.st.Device(d.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("delete did not publish")
	}
	assertPostCommit(t, events[len(events)-1], audit.ActionDeviceDelete, d.ID, "", "")

	w = ts.req(http.MethodPost, "/api/services", map[string]any{"name": "isolated-service", "port": 22, "proto": "tcp", "target_host": "127.0.0.1", "target_port": 22})
	want(t, w, http.StatusInternalServerError, "post_commit_error")
	services := ts.st.Services()
	if len(services) != 1 {
		t.Fatalf("service was not committed: %d", len(services))
	}
	assertPostCommit(t, events[len(events)-1], audit.ActionServiceCreate, "", services[0].ID, "")
}

func TestAuditClaimDeliveryAfterPostCommitFailure(t *testing.T) {
	var events []audit.AuditEvent
	ts, d := claimTS(t, func(c *Config) { c.Audit = func(e audit.AuditEvent) { events = append(events, e) } })
	claim := ts.openClaim(d.ID, "link")
	other, err := ts.st.AddDevice("isolated-other")
	if err != nil {
		t.Fatal(err)
	}
	blockTestSecretsWrite(t, ts)
	if err := ts.st.RevokeDevice(other.ID); err == nil {
		t.Fatal("expected injected secrets failure")
	}
	priv, pub := newPub(t)
	defer priv.Zero()
	w := ts.clientKeyReq(claim.Path, keyForm(pub.String()))
	want(t, w, http.StatusInternalServerError, "claim_uncertain")
	if got, _ := ts.st.Device(d.ID); got.Status != store.StatusActive {
		t.Fatal("claim did not publish")
	}
	c, err := ts.st.Claim(claim.ID)
	if err != nil || c.Status(ts.clk.now()) != store.ClaimUsed {
		t.Fatal("claim was not consumed")
	}
	assertPostCommit(t, events[len(events)-1], audit.ActionClaimDeliver, d.ID, "", claim.ID)
	encoded, _ := json.Marshal(events)
	for _, secret := range []string{strings.TrimPrefix(claim.Path, claimPrefix), pub.String(), string(priv.AppendBase64(nil))} {
		if strings.Contains(string(encoded), secret) {
			t.Fatal("token or key leaked to audit")
		}
	}
}

func TestAuditClaimCreationAfterPostCommitFailure(t *testing.T) {
	var events []audit.AuditEvent
	ts, d := claimTS(t, func(c *Config) { c.Audit = func(e audit.AuditEvent) { events = append(events, e) } })
	other, err := ts.st.AddDevice("isolated-other")
	if err != nil {
		t.Fatal(err)
	}
	blockTestSecretsWrite(t, ts)
	if err := ts.st.RevokeDevice(other.ID); err == nil {
		t.Fatal("expected injected secrets failure")
	}
	w := ts.req(http.MethodPost, "/api/devices/"+d.ID+"/claims", map[string]string{"kind": "link"})
	want(t, w, http.StatusInternalServerError, "claim_creation_post_commit_error")
	claims := ts.st.Claims()
	if len(claims) != 1 || claims[0].DeviceID != d.ID {
		t.Fatal("claim not committed")
	}
	assertPostCommit(t, events[len(events)-1], audit.ActionClaimCreate, d.ID, "", claims[0].ID)
	if strings.Contains(w.Body.String(), "claim/") || strings.Contains(w.Body.String(), claims[0].TokenHash) {
		t.Fatal("token or hash leaked")
	}
}

func TestAuditBrowserAndQRDeliveryAfterPostCommitFailure(t *testing.T) {
	for _, mode := range []string{"link", "qr"} {
		t.Run(mode, func(t *testing.T) {
			var events []audit.AuditEvent
			ts, d := claimTS(t, func(c *Config) { c.Audit = func(e audit.AuditEvent) { events = append(events, e) } })
			claim := ts.openClaim(d.ID, mode)
			other, err := ts.st.AddDevice("isolated-other")
			if err != nil {
				t.Fatal(err)
			}
			blockTestSecretsWrite(t, ts)
			if err := ts.st.RevokeDevice(other.ID); err == nil {
				t.Fatal("expected injected secrets failure")
			}
			if mode == "link" {
				w := ts.claimReq(http.MethodPost, claim.Path, "confirm=1")
				want(t, w, http.StatusServiceUnavailable, "")
				if !strings.Contains(w.Body.String(), "连接码已使用，但配置未交付") {
					t.Fatal("missing safe recovery guidance")
				}
			} else {
				w := ts.req(http.MethodPost, "/api/claims/"+claim.ID+"/deliver", nil)
				want(t, w, http.StatusInternalServerError, "claim_post_commit_error")
			}
			c, err := ts.st.Claim(claim.ID)
			if err != nil || c.Status(ts.clk.now()) != store.ClaimUsed {
				t.Fatal("claim was not consumed")
			}
			assertPostCommit(t, events[len(events)-1], audit.ActionClaimDeliver, d.ID, "", claim.ID)
		})
	}
}

func TestAuditOrdinaryFailureIsNotPostCommit(t *testing.T) {
	var events []audit.AuditEvent
	ts := newTS(t, true, func(c *Config) { c.Audit = func(e audit.AuditEvent) { events = append(events, e) } })
	ts.login()
	w := ts.req(http.MethodPost, "/api/devices/dev_0000000000000000/revoke", nil)
	want(t, w, http.StatusNotFound, "not_found")
	e := events[len(events)-1]
	if e.Outcome != audit.OutcomeDenied || e.PostCommitError {
		t.Fatalf("ordinary rejection misreported: %+v", e)
	}
}

func TestStateUncertaintyUsesFixedResponses(t *testing.T) {
	ts := newTS(t, true)
	sensitive := "secret-freeform-marker"
	for _, tc := range []struct {
		err        error
		code, text string
		status     int
	}{
		{&store.StateWriteUncertainError{Err: errors.New(sensitive)}, "write_uncertain", "stop making changes", http.StatusInternalServerError},
		{store.ErrStateQuarantined, "storage_quarantined", "back up data", http.StatusServiceUnavailable},
	} {
		w := httptest.NewRecorder()
		ts.srv.storeErr(w, "unit", tc.err)
		want(t, w, tc.status, tc.code)
		if strings.Contains(w.Body.String(), sensitive) || !strings.Contains(w.Body.String(), tc.text) || strings.Contains(w.Body.String(), "refresh") {
			t.Fatalf("unsafe response: %s", w.Body.String())
		}
	}
}
