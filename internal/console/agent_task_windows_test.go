package console

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"lazywolf/internal/servicecheck"
	"lazywolf/internal/store"
)

// Only an explicitly requested local fixture may read a real service state.
// The device, grants, controller and helper are isolated from live LazyWolf.
func TestAgentLocalServiceTask(t *testing.T) {
	if os.Getenv("LAZYWOLF_AGENT_SERVICE_FIXTURE") != "1" {
		t.Skip("explicit local read-only fixture only")
	}
	const service = "LazyWolfClient"
	wantState, err := servicecheck.Query(service)
	if err != nil {
		t.Fatal(err)
	}
	rt := new(taskRuntime)
	ts := newTS(t, true, func(c *Config) { rt.Runtime = c.Runtime; c.Runtime = rt; c.Now = time.Now })
	defer ts.srv.Close()
	rt.device = mustActiveDevice(t, ts.st, "Test PC").ID
	rt.serve(t, ts, func(name string) (string, error) {
		if name != service {
			t.Error("unexpected service")
			return "", errors.New("not allowed")
		}
		return servicecheck.Query(name)
	})
	defer ts.srv.beginCheckSession(rt.device)()
	_, secret, err := ts.st.CreateAgentTokenWithPermissions("Task", []string{store.ScopeServiceStatus}, time.Time{}, nil, nil, nil, rt.device+"/"+service)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(ts.srv.Handler())
	ts.srv.hosts[srv.Listener.Addr().String()] = true
	srv.StartTLS()
	defer srv.Close()
	req, err := http.NewRequestWithContext(t.Context(), "GET", srv.URL+"/lazywolf"+agentTasksPath+rt.device+"/service-status", nil)
	if err != nil {
		t.Fatal(err)
	}
	bearer(secret)(req)
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var result struct {
		States map[string]string `json:"states"`
		At     time.Time         `json:"checked_at"`
	}
	if resp.StatusCode != http.StatusOK || json.NewDecoder(resp.Body).Decode(&result) != nil ||
		len(result.States) != 1 || result.States[service] != wantState || result.At.IsZero() {
		t.Fatalf("scoped task did not match the local service state (HTTP %d)", resp.StatusCode)
	}
	t.Logf("SCM and isolated HTTPS task agree: %s", wantState)
}
