package console

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"lazywolf/internal/store"
)

// TestAgentSkillBrowser exercises the shipped HTML/JS and the real auth and API
// handlers. Only the device presence and shared folder provider are simulated.
func TestAgentSkillBrowser(t *testing.T) {
	if os.Getenv("LAZYWOLF_AGENT_FIXTURE") != "1" {
		t.Skip("requires the console-agent build target and headless Chrome")
	}
	ts := newTS(t, true, withFolderBackend(), func(c *Config) {
		c.Now = time.Now
		// Advertise a synthetic destination for QR encoding only. The real
		// HTTPS listener and all test clients stay on loopback.
		c.TLS = true
		c.TLSInfo = &TLSInfo{SPKISHA256: strings.Repeat("ab", 32)}
		c.Hosts = append(c.Hosts, "home.example:7660")
	})
	defer ts.srv.Close()
	captureAuditLog(ts)
	ts.login()
	if _, _, err := ts.st.SetEndpointIfEmpty(testEndpoint); err != nil {
		t.Fatal(err)
	}
	first := mustActiveDevice(t, ts.st, "书房电脑")
	defer ts.srv.beginCheckSession(first.ID)()
	second := mustActiveDevice(t, ts.st, "客厅电脑")
	hs, old := time.Now().Add(-time.Minute), time.Now().Add(-time.Hour)
	ts.rt.status.Peers = []PeerStatus{
		{DeviceID: first.ID, LastHandshake: &hs},
		{DeviceID: second.ID, LastHandshake: &old},
	}
	for i, d := range []store.Device{first, second} {
		app, err := ts.st.AddService(store.Service{
			Name: []string{"书架", "相册"}[i], Port: 80, Proto: "tcp",
			TargetHost: "127.0.0.1", TargetPort: uint16(18001 + i),
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := ts.st.AddGrant(d.ID, app.ID); err != nil {
			t.Fatal(err)
		}
	}
	snapshotSite(t, ts)
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "note.txt"), []byte("fixture only"), 0600); err != nil {
		t.Fatal(err)
	}
	want(t, ts.req("POST", "/api/folder-apps", map[string]string{
		"name": "资料", "device_id": first.ID, "root": root,
	}), 201, "")

	h := httptest.NewUnstartedServer(ts.srv.Handler())
	defer h.Close()
	if !strings.HasPrefix(h.Listener.Addr().String(), "127.0.0.1:") {
		t.Fatal("expected loopback")
	}
	ts.srv.hosts[normalizeHost(h.Listener.Addr().String(), true)] = true
	h.StartTLS()
	defer h.CloseClientConnections()
	// Trust just this disposable test server, in the test processes only.
	cert := h.Certificate()
	pin := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	scratch := t.TempDir()
	ca := filepath.Join(scratch, "fixture.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	in, err := json.Marshal(map[string]string{
		"base": h.URL, "pin": base64.StdEncoding.EncodeToString(pin[:]),
		"scratch": scratch, "password": testPW,
		"render": os.Getenv("LAZYWOLF_BROWSER_FIXTURES"),
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "node", filepath.Join("..", "..", "scripts", "console-visual-d1d2.mjs"), "--agent")
	cmd.Stdin = bytes.NewReader(in)
	cmd.Env = append(os.Environ(), "NODE_EXTRA_CA_CERTS="+ca)
	out, err := cmd.Output()
	// Only the fixture's fixed checkpoints may reach the test log. Browser
	// errors, download contents, request bodies and headers stay private.
	for _, line := range strings.Split(string(out), "\n") {
		if strings.HasPrefix(line, "STEP ") && !strings.Contains(line, testPW) {
			t.Log(line)
		}
	}
	if err != nil {
		t.Fatalf("browser/reader failed after the last checkpoint: %v", err)
	}
	remaining := map[string]bool{
		store.ScopeRead: true, store.ScopeControl: true, store.ScopeInvite: true,
		store.ScopeAudit: true, store.ScopeFilesRead: true, store.ScopeFilesWrite: true,
		store.ScopeServiceStatus: true, store.ScopeDashboardSnapshot: true,
	}
	for _, token := range ts.st.AgentTokens() {
		if token.RevokedAt == nil || len(token.Scopes) != 1 || !remaining[token.Scopes[0]] {
			t.Fatal("unexpected or unrevoked authorization")
		}
		delete(remaining, token.Scopes[0])
	}
	if len(remaining) != 0 || len(ts.st.Grants()) != 2 || len(ts.st.Devices()) != 3 {
		t.Fatal("expected only the two original grants and one additional pending device")
	}
}
