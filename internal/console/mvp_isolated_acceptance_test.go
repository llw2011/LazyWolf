package console

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"lazywolf/internal/clientconf"
	"lazywolf/internal/store"
)

// Real TLS sockets and synthetic preview request headers exercise the public
// claim handler. This is not evidence of any particular chat app's behavior.
func TestMVPIsolatedPreviewFetchAndConfirmedClaimOverTLS(t *testing.T) {
	ts, d := claimTS(t)
	c := ts.openClaim(d.ID, "link")
	srv := httptest.NewTLSServer(ts.srv.Handler())
	defer srv.Close()
	client := srv.Client()
	request := func(method string, body string, headers map[string]string) (int, http.Header, []byte) {
		t.Helper()
		req, err := http.NewRequest(method, srv.URL+c.Path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		// The test console validates the allowed virtual Host, separately from
		// TLS certificate validation by the httptest client.
		req.Host = "127.0.0.1:7660"
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		data, err := io.ReadAll(io.LimitReader(resp.Body, 65537))
		if err != nil || len(data) > 65536 {
			t.Fatalf("response read failed or too large: %v", err)
		}
		return resp.StatusCode, resp.Header, data
	}

	for _, scenario := range []struct {
		method string
		header map[string]string
	}{
		{"HEAD", map[string]string{"User-Agent": "SyntheticPreview/1.0"}},
		{"GET", map[string]string{"Purpose": "prefetch", "User-Agent": "SyntheticPreview/1.0"}},
		{"GET", map[string]string{"Sec-Purpose": "prefetch", "Sec-Fetch-Site": "cross-site"}},
		{"GET", map[string]string{"User-Agent": "SyntheticBrowser/1.0"}},
	} {
		status, headers, data := request(scenario.method, "", scenario.header)
		if status != http.StatusOK || headers.Get("Content-Disposition") != "" ||
			strings.Contains(string(data), "PrivateKey") {
			t.Fatalf("%s preview delivered unexpected result: status=%d headers=%v", scenario.method, status, headers)
		}
		claim, err := ts.st.Claim(c.ID)
		if err != nil || claim.Status(ts.clk.now()) != store.ClaimOpen {
			t.Fatal("preview consumed the claim")
		}
		dev, err := ts.st.Device(d.ID)
		if err != nil || dev.Status != store.StatusPending {
			t.Fatal("preview activated the device")
		}
	}

	status, headers, data := request("POST", "confirm=1", map[string]string{
		"Content-Type": "application/x-www-form-urlencoded", "Origin": "null", "Sec-Fetch-Site": "same-origin",
	})
	if status != http.StatusOK || !strings.HasPrefix(headers.Get("Content-Disposition"), "attachment;") {
		t.Fatalf("confirmed claim failed: status=%d headers=%v", status, headers)
	}
	conf, err := clientconf.Parse(data)
	clear(data)
	if err != nil {
		t.Fatalf("downloaded config is invalid: %v", err)
	}
	conf.Zero()
	claim, err := ts.st.Claim(c.ID)
	if err != nil || claim.Status(ts.clk.now()) != store.ClaimUsed {
		t.Fatal("confirmed claim was not consumed")
	}
	dev, err := ts.st.Device(d.ID)
	if err != nil || dev.Status != store.StatusActive {
		t.Fatal("confirmed claim did not activate the device")
	}
	status, _, data = request("POST", "confirm=1", map[string]string{
		"Content-Type": "application/x-www-form-urlencoded", "Origin": "null", "Sec-Fetch-Site": "same-origin",
	})
	if status != http.StatusNotFound {
		t.Fatalf("second claim status=%d, want 404", status)
	}
}
