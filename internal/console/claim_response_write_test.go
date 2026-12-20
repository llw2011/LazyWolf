package console

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"lazywolf/internal/audit"
	"lazywolf/internal/clientconf"
	"lazywolf/internal/store"
)

// Capture the exact bytes passed to the HTTP writer, while modeling a socket
// failure without a real listener. The error deliberately contains the whole
// response to verify it is never included in the log.
type claimWriteProbe struct {
	header http.Header
	status int
	body   []byte
	mode   string
}

func (p *claimWriteProbe) Header() http.Header  { return p.header }
func (p *claimWriteProbe) WriteHeader(code int) { p.status = code }
func (p *claimWriteProbe) Write(b []byte) (int, error) {
	p.body = append(p.body, b...)
	switch p.mode {
	case "short":
		return len(b) - 1, nil
	case "error":
		return 0, errors.New("SENSITIVE_ERROR " + string(b))
	case "full_error":
		return len(b), errors.New("SENSITIVE_ERROR " + string(b))
	default:
		return len(b), nil
	}
}

func TestClaimResponseWriteReportsCommittedState(t *testing.T) {
	for _, route := range []string{"browser", "client-key", "qr"} {
		for _, mode := range []string{"success", "short", "error", "full_error"} {
			t.Run(route+"/"+mode, func(t *testing.T) {
				var events []audit.AuditEvent
				ts, device := claimTS(t, func(cfg *Config) {
					cfg.Audit = func(e audit.AuditEvent) { events = append(events, e) }
				})
				kind := "link"
				if route == "qr" {
					kind = "qr"
				}
				claim := ts.openClaim(device.ID, kind)
				var req *http.Request
				if route == "qr" {
					req = httptest.NewRequest("POST", "https://127.0.0.1:7660/api/claims/"+claim.ID+"/deliver", nil)
					req.AddCookie(&http.Cookie{Name: SessionCookie, Value: ts.cookie})
					req.Header.Set(CSRFHeader, "1")
					req.Header.Set("Origin", "https://127.0.0.1:7660")
				} else {
					form := "confirm=1"
					if route == "client-key" {
						priv, pub := newPub(t)
						defer priv.Zero()
						form = keyForm(pub.String())
					}
					req = httptest.NewRequest("POST", "https://127.0.0.1:7660"+claim.Path, strings.NewReader(form))
					req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
					if route == "browser" {
						req.Header.Set("Origin", "null")
						req.Header.Set("Sec-Fetch-Site", "same-origin")
					} else {
						req.Header.Set("Accept", "application/json")
					}
				}
				req.RemoteAddr = "127.0.0.1:50000"
				probe := &claimWriteProbe{header: make(http.Header), mode: mode}
				ts.srv.Handler().ServeHTTP(probe, req)
				defer clear(probe.body)
				if probe.status != http.StatusOK || len(probe.body) == 0 {
					t.Fatalf("unexpected response status %d or missing write", probe.status)
				}
				c, err := ts.st.Claim(claim.ID)
				if err != nil || c.Status(ts.clk.now()) != store.ClaimUsed {
					t.Fatal("claim did not remain used after response write")
				}
				d, err := ts.st.Device(device.ID)
				if err != nil || d.Status != store.StatusActive {
					t.Fatal("device did not remain active after response write")
				}
				last := events[len(events)-1]
				if last.Action != audit.ActionClaimDeliver || last.Outcome != audit.OutcomeSuccess || last.ClaimID != claim.ID {
					t.Fatalf("audit must preserve the committed claim: %+v", last)
				}
				logs := ts.logs.String()
				if mode == "success" {
					if !strings.Contains(logs, "server response write completed") || !strings.Contains(logs, "client receipt unconfirmed") {
						t.Fatal("successful write must not imply the client saved the response")
					}
				} else if !strings.Contains(logs, "response write incomplete") || strings.Contains(logs, "server response write completed") {
					t.Fatal("failed or short write must be reported as incomplete")
				}
				if strings.Contains(logs, "delivered") || strings.Contains(logs, "SENSITIVE_ERROR") ||
					(claim.Path != "" && strings.Contains(logs, strings.TrimPrefix(claim.Path, claimPrefix))) {
					t.Fatal("logs misstate delivery or contain sensitive error or claim token")
				}
				psk, err := ts.st.DevicePSK(device.ID)
				if err != nil {
					t.Fatal(err)
				}
				pskText := string(psk.AppendBase64(nil))
				psk.Zero()
				if strings.Contains(logs, pskText) {
					t.Fatal("logs contain the PSK")
				}
				if route != "client-key" {
					raw := probe.body
					if route == "qr" {
						var reply struct {
							Config string `json:"config"`
						}
						if err := json.Unmarshal(raw, &reply); err != nil {
							t.Fatal(err)
						}
						raw = []byte(reply.Config)
						defer clear(raw)
					}
					conf, err := clientconf.Parse(raw)
					if err != nil {
						t.Fatal(err)
					}
					privateText := string(conf.PrivateKey.AppendBase64(nil))
					conf.Zero()
					if strings.Contains(logs, privateText) {
						t.Fatal("logs contain the private key")
					}
				}
			})
		}
	}
}
