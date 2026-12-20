package devicecatalog

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"lazywolf/internal/tlspin"
)

func TestPurposePrefixDiscoveryNeverReplaysWrite(t *testing.T) {
	psk, server := testKeys()
	defer psk.Zero()
	var posts atomic.Int32
	h := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			if r.URL.Path != PublicAPIPrefix+PurposePath {
				t.Error("write before prefix discovery")
			}
			posts.Add(1)
			w.WriteHeader(404)
			return
		}
		if r.URL.Path == PurposePath {
			w.WriteHeader(404)
			return
		}
		if r.URL.Path != PublicAPIPrefix+PurposePath {
			t.Error("wrong prefix")
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"purpose":"home","can_office":true}`))
	}))
	defer h.Close()
	src, err := NewPurposeSource(h.URL, "", testDevice, tlspin.Of(h.Certificate()).String(), server, psk)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ChangePurpose(t.Context(), src, "office", ""); !errors.Is(err, ErrUnsupported) || posts.Load() != 1 {
		t.Fatal("write retried or unsupported server not detected", err)
	}
	src.Clear()
	if _, err := FetchPurpose(t.Context(), src); !errors.Is(err, ErrAuth) {
		t.Fatal("cleared token reused")
	}
}

func TestPurposeCompatibilityAndStrictReplies(t *testing.T) {
	psk, server := testKeys()
	defer psk.Zero()
	for _, tc := range []struct {
		status int
		body   string
		want   error
	}{
		{401, `{"error":"invalid_token","message":"agent"}`, ErrUnsupported},
		{401, `{"error":"device_unauthorized"}`, ErrAuth},
		{429, "", ErrThrottled},
		{200, `{"purpose":"other"}`, ErrReply},
		{200, `{"purpose":"home","result":"approved","purpose_request":{"id":"req_0123456789abcdef","target":"office"}}`, ErrReply},
		{200, `{"purpose":"home","secret":"x"}`, ErrReply},
		{200, `{"purpose":"home"}{}`, ErrReply},
	} {
		h := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(tc.status)
			_, _ = w.Write([]byte(tc.body))
		}))
		src, err := NewPurposeSource(h.URL, "", testDevice, tlspin.Of(h.Certificate()).String(), server, psk)
		if err != nil {
			t.Fatal(err)
		}
		_, err = FetchPurpose(t.Context(), src)
		h.Close()
		src.Clear()
		if !errors.Is(err, tc.want) {
			t.Fatalf("code %d got %v, want %v", tc.status, err, tc.want)
		}
	}
	r := exampleReply()
	r.Purpose = PurposeHome
	r.Published = []uint16{22}
	if r.Validate() == nil {
		t.Fatal("home snapshot allowed publishing")
	}
}
