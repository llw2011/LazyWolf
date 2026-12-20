package console

import (
	"bytes"
	"encoding/base64"
	"net/http"
	"strings"
	"testing"

	"lazywolf/internal/store"
)

// nonCanonical returns another spelling of a 43-character base64url token
// for the same 32 bytes: the last character carries 4 data bits and 2
// unused bits, and the lenient decoder ignores the unused ones.
func nonCanonical(t *testing.T, tok string) string {
	t.Helper()
	const abc = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	i := strings.IndexByte(abc, tok[len(tok)-1])
	if len(tok) != tokenLen || i < 0 || i&3 != 0 {
		t.Fatalf("issued token is not canonical base64url (%d chars)", len(tok))
	}
	alt := tok[:len(tok)-1] + string(abc[i|1])
	a, err1 := base64.RawURLEncoding.DecodeString(tok)
	b, err2 := base64.RawURLEncoding.DecodeString(alt)
	if err1 != nil || err2 != nil || !bytes.Equal(a, b) {
		t.Fatal("test premise: the lenient decoder should map both spellings to the same bytes")
	}
	if _, err := base64.RawURLEncoding.Strict().DecodeString(alt); err == nil {
		t.Fatal("test premise: the strict decoder should refuse the other spelling")
	}
	return alt
}

func TestIssuedTokensCanonical(t *testing.T) {
	for range 200 {
		tok, err := newToken()
		if err != nil {
			t.Fatal(err)
		}
		_ = nonCanonical(t, tok) // fails unless canonical
		if !validTokenFormat(tok) {
			t.Fatal("issued claim token refused")
		}
	}
	ts := newTS(t, true)
	for range 200 {
		token, err := ts.srv.sess.create("", false, ts.st.AdminPasswordHash())
		if err != nil {
			t.Fatal(err)
		}
		_ = nonCanonical(t, token)
	}
}

func TestSessionTokenNonCanonicalRejected(t *testing.T) {
	ts := newTS(t, true)
	ts.login()
	good := ts.cookie
	want(t, ts.req("GET", "/api/session", nil), 200, "")
	ts.cookie = nonCanonical(t, good)
	want(t, ts.req("GET", "/api/session", nil), 401, "unauthenticated")
	ts.cookie = good
	want(t, ts.req("GET", "/api/session", nil), 200, "")
	if _, ok := tokenKey(nonCanonical(t, good)); ok {
		t.Fatal("tokenKey accepted a non-canonical spelling")
	}
	if _, ok := tokenKey(good[:20] + "\n" + good[21:]); ok {
		t.Fatal("tokenKey accepted a token with a newline")
	}
}

func TestClaimTokenNonCanonicalRejected(t *testing.T) {
	ts, d := claimTS(t)
	c := ts.openClaim(d.ID, "link")
	tok := strings.TrimPrefix(c.Path, claimPrefix)
	alt := nonCanonical(t, tok)
	if validTokenFormat(alt) {
		t.Fatal("validTokenFormat accepted a non-canonical spelling")
	}
	for _, m := range []string{http.MethodGet, http.MethodPost} {
		w := ts.claimReq(m, claimPrefix+alt, "confirm=1")
		if w.Code != http.StatusNotFound {
			t.Fatalf("%s non-canonical token: %d", m, w.Code)
		}
	}
	if !strings.Contains(ts.logs.String(), "malformed token") || strings.Contains(ts.logs.String(), alt) || strings.Contains(ts.logs.String(), tok) {
		t.Fatal("non-canonical token should be logged as malformed, without the token")
	}
	got, err := ts.st.Claim(c.ID)
	if err != nil || got.Status(ts.clk.now()) != store.ClaimOpen {
		t.Fatalf("claim no longer open after a non-canonical try: %v", err)
	}
	w := ts.claimReq(http.MethodPost, c.Path, "confirm=1")
	if w.Code != http.StatusOK {
		t.Fatalf("canonical token after the refused spelling: %d", w.Code)
	}
}
