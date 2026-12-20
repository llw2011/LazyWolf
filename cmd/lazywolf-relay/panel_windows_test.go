//go:build windows

package main

import (
	"encoding/base64"
	"net/url"
	"strings"
	"testing"
	"time"

	"lazywolf/internal/relaypair"
)

func TestRelayPanelActions(t *testing.T) {
	now := time.Unix(1700000000, 0)
	for _, tc := range []struct {
		name                  string
		paired, online        bool
		expires               int64
		create, remove, title string
	}{
		{"first", false, false, 0, "INVITE", "", "等待家庭主机配对"},
		{"pending", false, false, now.Unix() + 60, "INVITE", "CANCEL", "等待接受邀请"},
		{"expired", false, false, now.Unix(), "INVITE", "", "等待家庭主机配对"},
		{"offline", true, false, 0, "ROTATE", "REVOKE", "家庭主机离线"},
		{"online", true, true, 0, "ROTATE", "REVOKE", "家庭主机已连接"},
		{"replacement", true, true, now.Unix() + 60, "ROTATE", "CANCEL", "家庭主机已连接"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := panelState{Address: "127.0.0.1:39744", Paired: tc.paired, Online: tc.online, Expires: tc.expires, Code: "SECRET"}
			v := describeRelay(s, now)
			if v.title != tc.title || v.create != tc.create || v.remove != tc.remove || v.primary == "" || (v.secondary == "") != (tc.remove == "") {
				t.Fatal("wrong action or missing status")
			}
			if strings.Contains(v.title+v.guide+v.primary+v.secondary+v.note, s.Code) {
				t.Fatal("pairing secret surfaced in a window label")
			}
			if tc.expires > now.Unix() && !strings.Contains(v.note, time.Unix(tc.expires, 0).Format("15:04:05")) {
				t.Fatal("expiry not shown")
			}
		})
	}
	v := describeRelay(panelState{}, now)
	if v.create != "" || v.remove != "" || !strings.Contains(v.guide, "刷新") {
		t.Fatal("unknown service state must not offer pairing or revocation")
	}
}

func TestRelayPanelOnePaste(t *testing.T) {
	now := time.Unix(1700000000, 0)
	const target = "127.0.0.1:39743"
	payload := make([]byte, 64)
	payload[0], payload[32] = 1, 2
	code := "LW1-" + base64.RawURLEncoding.EncodeToString(append(payload, target...))
	good := panelState{Address: "127.0.0.1:39744", Code: "lazywolf://relay/v1#" + code, Expires: now.Add(inviteTTL).Unix()}
	link := panelInvitation(good, now)
	if link != "lazywolf://relay/v1?entry=127.0.0.1%3A39744#"+code {
		t.Fatal("unexpected invitation form")
	}
	u, err := url.Parse(link)
	if err != nil || u.Query().Get("entry") != good.Address || strings.Contains(u.RawQuery, code) {
		t.Fatal("pairing proof must stay in the fragment")
	}
	if _, err := relaypair.Parse(u.Fragment, target); err != nil {
		t.Fatal("pairing fragment unusable")
	}
	for _, change := range []func(*panelState){
		func(s *panelState) { s.Address = target },
		func(s *panelState) { s.Address += "?q=123" },
		func(s *panelState) { s.Expires = now.Unix() },
		func(s *panelState) { s.Expires++ },
		func(s *panelState) { s.Code = code },
		func(s *panelState) { s.Code += "\n" },
		func(s *panelState) { s.Code = "" },
	} {
		invalid := good
		change(&invalid)
		if panelInvitation(invalid, now) != "" {
			t.Fatal("unsafe or expired invitation accepted")
		}
	}
}
