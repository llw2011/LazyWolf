package store

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRelayChoiceSurvivesUpgradeAndConsoleSave(t *testing.T) {
	for _, tc := range []struct {
		name         string
		schema       int
		mode, listen string
		path         string
	}{
		{"before-relay", 8, "", "", ""},
		{"off", 9, "off", "", ""},
		{"disabled-address", 9, "off", "127.0.0.1:19443", ""},
		{"unbound", 9, "embedded", "", ""},
		{"custom", 9, "embedded", "127.0.0.1:19443", ""},
		{"external", 9, "external", "", ""},
		{"old-default", 10, "embedded", DefaultRelayListen, ""},
		{"enhanced-without-tls", 11, "off", "", ConnectPathEnhanced},
		{"enhanced-external", 11, "external", "", ConnectPathEnhanced},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, dir := open(t)
			state := s.st.clone()
			s.Close()
			state.Version = tc.schema
			state.Settings.ConnectPath = tc.path
			state.Settings.RelayMode, state.Settings.RelayListen = tc.mode, tc.listen
			if tc.mode == "external" {
				state.Settings.RelayURL = "127.0.0.1:39443"
				state.Settings.RelaySPKISHA256 = strings.Repeat("ab", 32)
			}
			data, err := json.Marshal(state)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, FileName), data, 0o600); err != nil {
				t.Fatal(err)
			}
			upgraded, err := Open(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer upgraded.Close()
			if upgraded.Settings() != state.Settings {
				t.Fatal("migration changed relay settings")
			}
			want := state.Settings
			want.ClaimTTLMinutes++
			legacy := want
			legacy.ConnectPath, legacy.RelayMode, legacy.RelayListen = "", "", ""
			legacy.RelayURL, legacy.RelaySPKISHA256 = "", ""
			if err := upgraded.UpdateConsoleSettings(legacy, nil); err != nil {
				t.Fatal(err)
			}
			reopened, err := Open(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer reopened.Close()
			if reopened.Settings() != want {
				t.Fatal("saving an unrelated setting changed the previous relay or path")
			}
		})
	}
}

func TestRelayChoiceRejectsInvalidSaveWithoutRotatingSecret(t *testing.T) {
	s, _ := open(t)
	defer s.Close()
	old := s.Settings()
	secret := bytes.Repeat([]byte{1}, RelayHELLOSecretSize)
	if err := s.SetRelaySecret(secret); err != nil {
		t.Fatal(err)
	}
	bad := old
	bad.ConnectPath = "autodetect"
	err := s.UpdateConsoleSettings(bad, bytes.Repeat([]byte{2}, RelayHELLOSecretSize))
	if !errors.Is(err, ErrInvalid) || s.Settings() != old {
		t.Fatal("invalid path was not rejected")
	}
	got, err := s.RelaySecret()
	defer clear(got)
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatal("invalid save rotated the relay credential")
	}
}
