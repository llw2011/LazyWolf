package claimclient_test

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"lazywolf/internal/claimclient"
	"lazywolf/internal/keys"
)

func TestParseReplyRelay(t *testing.T) {
	priv, err := keys.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	defer priv.Zero()
	pub, err := priv.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	srv, err := keys.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Zero()
	srvPub, err := srv.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	psk, err := keys.NewPresharedKey()
	if err != nil {
		t.Fatal(err)
	}
	defer psk.Zero()
	sec := make([]byte, 32)
	_, _ = rand.Read(sec)
	spki := strings.Repeat("cd", 32)
	body, _ := json.Marshal(map[string]any{
		"format":               claimclient.ReplyFormat,
		"device":               map[string]string{"id": "d1", "name": "n"},
		"public_key":           pub.String(),
		"address":              "10.66.66.2/32",
		"dns":                  []string{"10.66.66.1"},
		"mtu":                  1420,
		"server_public_key":    srvPub.String(),
		"preshared_key":        string(psk.AppendBase64(nil)),
		"allowed_ips":          []string{"10.66.66.1/32"},
		"endpoints":            []string{"1.2.3.4:51888", "relay://1.2.3.4:9443"},
		"persistent_keepalive": 25,
		"relay": map[string]string{
			"url":         "1.2.3.4:9443",
			"spki_sha256": spki,
			"secret":      hex.EncodeToString(sec),
		},
	})
	r, err := claimclient.ParseReply(body, pub)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Zero()
	if r.Relay == nil || r.Relay.URL != "1.2.3.4:9443" || r.Relay.SPKISHA256 != spki || hex.EncodeToString(r.Relay.Secret) != hex.EncodeToString(sec) {
		t.Fatalf("relay %+v", r.Relay)
	}
}
