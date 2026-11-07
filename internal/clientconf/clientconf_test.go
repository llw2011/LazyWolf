package clientconf

import (
	"bytes"
	"net/netip"
	"strings"
	"testing"

	"lazywolf/internal/keys"
	"lazywolf/internal/store"
)

func testConfig(t *testing.T) (Config, string, string) {
	t.Helper()
	priv, err := keys.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	spriv, _ := keys.NewPrivateKey()
	spub, _ := spriv.PublicKey()
	psk, _ := keys.NewPresharedKey()
	dl := store.Delivery{
		Device:          store.Device{TunnelIP: netip.MustParsePrefix("10.66.66.7/32")},
		Settings:        store.DefaultSettings(),
		ServerPublicKey: spub,
		PSK:             psk,
	}
	dl.Settings.Endpoint = "vpn.example.com:51888"
	c := FromDelivery(&priv, &dl)
	return c, string(priv.AppendBase64(nil)), string(psk.AppendBase64(nil))
}

func TestRoundTrip(t *testing.T) {
	c, privB64, pskB64 := testConfig(t)
	text := c.Append(nil)
	want := "[Interface]\nPrivateKey = " + privB64 + "\nAddress = 10.66.66.7/32\nDNS = 10.66.66.1\nMTU = 1412\n\n[Peer]\nPublicKey = " +
		c.PeerPublicKey.String() + "\nPresharedKey = " + pskB64 + "\nEndpoint = vpn.example.com:51888\nAllowedIPs = 10.66.66.1/32, 10.66.67.0/24\nPersistentKeepalive = 25\n"
	if string(text) != want {
		t.Fatal("unexpected config layout") // not printed: it holds keys
	}
	got, err := Parse(text)
	if err != nil {
		t.Fatal(err)
	}
	if got.PrivateKey != c.PrivateKey || got.PresharedKey != c.PresharedKey || got.PeerPublicKey != c.PeerPublicKey ||
		got.Address != c.Address || got.DNS != c.DNS || got.MTU != 1412 || got.Endpoint != c.Endpoint || got.PersistentKeepalive != 25 {
		t.Fatal("round trip changed a field")
	}
	if len(got.AllowedIPs) != 2 || got.AllowedIPs[0] != netip.MustParsePrefix("10.66.66.1/32") || got.AllowedIPs[1] != netip.MustParsePrefix("10.66.67.0/24") {
		t.Fatalf("AllowedIPs %v", got.AllowedIPs)
	}
	got.Zero()
	c.Zero()
	if !got.PrivateKey.IsZero() || !got.PresharedKey.IsZero() || !c.PrivateKey.IsZero() {
		t.Fatal("Zero left key material")
	}
}

func TestParseStrict(t *testing.T) {
	c, privB64, pskB64 := testConfig(t)
	good := string(c.Append(nil))
	for name, text := range map[string]string{
		"missing key":   strings.Replace(good, "MTU = 1412\n", "", 1),
		"dup key":       strings.Replace(good, "MTU = 1412\n", "MTU = 1412\nMTU = 1412\n", 1),
		"extra key":     strings.Replace(good, "MTU = 1412\n", "MTU = 1412\nTable = off\n", 1),
		"wrong section": strings.Replace(good, "\nDNS = 10.66.66.1", "", 1) + "DNS = 10.66.66.1\n",
		"bad key":       strings.Replace(good, privB64, privB64[:20], 1),
		"bad psk":       strings.Replace(good, pskB64, "x"+pskB64[1:20], 1),
		"bad cidr":      strings.Replace(good, "10.66.67.0/24", "10.66.67.1/24", 1),
		"no peer":       good[:strings.Index(good, "[Peer]")],
		"two peers":     good + "[Peer]\n",
		"bad endpoint":  strings.Replace(good, "vpn.example.com:51888", "vpn.example.com", 1),
	} {
		_, err := Parse([]byte(text))
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		if strings.Contains(err.Error(), privB64[:20]) || strings.Contains(err.Error(), pskB64[1:20]) {
			t.Errorf("%s: error quotes key material", name)
		}
	}
	if _, err := Parse(bytes.ReplaceAll([]byte(good), []byte("\n"), []byte("\r\n"))); err != nil {
		t.Errorf("CRLF: %v", err)
	}
	c.Zero()
}
