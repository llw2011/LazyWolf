package client

import (
	"errors"
	"net/netip"
	"strings"
	"testing"

	"lazywolf/internal/keys"
)

type testKeys struct {
	priv            keys.PrivateKey
	psk             keys.PresharedKey
	srv             keys.PublicKey
	privB64, pskB64 string
}

func newTestKeys(t *testing.T) testKeys {
	t.Helper()
	var k testKeys
	var err error
	if k.priv, err = keys.NewPrivateKey(); err != nil {
		t.Fatal(err)
	}
	if k.psk, err = keys.NewPresharedKey(); err != nil {
		t.Fatal(err)
	}
	sp, err := keys.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	if k.srv, err = sp.PublicKey(); err != nil {
		t.Fatal(err)
	}
	k.privB64 = string(k.priv.AppendBase64(nil))
	k.pskB64 = string(k.psk.AppendBase64(nil))
	return k
}

// confText is a LazyWolf-style .conf with optional extra lines.
func (k testKeys) confText(iface, peer string) string {
	return "[Interface]\nPrivateKey = " + k.privB64 + "\nAddress = 10.66.66.3/32\nDNS = 10.66.66.1\nMTU = 1412\n" + iface +
		"\n[Peer]\nPublicKey = " + k.srv.String() + "\nPresharedKey = " + k.pskB64 +
		"\nEndpoint = 192.168.210.188:51888\nAllowedIPs = 10.66.66.1/32, 10.66.67.0/24\nPersistentKeepalive = 25\n" + peer
}

func TestParseConfValid(t *testing.T) {
	k := newTestKeys(t)
	c, err := ParseConf([]byte(k.confText("", "")))
	if err != nil {
		t.Fatal(err)
	}
	if c.PrivateKey != k.priv || c.PresharedKey != k.psk || !c.HasPSK || c.PeerPublicKey != k.srv {
		t.Fatal("keys differ")
	}
	if c.Address != netip.MustParsePrefix("10.66.66.3/32") || c.MTU != 1412 || c.PersistentKeepalive != 25 ||
		c.Endpoint != "192.168.210.188:51888" || len(c.DNS) != 1 || len(c.AllowedIPs) != 2 {
		t.Fatalf("parsed %+v", c)
	}
	c.Zero()
	if !c.PrivateKey.IsZero() || !c.PresharedKey.IsZero() {
		t.Fatal("Zero left key material")
	}
}

func TestParseConfLenient(t *testing.T) {
	k := newTestKeys(t)
	// BOM, CRLF, comments, mixed case, repeated list keys, bare address,
	// unmasked AllowedIPs, keepalive off, no PSK/Endpoint/MTU.
	text := "\xef\xbb\xbf# exported\r\n[interface]\r\nprivatekey = " + k.privB64 + " # inline\r\n" +
		"Address = 10.66.66.3\r\n\r\n[PEER]\r\nPublicKey=" + k.srv.String() + "\r\n" +
		"AllowedIPs = 10.66.66.1/32\r\nAllowedIPs = 10.66.67.9/24, 10.66.66.1/32\r\nPersistentKeepalive = off\r\n"
	c, err := ParseConf([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	want := []netip.Prefix{netip.MustParsePrefix("10.66.66.1/32"), netip.MustParsePrefix("10.66.67.0/24")}
	if c.HasPSK || c.Endpoint != "" || c.MTU != 0 || c.PersistentKeepalive != 0 || len(c.AllowedIPs) != 2 ||
		c.AllowedIPs[0] != want[0] || c.AllowedIPs[1] != want[1] || c.Address.Bits() != 32 {
		t.Fatalf("parsed %+v", c)
	}
}

func TestParseConfRejects(t *testing.T) {
	k := newTestKeys(t)
	cases := []struct{ name, text, want string }{
		{"duplicate scalar", k.confText("MTU = 1400", ""), "duplicate mtu"},
		{"duplicate key in peer", k.confText("", "PublicKey = "+k.srv.String()), "duplicate publickey"},
		{"unknown key", k.confText("Colour = blue", ""), "unknown key colour"},
		{"wg-quick script", k.confText("PostUp = calc.exe", ""), "postup is not supported"},
		{"listen port", k.confText("ListenPort = 51820", ""), "listenport is not supported"},
		{"wrong section", k.confText("Endpoint = a.example:1", ""), "endpoint belongs in [peer]"},
		{"second peer", k.confText("", "[Peer]\nPublicKey = "+k.srv.String()), "more than one [Peer]"},
		{"second interface", k.confText("", "[Interface]"), "duplicate [Interface]"},
		{"unknown section", k.confText("", "[Extra]"), "unknown section"},
		{"key outside section", "PrivateKey = " + k.privB64 + "\n" + k.confText("", ""), "inside a section"},
		{"ipv6 address", k.confText("Address = fd00::3/128", ""), "IPv4 only"},
		{"two addresses", k.confText("Address = 10.66.66.4/32", ""), "exactly one IPv4"},
		{"wide address", strings.Replace(k.confText("", ""), "10.66.66.3/32", "10.66.66.3/24", 1), "single address"},
		{"ipv6 allowed", k.confText("", "AllowedIPs = ::/0"), "IPv4 prefixes"},
		{"dns search", k.confText("DNS = corp.example", ""), "search domains"},
		{"mtu range", strings.Replace(k.confText("", ""), "1412", "9000", 1), "1280-1500"},
		{"keepalive range", strings.Replace(k.confText("", ""), "= 25", "= 70000", 1), "0-65535"},
		{"bad endpoint", strings.Replace(k.confText("", ""), "192.168.210.188:51888", "192.168.210.188", 1), "host:port"},
		{"empty value", k.confText("DNS =", ""), "empty dns"},
		{"no equals", k.confText("PrivateKey", ""), "key = value"},
		{"missing allowed", strings.Replace(k.confText("", ""), "AllowedIPs = 10.66.66.1/32, 10.66.67.0/24\n", "", 1), "missing allowedips"},
		{"own key as peer", strings.Replace(k.confText("", ""), k.srv.String(), mustPub(t, k.priv), 1), "own key"},
		{"own address allowed", k.confText("", "AllowedIPs = 10.66.66.3/32"), "own address"},
		{"too big", k.confText(strings.Repeat("#", MaxConfSize), ""), "larger than"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseConf([]byte(tc.text))
			if err == nil || !errors.Is(err, ErrConf) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
			if strings.Contains(err.Error(), k.privB64) || strings.Contains(err.Error(), k.pskB64) {
				t.Fatal("error leaks a key")
			}
		})
	}
}

// TestParseConfBadKeyNoLeak: a malformed key value is never echoed.
func TestParseConfBadKeyNoLeak(t *testing.T) {
	k := newTestKeys(t)
	bad := k.privB64[:40] + "!!!"
	for _, text := range []string{
		strings.Replace(k.confText("", ""), k.privB64, bad, 1),
		strings.Replace(k.confText("", ""), k.pskB64, bad, 1),
	} {
		_, err := ParseConf([]byte(text))
		if err == nil || !strings.Contains(err.Error(), "is invalid") {
			t.Fatalf("err = %v", err)
		}
		if strings.Contains(err.Error(), bad[:20]) {
			t.Fatal("error echoes the key value")
		}
	}
}

func mustPub(t *testing.T, k keys.PrivateKey) string {
	t.Helper()
	p, err := k.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	return p.String()
}
